//! EMQX HTTP authentication + authorization of USP broker accounts (US-17, design 17, ADR-115).
//!
//! EMQX calls these on every client login and every (uncached) publish/subscribe.
//! Decision = [`BrokerAccess::check_login`] / [`BrokerAccess::check_topic`].
//!
//! Auth: header `X-Dhonomos-Broker-Secret` = `ApiConfig::emqx_auth_secret`, constant-time.
//! Outside user auth: no session, API key or `--api-token` works here.
//! Wrong/missing secret -> 401, counted on the public limiter per address (429 over it).
//! Right secret -> no limit: all requests come from the few EMQX nodes.
//! EMQX mode off -> 404 on both, before any secret check.
//!
//! EMQX reading of answers: 200 + `result` as given; 4xx/5xx -> `ignore` (next source).
//! -> Every malformed or oversized body + every store/decrypt error = 200 `deny` (fail closed),
//! never 400/413/503 (= ignore -> padded topic or DB outage would skip the topic rules when
//! `no_match` = allow).

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use dhonomos_core::{BrokerAccess, BrokerError, TopicAction, Verdict};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::client::info_of;
use crate::{ApiError, AppState, auth};

/// Header carrying the shared secret (set as a fixed header in the EMQX source config).
pub(crate) const SECRET_HEADER: &str = "x-dhonomos-broker-secret";
/// Max request body. EMQX bodies = a few placeholders; MQTT strings up to 64 KiB not expected.
/// Over it -> `deny` (see module doc), not 413.
const MAX_BODY: usize = 8 << 10;

pub(crate) fn broker_routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/mqtt/emqx/authn", post(authn))
        .route("/mqtt/emqx/authz", post(authz))
        .route_layer(from_fn_with_state(state, broker_secret))
}

fn not_enabled() -> ApiError {
    ApiError(
        StatusCode::NOT_FOUND,
        "EMQX authentication is not enabled".into(),
    )
}

/// EMQX mode on -> broker of the server; else `None`.
fn emqx_broker(s: &AppState) -> Option<&BrokerAccess> {
    s.config.emqx_auth_secret.as_ref()?;
    s.config.broker.as_ref()
}

/// Middleware: EMQX mode on + right shared secret.
async fn broker_secret(State(s): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let (Some(secret), Some(_)) = (
        s.config.emqx_auth_secret.as_deref(),
        s.config.broker.as_ref(),
    ) else {
        return not_enabled().into_response();
    };
    let given = req
        .headers()
        .get(SECRET_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|g| !g.is_empty());
    if given.is_some_and(|g| auth::constant_eq(secret, g)) {
        return next.run(req).await;
    }
    // Only failures count -> guessing limited, EMQX traffic not.
    let client = info_of(&req).ip;
    if let Err(wait) = s
        .public_limiter
        .check(&format!("ip:{client}"), Instant::now())
    {
        return rate_limited(wait);
    }
    debug!(%client, "invalid broker secret");
    ApiError(StatusCode::UNAUTHORIZED, "invalid broker secret".into()).into_response()
}

/// 429 + `Retry-After` (whole seconds, min 1); same answer as `auth::public_limit`.
fn rate_limited(wait: Duration) -> Response {
    metrics::counter!("dhonomos_api_rate_limited_total").increment(1);
    let secs = wait.as_secs_f64().ceil().max(1.0) as u64;
    let mut resp = ApiError(
        StatusCode::TOO_MANY_REQUESTS,
        "too many requests; slow down".into(),
    )
    .into_response();
    if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

/// EMQX authn body (placeholders `${username}`, `${password}`, `${clientid}`).
/// Missing username/password -> `deny`. Other fields ignored.
/// No `Debug`: holds the password.
#[derive(Default, Deserialize, utoipa::ToSchema)]
pub(crate) struct AuthnRequest {
    /// MQTT username: the Agent's EndpointID, or the Controller's own user.
    username: Option<String>,
    /// MQTT password.
    password: Option<String>,
    /// MQTT client ID (logged only).
    clientid: Option<String>,
}

/// EMQX authz body (placeholders `${username}`, `${clientid}`, `${topic}`, `${action}`).
/// Missing field or other action -> `deny`. Other fields ignored.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
pub(crate) struct AuthzRequest {
    /// MQTT username.
    username: Option<String>,
    /// Topic name (publish) or topic filter (subscribe).
    topic: Option<String>,
    /// `publish` or `subscribe`.
    action: Option<String>,
    /// MQTT client ID (logged only).
    clientid: Option<String>,
}

/// Decision in EMQX terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Decision {
    Allow,
    Deny,
    /// Not our user -> EMQX asks its next source.
    Ignore,
}

impl From<Verdict> for Decision {
    fn from(v: Verdict) -> Self {
        match v {
            Verdict::Allow => Self::Allow,
            Verdict::Deny => Self::Deny,
            Verdict::Ignore => Self::Ignore,
        }
    }
}

/// Answer to EMQX authn.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct AuthnAnswer {
    result: Decision,
    /// Always false: no account bypasses the topic rules.
    is_superuser: bool,
}

/// Answer to EMQX authz.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct AuthzAnswer {
    result: Decision,
}

/// Body as JSON, max [`MAX_BODY`] bytes.
/// Over the limit, read error, not JSON -> `T::default()` (all fields `None` -> deny).
async fn read_json<T: DeserializeOwned + Default>(body: Body, route: &str) -> T {
    let bytes = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(e) => {
            debug!(route, error = %e, "EMQX body over the limit or unreadable -> deny");
            return T::default();
        }
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

/// Store or decrypt failure -> Deny (fail closed, see module doc).
fn or_deny(r: Result<Verdict, BrokerError>, what: &str) -> Verdict {
    r.unwrap_or_else(|e| {
        warn!(error = %e, check = what, "broker account check failed -> deny");
        Verdict::Deny
    })
}

#[utoipa::path(
    post,
    path = "/api/v1/mqtt/emqx/authn",
    tag = "mqtt-broker-auth",
    operation_id = "post_emqx_authn",
    summary = "EMQX HTTP authentication of an MQTT login",
    description = "Called by EMQX on each MQTT connect. The Controller's own broker user is checked against its configured password; any other username is taken as the EndpointID of a USP Agent: `ignore` when no USP device has it (another EMQX source may know it), `deny` when the device is not active or has no issued broker account, else `allow` or `deny` by the stored password. A body that is not JSON, is over 8 KiB, or lacks `username` or `password` gets `deny`, as does any database or decryption error (never 503, which EMQX treats as `ignore`). `is_superuser` is always false. Answers 404 when the server does not run in EMQX mode.",
    request_body = AuthnRequest,
    security(("broker_secret" = [])),
    responses(
        (status = 200, description = "The decision", body = AuthnAnswer),
        (status = 404, description = "EMQX authentication is not enabled"),
    ),
)]
async fn authn(State(s): State<Arc<AppState>>, body: Body) -> Result<Json<AuthnAnswer>, ApiError> {
    let broker = emqx_broker(&s).ok_or_else(not_enabled)?;
    let req: AuthnRequest = read_json(body, "authn").await;
    let (Some(username), Some(password)) = (req.username.as_deref(), req.password.as_deref())
    else {
        debug!("EMQX authn without username or password -> deny");
        return Ok(Json(AuthnAnswer {
            result: Decision::Deny,
            is_superuser: false,
        }));
    };
    let verdict = or_deny(
        broker
            .check_login(&s.store, s.config.tenant_id, username, password)
            .await,
        "login",
    );
    let result = Decision::from(verdict);
    debug!(
        username,
        clientid = req.clientid.as_deref(),
        ?result,
        "EMQX authn"
    );
    Ok(Json(AuthnAnswer {
        result,
        is_superuser: false,
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/mqtt/emqx/authz",
    tag = "mqtt-broker-auth",
    operation_id = "post_emqx_authz",
    summary = "EMQX HTTP authorization of a publish or subscribe",
    description = "Called by EMQX for a publish or subscribe it has not cached. The Controller's user may subscribe to the Controller topic (also `/+` and `/#`) and publish under the Agent topic prefix; an active USP Agent may publish to `<controller topic>/<EndpointID>` (and below) and subscribe to `<prefix><EndpointID>` (and `/#`). Anything else is `deny`; a device that is not active gets `deny`; an unknown username gets `ignore`. A body that is not JSON, is over 8 KiB, lacks a field, or has an `action` other than `publish` or `subscribe` gets `deny`, as does any database error (never 503, which EMQX treats as `ignore`). Set EMQX's `authorization.no_match` to `deny`. Answers 404 when the server does not run in EMQX mode.",
    request_body = AuthzRequest,
    security(("broker_secret" = [])),
    responses(
        (status = 200, description = "The decision", body = AuthzAnswer),
        (status = 404, description = "EMQX authentication is not enabled"),
    ),
)]
async fn authz(State(s): State<Arc<AppState>>, body: Body) -> Result<Json<AuthzAnswer>, ApiError> {
    let broker = emqx_broker(&s).ok_or_else(not_enabled)?;
    let req: AuthzRequest = read_json(body, "authz").await;
    let action = match req.action.as_deref() {
        Some("publish") => Some(TopicAction::Publish),
        Some("subscribe") => Some(TopicAction::Subscribe),
        _ => None,
    };
    let (Some(username), Some(topic), Some(action)) =
        (req.username.as_deref(), req.topic.as_deref(), action)
    else {
        debug!("EMQX authz without username, topic or a known action -> deny");
        return Ok(Json(AuthzAnswer {
            result: Decision::Deny,
        }));
    };
    let verdict = or_deny(
        broker
            .check_topic(&s.store, s.config.tenant_id, username, topic, action)
            .await,
        "topic",
    );
    let result = Decision::from(verdict);
    debug!(
        username,
        clientid = req.clientid.as_deref(),
        topic,
        ?action,
        ?result,
        "EMQX authz"
    );
    Ok(Json(AuthzAnswer { result }))
}
