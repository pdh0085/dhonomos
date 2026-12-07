//! Real EMQX 5.8.9 with HTTP authn/authz -> Dhonomos API on loopback (US-17, design 17).
//!
//! EMQX on the host network: ufw drops container -> host over docker0.
//! Every EMQX listener on 127.0.0.1; dist 4370 + rpc 5369 fixed -> one EMQX test only.
//! Image pinned 5.8.9: last Apache-2.0 tag (5.9.0+ = BSL 1.1).
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use dhonomos_api::{ApiConfig, router};
use dhonomos_store::{DEFAULT_TENANT, Store};
use dhonomos_usp_mtp::{MqttConfig, MqttMtp, MqttVersion};
use http_body_util::BodyExt as _;
use rumqttc::v5::mqttbytes::v5::{ConnectReturnCode, Packet};
use rumqttc::v5::{AsyncClient, ConnectionError, Event, MqttOptions};
use serde_json::{Value, json};
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::core::WaitFor;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{GenericImage, ImageExt};
use tokio::sync::mpsc;
use tower::ServiceExt as _;

/// Invented values.
const SECRET: &str = "emqx-it-secret-0123456789abcdefghijkl";
const COOKIE: &str = "invented-emqx-cookie-0123456789";
const CTL_USER: &str = "controller";
const CTL_PASS: &str = "ctl-pass-invented-77";
const SECRETS_KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
const CTRL_TOPIC: &str = "usp/controller";
const PREFIX: &str = "usp/agent/";
const EID_A: &str = "os::012345-AABBCCDDEEFF";
const EID_B: &str = "os::012345-000000000001";

/// `-kernel inet_dist_use_interface` -> dist port 4370 on 127.0.0.1 (else 0.0.0.0).
const EMQX_CMD: &str = "echo \"-kernel inet_dist_use_interface {127,0,0,1}\" \
    >> /opt/emqx/etc/vm.args; \
    exec /usr/bin/docker-entrypoint.sh /opt/emqx/bin/emqx foreground";

/// HOCON, one HTTP authenticator. `API` + `SECRET_V` replaced before use.
const AUTHN: &str = r#"[{mechanism = password_based, backend = http, enable = true, method = post, url = "API/api/v1/mqtt/emqx/authn", headers {"content-type" = "application/json", "x-dhonomos-broker-secret" = "SECRET_V"}, body {username = "${username}", password = "${password}", clientid = "${clientid}"}}]"#;
/// HOCON, HTTP source only -> replaces default file source (acl.conf ends `{allow, all}`).
const AUTHZ: &str = r#"[{type = http, enable = true, method = post, url = "API/api/v1/mqtt/emqx/authz", headers {"content-type" = "application/json", "x-dhonomos-broker-secret" = "SECRET_V"}, body {username = "${username}", clientid = "${clientid}", topic = "${topic}", action = "${action}"}}]"#;

fn secret_box() -> std::sync::Arc<dhonomos_core::SecretBox> {
    std::sync::Arc::new(dhonomos_core::SecretBox::from_base64(SECRETS_KEY, "k1").unwrap())
}

/// Free loopback port: bind :0, drop.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Same request as REST user (oneshot, no auth configured).
async fn call(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let req = Request::builder().method(method).uri(uri);
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Pre-register the Agent + issue its broker account -> (device id, password).
async fn agent_account(app: &Router, eid: &str) -> (String, String) {
    let (s, v) = call(
        app,
        "POST",
        "/api/v1/devices",
        Some(json!({ "endpoint_id": eid })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    let uri = format!("/api/v1/devices/{id}/mqtt-credentials");
    let (s, v) = call(app, "POST", &uri, None).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    (id, v["password"].as_str().unwrap().to_owned())
}

/// Outcome of one v5 login.
#[derive(Debug, PartialEq, Eq)]
enum Login {
    Accepted,
    /// CONNACK with this reason code.
    Refused(ConnectReturnCode),
    /// No CONNACK: transport error or 5 s timeout (!= refusal).
    NoAnswer(String),
}

/// One v5 login of `username`/`password` -> [`Login`].
async fn login(port: u16, username: &str, password: &str) -> Login {
    let mut opts = MqttOptions::new(format!("probe-{username}"), "127.0.0.1", port);
    opts.set_credentials(username, password);
    let (_client, mut el) = AsyncClient::new(opts, 8);
    loop {
        match tokio::time::timeout(Duration::from_secs(5), el.poll()).await {
            Ok(Ok(Event::Incoming(Packet::ConnAck(_)))) => return Login::Accepted,
            Ok(Ok(_)) => {}
            Ok(Err(ConnectionError::ConnectionRefused(code))) => return Login::Refused(code),
            Ok(Err(e)) => return Login::NoAnswer(e.to_string()),
            Err(_) => return Login::NoAnswer("no CONNACK in 5 s".into()),
        }
    }
}

/// Login refused by EMQX itself (CONNACK code), not a dead broker.
async fn assert_refused(port: u16, username: &str, password: &str, what: &str) {
    let got = login(port, username, password).await;
    assert!(
        matches!(
            got,
            Login::Refused(
                ConnectReturnCode::NotAuthorized | ConnectReturnCode::BadUserNamePassword
            )
        ),
        "{what}: {got:?}"
    );
}

async fn recv<T>(rx: &mut mpsc::Receiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("no message in 5 s")
        .unwrap()
}

/// Nothing arrives in 2 s?
async fn silent<T>(rx: &mut mpsc::Receiver<T>) -> bool {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .is_err()
}

#[tokio::test]
async fn emqx_broker_enforces_dhonomos_answers() {
    // Store + API in EMQX mode, served on loopback with peer address (broker-secret middleware).
    let pg = Postgres::default()
        .with_tag("17-alpine")
        .start()
        .await
        .unwrap();
    let pg_port = pg.get_host_port_ipv4(5432).await.unwrap();
    let store = Store::connect(
        &format!("postgres://postgres:postgres@127.0.0.1:{pg_port}/postgres"),
        4,
    )
    .await
    .unwrap();
    store.migrate().await.unwrap();
    let broker = dhonomos_core::BrokerAccess::external(
        secret_box(),
        CTRL_TOPIC,
        PREFIX,
        Some((CTL_USER.into(), CTL_PASS.into())),
    );
    let app = router(
        store.clone(),
        ApiConfig {
            tenant_id: DEFAULT_TENANT,
            secrets: Some(secret_box()),
            broker: Some(broker),
            emqx_auth_secret: Some(SECRET.into()),
            ..ApiConfig::default()
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let served = app.clone();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            served.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stop_rx.await;
        })
        .await
        .unwrap();
    });

    // EMQX: HTTP authn + authz only, no_match deny, authz cache off (-> quarantine acts at once).
    let mqtt_port = free_port();
    let dash_port = free_port();
    let authn = AUTHN.replace("API", &api).replace("SECRET_V", SECRET);
    let authz = AUTHZ.replace("API", &api).replace("SECRET_V", SECRET);
    let _emqx = GenericImage::new("emqx/emqx", "5.8.9")
        .with_wait_for(WaitFor::message_on_stdout("is running now"))
        .with_entrypoint("sh")
        .with_cmd(["-c", EMQX_CMD])
        .with_network("host")
        .with_startup_timeout(Duration::from_secs(120))
        .with_env_var("EMQX_NODE__NAME", "emqx@127.0.0.1")
        .with_env_var("EMQX_NODE__COOKIE", COOKIE)
        .with_env_var(
            "EMQX_LISTENERS__TCP__DEFAULT__BIND",
            format!("127.0.0.1:{mqtt_port}"),
        )
        .with_env_var("EMQX_LISTENERS__SSL__DEFAULT__ENABLE", "false")
        .with_env_var("EMQX_LISTENERS__WS__DEFAULT__ENABLE", "false")
        .with_env_var("EMQX_LISTENERS__WSS__DEFAULT__ENABLE", "false")
        // ENABLE=false keeps 0.0.0.0:18083 open -> bind to loopback instead.
        .with_env_var(
            "EMQX_DASHBOARD__LISTENERS__HTTP__BIND",
            format!("127.0.0.1:{dash_port}"),
        )
        .with_env_var("EMQX_RPC__LISTEN_ADDRESS", "127.0.0.1")
        .with_env_var("EMQX_AUTHENTICATION", authn)
        .with_env_var("EMQX_AUTHORIZATION__SOURCES", authz)
        .with_env_var("EMQX_AUTHORIZATION__NO_MATCH", "deny")
        .with_env_var("EMQX_AUTHORIZATION__CACHE__ENABLE", "false")
        .start()
        .await
        .unwrap();
    let port = mqtt_port;

    // 1. HTTP resources start after the ready line -> first logins fail; retry <= 30 s.
    let mut last = Login::NoAnswer("not tried".into());
    for _ in 0..30 {
        last = login(port, CTL_USER, CTL_PASS).await;
        if last == Login::Accepted {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(last, Login::Accepted, "Controller login in 30 s");
    // Unknown username -> Dhonomos `ignore` -> only authenticator -> refused.
    assert_refused(port, "os::999999-000000000000", "x", "unknown username").await;
    assert_refused(port, CTL_USER, "wrong", "wrong Controller password").await;

    let cfg = |id: &str, user: &str, pw: &str, topic: &str| MqttConfig {
        host: "127.0.0.1".into(),
        port,
        client_id: id.into(),
        credentials: Some((user.into(), pw.into())),
        controller_topic: topic.into(),
        keep_alive: Duration::from_secs(30),
        tls: None,
    };

    // 2. Agent A, MQTT 5.
    let (a_id, a_pw) = agent_account(&app, EID_A).await;
    assert_eq!(login(port, EID_A, &a_pw).await, Login::Accepted);
    assert_refused(port, EID_A, "not-the-password", "wrong Agent password").await;
    let a_topic = format!("{PREFIX}{EID_A}");
    let (controller, mut c_rx) = MqttMtp::start(cfg("ctrl-v5", CTL_USER, CTL_PASS, CTRL_TOPIC));
    let (agent_a, mut a_rx) = MqttMtp::start(cfg("agent-a", EID_A, &a_pw, &a_topic));
    // Subscribe = 1 HTTP authz call each.
    tokio::time::sleep(Duration::from_secs(1)).await;

    agent_a
        .send(
            &format!("{CTRL_TOPIC}/{EID_A}"),
            b"a to controller".to_vec(),
        )
        .await
        .unwrap();
    let got = recv(&mut c_rx).await;
    assert_eq!(&got.payload[..], b"a to controller");
    assert_eq!(got.sender.as_deref(), Some(EID_A));
    // Other Agent's topic + shared topic -> PUBACK not authorized, no delivery.
    let _ = agent_a
        .send(&format!("{CTRL_TOPIC}/{EID_B}"), b"posing".to_vec())
        .await;
    let _ = agent_a.send(CTRL_TOPIC, b"shared".to_vec()).await;
    assert!(
        silent(&mut c_rx).await,
        "EMQX let Agent A publish outside its own topic"
    );
    controller
        .send(&a_topic, b"controller to a".to_vec())
        .await
        .unwrap();
    let got = recv(&mut a_rx).await;
    assert_eq!(&got.payload[..], b"controller to a");

    // 3. Agent B + second Controller client, MQTT 3.1.1 (reply-to in the Topic Name).
    let (b_id, b_pw) = agent_account(&app, EID_B).await;
    let b_topic = format!("{PREFIX}{EID_B}");
    let (controller3, mut c3_rx) = MqttMtp::start_with(
        cfg("ctrl-v311", CTL_USER, CTL_PASS, CTRL_TOPIC),
        MqttVersion::V311,
    );
    let (agent_b, mut b_rx) =
        MqttMtp::start_with(cfg("agent-b", EID_B, &b_pw, &b_topic), MqttVersion::V311);
    tokio::time::sleep(Duration::from_secs(1)).await;

    agent_b
        .send(
            &format!("{CTRL_TOPIC}/{EID_B}"),
            b"b to controller".to_vec(),
        )
        .await
        .unwrap();
    let got = recv(&mut c3_rx).await;
    assert_eq!(&got.payload[..], b"b to controller");
    assert_eq!(got.sender.as_deref(), Some(EID_B));
    assert_eq!(got.reply_to.as_deref(), Some(b_topic.as_str()));
    // 3.1.1 denied publish -> dropped silently.
    let _ = agent_b
        .send(&format!("{CTRL_TOPIC}/{EID_A}"), b"posing".to_vec())
        .await;
    assert!(
        silent(&mut c3_rx).await,
        "EMQX let 3.1.1 Agent B publish as Agent A"
    );
    controller3
        .send(&b_topic, b"controller to b".to_vec())
        .await
        .unwrap();
    let got = recv(&mut b_rx).await;
    assert_eq!(&got.payload[..], b"controller to b");
    assert_eq!(got.reply_to.as_deref(), Some(CTRL_TOPIC));

    // 4. Quarantine A -> new login refused; open connection: own topic now denied.
    let (s, v) = call(
        &app,
        "PATCH",
        &format!("/api/v1/devices/{a_id}"),
        Some(json!({ "status": "quarantined" })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_refused(port, EID_A, &a_pw, "quarantined Agent").await;
    while c_rx.try_recv().is_ok() {}
    let _ = agent_a
        .send(&format!("{CTRL_TOPIC}/{EID_A}"), b"quarantined".to_vec())
        .await;
    assert!(
        silent(&mut c_rx).await,
        "EMQX delivered a publish of a quarantined Agent"
    );
    // Connection still open: EMQX checks authz on publish/subscribe, not on delivery
    // -> silence above = authz deny, not a dropped client.
    controller
        .send(&a_topic, b"still open".to_vec())
        .await
        .unwrap();
    let got = recv(&mut a_rx).await;
    assert_eq!(&got.payload[..], b"still open");

    // 5. Revoke B's account -> new login refused.
    let (s, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/devices/{b_id}/mqtt-credentials"),
        None,
    )
    .await;
    assert!(s.is_success(), "{s}");
    assert_refused(port, EID_B, &b_pw, "revoked Agent").await;

    // 6. API down -> EMQX fails closed. Graceful shutdown also closes EMQX's idle
    // keep-alive connections.
    stop_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("API did not stop in 10 s")
        .unwrap();
    // Refusal code required -> a dead EMQX (no CONNACK) fails here.
    assert_refused(port, CTL_USER, CTL_PASS, "Controller with the API down").await;

    drop((controller, controller3, agent_a, agent_b));
}
