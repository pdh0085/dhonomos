//! Broker accounts for USP Agents (US-17): issue, rotate, revoke, follow device status.
//!
//! Agent account: username = EndpointID, random password.
//! Publish only to its own Controller topic `<controller topic>/<EndpointID>`.
//! Subscribe only to `<prefix><EndpointID>`.
//! Password returned once, stored encrypted (CO-16).
//!
//! Backends: Mosquitto dynamic-security (accounts pushed to the broker) or external
//! (EMQX: accounts only stored, broker asks [`BrokerAccess::check_login`] +
//! [`BrokerAccess::check_topic`] over HTTP; design 17).

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dhonomos_store::{Device, SealedCredential, Store};
pub use dhonomos_usp_mtp::dynsec::valid_endpoint_id;
use dhonomos_usp_mtp::{Dynsec, DynsecError};
use ring::rand::{SecureRandom as _, SystemRandom};
use tracing::warn;
use uuid::Uuid;

use crate::SecretBox;

/// Credential kind of broker accounts.
pub const MQTT_KIND: &str = "mqtt";

/// Broker account for an Agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCredentials {
    /// MQTT username (= EndpointID).
    pub username: String,
    /// MQTT password; shown once.
    pub password: String,
    /// Agent subscribe topic (its `LocalAgent.MTP.{i}.MQTT.ResponseTopicConfigured`).
    pub agent_topic: String,
    /// Agent publish topic (its `Controller.{i}.MTP.{i}.MQTT.Topic`).
    pub controller_topic: String,
}

/// Broker operation failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BrokerError {
    #[error("broker accounts are only for USP devices")]
    NotUsp,
    /// Broker refused or no answer.
    #[error("broker: {0}")]
    Broker(#[from] DynsecError),
    /// Credential store failed.
    #[error("store: {0}")]
    Store(#[from] dhonomos_store::StoreError),
    /// Password generate or encrypt failed.
    #[error("{0}")]
    Secret(#[from] crate::SecretError),
}

/// Answer to an external broker (EMQX `allow` / `deny` / `ignore`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny,
    /// Name not ours -> broker asks its next source.
    Ignore,
}

impl Verdict {
    fn from_bool(allowed: bool) -> Self {
        if allowed { Self::Allow } else { Self::Deny }
    }
}

/// MQTT action to authorize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopicAction {
    Publish,
    Subscribe,
}

/// MQTT max string length (2-byte length prefix) -> longer = not from a real client.
const MAX_MQTT_STRING: usize = 65_535;

#[derive(Debug, Clone)]
enum Backend {
    /// Mosquitto dynamic-security: every change pushed to the broker.
    Dynsec(Dynsec),
    /// Broker asks us (EMQX HTTP auth) -> accounts only stored.
    External,
}

/// Agent accounts on the broker.
#[derive(Clone)]
pub struct BrokerAccess {
    backend: Backend,
    secrets: Arc<SecretBox>,
    controller_topic: String,
    agent_topic_prefix: String,
    /// Controller's own broker user + password (external backend only).
    controller_login: Option<(String, String)>,
}

// By hand: never print the Controller password.
impl fmt::Debug for BrokerAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerAccess")
            .field("backend", &self.backend)
            .field("controller_topic", &self.controller_topic)
            .field("agent_topic_prefix", &self.agent_topic_prefix)
            .field(
                "controller_username",
                &self.controller_login.as_ref().map(|(u, _)| u),
            )
            .finish_non_exhaustive()
    }
}

/// Who asks for a topic.
#[derive(Debug, Clone, Copy)]
enum Who<'a> {
    Controller,
    Agent(&'a str),
}

/// USP device behind an MQTT username.
enum Known {
    Unknown,
    Inactive,
    Active(Uuid),
}

impl BrokerAccess {
    /// `dynsec` -> broker changes; `secrets` -> encrypt issued passwords.
    pub fn new(
        dynsec: Dynsec,
        secrets: Arc<SecretBox>,
        controller_topic: impl Into<String>,
        agent_topic_prefix: impl Into<String>,
    ) -> Self {
        Self {
            backend: Backend::Dynsec(dynsec),
            secrets,
            controller_topic: controller_topic.into(),
            agent_topic_prefix: agent_topic_prefix.into(),
            controller_login: None,
        }
    }

    /// External broker (EMQX HTTP auth): accounts only stored, no broker calls.
    /// `controller_login` = Controller's own broker user + password.
    pub fn external(
        secrets: Arc<SecretBox>,
        controller_topic: impl Into<String>,
        agent_topic_prefix: impl Into<String>,
        controller_login: Option<(String, String)>,
    ) -> Self {
        Self {
            backend: Backend::External,
            secrets,
            controller_topic: controller_topic.into(),
            agent_topic_prefix: agent_topic_prefix.into(),
            controller_login,
        }
    }

    /// Create the broker roles; `controller_username` -> Controller role.
    /// External backend -> nothing to create.
    pub async fn bootstrap(&self, controller_username: Option<&str>) -> Result<(), BrokerError> {
        if let Backend::Dynsec(dynsec) = &self.backend {
            dynsec
                .ensure_roles(
                    &self.controller_topic,
                    &self.agent_topic_prefix,
                    controller_username,
                )
                .await?;
        }
        Ok(())
    }

    fn endpoint_id(device: &Device) -> Result<&str, BrokerError> {
        match (&*device.protocol, device.endpoint_id.as_deref()) {
            ("usp", Some(eid)) => Ok(eid),
            _ => Err(BrokerError::NotUsp),
        }
    }

    /// Issue or rotate the broker account of the device.
    /// Device not active -> disabled account (external: refused at login instead).
    pub async fn issue(
        &self,
        store: &Store,
        device: &Device,
    ) -> Result<IssuedCredentials, BrokerError> {
        let eid = Self::endpoint_id(device)?;
        let mut raw = [0u8; 18];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| crate::SecretError::Rng)?;
        let password = URL_SAFE_NO_PAD.encode(raw);
        if let Backend::Dynsec(dynsec) = &self.backend {
            dynsec.upsert_agent(eid, &password).await?;
            if device.status != "active" {
                dynsec.set_agent_enabled(eid, false).await?;
            }
        }
        let (ciphertext, nonce) = self
            .secrets
            .seal_credential(device.id, password.as_bytes())?;
        store
            .put_credential(&SealedCredential {
                device_id: device.id,
                kind: MQTT_KIND.into(),
                username: eid.to_owned(),
                ciphertext,
                nonce,
                key_id: self.secrets.key_id().to_owned(),
            })
            .await?;
        Ok(IssuedCredentials {
            username: eid.to_owned(),
            password,
            agent_topic: format!("{}{eid}", self.agent_topic_prefix),
            // Own Controller topic of the Agent: only this account may publish there
            // -> Records on it come from this EndpointID.
            controller_topic: format!("{}/{eid}", self.controller_topic),
        })
    }

    /// Delete the broker account of the device -> Agent disconnected.
    /// External: stored credential deleted -> next login denied; open connection stays.
    /// Returns: device had one.
    pub async fn revoke(&self, store: &Store, device: &Device) -> Result<bool, BrokerError> {
        let eid = Self::endpoint_id(device)?;
        if let Backend::Dynsec(dynsec) = &self.backend {
            dynsec.delete_agent(eid).await?;
        }
        Ok(store.delete_credential(device.id, MQTT_KIND).await?)
    }

    /// Active device -> account enabled; else disabled (-> Agent disconnected).
    /// Device without account -> left alone.
    /// External: no-op; [`BrokerAccess::check_login`] + [`BrokerAccess::check_topic`] read status.
    pub async fn apply_status(&self, store: &Store, device: &Device) -> Result<(), BrokerError> {
        let Backend::Dynsec(dynsec) = &self.backend else {
            return Ok(());
        };
        let Ok(eid) = Self::endpoint_id(device) else {
            return Ok(());
        };
        if store.get_credential(device.id, MQTT_KIND).await?.is_none() {
            return Ok(());
        }
        dynsec
            .set_agent_enabled(eid, device.status == "active")
            .await?;
        Ok(())
    }

    /// Controller's own user?
    fn controller_password(&self, username: &str) -> Option<&str> {
        match &self.controller_login {
            Some((user, password)) if user == username => Some(password),
            _ => None,
        }
    }

    /// USP device with EID = `username` in the tenant.
    /// Invalid EID or > MQTT max -> Unknown without DB query.
    async fn lookup(
        &self,
        store: &Store,
        tenant_id: Uuid,
        username: &str,
    ) -> Result<Known, BrokerError> {
        if username.len() > MAX_MQTT_STRING || !valid_endpoint_id(username) {
            return Ok(Known::Unknown);
        }
        let Some(id) = store.find_usp_device(tenant_id, username).await? else {
            return Ok(Known::Unknown);
        };
        // Deleted between the 2 queries -> same as never known.
        let Some(device) = store.get_device(id).await? else {
            return Ok(Known::Unknown);
        };
        Ok(if device.status == "active" {
            Known::Active(id)
        } else {
            Known::Inactive
        })
    }

    /// Broker login (EMQX authn, design 17 sec. 3).
    /// Controller user -> its password; else `username` = EID of an active USP device +
    /// its stored `mqtt` password. Unknown name -> Ignore (other source may know it).
    pub async fn check_login(
        &self,
        store: &Store,
        tenant_id: Uuid,
        username: &str,
        password: &str,
    ) -> Result<Verdict, BrokerError> {
        if let Some(expected) = self.controller_password(username) {
            return Ok(Verdict::from_bool(ct_eq(
                expected.as_bytes(),
                password.as_bytes(),
            )));
        }
        let id = match self.lookup(store, tenant_id, username).await? {
            Known::Unknown => return Ok(Verdict::Ignore),
            Known::Inactive => return Ok(Verdict::Deny),
            Known::Active(id) => id,
        };
        let Some(sealed) = store.get_credential(id, MQTT_KIND).await? else {
            return Ok(Verdict::Deny);
        };
        match self
            .secrets
            .open_credential(id, &sealed.ciphertext, &sealed.nonce)
        {
            Ok(stored) => Ok(Verdict::from_bool(ct_eq(&stored, password.as_bytes()))),
            Err(e) => {
                warn!(device = %id, error = %e, "cannot decrypt the MQTT credential");
                Ok(Verdict::Deny)
            }
        }
    }

    /// Broker publish/subscribe check (EMQX authz, design 17 sec. 3).
    /// Controller user + active USP device -> `topic_rule`; inactive device -> Deny;
    /// unknown name -> Ignore.
    pub async fn check_topic(
        &self,
        store: &Store,
        tenant_id: Uuid,
        username: &str,
        topic: &str,
        action: TopicAction,
    ) -> Result<Verdict, BrokerError> {
        let who = if self.controller_password(username).is_some() {
            Who::Controller
        } else {
            match self.lookup(store, tenant_id, username).await? {
                Known::Unknown => return Ok(Verdict::Ignore),
                Known::Inactive => return Ok(Verdict::Deny),
                Known::Active(_) => Who::Agent(username),
            }
        };
        Ok(topic_rule(
            &self.controller_topic,
            &self.agent_topic_prefix,
            who,
            topic,
            action,
        ))
    }
}

/// Topic rules (`C` = Controller topic, `P` = Agent topic prefix):
/// - Controller: subscribe `C`, `C/+`, `C/#` (3.1.1); publish under `P`, longer than `P`.
/// - Agent: publish `C/<EID>` or under `C/<EID>/` (3.1.1 `/reply-to=`);
///   subscribe `P<EID>` or `P<EID>/#`.
///
/// `+`/`#` in a publish topic or in other filters -> Deny. Same rules as dynsec roles.
fn topic_rule(
    controller_topic: &str,
    prefix: &str,
    who: Who<'_>,
    topic: &str,
    action: TopicAction,
) -> Verdict {
    if topic.len() > MAX_MQTT_STRING {
        return Verdict::Deny;
    }
    let wildcard = topic.contains(['+', '#']);
    let allowed = match (who, action) {
        (Who::Controller, TopicAction::Subscribe) => topic
            .strip_prefix(controller_topic)
            .is_some_and(|rest| matches!(rest, "" | "/+" | "/#")),
        (Who::Controller, TopicAction::Publish) => {
            !wildcard
                && topic
                    .strip_prefix(prefix)
                    .is_some_and(|rest| !rest.is_empty())
        }
        // EID with `/`, `+`, `#` -> would widen the patterns below.
        (Who::Agent(eid), _) if !valid_endpoint_id(eid) => false,
        (Who::Agent(eid), TopicAction::Publish) => {
            !wildcard
                && topic
                    .strip_prefix(controller_topic)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .and_then(|rest| rest.strip_prefix(eid))
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        }
        (Who::Agent(eid), TopicAction::Subscribe) => topic
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix(eid))
            .is_some_and(|rest| matches!(rest, "" | "/#")),
    };
    Verdict::from_bool(allowed)
}

/// Constant time for equal lengths; length itself leaks (as api `constant_eq`).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use TopicAction::{Publish, Subscribe};
    use Verdict::{Allow, Deny};

    const C: &str = "usp/controller";
    const P: &str = "usp/agent/";
    const EID: &str = "os::012345-ABC";

    fn ctl(topic: &str, action: TopicAction) -> Verdict {
        topic_rule(C, P, Who::Controller, topic, action)
    }

    fn agent(eid: &str, topic: &str, action: TopicAction) -> Verdict {
        topic_rule(C, P, Who::Agent(eid), topic, action)
    }

    #[test]
    fn broker_controller_subscribes_only_its_topic() {
        assert_eq!(ctl(C, Subscribe), Allow);
        assert_eq!(ctl("usp/controller/+", Subscribe), Allow);
        assert_eq!(ctl("usp/controller/#", Subscribe), Allow);
        assert_eq!(ctl("usp/controller/x", Subscribe), Deny);
        assert_eq!(ctl("usp/controllerx", Subscribe), Deny);
        assert_eq!(ctl("usp/controller/+/#", Subscribe), Deny);
        assert_eq!(ctl("#", Subscribe), Deny);
        assert_eq!(ctl("usp/agent/#", Subscribe), Deny);
    }

    #[test]
    fn broker_controller_publishes_only_under_prefix() {
        assert_eq!(ctl(&format!("{P}{EID}"), Publish), Allow);
        assert_eq!(ctl(&format!("{P}{EID}/x"), Publish), Allow);
        // Bare prefix -> no Agent there.
        assert_eq!(ctl(P, Publish), Deny);
        assert_eq!(ctl("usp/agent", Publish), Deny);
        assert_eq!(ctl("usp/agentx", Publish), Deny);
        assert_eq!(ctl(C, Publish), Deny);
        assert_eq!(ctl(&format!("{C}/{EID}"), Publish), Deny);
        assert_eq!(ctl("other/topic", Publish), Deny);
    }

    #[test]
    fn broker_controller_publish_wildcards_denied() {
        assert_eq!(ctl("usp/agent/#", Publish), Deny);
        assert_eq!(ctl("usp/agent/+", Publish), Deny);
        assert_eq!(ctl("usp/agent/a+b", Publish), Deny);
    }

    #[test]
    fn broker_agent_publishes_only_own_controller_topic() {
        assert_eq!(agent(EID, &format!("{C}/{EID}"), Publish), Allow);
        assert_eq!(
            agent(EID, &format!("{C}/{EID}/reply-to=usp%2Fagent%2Fx"), Publish),
            Allow
        );
        assert_eq!(agent(EID, C, Publish), Deny);
        assert_eq!(agent(EID, &format!("{C}/{EID}x"), Publish), Deny);
        assert_eq!(agent(EID, &format!("{C}{EID}"), Publish), Deny);
        assert_eq!(agent(EID, &format!("{P}{EID}"), Publish), Deny);
        assert_eq!(agent(EID, "other", Publish), Deny);
    }

    #[test]
    fn broker_agent_subscribes_only_own_topic() {
        assert_eq!(agent(EID, &format!("{P}{EID}"), Subscribe), Allow);
        assert_eq!(agent(EID, &format!("{P}{EID}/#"), Subscribe), Allow);
        assert_eq!(agent(EID, &format!("{P}{EID}/x"), Subscribe), Deny);
        assert_eq!(agent(EID, &format!("{C}/{EID}"), Subscribe), Deny);
        assert_eq!(agent(EID, C, Subscribe), Deny);
    }

    #[test]
    fn broker_agent_prefix_look_alike_denied() {
        assert_eq!(agent(EID, &format!("{P}{EID}x"), Subscribe), Deny);
        assert_eq!(agent(EID, &format!("{P}{EID}x/#"), Subscribe), Deny);
        assert_eq!(agent("os::0", &format!("{P}os::01"), Subscribe), Deny);
        assert_eq!(agent("os::0", &format!("{C}/os::01"), Publish), Deny);
    }

    #[test]
    fn broker_agent_other_eid_denied() {
        let other = "os::999999-XYZ";
        assert_eq!(agent(EID, &format!("{P}{other}"), Subscribe), Deny);
        assert_eq!(agent(EID, &format!("{P}{other}/#"), Subscribe), Deny);
        assert_eq!(agent(EID, &format!("{C}/{other}"), Publish), Deny);
        assert_eq!(
            agent(EID, &format!("{C}/{other}/reply-to=x"), Publish),
            Deny
        );
    }

    #[test]
    fn broker_agent_wildcard_abuse_denied() {
        for topic in [
            "#".to_owned(),
            "+".to_owned(),
            format!("{P}#"),
            format!("{P}+"),
            format!("{P}+/#"),
            format!("{P}{EID}/+"),
            format!("{P}{EID}/#/x"),
            format!("{C}/#"),
            format!("{C}/+"),
        ] {
            assert_eq!(agent(EID, &topic, Subscribe), Deny, "{topic}");
        }
        for topic in [
            format!("{C}/{EID}/#"),
            format!("{C}/{EID}/+"),
            format!("{C}/+"),
            format!("{C}/#"),
        ] {
            assert_eq!(agent(EID, &topic, Publish), Deny, "{topic}");
        }
        // EID with wildcard / separator -> would widen the pattern.
        assert_eq!(agent("+", &format!("{P}+"), Subscribe), Deny);
        assert_eq!(agent("#", &format!("{P}#"), Subscribe), Deny);
        assert_eq!(agent("a/b", &format!("{P}a/b"), Subscribe), Deny);
        assert_eq!(agent("", P, Subscribe), Deny);
    }

    #[test]
    fn broker_topic_over_mqtt_max_denied() {
        let long = format!("{C}/{EID}/{}", "x".repeat(MAX_MQTT_STRING));
        assert_eq!(agent(EID, &long, Publish), Deny);
        let long = format!("{P}{}", "x".repeat(MAX_MQTT_STRING));
        assert_eq!(ctl(&long, Publish), Deny);
    }

    #[test]
    fn broker_ct_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(ct_eq(b"", b""));
    }
}
