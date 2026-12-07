//! External broker backend (EMQX HTTP auth, design 17): accounts only stored,
//! login + topic verdicts from DB. PostgreSQL container.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use dhonomos_core::broker::MQTT_KIND;
use dhonomos_core::{BrokerAccess, SecretBox, TopicAction, Verdict};
use dhonomos_store::{DEFAULT_TENANT, Device, Store};
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::ImageExt;
use testcontainers_modules::testcontainers::runners::AsyncRunner;

const KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
const CTL_TOPIC: &str = "usp/controller";
const PREFIX: &str = "usp/agent/";
const CTL_USER: &str = "controller";
const CTL_PASS: &str = "invented-controller-pass";
const EID: &str = "os::012345-T121A";

async fn database() -> (
    testcontainers_modules::testcontainers::ContainerAsync<Postgres>,
    Store,
) {
    let container = Postgres::default()
        .with_tag("17-alpine")
        .start()
        .await
        .unwrap();
    let port = container.get_host_port_ipv4(5432).await.unwrap();
    let store = Store::connect(
        &format!("postgres://postgres:postgres@127.0.0.1:{port}/postgres"),
        4,
    )
    .await
    .unwrap();
    store.migrate().await.unwrap();
    (container, store)
}

fn access() -> BrokerAccess {
    let secrets = Arc::new(SecretBox::from_base64(KEY, "k1").unwrap());
    BrokerAccess::external(
        secrets,
        CTL_TOPIC,
        PREFIX,
        Some((CTL_USER.into(), CTL_PASS.into())),
    )
}

async fn usp_device(store: &Store, eid: &str) -> Device {
    let id = store
        .preregister_usp_device(DEFAULT_TENANT, eid, &[])
        .await
        .unwrap()
        .id;
    store.get_device(id).await.unwrap().unwrap()
}

#[tokio::test]
async fn broker_external_issue_login_status_revoke() {
    let (_container, store) = database().await;
    let broker = access();
    broker.bootstrap(Some(CTL_USER)).await.unwrap();
    let device = usp_device(&store, EID).await;

    let issued = broker.issue(&store, &device).await.unwrap();
    assert_eq!(issued.username, EID);
    assert!(!issued.password.is_empty());
    assert_eq!(issued.agent_topic, format!("{PREFIX}{EID}"));
    assert_eq!(issued.controller_topic, format!("{CTL_TOPIC}/{EID}"));
    let stored = store
        .get_credential(device.id, MQTT_KIND)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.username, EID);
    // Sealed, not clear text.
    assert_ne!(stored.ciphertext, issued.password.as_bytes());

    let login = |user: &'static str, pass: String| {
        let (broker, store) = (&broker, &store);
        async move {
            broker
                .check_login(store, DEFAULT_TENANT, user, &pass)
                .await
                .unwrap()
        }
    };
    assert_eq!(login(EID, issued.password.clone()).await, Verdict::Allow);
    assert_eq!(login(EID, "wrong".into()).await, Verdict::Deny);
    assert_eq!(login(EID, String::new()).await, Verdict::Deny);
    assert_eq!(
        login(EID, format!("{}x", issued.password)).await,
        Verdict::Deny
    );

    // Rotate -> old password dead.
    let rotated = broker.issue(&store, &device).await.unwrap();
    assert_ne!(rotated.password, issued.password);
    assert_eq!(login(EID, issued.password.clone()).await, Verdict::Deny);
    assert_eq!(login(EID, rotated.password.clone()).await, Verdict::Allow);

    // Quarantined -> Deny, even with the right password; apply_status = no-op.
    store
        .set_device_status(DEFAULT_TENANT, device.id, "quarantined")
        .await
        .unwrap();
    let quarantined = store.get_device(device.id).await.unwrap().unwrap();
    broker.apply_status(&store, &quarantined).await.unwrap();
    assert_eq!(login(EID, rotated.password.clone()).await, Verdict::Deny);
    store
        .set_device_status(DEFAULT_TENANT, device.id, "active")
        .await
        .unwrap();
    assert_eq!(login(EID, rotated.password.clone()).await, Verdict::Allow);

    // Revoke -> credential gone -> Deny (device still known).
    assert!(broker.revoke(&store, &device).await.unwrap());
    assert!(
        store
            .get_credential(device.id, MQTT_KIND)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(login(EID, rotated.password.clone()).await, Verdict::Deny);
    assert!(!broker.revoke(&store, &device).await.unwrap());
}

#[tokio::test]
async fn broker_external_login_unknown_and_controller() {
    let (_container, store) = database().await;
    let broker = access();
    let check = |user: &'static str, pass: &'static str| {
        let (broker, store) = (&broker, &store);
        async move {
            broker
                .check_login(store, DEFAULT_TENANT, user, pass)
                .await
                .unwrap()
        }
    };
    assert_eq!(check("os::unknown", "x").await, Verdict::Ignore);
    // Not a valid EID -> Ignore without DB.
    assert_eq!(check("a/b", "x").await, Verdict::Ignore);
    assert_eq!(check("", "x").await, Verdict::Ignore);
    assert_eq!(check(CTL_USER, CTL_PASS).await, Verdict::Allow);
    assert_eq!(check(CTL_USER, "wrong").await, Verdict::Deny);
    assert_eq!(check(CTL_USER, "").await, Verdict::Deny);

    // Known device without issued account -> Deny.
    usp_device(&store, EID).await;
    assert_eq!(check(EID, "x").await, Verdict::Deny);

    // Other tenant's lookup -> unknown.
    assert_eq!(
        broker
            .check_login(&store, uuid::Uuid::now_v7(), EID, "x")
            .await
            .unwrap(),
        Verdict::Ignore
    );
}

#[tokio::test]
async fn broker_external_check_topic_agent_and_controller() {
    let (_container, store) = database().await;
    let broker = access();
    let device = usp_device(&store, EID).await;
    broker.issue(&store, &device).await.unwrap();
    let check = |user: &'static str, topic: String, action: TopicAction| {
        let (broker, store) = (&broker, &store);
        async move {
            broker
                .check_topic(store, DEFAULT_TENANT, user, &topic, action)
                .await
                .unwrap()
        }
    };
    use TopicAction::{Publish, Subscribe};

    // Agent.
    let own_ctl = format!("{CTL_TOPIC}/{EID}");
    let own_sub = format!("{PREFIX}{EID}");
    assert_eq!(check(EID, own_ctl.clone(), Publish).await, Verdict::Allow);
    assert_eq!(
        check(EID, format!("{own_ctl}/reply-to=x"), Publish).await,
        Verdict::Allow
    );
    assert_eq!(check(EID, own_sub.clone(), Subscribe).await, Verdict::Allow);
    assert_eq!(
        check(EID, format!("{own_sub}/#"), Subscribe).await,
        Verdict::Allow
    );
    assert_eq!(
        check(EID, format!("{PREFIX}#"), Subscribe).await,
        Verdict::Deny
    );
    assert_eq!(
        check(EID, format!("{CTL_TOPIC}/os::other"), Publish).await,
        Verdict::Deny
    );
    assert_eq!(check(EID, own_sub.clone(), Publish).await, Verdict::Deny);

    // Controller.
    assert_eq!(
        check(CTL_USER, CTL_TOPIC.into(), Subscribe).await,
        Verdict::Allow
    );
    assert_eq!(
        check(CTL_USER, format!("{CTL_TOPIC}/#"), Subscribe).await,
        Verdict::Allow
    );
    assert_eq!(
        check(CTL_USER, own_sub.clone(), Publish).await,
        Verdict::Allow
    );
    assert_eq!(
        check(CTL_USER, own_ctl.clone(), Publish).await,
        Verdict::Deny
    );
    assert_eq!(
        check(CTL_USER, format!("{PREFIX}#"), Publish).await,
        Verdict::Deny
    );

    // Unknown -> Ignore.
    assert_eq!(
        check("os::unknown", "x".into(), Publish).await,
        Verdict::Ignore
    );

    // Quarantined -> Deny on own topics.
    store
        .set_device_status(DEFAULT_TENANT, device.id, "quarantined")
        .await
        .unwrap();
    assert_eq!(check(EID, own_ctl, Publish).await, Verdict::Deny);
    assert_eq!(check(EID, own_sub, Subscribe).await, Verdict::Deny);
}

#[test]
fn broker_external_debug_hides_controller_password() {
    let text = format!("{:?}", access());
    assert!(text.contains(CTL_USER));
    assert!(!text.contains(CTL_PASS));
}
