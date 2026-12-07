//! MQTT MTP vs a real Mosquitto broker (container).
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use dhonomos_usp_mtp::{MqttConfig, MqttMtp, MqttVersion};
use testcontainers_modules::testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{GenericImage, ImageExt};

#[tokio::test]
async fn round_trip_through_the_broker() {
    let broker = GenericImage::new("eclipse-mosquitto", "2")
        .with_exposed_port(1883.tcp())
        .with_wait_for(WaitFor::message_on_stderr("running"))
        .with_cmd(["mosquitto", "-c", "/mosquitto-no-auth.conf"])
        .start()
        .await
        .unwrap();
    let port = broker.get_host_port_ipv4(1883).await.unwrap();
    let cfg = |id: &str, topic: &str| MqttConfig {
        host: "127.0.0.1".into(),
        port,
        client_id: id.into(),
        credentials: None,
        controller_topic: topic.into(),
        keep_alive: Duration::from_secs(30),
        tls: None,
    };
    // Two MTP endpoints = Controller + Agent.
    let (controller, mut c_rx) = MqttMtp::start(cfg("ctrl", "usp/controller/test"));
    let (agent, mut a_rx) = MqttMtp::start(cfg("agent", "usp/agent/test"));
    tokio::time::sleep(Duration::from_millis(500)).await; // let subscriptions settle

    agent
        .send("usp/controller/test", b"hello controller".to_vec())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got.payload[..], b"hello controller");
    assert_eq!(
        got.reply_to.as_deref(),
        Some("usp/agent/test"),
        "Response Topic carries the reply address"
    );

    controller
        .send(got.reply_to.as_deref().unwrap(), b"hello agent".to_vec())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), a_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got.payload[..], b"hello agent");
    assert_eq!(got.reply_to.as_deref(), Some("usp/controller/test"));

    // Large Records (e.g. GetSupportedDM responses) pass both ways.
    let big = vec![0x5a; 1024 * 1024];
    agent
        .send("usp/controller/test", big.clone())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.payload.len(), big.len());
    controller
        .send("usp/agent/test", big.clone())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), a_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.payload.len(), big.len());
}

/// Both ends on MQTT 3.1.1: reply-to rides in the Topic Name (R-MQTT.24, 25), never seen
/// by the receiver as part of the topic.
#[tokio::test]
async fn round_trip_through_the_broker_over_mqtt_3_1_1() {
    let broker = GenericImage::new("eclipse-mosquitto", "2")
        .with_exposed_port(1883.tcp())
        .with_wait_for(WaitFor::message_on_stderr("running"))
        .with_cmd(["mosquitto", "-c", "/mosquitto-no-auth.conf"])
        .start()
        .await
        .unwrap();
    let port = broker.get_host_port_ipv4(1883).await.unwrap();
    let cfg = |id: &str, topic: &str| MqttConfig {
        host: "127.0.0.1".into(),
        port,
        client_id: id.into(),
        credentials: None,
        controller_topic: topic.into(),
        keep_alive: Duration::from_secs(30),
        tls: None,
    };
    let (controller, mut c_rx) =
        MqttMtp::start_with(cfg("ctrl", "usp/controller/test"), MqttVersion::V311);
    let (agent, mut a_rx) = MqttMtp::start_with(cfg("agent", "usp/agent/test"), MqttVersion::V311);
    tokio::time::sleep(Duration::from_millis(500)).await; // let subscriptions settle

    agent
        .send("usp/controller/test", b"hello controller".to_vec())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got.payload[..], b"hello controller");
    assert_eq!(got.topic, "usp/controller/test", "suffix stripped");
    assert_eq!(
        got.reply_to.as_deref(),
        Some("usp/agent/test"),
        "Topic Name suffix carries the reply address"
    );
    assert_eq!(got.sender, None, "shared topic vouches for nobody");

    controller
        .send(got.reply_to.as_deref().unwrap(), b"hello agent".to_vec())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), a_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got.payload[..], b"hello agent");
    assert_eq!(got.topic, "usp/agent/test");
    assert_eq!(got.reply_to.as_deref(), Some("usp/controller/test"));

    // Agent's own `<controller topic>/<EndpointID>` -> sender from the topic without suffix.
    agent
        .send("usp/controller/test/os::A", b"from A".to_vec())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got.payload[..], b"from A");
    assert_eq!(got.sender.as_deref(), Some("os::A"));
    assert_eq!(got.reply_to.as_deref(), Some("usp/agent/test"));

    // Large Records pass both ways.
    let big = vec![0x5a; 1024 * 1024];
    agent
        .send("usp/controller/test", big.clone())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.payload.len(), big.len());
    controller
        .send("usp/agent/test", big.clone())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), a_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.payload.len(), big.len());
}
