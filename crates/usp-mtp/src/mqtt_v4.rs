//! MQTT 3.1.1 (level 4) at the edge of the embedded broker (design 16, sec. 3-4).
//!
//! Read: 3.1.1 packet -> broker's MQTT 5.0 form, no properties -> one session logic.
//! Write: 5.0 form -> 3.1.1 packet; 5.0-only fields dropped.
//! USP reply-to in 3.1.1 = Topic Name suffix `/reply-to=<topic>`, `/` in it = `%2F`
//! (TR-369 sec. 4.5, R-MQTT.24, R-MQTT.25). No Content Type in 3.1.1 (R-MQTT.27 = 5.0 only).

use bytes::{Bytes, BytesMut};
use rumqttc::mqttbytes::QoS as QoS4;
use rumqttc::mqttbytes::v4;
use rumqttc::v5::mqttbytes::QoS;
use rumqttc::v5::mqttbytes::v5::{
    ConnAck, Connect, ConnectReturnCode, Disconnect, DisconnectReasonCode, Filter, LastWill, Login,
    Packet, PingReq, PingResp, PubAck, PubComp, PubRec, PubRel, Publish, PublishProperties, SubAck,
    Subscribe, SubscribeReasonCode, UnsubAck, Unsubscribe,
};
use tracing::warn;

use crate::mqtt_broker::{
    MAX_SUBSCRIPTIONS, PacketError, USP_CONTENT_TYPE, fixed_header, malformed, over_limit,
    too_large,
};

/// Topic Name suffix before the encoded reply-to topic.
const REPLY_TO: &str = "/reply-to=";

/// Reply-to topic as written in a Topic Name: `/` -> `%2F` (R-MQTT.24).
pub fn encode_reply_to(topic: &str) -> String {
    topic.replace('/', "%2F")
}

/// `<topic_name>/reply-to=<encoded reply_to>` (R-MQTT.24).
pub fn append_reply_to(topic_name: &str, reply_to: &str) -> String {
    format!("{topic_name}{REPLY_TO}{}", encode_reply_to(reply_to))
}

/// `append_reply_to(topic_name, reply_to)` fits a Topic Name (length = u16, MQTT 3.1.1
/// sec. 1.5.3). Else rumqttc writes the length cut to 16 bits -> broken frame.
pub fn reply_to_fits(topic_name: &str, reply_to: &str) -> bool {
    let encoded = reply_to.len() + 2 * reply_to.matches('/').count();
    topic_name.len() + REPLY_TO.len() + encoded <= usize::from(u16::MAX)
}

/// Topic Name -> (part before the last `/reply-to=`, decoded reply-to topic) (R-MQTT.25).
/// `None`: no suffix, or reply-to empty or not a topic name (`+`, `#`, NUL).
pub fn split_reply_to(topic_name: &str) -> Option<(&str, String)> {
    let at = topic_name.rfind(REPLY_TO)?;
    let base = topic_name.get(..at)?;
    let reply_to = topic_name.get(at + REPLY_TO.len()..)?.replace("%2F", "/");
    if reply_to.is_empty() || reply_to.contains(['+', '#', '\0']) {
        return None;
    }
    Some((base, reply_to))
}

/// Read one MQTT 3.1.1 packet from the start of `buf` + consume it, in 5.0 form.
/// `Ok(None)` -> need more bytes.
///
/// Same limits as [`crate::mqtt_broker::read_packet_limited`]: `max_publish` for PUBLISH,
/// `max_other` for other packets, from the fixed header, before waiting for the rest.
/// Topic filter count of SUBSCRIBE + UNSUBSCRIBE checked on raw bytes, before decode.
/// Only 3.1.1 entry point for network bytes -> fuzz target.
pub fn read_packet_v4(
    buf: &mut BytesMut,
    max_publish: u32,
    max_other: u32,
) -> Result<Option<Packet>, PacketError> {
    use rumqttc::mqttbytes::Error as Codec;
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    let flags = first & 0x0F;
    // 3.1.1 sec. 2.2.2: same reserved flags as 5.0; type 0 + 15 reserved (no AUTH).
    let flags_ok = match first >> 4 {
        3 => true,
        6 | 8 | 10 => flags == 0b0010,
        1 | 2 | 4 | 5 | 7 | 9 | 11..=14 => flags == 0,
        _ => false,
    };
    if !flags_ok {
        return Err(malformed("reserved bits of the fixed header are wrong"));
    }
    let max = if first >> 4 == 3 {
        max_publish
    } else {
        max_other
    };
    if let Some((header_len, remaining)) = fixed_header(buf) {
        if remaining > max as usize {
            return Err(too_large(remaining, max));
        }
        if let Some(body) = buf.get(header_len..header_len + remaining) {
            precheck(first, body)?;
        }
    }
    match v4::Packet::read(buf, max as usize) {
        Ok(p) => Ok(Some(to_v5(p))),
        Err(Codec::InsufficientBytes(_)) => Ok(None),
        Err(Codec::PayloadSizeLimitExceeded(size)) => Err(too_large(size, max)),
        Err(e) => Err(malformed(e.to_string())),
    }
}

/// Topic filter count of a whole SUBSCRIBE / UNSUBSCRIBE (`body` = after the fixed header).
/// 3.1.1: packet identifier, then filters (SUBSCRIBE: + option byte). No properties.
fn precheck(first: u8, body: &[u8]) -> Result<(), PacketError> {
    let kind = first >> 4;
    if kind != 8 && kind != 10 {
        return Ok(());
    }
    let option = usize::from(kind == 8);
    let mut at = 2;
    let mut filters = 0usize;
    while let Some(len) = body.get(at..at + 2) {
        filters += 1;
        if filters > MAX_SUBSCRIPTIONS {
            return Err(over_limit(format!(
                "more than {MAX_SUBSCRIPTIONS} topic filters in one packet"
            )));
        }
        at += 2 + usize::from(u16::from_be_bytes([len[0], len[1]])) + option;
    }
    Ok(())
}

fn qos5(q: QoS4) -> QoS {
    match q {
        QoS4::AtMostOnce => QoS::AtMostOnce,
        QoS4::AtLeastOnce => QoS::AtLeastOnce,
        QoS4::ExactlyOnce => QoS::ExactlyOnce,
    }
}

fn qos4(q: QoS) -> QoS4 {
    match q {
        QoS::AtMostOnce => QoS4::AtMostOnce,
        QoS::AtLeastOnce => QoS4::AtLeastOnce,
        QoS::ExactlyOnce => QoS4::ExactlyOnce,
    }
}

/// 3.1.1 packet -> 5.0 form, no properties.
/// PUBLISH: reply-to suffix -> Response Topic + Topic Name without it; Content Type `usp.msg`
/// (none in 3.1.1). No valid suffix -> Topic Name as is, no Response Topic.
pub(crate) fn to_v5(packet: v4::Packet) -> Packet {
    match packet {
        v4::Packet::Connect(c) => Packet::Connect(
            Connect {
                keep_alive: c.keep_alive,
                client_id: c.client_id,
                clean_start: c.clean_session,
                properties: None,
            },
            c.last_will.map(|w| LastWill {
                topic: Bytes::from(w.topic.into_bytes()),
                message: w.message,
                qos: qos5(w.qos),
                retain: w.retain,
                properties: None,
            }),
            c.login.map(|l| Login {
                username: l.username,
                password: l.password,
            }),
        ),
        v4::Packet::ConnAck(a) => Packet::ConnAck(ConnAck {
            session_present: a.session_present,
            code: match a.code {
                v4::ConnectReturnCode::Success => ConnectReturnCode::Success,
                v4::ConnectReturnCode::RefusedProtocolVersion => {
                    ConnectReturnCode::RefusedProtocolVersion
                }
                v4::ConnectReturnCode::BadClientId => ConnectReturnCode::BadClientId,
                v4::ConnectReturnCode::ServiceUnavailable => ConnectReturnCode::ServiceUnavailable,
                v4::ConnectReturnCode::BadUserNamePassword => {
                    ConnectReturnCode::BadUserNamePassword
                }
                v4::ConnectReturnCode::NotAuthorized => ConnectReturnCode::NotAuthorized,
            },
            properties: None,
        }),
        v4::Packet::Publish(p) => {
            let (topic, response_topic) = match split_reply_to(&p.topic) {
                Some((base, reply_to)) => (base.to_owned(), Some(reply_to)),
                None => (p.topic, None),
            };
            Packet::Publish(Publish {
                dup: p.dup,
                qos: qos5(p.qos),
                retain: p.retain,
                topic: Bytes::from(topic.into_bytes()),
                pkid: p.pkid,
                payload: p.payload,
                properties: Some(PublishProperties {
                    response_topic,
                    content_type: Some(USP_CONTENT_TYPE.into()),
                    ..PublishProperties::default()
                }),
            })
        }
        v4::Packet::PubAck(a) => Packet::PubAck(PubAck::new(a.pkid, None)),
        v4::Packet::PubRec(a) => Packet::PubRec(PubRec::new(a.pkid, None)),
        v4::Packet::PubRel(a) => Packet::PubRel(PubRel::new(a.pkid, None)),
        v4::Packet::PubComp(a) => Packet::PubComp(PubComp::new(a.pkid, None)),
        v4::Packet::Subscribe(s) => Packet::Subscribe(Subscribe {
            pkid: s.pkid,
            filters: s
                .filters
                .into_iter()
                .map(|f| Filter::new(f.path, qos5(f.qos)))
                .collect(),
            properties: None,
        }),
        v4::Packet::SubAck(a) => Packet::SubAck(SubAck {
            pkid: a.pkid,
            return_codes: a
                .return_codes
                .into_iter()
                .map(|c| match c {
                    v4::SubscribeReasonCode::Success(q) => SubscribeReasonCode::Success(qos5(q)),
                    v4::SubscribeReasonCode::Failure => SubscribeReasonCode::Failure,
                })
                .collect(),
            properties: None,
        }),
        v4::Packet::Unsubscribe(u) => Packet::Unsubscribe(Unsubscribe {
            pkid: u.pkid,
            filters: u.topics,
            properties: None,
        }),
        v4::Packet::UnsubAck(a) => Packet::UnsubAck(UnsubAck {
            pkid: a.pkid,
            reasons: Vec::new(),
            properties: None,
        }),
        v4::Packet::PingReq => Packet::PingReq(PingReq),
        v4::Packet::PingResp => Packet::PingResp(PingResp),
        v4::Packet::Disconnect => {
            Packet::Disconnect(Disconnect::new(DisconnectReasonCode::NormalDisconnection))
        }
    }
}

/// 5.0 form -> 3.1.1 packet, for what the broker sends.
/// `None`: nothing to send in 3.1.1 (server DISCONNECT: no such packet -> just close).
/// PUBLISH: Response Topic -> Topic Name suffix (R-MQTT.24), other properties dropped.
/// Topic Name > 65535 bytes -> `None` + warn, never a frame with a cut length.
pub(crate) fn from_v5(packet: &Packet) -> Option<v4::Packet> {
    Some(match packet {
        Packet::ConnAck(a) => v4::Packet::ConnAck(v4::ConnAck {
            session_present: a.session_present,
            code: match a.code {
                ConnectReturnCode::Success => v4::ConnectReturnCode::Success,
                ConnectReturnCode::BadUserNamePassword => {
                    v4::ConnectReturnCode::BadUserNamePassword
                }
                ConnectReturnCode::NotAuthorized => v4::ConnectReturnCode::NotAuthorized,
                ConnectReturnCode::ClientIdentifierNotValid => v4::ConnectReturnCode::BadClientId,
                ConnectReturnCode::UnsupportedProtocolVersion => {
                    v4::ConnectReturnCode::RefusedProtocolVersion
                }
                _ => v4::ConnectReturnCode::ServiceUnavailable,
            },
        }),
        Packet::Publish(p) => {
            let topic = String::from_utf8_lossy(&p.topic);
            let topic = match p
                .properties
                .as_ref()
                .and_then(|x| x.response_topic.as_deref())
            {
                Some(reply_to) => append_reply_to(&topic, reply_to),
                None => topic.into_owned(),
            };
            if topic.len() > usize::from(u16::MAX) {
                warn!(
                    len = topic.len(),
                    "MQTT 3.1.1 Topic Name too long; PUBLISH not sent"
                );
                return None;
            }
            v4::Packet::Publish(v4::Publish {
                dup: p.dup,
                qos: qos4(p.qos),
                retain: p.retain,
                topic,
                pkid: p.pkid,
                payload: p.payload.clone(),
            })
        }
        Packet::PubAck(a) => v4::Packet::PubAck(v4::PubAck::new(a.pkid)),
        Packet::SubAck(a) => v4::Packet::SubAck(v4::SubAck::new(
            a.pkid,
            a.return_codes
                .iter()
                .map(|c| match c {
                    SubscribeReasonCode::Success(q) => v4::SubscribeReasonCode::Success(qos4(*q)),
                    _ => v4::SubscribeReasonCode::Failure,
                })
                .collect(),
        )),
        Packet::UnsubAck(a) => v4::Packet::UnsubAck(v4::UnsubAck::new(a.pkid)),
        Packet::PingResp(_) => v4::Packet::PingResp,
        _ => return None,
    })
}

/// Wire form of `packet` for a 3.1.1 client. Empty: nothing to send.
pub(crate) fn encode(packet: &Packet) -> Bytes {
    let Some(p) = from_v5(packet) else {
        return Bytes::new();
    };
    let mut out = BytesMut::with_capacity(p.size());
    if let Err(e) = p.write(&mut out, usize::MAX) {
        warn!(error = %e, "MQTT 3.1.1 packet could not be encoded");
        return Bytes::new();
    }
    out.freeze()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn reply_to_round_trip() {
        assert_eq!(encode_reply_to("usp/controller/x"), "usp%2Fcontroller%2Fx");
        let name = append_reply_to("usp/agent/os::A", "usp/controller/x");
        assert_eq!(name, "usp/agent/os::A/reply-to=usp%2Fcontroller%2Fx");
        assert_eq!(
            split_reply_to(&name),
            Some(("usp/agent/os::A", "usp/controller/x".to_owned()))
        );
        // No `/` in it -> same text.
        assert_eq!(
            split_reply_to("ctrl/reply-to=agent"),
            Some(("ctrl", "agent".to_owned()))
        );
    }

    #[test]
    fn reply_to_split_at_the_last_occurrence() {
        assert_eq!(
            split_reply_to("a/reply-to=b/reply-to=c%2Fd"),
            Some(("a/reply-to=b", "c/d".to_owned()))
        );
        assert_eq!(split_reply_to("usp/controller/x"), None);
        assert_eq!(split_reply_to("reply-to=x"), None);
    }

    #[test]
    fn reply_to_empty_or_wildcard_refused() {
        assert_eq!(split_reply_to("ctrl/reply-to="), None);
        assert_eq!(split_reply_to("ctrl/reply-to=a%2F+"), None);
        assert_eq!(split_reply_to("ctrl/reply-to=a%2F#"), None);
        assert_eq!(split_reply_to("ctrl/reply-to=a\0b"), None);
    }

    #[test]
    fn reply_to_too_long_for_a_topic_name_is_not_sent() {
        let ctrl = "usp/controller/x";
        // `/` -> `%2F` = +2 bytes each.
        let max = usize::from(u16::MAX) - "a".len() - REPLY_TO.len();
        assert!(reply_to_fits("a", &"r".repeat(max)));
        assert!(!reply_to_fits("a", &"r".repeat(max + 1)));
        assert!(!reply_to_fits("a", &format!("/{}", "r".repeat(max - 2))));
        assert!(reply_to_fits("a", &format!("/{}", "r".repeat(max - 3))));
        // Agent topic near the limit + Controller topic -> nothing written.
        let p = Publish {
            qos: QoS::AtLeastOnce,
            pkid: 1,
            topic: Bytes::from("t".repeat(65_530)),
            properties: Some(PublishProperties {
                response_topic: Some(ctrl.into()),
                ..PublishProperties::default()
            }),
            ..Publish::default()
        };
        assert_eq!(from_v5(&Packet::Publish(p.clone())), None);
        assert!(encode(&Packet::Publish(p)).is_empty());
    }

    #[test]
    fn reply_to_moves_between_topic_name_and_response_topic() {
        let wire = append_reply_to("usp/controller/x", "usp/agent/A");
        let mut buf = BytesMut::new();
        let mut publish = v4::Publish::new(&wire, QoS4::AtLeastOnce, vec![1, 2]);
        publish.pkid = 7;
        v4::Packet::Publish(publish)
            .write(&mut buf, usize::MAX)
            .unwrap();
        let Some(Packet::Publish(p)) = read_packet_v4(&mut buf, 1024, 1024).unwrap() else {
            panic!("expected a PUBLISH");
        };
        assert_eq!(&p.topic[..], b"usp/controller/x");
        assert_eq!(p.pkid, 7);
        let props = p.properties.as_ref().unwrap();
        assert_eq!(props.response_topic.as_deref(), Some("usp/agent/A"));
        assert_eq!(props.content_type.as_deref(), Some(USP_CONTENT_TYPE));
        // Back: Response Topic -> suffix again.
        let Some(v4::Packet::Publish(back)) = from_v5(&Packet::Publish(p)) else {
            panic!("expected a PUBLISH");
        };
        assert_eq!(back.topic, wire);
    }

    #[test]
    fn v4_limits_and_reserved_types() {
        // AUTH (type 15) does not exist in 3.1.1.
        let mut buf = BytesMut::from(&[0xF0u8, 0x00][..]);
        assert!(read_packet_v4(&mut buf, 1024, 1024).is_err());
        // SUBSCRIBE announcing more than allowed -> refused before reading.
        let mut buf = BytesMut::from(&[0x82u8, 0xFF, 0x7F][..]);
        let e = read_packet_v4(&mut buf, 1 << 20, 1024).unwrap_err();
        assert_eq!(e.reason, DisconnectReasonCode::PacketTooLarge);
        // 17 filters -> Quota exceeded.
        let mut body = vec![0u8, 1];
        for _ in 0..=MAX_SUBSCRIPTIONS {
            body.extend_from_slice(&[0, 1, b'a', 1]);
        }
        let mut buf = BytesMut::from(&[0x82u8, u8::try_from(body.len()).unwrap()][..]);
        buf.extend_from_slice(&body);
        let e = read_packet_v4(&mut buf, 1 << 20, 1024).unwrap_err();
        assert_eq!(e.reason, DisconnectReasonCode::QuotaExceeded);
        // Partial -> need more.
        let mut buf = BytesMut::from(&[0x30u8, 0x10, 0x00][..]);
        assert_eq!(read_packet_v4(&mut buf, 1024, 1024).unwrap(), None);
        // DISCONNECT -> normal disconnection; server DISCONNECT -> nothing written.
        let mut buf = BytesMut::from(&[0xE0u8, 0x00][..]);
        let p = read_packet_v4(&mut buf, 1024, 1024).unwrap().unwrap();
        assert!(matches!(p, Packet::Disconnect(_)));
        assert!(encode(&p).is_empty());
    }
}
