//! UDP CR (CW-08, TR-069 Annex G): signed HTTP-style GET in 1 UDP datagram
//! -> address a NATed CPE learned with STUN.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use tokio::net::UdpSocket;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Request line `GET http://addr?ts&id&un&cn&sig HTTP/1.1`.
/// sig = HMAC-SHA1(password, ts id un cn concatenated).
pub fn message(
    addr: SocketAddr,
    username: &str,
    password: &str,
    ts: u64,
    id: u64,
    cnonce: &str,
) -> String {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(password.as_bytes())
        .unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
    mac.update(format!("{ts}{id}{username}{cnonce}").as_bytes());
    let sig = hex(&mac.finalize().into_bytes());
    format!(
        "GET http://{addr}?ts={ts}&id={id}&un={username}&cn={cnonce}&sig={sig} HTTP/1.1\r\nHost: {addr}\r\n\r\n"
    )
}

/// Send UDP CR x3, 1 s apart (UDP may drop it). Source address picked by route.
pub async fn send(
    socket: &UdpSocket,
    addr: SocketAddr,
    username: &str,
    password: &str,
) -> std::io::Result<()> {
    send_from(socket, None, addr, username, password).await
}

/// [`send`] from local address `from` = [`crate::stun::CrBinding::local`], where the CPE's
/// binding went: its NAT lets in only that source. `None` or refused -> by route.
pub async fn send_from(
    socket: &UdpSocket,
    from: Option<IpAddr>,
    addr: SocketAddr,
    username: &str,
    password: &str,
) -> std::io::Result<()> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).map_err(|e| std::io::Error::other(e.to_string()))?;
    let id = u64::from_be_bytes(raw);
    let cnonce = format!("{:016x}", id.rotate_left(17));
    let msg = message(addr, username, password, ts, id, &cnonce);
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        crate::stun::send_to_from(socket, msg.as_bytes(), addr, from).await?;
    }
    metrics::counter!("dhonomos_udp_connection_requests_total").increment(1);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_request_line() {
        let addr: SocketAddr = "203.0.113.5:7547"
            .parse()
            .unwrap_or_else(|_| unreachable!());
        let m = message(addr, "cpe", "secret", 1_791_000_000, 42, "abc");
        assert!(
            m.starts_with("GET http://203.0.113.5:7547?ts=1791000000&id=42&un=cpe&cn=abc&sig=")
        );
        assert!(m.ends_with(" HTTP/1.1\r\nHost: 203.0.113.5:7547\r\n\r\n"));
        // sig = HMAC-SHA1 over ts id un cn concatenated.
        let mut mac =
            <Hmac<Sha1> as KeyInit>::new_from_slice(b"secret").unwrap_or_else(|_| unreachable!());
        mac.update(b"179100000042cpeabc");
        assert!(m.contains(&format!("sig={}", hex(&mac.finalize().into_bytes()))));
    }

    /// First datagram of a UDP CR from `sender` to a fresh 127.0.0.1 receiver -> its source.
    async fn first_cr_source(from: Option<IpAddr>) -> std::io::Result<SocketAddr> {
        let sender = std::sync::Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
        let receiver = UdpSocket::bind("127.0.0.1:0").await?;
        let to = receiver.local_addr()?;
        // 3 sends 1 s apart; the first is enough -> abort after it.
        let task = tokio::spawn(async move { send_from(&sender, from, to, "cpe", "secret").await });
        let mut buf = [0u8; 1500];
        let res = tokio::time::timeout(Duration::from_secs(5), receiver.recv_from(&mut buf)).await;
        task.abort();
        let (n, src) = res??;
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.starts_with(&format!("GET http://{to}?ts=")), "{text}");
        Ok(src)
    }

    #[tokio::test]
    async fn udp_cr_send_from_chosen_source() -> std::io::Result<()> {
        let chosen = IpAddr::from([127, 0, 0, 2]);
        assert_eq!(first_cr_source(Some(chosen)).await?.ip(), chosen);
        // No source -> route picks 127.0.0.1 (old behaviour).
        assert_eq!(
            first_cr_source(None).await?.ip(),
            IpAddr::from([127, 0, 0, 1])
        );
        Ok(())
    }
}
