//! Built-in STUN server for CPEs behind NAT (CW-08, TR-069 Annex G / TR-111 Part 2).
//!
//! CPE sends Binding Requests from its UDP CR port.
//! Response -> its public address: RFC 5389 XOR-MAPPED-ADDRESS, also MAPPED-ADDRESS (RFC 3489).
//! Request with CONNECTION-REQUEST-BINDING + USERNAME -> ACS learns where to send UDP CRs.

use std::net::{IpAddr, SocketAddr};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, warn};

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_RESPONSE: u16 = 0x0101;
const BINDING_ERROR_RESPONSE: u16 = 0x0111;
const MAGIC_COOKIE: u32 = 0x2112_A442;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// TR-111: request comes from the UDP CR port.
const ATTR_CONNECTION_REQUEST_BINDING: u16 = 0xC001;
/// TR-111: CPE binding changed since its last request.
const ATTR_BINDING_CHANGE: u16 = 0xC002;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingRequest {
    /// Transaction ID: 12 bytes; 16 for RFC 3489 (cookie field = part of the ID).
    pub transaction: [u8; 16],
    /// RFC 3489 request (no magic cookie).
    pub classic: bool,
    /// USERNAME = CPE `ManagementServer.STUNUsername`.
    pub username: Option<String>,
    /// Sent from the UDP CR port (TR-111).
    pub connection_request_binding: bool,
    /// CPE binding changed (TR-111).
    pub binding_change: bool,
    /// MESSAGE-INTEGRITY: attribute start offset + HMAC-SHA1.
    pub integrity: Option<(usize, [u8; 20])>,
}

/// Binding Request -> `Some`, anything else -> `None`.
pub fn parse_binding(buf: &[u8]) -> Option<BindingRequest> {
    if buf.len() < 20 || buf[0] & 0xC0 != 0 {
        return None;
    }
    let ty = u16::from_be_bytes([buf[0], buf[1]]);
    let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    if ty != BINDING_REQUEST || len % 4 != 0 || buf.len() < 20 + len {
        return None;
    }
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let mut transaction = [0u8; 16];
    transaction.copy_from_slice(&buf[4..20]);
    let mut req = BindingRequest {
        transaction,
        classic: cookie != MAGIC_COOKIE,
        username: None,
        connection_request_binding: false,
        binding_change: false,
        integrity: None,
    };
    let mut at = 20;
    while at + 4 <= 20 + len {
        let t = u16::from_be_bytes([buf[at], buf[at + 1]]);
        let l = usize::from(u16::from_be_bytes([buf[at + 2], buf[at + 3]]));
        let value = buf.get(at + 4..at + 4 + l)?;
        match t {
            ATTR_USERNAME => req.username = std::str::from_utf8(value).ok().map(str::to_owned),
            ATTR_CONNECTION_REQUEST_BINDING => req.connection_request_binding = true,
            ATTR_BINDING_CHANGE => req.binding_change = true,
            ATTR_MESSAGE_INTEGRITY if l == 20 && req.integrity.is_none() => {
                let mut mac = [0u8; 20];
                mac.copy_from_slice(value);
                req.integrity = Some((at, mac));
            }
            _ => {}
        }
        at += 4 + l.div_ceil(4) * 4;
    }
    Some(req)
}

fn address_attr(ty: u16, addr: SocketAddr, xor: Option<&[u8; 16]>) -> Vec<u8> {
    let mut port = addr.port();
    let mut ip: Vec<u8> = match addr.ip() {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    if let Some(tx) = xor {
        port ^= (MAGIC_COOKIE >> 16) as u16;
        // IPv4: XOR with cookie. IPv6: cookie + transaction ID.
        for (b, k) in ip.iter_mut().zip(tx.iter()) {
            *b ^= k;
        }
    }
    let family: u8 = if addr.is_ipv4() { 1 } else { 2 };
    let mut v = Vec::with_capacity(8 + ip.len());
    v.extend_from_slice(&ty.to_be_bytes());
    v.extend_from_slice(&u16::try_from(4 + ip.len()).unwrap_or(8).to_be_bytes());
    v.extend_from_slice(&[0, family]);
    v.extend_from_slice(&port.to_be_bytes());
    v.extend_from_slice(&ip);
    v
}

/// True if MESSAGE-INTEGRITY = HMAC-SHA1 of the message under `key` (STUN password).
///
/// Accepted inputs: RFC 5389 (length field covers the attribute), RFC 3489 (zero-padded
/// to a multiple of 64 bytes).
pub fn verify_integrity(buf: &[u8], req: &BindingRequest, key: &[u8]) -> bool {
    use hmac::{Hmac, KeyInit, Mac};
    let Some((at, expected)) = req.integrity else {
        return false;
    };
    let Some(prefix) = buf.get(..at) else {
        return false;
    };
    let check = |input: &[u8]| {
        let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(key)
            .unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
        mac.update(input);
        mac.verify_slice(&expected).is_ok()
    };
    // RFC 5389: length field counts up to end of MESSAGE-INTEGRITY.
    let mut rfc5389 = prefix.to_vec();
    let len = u16::try_from(at + 24 - 20).unwrap_or(0).to_be_bytes();
    rfc5389[2..4].copy_from_slice(&len);
    // RFC 3489: as sent, zero-padded to multiple of 64 bytes.
    let mut rfc3489 = prefix.to_vec();
    rfc3489.resize(prefix.len().div_ceil(64) * 64, 0);
    check(&rfc5389) || check(&rfc3489)
}

/// Success response: client address as seen by the server.
pub fn binding_response(req: &BindingRequest, from: SocketAddr) -> Vec<u8> {
    let mut attrs = address_attr(ATTR_MAPPED_ADDRESS, from, None);
    if !req.classic {
        attrs.extend(address_attr(
            ATTR_XOR_MAPPED_ADDRESS,
            from,
            Some(&req.transaction),
        ));
    }
    let mut out = Vec::with_capacity(20 + attrs.len());
    out.extend_from_slice(&BINDING_RESPONSE.to_be_bytes());
    out.extend_from_slice(&u16::try_from(attrs.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&req.transaction);
    out.extend(attrs);
    out
}

/// Error response: request's transaction ID and form, one ERROR-CODE (`code` = 300..=699).
/// Reason padded with spaces to a multiple of 4 bytes: RFC 3489 requires it, RFC 5389 accepts it.
pub fn binding_error_response(req: &BindingRequest, code: u16, reason: &str) -> Vec<u8> {
    let mut phrase = reason.as_bytes().to_vec();
    phrase.resize(phrase.len().div_ceil(4) * 4, b' ');
    let class = u8::try_from(code / 100).unwrap_or(0) & 0x07;
    let number = u8::try_from(code % 100).unwrap_or(0);
    let mut attrs = Vec::with_capacity(8 + phrase.len());
    attrs.extend_from_slice(&ATTR_ERROR_CODE.to_be_bytes());
    attrs.extend_from_slice(&u16::try_from(4 + phrase.len()).unwrap_or(4).to_be_bytes());
    attrs.extend_from_slice(&[0, 0, class, number]);
    attrs.extend(phrase);
    let mut out = Vec::with_capacity(20 + attrs.len());
    out.extend_from_slice(&BINDING_ERROR_RESPONSE.to_be_bytes());
    out.extend_from_slice(&u16::try_from(attrs.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&req.transaction);
    out.extend(attrs);
    out
}

/// Where a CPE gets UDP CRs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrBinding {
    /// USERNAME of the request.
    pub username: String,
    /// Public address (request source).
    pub address: SocketAddr,
    /// Local address the request was sent to (IP_PKTINFO / IPV6_PKTINFO); `None` if unknown.
    /// Same form as the socket's addresses: IPv4 on a dual-stack socket -> `::ffff:a.b.c.d`.
    /// UDP CRs must leave from it ([`crate::udpcr::send_from`]): hairpin NAT / conntrack drops
    /// replies from any other local address.
    pub local: Option<IpAddr>,
}

/// USERNAME -> STUN password, `None` if unknown.
pub type PasswordOf = std::sync::Arc<dyn Fn(&str) -> Option<Vec<u8>> + Send + Sync>;

/// Answer Binding Requests on `socket` until it fails.
///
/// Request from CR port with USERNAME -> reported on `bindings`.
/// With `passwords` -> only if MESSAGE-INTEGRITY verifies; otherwise Binding Error, no success:
/// no MESSAGE-INTEGRITY -> 401 (TR-111 challenge: iopsys stunc signs only after a 401),
/// bad MESSAGE-INTEGRITY / unknown USERNAME -> 431 (T164).
/// Share the socket with the UDP CR sender: NAT filtering by source lets in only packets
/// from the address the CPE sent its binding to.
/// Reply leaves from the request's destination address, not the route's choice: multi-homed
/// / hairpin host -> a reply from the LAN address never matches the CPE's conntrack entry.
pub async fn serve(
    socket: std::sync::Arc<UdpSocket>,
    bindings: mpsc::Sender<CrBinding>,
    passwords: Option<PasswordOf>,
) -> std::io::Result<()> {
    let pktinfo = match pktinfo::enable(&socket) {
        Ok(()) => true,
        Err(e) => {
            debug!(error = %e, "STUN: no per-request destination address; replies leave by route");
            false
        }
    };
    let mut buf = [0u8; 1500];
    loop {
        let (n, from, local) = if pktinfo {
            let (n, from, local) = pktinfo::recv_from(&socket, &mut buf).await?;
            // UDP datagrams always carry a source; skip rather than trust the kernel blindly.
            let Some(from) = from else { continue };
            (n, from, local)
        } else {
            let (n, from) = socket.recv_from(&mut buf).await?;
            (n, from, None)
        };
        let Some(req) = parse_binding(&buf[..n]) else {
            metrics::counter!("dhonomos_stun_requests_total", "outcome" => "invalid").increment(1);
            dhonomos_common::request_refused!("stun", "invalid", from);
            continue;
        };
        metrics::counter!("dhonomos_stun_requests_total", "outcome" => "binding").increment(1);
        if local.is_none() {
            debug!(%from, "STUN request destination unknown; reply leaves by route");
        }
        let cr_username = match (req.connection_request_binding, &req.username) {
            (true, Some(username)) => Some(username.clone()),
            _ => None,
        };
        // CR binding + passwords -> authenticate before answering; failure -> error only.
        if let (Some(username), Some(password_of)) = (&cr_username, &passwords) {
            let refusal = if req.integrity.is_none() {
                Some((401, "Unauthorized", "challenged"))
            } else if !password_of(username)
                .is_some_and(|key| verify_integrity(&buf[..n], &req, &key))
            {
                Some((431, "Integrity Check Failure", "unauthenticated"))
            } else {
                None
            };
            if let Some((code, reason, outcome)) = refusal {
                metrics::counter!("dhonomos_stun_requests_total", "outcome" => outcome)
                    .increment(1);
                debug!(%from, %username, code, "STUN CR binding not authenticated; error response");
                let resp = binding_error_response(&req, code, reason);
                if let Err(e) = send_to_from(&socket, &resp, from, local).await {
                    debug!(%from, error = %e, "STUN error response not sent");
                }
                continue;
            }
        }
        if let Err(e) = send_to_from(&socket, &binding_response(&req, from), from, local).await {
            debug!(%from, error = %e, "STUN response not sent");
        }
        if let Some(username) = cr_username {
            let b = CrBinding {
                username,
                address: from,
                local,
            };
            if bindings.try_send(b).is_err() {
                warn!("STUN binding queue full; dropping a binding update");
            }
        }
    }
}

/// Send `buf` to `to` from local address `from`.
/// `None`, or the kernel refuses that source (address gone, family mismatch, non-Linux)
/// -> plain `send_to`, source picked by route (behaviour before T162).
pub(crate) async fn send_to_from(
    socket: &UdpSocket,
    buf: &[u8],
    to: SocketAddr,
    from: Option<IpAddr>,
) -> std::io::Result<()> {
    if let Some(src) = from {
        match pktinfo::send_from(socket, buf, to, src).await {
            Ok(()) => return Ok(()),
            Err(e) => {
                debug!(%to, %src, error = %e, "send from a chosen source failed; sending by route")
            }
        }
    }
    socket.send_to(buf, to).await.map(|_| ())
}

/// IP_PKTINFO / IPV6_PKTINFO: destination address of each datagram in, source address out.
/// No unsafe: nix wraps recvmsg/sendmsg and the cmsg handling.
#[cfg(any(target_os = "linux", target_os = "android"))]
mod pktinfo {
    use std::io::{self, IoSlice, IoSliceMut};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::AsRawFd;

    use nix::libc;
    use nix::sys::socket::{
        self, ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, sockopt,
    };
    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    /// Ask the kernel for each datagram's destination address.
    pub(super) fn enable(socket: &UdpSocket) -> io::Result<()> {
        match socket.local_addr()? {
            SocketAddr::V4(_) => socket::setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?,
            // Dual-stack: IPv4 datagrams get IPV6_PKTINFO too, address v4-mapped.
            SocketAddr::V6(_) => socket::setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?,
        }
        Ok(())
    }

    /// `recv_from` + destination address. Bytes past `buf` are dropped, as with `recv_from`.
    pub(super) async fn recv_from(
        socket: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, Option<SocketAddr>, Option<IpAddr>)> {
        let mut cmsg = nix::cmsg_space!(libc::in_pktinfo, libc::in6_pktinfo);
        socket
            .async_io(Interest::READABLE, || {
                let mut iov = [IoSliceMut::new(&mut *buf)];
                let msg = socket::recvmsg::<SockaddrStorage>(
                    socket.as_raw_fd(),
                    &mut iov,
                    Some(&mut cmsg),
                    MsgFlags::empty(),
                )?;
                let from = msg.address.as_ref().and_then(std_addr);
                // Truncated control data (ENOBUFS) -> destination unknown.
                let local = msg.cmsgs().ok().and_then(|mut it| {
                    it.find_map(|c| match c {
                        ControlMessageOwned::Ipv4PacketInfo(i) => {
                            Some(IpAddr::V4(Ipv4Addr::from(i.ipi_addr.s_addr.to_ne_bytes())))
                        }
                        ControlMessageOwned::Ipv6PacketInfo(i) => {
                            Some(IpAddr::V6(Ipv6Addr::from(i.ipi6_addr.s6_addr)))
                        }
                        _ => None,
                    })
                });
                Ok((msg.bytes, from, local.filter(|ip| unicast(*ip))))
            })
            .await
    }

    /// Broadcast / multicast destination -> not a valid source for the reply.
    fn unicast(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => !(a.is_broadcast() || a.is_multicast() || a.is_unspecified()),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(v4) => unicast(IpAddr::V4(v4)),
                None => !(a.is_multicast() || a.is_unspecified()),
            },
        }
    }

    fn std_addr(a: &SockaddrStorage) -> Option<SocketAddr> {
        if let Some(v4) = a.as_sockaddr_in() {
            return Some(SocketAddr::from(*v4));
        }
        a.as_sockaddr_in6().map(|v6| SocketAddr::from(*v6))
    }

    /// One datagram to `to` with source address `from`. ifindex 0 -> interface by route.
    /// Family follows `to` (= the socket's): IPv4 socket -> `from` must be IPv4 or v4-mapped;
    /// IPv6 socket -> IPv4 `from` goes as v4-mapped.
    pub(super) async fn send_from(
        socket: &UdpSocket,
        buf: &[u8],
        to: SocketAddr,
        from: IpAddr,
    ) -> io::Result<()> {
        let dest = SockaddrStorage::from(to);
        let v4;
        let v6;
        let cmsg = match to {
            SocketAddr::V4(_) => {
                let src = match from {
                    IpAddr::V4(a) => a,
                    IpAddr::V6(a) => a.to_ipv4_mapped().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "IPv6 source for IPv4 peer")
                    })?,
                };
                v4 = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(src.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                ControlMessage::Ipv4PacketInfo(&v4)
            }
            SocketAddr::V6(_) => {
                let src = match from {
                    IpAddr::V6(a) => a,
                    IpAddr::V4(a) => a.to_ipv6_mapped(),
                };
                v6 = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: src.octets(),
                    },
                    ipi6_ifindex: 0,
                };
                ControlMessage::Ipv6PacketInfo(&v6)
            }
        };
        socket
            .async_io(Interest::WRITABLE, || {
                let iov = [IoSlice::new(buf)];
                socket::sendmsg(
                    socket.as_raw_fd(),
                    &iov,
                    std::slice::from_ref(&cmsg),
                    MsgFlags::empty(),
                    Some(&dest),
                )?;
                Ok(())
            })
            .await
    }
}

/// Not Linux: no packet info -> callers fall back to `recv_from` / `send_to`.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod pktinfo {
    use std::io;
    use std::net::{IpAddr, SocketAddr};

    use tokio::net::UdpSocket;

    pub(super) fn enable(_: &UdpSocket) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) async fn recv_from(
        socket: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, Option<SocketAddr>, Option<IpAddr>)> {
        let (n, from) = socket.recv_from(buf).await?;
        Ok((n, Some(from), None))
    }

    pub(super) async fn send_from(
        _: &UdpSocket,
        _: &[u8],
        _: SocketAddr,
        _: IpAddr,
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(cookie: u32, attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (t, v) in attrs {
            body.extend_from_slice(&t.to_be_bytes());
            body.extend_from_slice(&(v.len() as u16).to_be_bytes());
            body.extend_from_slice(v);
            body.resize(body.len().div_ceil(4) * 4, 0);
        }
        let mut m = Vec::new();
        m.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
        m.extend_from_slice(&(body.len() as u16).to_be_bytes());
        m.extend_from_slice(&cookie.to_be_bytes());
        m.extend_from_slice(&[7; 12]);
        m.extend(body);
        m
    }

    #[test]
    fn message_integrity() {
        use hmac::{Hmac, KeyInit, Mac};
        // USERNAME, then MESSAGE-INTEGRITY over the RFC 5389 input.
        let mut m = request(MAGIC_COOKIE, &[(ATTR_USERNAME, b"dev-1")]);
        let at = m.len();
        let len = (m.len() - 20 + 24) as u16;
        m[2..4].copy_from_slice(&len.to_be_bytes());
        let mut mac =
            <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(b"pw").unwrap_or_else(|_| unreachable!());
        mac.update(&m);
        let tag = mac.finalize().into_bytes();
        m.extend_from_slice(&ATTR_MESSAGE_INTEGRITY.to_be_bytes());
        m.extend_from_slice(&20u16.to_be_bytes());
        m.extend_from_slice(&tag);
        let req = parse_binding(&m).unwrap_or_else(|| unreachable!());
        assert_eq!(req.integrity.map(|i| i.0), Some(at));
        assert!(verify_integrity(&m, &req, b"pw"));
        assert!(!verify_integrity(&m, &req, b"wrong"));
        let unsigned = parse_binding(&request(MAGIC_COOKIE, &[])).unwrap_or_else(|| unreachable!());
        assert!(!verify_integrity(
            &request(MAGIC_COOKIE, &[]),
            &unsigned,
            b"pw"
        ));
    }

    #[test]
    fn tr111_binding_requests() {
        let m = request(
            MAGIC_COOKIE,
            &[
                (ATTR_USERNAME, b"dev-1"),
                (ATTR_CONNECTION_REQUEST_BINDING, b"dslforum.org/TR-111 "),
            ],
        );
        let req = parse_binding(&m).unwrap_or_else(|| unreachable!());
        assert_eq!(req.username.as_deref(), Some("dev-1"));
        assert!(req.connection_request_binding && !req.classic && !req.binding_change);

        let from: SocketAddr = "198.51.100.7:40001"
            .parse()
            .unwrap_or_else(|_| unreachable!());
        let resp = binding_response(&req, from);
        assert_eq!(&resp[0..2], &BINDING_RESPONSE.to_be_bytes());
        assert_eq!(&resp[4..20], &req.transaction);
        // XOR-MAPPED-ADDRESS -> decodes to the source.
        let xor = &resp[20 + 12..];
        assert_eq!(&xor[0..2], &ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        let port = u16::from_be_bytes([xor[6], xor[7]]) ^ 0x2112;
        let ip: Vec<u8> = xor[8..12]
            .iter()
            .zip(MAGIC_COOKIE.to_be_bytes())
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!((port, ip), (40001, vec![198, 51, 100, 7]));

        // RFC 3489 client -> MAPPED-ADDRESS only.
        let classic = parse_binding(&request(0x0102_0304, &[])).unwrap_or_else(|| unreachable!());
        assert!(classic.classic);
        assert_eq!(binding_response(&classic, from).len(), 20 + 12);
        assert!(parse_binding(b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_binding(&request(MAGIC_COOKIE, &[])[..19]).is_none());
    }

    /// `client` sends a TR-111 binding request to `to` on a `serve`d `server`.
    /// -> (source of the response, reported binding).
    async fn exchange(
        server: UdpSocket,
        client: &UdpSocket,
        to: SocketAddr,
    ) -> std::io::Result<(SocketAddr, CrBinding)> {
        use std::time::Duration;
        let (tx, mut rx) = mpsc::channel(4);
        let task = tokio::spawn(serve(std::sync::Arc::new(server), tx, None));
        let req = request(
            MAGIC_COOKIE,
            &[
                (ATTR_USERNAME, b"dev-1"),
                (ATTR_CONNECTION_REQUEST_BINDING, b"dslforum.org/TR-111 "),
            ],
        );
        client.send_to(&req, to).await?;
        let mut buf = [0u8; 1500];
        let res = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf)).await;
        let binding = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
        task.abort();
        let (n, src) = res??;
        assert_eq!(&buf[..2], &BINDING_RESPONSE.to_be_bytes());
        assert!(n >= 20);
        let binding = binding?.ok_or_else(|| std::io::Error::other("no binding reported"))?;
        assert_eq!(binding.username, "dev-1");
        Ok((src, binding))
    }

    #[tokio::test]
    async fn stun_reply_comes_from_the_address_the_request_was_sent_to() -> std::io::Result<()> {
        // Wildcard socket; request to 127.0.0.2 -> route alone would answer from 127.0.0.1.
        let server = UdpSocket::bind("0.0.0.0:0").await?;
        let port = server.local_addr()?.port();
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let dst = IpAddr::from([127, 0, 0, 2]);
        let (src, b) = exchange(server, &client, SocketAddr::new(dst, port)).await?;
        assert_eq!(src, SocketAddr::new(dst, port));
        assert_eq!(b.local, Some(dst));
        assert_eq!(b.address, client.local_addr()?);

        // Socket bound to a specific address -> that address.
        let server = UdpSocket::bind("127.0.0.3:0").await?;
        let to = server.local_addr()?;
        let (src, b) = exchange(server, &client, to).await?;
        assert_eq!(src, to);
        assert_eq!(b.local, Some(to.ip()));
        Ok(())
    }

    #[tokio::test]
    async fn stun_reply_source_on_ipv6_and_dual_stack_sockets() -> std::io::Result<()> {
        use socket2::{Domain, Protocol, Socket, Type};
        // No IPv6 on the test host -> nothing to check.
        let Ok(s) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) else {
            return Ok(());
        };
        s.set_only_v6(false)?;
        let any: SocketAddr = "[::]:0".parse().map_err(std::io::Error::other)?;
        if s.bind(&any.into()).is_err() {
            return Ok(());
        }
        s.set_nonblocking(true)?;
        let server = UdpSocket::from_std(s.into())?;
        let port = server.local_addr()?.port();

        // IPv4 client on a dual-stack socket: reply from 127.0.0.2, local v4-mapped.
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let dst = std::net::Ipv4Addr::new(127, 0, 0, 2);
        let (src, b) = exchange(server, &client, SocketAddr::new(dst.into(), port)).await?;
        assert_eq!(src, SocketAddr::new(dst.into(), port));
        assert_eq!(b.local, Some(IpAddr::V6(dst.to_ipv6_mapped())));

        // IPv6 client -> ::1.
        let Ok(client6) = UdpSocket::bind("[::1]:0").await else {
            return Ok(());
        };
        let server = UdpSocket::bind("[::]:0").await?;
        let to = SocketAddr::new(
            std::net::Ipv6Addr::LOCALHOST.into(),
            server.local_addr()?.port(),
        );
        let (src, b) = exchange(server, &client6, to).await?;
        assert_eq!(src, to);
        assert_eq!(b.local, Some(to.ip()));
        Ok(())
    }

    /// `request` + MESSAGE-INTEGRITY (RFC 5389 input) under `key`.
    fn signed(cookie: u32, attrs: &[(u16, &[u8])], key: &[u8]) -> Vec<u8> {
        use hmac::{Hmac, KeyInit, Mac};
        let mut m = request(cookie, attrs);
        let len = (m.len() - 20 + 24) as u16;
        m[2..4].copy_from_slice(&len.to_be_bytes());
        let mut mac =
            <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
        mac.update(&m);
        let tag = mac.finalize().into_bytes();
        m.extend_from_slice(&ATTR_MESSAGE_INTEGRITY.to_be_bytes());
        m.extend_from_slice(&20u16.to_be_bytes());
        m.extend_from_slice(&tag);
        m
    }

    /// Error response -> ERROR-CODE as class * 100 + number; `None` if not a well-formed error.
    fn error_code(resp: &[u8]) -> Option<u16> {
        let attrs = resp.get(20..)?;
        let len = usize::from(u16::from_be_bytes([*resp.get(2)?, *resp.get(3)?]));
        if attrs.len() != len || attrs.get(0..2)? != ATTR_ERROR_CODE.to_be_bytes() {
            return None;
        }
        let alen = usize::from(u16::from_be_bytes([attrs[2], attrs[3]]));
        // Reason padded inside the value -> attribute fills the message exactly.
        if 4 + alen != len || alen % 4 != 0 {
            return None;
        }
        std::str::from_utf8(attrs.get(8..4 + alen)?).ok()?;
        Some(u16::from(attrs[6] & 0x07) * 100 + u16::from(attrs[7]))
    }

    /// `serve` with passwords: dev-1 and dev-2 -> b"pw".
    /// Each request in turn -> its response; then the bindings reported until the last one.
    async fn with_passwords(requests: &[Vec<u8>]) -> std::io::Result<(Vec<Vec<u8>>, CrBinding)> {
        use std::time::Duration;
        let server = UdpSocket::bind("127.0.0.1:0").await?;
        let to = server.local_addr()?;
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let (tx, mut rx) = mpsc::channel(8);
        let passwords: PasswordOf =
            std::sync::Arc::new(|u: &str| matches!(u, "dev-1" | "dev-2").then(|| b"pw".to_vec()));
        let task = tokio::spawn(serve(std::sync::Arc::new(server), tx, Some(passwords)));
        let mut responses = Vec::new();
        let mut buf = [0u8; 1500];
        for req in requests {
            client.send_to(req, to).await?;
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf)).await??;
            responses.push(buf[..n].to_vec());
        }
        let binding = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
        task.abort();
        let binding = binding?.ok_or_else(|| std::io::Error::other("no binding reported"))?;
        Ok((responses, binding))
    }

    const CR: (u16, &[u8]) = (ATTR_CONNECTION_REQUEST_BINDING, b"dslforum.org/TR-111 ");

    #[tokio::test]
    async fn cr_binding_without_integrity_is_challenged_with_401() -> std::io::Result<()> {
        // stunc form (RFC 3489, + BINDING-CHANGE) and RFC 5389 form, unsigned -> 401.
        // Plain request (no CR binding) -> success as before. Signed dev-2 last: the only
        // binding reported must be dev-2's -> the unsigned dev-1 requests reported none.
        let classic = request(
            0x0102_0304,
            &[(ATTR_USERNAME, b"dev-1"), CR, (ATTR_BINDING_CHANGE, b"")],
        );
        let cookie = request(MAGIC_COOKIE, &[(ATTR_USERNAME, b"dev-1"), CR]);
        let plain = request(MAGIC_COOKIE, &[]);
        let good = signed(MAGIC_COOKIE, &[(ATTR_USERNAME, b"dev-2"), CR], b"pw");
        let (resp, binding) =
            with_passwords(&[classic.clone(), cookie.clone(), plain, good]).await?;
        for (req, r) in [(&classic, &resp[0]), (&cookie, &resp[1])] {
            assert_eq!(&r[0..2], &BINDING_ERROR_RESPONSE.to_be_bytes());
            assert_eq!(&r[4..20], &req[4..20], "same transaction (and form)");
            assert_eq!(error_code(r), Some(401));
            assert_eq!(&r[28..40], b"Unauthorized");
        }
        assert_eq!(&resp[2][0..2], &BINDING_RESPONSE.to_be_bytes());
        assert_eq!(&resp[3][0..2], &BINDING_RESPONSE.to_be_bytes());
        assert_eq!(binding.username, "dev-2");
        Ok(())
    }

    #[tokio::test]
    async fn cr_binding_with_bad_integrity_gets_431() -> std::io::Result<()> {
        // Wrong key, unknown USERNAME (both signed) -> 431; signed dev-2 -> the only binding.
        let wrong = signed(0x0102_0304, &[(ATTR_USERNAME, b"dev-1"), CR], b"nope");
        let unknown = signed(MAGIC_COOKIE, &[(ATTR_USERNAME, b"dev-9"), CR], b"pw");
        let good = signed(0x0102_0304, &[(ATTR_USERNAME, b"dev-2"), CR], b"pw");
        let (resp, binding) = with_passwords(&[wrong.clone(), unknown.clone(), good]).await?;
        for (req, r) in [(&wrong, &resp[0]), (&unknown, &resp[1])] {
            assert_eq!(&r[0..2], &BINDING_ERROR_RESPONSE.to_be_bytes());
            assert_eq!(&r[4..20], &req[4..20]);
            assert_eq!(error_code(r), Some(431));
        }
        assert_eq!(&resp[2][0..2], &BINDING_RESPONSE.to_be_bytes());
        assert_eq!(binding.username, "dev-2");
        Ok(())
    }
}
