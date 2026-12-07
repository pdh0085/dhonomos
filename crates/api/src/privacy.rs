//! Viewer masking (ADR-117): subscriber IP addresses + chosen device attributes.
//!
//! IPv4 -> last number `*` (`203.0.113.*`). IPv6 -> all after the first 64 bits
//! (`2001:db8:1:2::*`). Port + brackets kept. Host not an IP (DNS name) -> `*`.
//! Listed attribute keys -> value `********`.
//! Decision per request in the auth middleware ([`crate::auth::caller_mask`]).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use serde_json::Value;

/// Shown instead of a hidden attribute value.
pub(crate) const MASKED: &str = "********";

/// What to hide from the current caller.
#[derive(Debug, Clone)]
pub(crate) struct Mask {
    /// IP addresses -> host part masked (`viewer_mask_addresses`).
    pub(crate) addresses: bool,
    /// Attribute keys whose values are hidden (`viewer_masked_attributes`).
    pub(crate) attributes: Arc<Vec<String>>,
}

impl Mask {
    /// `None` = nothing to hide.
    pub(crate) fn new(addresses: bool, attributes: Arc<Vec<String>>) -> Option<Self> {
        (addresses || !attributes.is_empty()).then_some(Self {
            addresses,
            attributes,
        })
    }

    /// Device JSON (`device_value` shape) in place.
    pub(crate) fn device(&self, v: &mut Value) {
        if self.addresses {
            for key in ["last_remote_addr", "udp_cr_address"] {
                map_str(v, key, mask_ip);
            }
            for key in ["connection_request_url", "usp_ws_url"] {
                map_str(v, key, mask_url_host);
            }
        }
        if let Some(attrs) = v.get_mut("attributes") {
            *attrs = mask_attributes(attrs, &self.attributes);
        }
    }

    /// Event `detail` in place: `remote` = peer address (CWMP inform).
    pub(crate) fn event_detail(&self, detail: &mut Value) {
        if self.addresses {
            map_str(detail, "remote", mask_ip);
        }
    }

    /// Parameter value: exactly a global IP -> masked; else unchanged.
    pub(crate) fn param_value(&self, value: Option<&str>) -> Option<String> {
        value.map(|v| self.global_ip(v))
    }

    /// Task `result` in place: every string at any depth that is exactly a global IP.
    pub(crate) fn task_result(&self, result: &mut Value) {
        if !self.addresses {
            return;
        }
        // Explicit stack -> no recursion limit on deep JSON.
        let mut stack = vec![result];
        while let Some(v) = stack.pop() {
            match v {
                Value::String(s) if is_global_ip(s) => *s = mask_ip(s),
                Value::Array(items) => stack.extend(items.iter_mut()),
                Value::Object(map) => stack.extend(map.values_mut()),
                _ => {}
            }
        }
    }

    /// CSV `last_remote_addr` cell.
    pub(crate) fn remote_addr(&self, addr: Option<&str>) -> Option<String> {
        addr.map(|a| {
            if self.addresses {
                mask_ip(a)
            } else {
                a.to_owned()
            }
        })
    }

    fn global_ip(&self, v: &str) -> String {
        if self.addresses && is_global_ip(v) {
            mask_ip(v)
        } else {
            v.to_owned()
        }
    }
}

/// `v[key]` string -> `f(string)`. Missing / not a string -> unchanged.
fn map_str(v: &mut Value, key: &str, f: fn(&str) -> String) {
    if let Some(Value::String(s)) = v.get_mut(key) {
        *s = f(s);
    }
}

fn mask_v4(ip: Ipv4Addr) -> String {
    let [a, b, c, _] = ip.octets();
    format!("{a}.{b}.{c}.*")
}

/// First 64 bits kept, uncompressed. IPv4-mapped -> `::ffff:a.b.c.*`.
fn mask_v6(ip: Ipv6Addr) -> String {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return format!("::ffff:{}", mask_v4(v4));
    }
    let s = ip.segments();
    format!("{:x}:{:x}:{:x}:{:x}::*", s[0], s[1], s[2], s[3])
}

fn mask_addr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => mask_v4(v4),
        IpAddr::V6(v6) => mask_v6(v6),
    }
}

/// IP address with or without port (`a.b.c.d:p`, `[v6]:p`, `[v6]`) -> host part masked.
/// Not an IP (DNS name, garbage) -> `*` (`*:p` when a port is there).
pub(crate) fn mask_ip(s: &str) -> String {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return match sa {
            SocketAddr::V4(a) => format!("{}:{}", mask_v4(*a.ip()), a.port()),
            SocketAddr::V6(a) => format!("[{}]:{}", mask_v6(*a.ip()), a.port()),
        };
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return mask_addr(ip);
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']'))
        && let Ok(v6) = inner.parse::<Ipv6Addr>()
    {
        return format!("[{}]", mask_v6(v6));
    }
    // `name:port` -> keep the port only.
    match s.rsplit_once(':') {
        Some((host, port))
            if !host.contains([':', '[', ']'])
                && !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            format!("*:{port}")
        }
        _ => "*".to_owned(),
    }
}

/// URL -> host part masked with [`mask_ip`]; scheme, user info, port, path, query kept.
/// No `://` -> whole value treated as host.
pub(crate) fn mask_url_host(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return mask_ip(url);
    };
    let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let (user, host) = match authority.rsplit_once('@') {
        Some((user, host)) => (format!("{user}@"), host),
        None => (String::new(), authority),
    };
    format!("{scheme}://{user}{}{tail}", mask_ip(host))
}

/// Exactly an IP address (no port, no spaces) + not private, loopback, link-local,
/// CGNAT (100.64/10) or unspecified. IPv4-mapped IPv6 -> judged as IPv4.
/// Documentation ranges count as global.
pub(crate) fn is_global_ip(s: &str) -> bool {
    match s.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => global_v4(v4),
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => global_v4(v4),
            None => {
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unicast_link_local()
                    || v6.is_unique_local())
            }
        },
        Err(_) => false,
    }
}

fn global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    let cgnat = a == 100 && (b & 0xc0) == 64;
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || cgnat)
}

/// Object -> values of listed keys (case-sensitive) replaced by [`MASKED`].
/// Not an object -> unchanged.
pub(crate) fn mask_attributes(v: &Value, keys: &[String]) -> Value {
    let mut out = v.clone();
    if let Value::Object(map) = &mut out {
        for key in keys {
            if let Some(val) = map.get_mut(key) {
                *val = Value::String(MASKED.to_owned());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use serde_json::json;

    use super::*;

    #[test]
    fn privacy_mask_ip_forms() {
        assert_eq!(mask_ip("203.0.113.5"), "203.0.113.*");
        assert_eq!(mask_ip("203.0.113.5:7547"), "203.0.113.*:7547");
        assert_eq!(mask_ip("2001:db8:1:2:a:b:c:d"), "2001:db8:1:2::*");
        assert_eq!(mask_ip("2001:db8::5"), "2001:db8:0:0::*");
        assert_eq!(mask_ip("[2001:db8:1:2::5]:7547"), "[2001:db8:1:2::*]:7547");
        assert_eq!(mask_ip("[2001:db8:1:2::5]"), "[2001:db8:1:2::*]");
        assert_eq!(mask_ip("::ffff:203.0.113.5"), "::ffff:203.0.113.*");
        assert_eq!(
            mask_ip("[::ffff:203.0.113.5]:30005"),
            "[::ffff:203.0.113.*]:30005"
        );
        assert_eq!(mask_ip("cpe.example.net:7547"), "*:7547");
        assert_eq!(mask_ip("cpe.example.net"), "*");
        assert_eq!(mask_ip(""), "*");
        assert_eq!(mask_ip("a:b:c"), "*");
    }

    #[test]
    fn privacy_mask_url_host_forms() {
        assert_eq!(
            mask_url_host("http://203.0.113.5:7547/cr?x=1"),
            "http://203.0.113.*:7547/cr?x=1"
        );
        assert_eq!(
            mask_url_host("http://[2001:db8:1:2::5]:7547/"),
            "http://[2001:db8:1:2::*]:7547/"
        );
        assert_eq!(mask_url_host("ws://cpe.example.net/usp"), "ws://*/usp");
        assert_eq!(
            mask_url_host("http://u@203.0.113.5"),
            "http://u@203.0.113.*"
        );
        assert_eq!(mask_url_host("203.0.113.5:80"), "203.0.113.*:80");
    }

    #[test]
    fn privacy_is_global_ip_ranges() {
        for ip in [
            "203.0.113.5",
            "8.8.8.8",
            "100.128.0.1",
            "2001:db8::1",
            "::ffff:198.51.100.7",
        ] {
            assert!(is_global_ip(ip), "{ip}");
        }
        for ip in [
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:192.168.1.1",
            "203.0.113.5:80",
            " 203.0.113.5",
            "1.2.3",
            "hello",
            "",
        ] {
            assert!(!is_global_ip(ip), "{ip}");
        }
    }

    #[test]
    fn privacy_mask_attributes_listed_keys_only() {
        let keys = vec!["phone".to_owned(), "Name".to_owned()];
        let v = json!({ "phone": "123", "name": "x", "site": 4 });
        assert_eq!(
            mask_attributes(&v, &keys),
            json!({ "phone": MASKED, "name": "x", "site": 4 })
        );
        assert_eq!(mask_attributes(&json!(null), &keys), json!(null));
    }

    #[test]
    fn privacy_mask_values_by_switch() {
        let m = Mask::new(true, Arc::new(vec![])).unwrap();
        let mut r = json!({ "values": [{ "v": "203.0.113.5" }, { "v": "192.168.1.1" }], "n": 1 });
        m.task_result(&mut r);
        assert_eq!(
            r,
            json!({ "values": [{ "v": "203.0.113.*" }, { "v": "192.168.1.1" }], "n": 1 })
        );
        assert_eq!(
            m.param_value(Some("203.0.113.5")).as_deref(),
            Some("203.0.113.*")
        );
        assert_eq!(m.param_value(Some("10.0.0.1")).as_deref(), Some("10.0.0.1"));

        // Attributes only -> addresses untouched.
        let m = Mask::new(false, Arc::new(vec!["phone".into()])).unwrap();
        let mut d = json!({ "last_remote_addr": "203.0.113.5", "attributes": { "phone": "1" } });
        m.device(&mut d);
        assert_eq!(
            d,
            json!({ "last_remote_addr": "203.0.113.5", "attributes": { "phone": MASKED } })
        );
        assert!(Mask::new(false, Arc::new(vec![])).is_none());
    }
}
