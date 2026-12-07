//! NAT traversal for CWMP CR (CW-08).
//! Built-in STUN server learns UDP CR addresses -> stored here.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use dhonomos_cwmp_server::stun::{CrBinding, PasswordOf};
use dhonomos_store::Store;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio::sync::mpsc;
use tracing::debug;
use uuid::Uuid;

/// STUN password of a device = HMAC-SHA256 of server secret -> nothing stored.
/// Zero-touch writes it to `ManagementServer.STUNPassword`.
pub fn stun_password(secret: &[u8], device: Uuid) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret)
        .unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
    mac.update(format!("stun|{device}").as_bytes());
    mac.finalize().into_bytes()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// STUN server password lookup. Username = device ID.
pub fn stun_passwords(secret: Vec<u8>) -> PasswordOf {
    Arc::new(move |username: &str| {
        let device = username.parse::<Uuid>().ok()?;
        Some(stun_password(&secret, device).into_bytes())
    })
}

/// Device -> local address its last STUN binding went to ([`CrBinding::local`]).
/// UDP CRs leave from it -> CPE NAT lets in only that source (hairpin / multi-homed host).
/// Memory only: after restart unknown -> route default until next binding.
/// One entry per known device (set only after the DB accepts the binding).
#[derive(Debug, Clone, Default)]
pub struct BindingSources(Arc<Mutex<HashMap<Uuid, IpAddr>>>);

impl BindingSources {
    /// Local address of the last binding of `device`, `None` if unknown.
    pub fn get(&self, device: Uuid) -> Option<IpAddr> {
        // Poisoned -> map still valid (single insert/get) -> keep using it.
        let map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(&device).copied()
    }

    /// Keep `local` for `device`; replaces the older one.
    pub fn set(&self, device: Uuid, local: IpAddr) {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        map.insert(device, local);
    }
}

/// Store STUN bindings until channel close.
/// STUN username = device ID, set at zero-touch by
/// [`crate::CwmpBackend::with_stun_provisioning`].
/// Local address of each binding -> `sources` (UDP CR source, [`crate::Waker::with_udp`]).
pub async fn record_bindings(
    store: Store,
    tenant_id: Uuid,
    mut bindings: mpsc::Receiver<CrBinding>,
    sources: BindingSources,
) {
    while let Some(b) = bindings.recv().await {
        let Ok(device) = b.username.parse::<Uuid>() else {
            debug!(username = %b.username, "STUN binding with an unknown username");
            continue;
        };
        match store
            .set_udp_cr_address(tenant_id, device, &b.address.to_string())
            .await
        {
            Ok(true) => {
                metrics::counter!("dhonomos_stun_bindings_total").increment(1);
                if let Some(local) = b.local {
                    sources.set(device, local);
                }
            }
            Ok(false) => debug!(%device, "STUN binding for an unknown device"),
            Err(e) => debug!(%device, error = %e, "storing a STUN binding failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::BindingSources;
    use std::net::{IpAddr, Ipv4Addr};
    use uuid::Uuid;

    #[test]
    fn binding_sources_keep_the_last_local_address() {
        let sources = BindingSources::default();
        let a = Uuid::from_u128(1);
        let b = Uuid::from_u128(2);
        assert_eq!(sources.get(a), None);
        let first: IpAddr = [192, 0, 2, 10].into();
        // Dual-stack socket -> v4-mapped form.
        let second = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 7).to_ipv6_mapped());
        sources.set(a, first);
        assert_eq!(sources.get(a), Some(first));
        assert_eq!(sources.get(b), None);
        // Clone shares the map (record_bindings writes, Waker reads).
        let reader = sources.clone();
        sources.set(a, second);
        assert_eq!(reader.get(a), Some(second));
    }
}
