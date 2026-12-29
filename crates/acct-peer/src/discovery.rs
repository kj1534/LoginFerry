//! Opt-in mDNS hints. No result is an authorization, identity verification
//! or a substitute for the out-of-band pinned invitation.
use crate::{
    wire::{bind_valid, id_valid, MAX_PEERS, VERSION},
    Error, Result,
};
use mdns_sd::{
    DaemonEvent, DaemonStatus, IfKind, IfPredicate, Receiver, RecvTimeoutError, ServiceDaemon,
    ServiceEvent, ServiceInfo, TryRecvError,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

const SERVICE: &str = "_loginferry._tcp.local.";
const MAX_DISCOVERY: Duration = Duration::from_secs(10);
const ACK_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveredHost {
    // Both ID and endpoint are untrusted, unauthenticated mDNS hints.
    pub host_id: String,
    pub endpoint: SocketAddr,
    pub protocol_version: u16,
}
fn private_lan(ip: IpAddr) -> bool {
    bind_valid(SocketAddr::new(ip, 1)) && !ip.is_loopback()
}
fn service_info(host_id: &str, endpoint: SocketAddr) -> Result<ServiceInfo> {
    if !id_valid(host_id) || !private_lan(endpoint.ip()) || endpoint.port() == 0 {
        return Err(Error::InvalidConfig);
    }
    let instance = format!("lf-{}", &host_id[..32]);
    let host = format!("{instance}.local.");
    let version = VERSION.to_string();
    // Do not announce the configured label, machine hostname, OS, account,
    // user identity, snapshot, pin, certificate, private key, or invitation.
    let mut info = ServiceInfo::new(
        SERVICE,
        &instance,
        &host,
        endpoint.ip(),
        endpoint.port(),
        &[("host_id", host_id), ("version", version.as_str())][..],
    )
    .map_err(|_| Error::Discovery)?;
    info.set_interfaces(vec![IfKind::Addr(endpoint.ip())]);
    // Short hint lifetime after abrupt shutdown; successful shutdown also
    // sends an ordinary DNS-SD goodbye.
    info.set_host_ttl(30).map_err(|_| Error::Discovery)?;
    info.set_other_ttl(30).map_err(|_| Error::Discovery)?;
    Ok(info)
}

struct Daemon {
    service: ServiceDaemon,
    fullname: Option<String>,
}
impl Daemon {
    fn new() -> Result<Self> {
        Ok(Self {
            service: ServiceDaemon::new().map_err(|_| Error::Discovery)?,
            fullname: None,
        })
    }
    fn confirm_membership(&self, endpoint: Option<IpAddr>) -> Result<()> {
        let status = self
            .service
            .status()
            .map_err(|_| Error::Discovery)?
            .recv_timeout(ACK_TIMEOUT)
            .map_err(|_| Error::Discovery)?;
        let DaemonStatus::Running(state) = status else {
            return Err(Error::Discovery);
        };
        let usable = state
            .enabled_intfs()
            .iter()
            .flat_map(|i| [i.ipv4(), i.ipv6()].into_iter().flatten())
            .any(|membership| {
                membership.is_joined()
                    && membership.addrs().iter().copied().any(|ip| match endpoint {
                        Some(expected) => expected == ip,
                        None => private_lan(ip),
                    })
            });
        if !usable {
            return Err(Error::Discovery);
        }
        Ok(())
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(name) = &self.fullname {
            if let Ok(rx) = self.service.unregister(name) {
                let _ = rx.recv_timeout(Duration::from_millis(750));
            }
        }
        if let Ok(rx) = self.service.shutdown() {
            let _ = rx.recv_timeout(Duration::from_millis(750));
        }
    }
}
pub(crate) struct Advertisement {
    _daemon: Daemon,
    events: Receiver<DaemonEvent>,
}
impl Advertisement {
    pub fn start(host_id: &str, endpoint: SocketAddr) -> Result<Self> {
        // Construct/check BEFORE creating any sockets. A loopback listener
        // cannot become discoverable, nor is wildcard/public binding allowed.
        let info = service_info(host_id, endpoint)?;
        let mut daemon = Daemon::new()?;
        daemon
            .service
            .disable_interface(IfKind::All)
            .map_err(|_| Error::Discovery)?;
        daemon
            .service
            .enable_interface(IfKind::Addr(endpoint.ip()))
            .map_err(|_| Error::Discovery)?;
        daemon.confirm_membership(Some(endpoint.ip()))?;
        let events = daemon.service.monitor().map_err(|_| Error::Discovery)?;
        let fullname = info.get_fullname().to_owned();
        daemon
            .service
            .register(info)
            .map_err(|_| Error::Discovery)?;
        daemon.fullname = Some(fullname.clone());
        let until = Instant::now() + ACK_TIMEOUT;
        loop {
            let remaining = until
                .checked_duration_since(Instant::now())
                .ok_or(Error::Discovery)?;
            match events
                .recv_timeout(remaining)
                .map_err(|_| Error::Discovery)?
            {
                DaemonEvent::Announce(name, _) if name.eq_ignore_ascii_case(&fullname) => {
                    return Ok(Self {
                        _daemon: daemon,
                        events,
                    });
                }
                DaemonEvent::Error(_) | DaemonEvent::NameChange(_) => return Err(Error::Discovery),
                _ => {}
            }
        }
    }
    pub fn check(&self) -> Result<()> {
        // Bound work per listener iteration. A mDNS failure isn't reported as
        // successful advertising; the caller can rerun without advertising.
        for _ in 0..32 {
            match self.events.try_recv() {
                Ok(DaemonEvent::Error(_) | DaemonEvent::NameChange(_))
                | Err(TryRecvError::Disconnected) => return Err(Error::Discovery),
                Err(TryRecvError::Empty) => break,
                Ok(_) => {}
            }
        }
        Ok(())
    }
}
fn hints(
    host_id: Option<&str>,
    version: Option<&str>,
    port: u16,
    ips: impl Iterator<Item = IpAddr>,
) -> Vec<DiscoveredHost> {
    let Some(host_id) = host_id.filter(|id| id_valid(id)) else {
        return vec![];
    };
    if version.and_then(|v| v.parse::<u16>().ok()) != Some(VERSION) || port == 0 {
        return vec![];
    }
    let mut result = BTreeSet::new();
    for ip in ips.take(MAX_PEERS * 2) {
        if private_lan(ip) {
            result.insert(DiscoveredHost {
                host_id: host_id.into(),
                endpoint: SocketAddr::new(ip, port),
                protocol_version: VERSION,
            });
        }
        if result.len() >= MAX_PEERS {
            break;
        }
    }
    result.into_iter().collect()
}

/// Explicit local-LAN browse. The bounded result contains only hints, never
/// CA pins or invitations. A caller must still use a separately trusted
/// invitation to enroll. A discovery failure does not silently fall back.
pub fn discover(timeout: Duration) -> Result<Vec<DiscoveredHost>> {
    if timeout.is_zero() || timeout > MAX_DISCOVERY {
        return Err(Error::InvalidConfig);
    }
    let daemon = Daemon::new()?;
    daemon
        .service
        .disable_interface(IfKind::All)
        .map_err(|_| Error::Discovery)?;
    daemon
        .service
        .enable_interface(IfKind::Predicate(IfPredicate::new(|intf| {
            private_lan(intf.ip())
        })))
        .map_err(|_| Error::Discovery)?;
    daemon.confirm_membership(None)?;
    let events = daemon
        .service
        .browse(SERVICE)
        .map_err(|_| Error::Discovery)?;
    let until = Instant::now() + timeout;
    let mut by_instance: BTreeMap<String, Vec<DiscoveredHost>> = BTreeMap::new();
    while let Some(remaining) = until.checked_duration_since(Instant::now()) {
        match events.recv_timeout(remaining) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                if info.get_primary_type() != SERVICE || info.get_fullname().len() > 255 {
                    continue;
                }
                if by_instance.len() >= MAX_PEERS && !by_instance.contains_key(info.get_fullname())
                {
                    continue;
                }
                let found = hints(
                    info.get_property_val_str("host_id"),
                    info.get_property_val_str("version"),
                    info.get_port(),
                    info.get_addresses().iter().map(|ip| ip.to_ip_addr()),
                );
                if !found.is_empty() {
                    by_instance.insert(info.get_fullname().to_owned(), found);
                }
            }
            Ok(ServiceEvent::ServiceRemoved(_, name)) => {
                by_instance.remove(&name);
            }
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => break,
            Err(RecvTimeoutError::Disconnected) => return Err(Error::Discovery),
        }
    }
    daemon
        .service
        .stop_browse(SERVICE)
        .map_err(|_| Error::Discovery)?;
    let mut result = BTreeSet::new();
    for hint in by_instance.into_values().flatten() {
        result.insert(hint);
        if result.len() >= MAX_PEERS {
            break;
        }
    }
    Ok(result.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn advertisement_contains_only_id_version_and_explicit_private_endpoint() {
        let id = "a".repeat(64);
        assert!(matches!(
            service_info(&id, "127.0.0.1:34177".parse().unwrap()),
            Err(Error::InvalidConfig)
        ));
        assert!(matches!(
            service_info(&id, "8.8.8.8:34177".parse().unwrap()),
            Err(Error::InvalidConfig)
        ));
        let info = service_info(&id, "10.1.0.2:34177".parse().unwrap()).unwrap();
        assert_eq!(info.get_property_val_str("host_id"), Some(id.as_str()));
        assert_eq!(info.get_property_val_str("version"), Some("1"));
        assert_eq!(info.get_properties().iter().count(), 2);
        assert!(info
            .get_addresses()
            .iter()
            .all(|ip| *ip == "10.1.0.2".parse::<IpAddr>().unwrap()));
        assert_eq!(info.get_port(), 34177);
    }
    #[test]
    fn discovery_filters_spoofed_and_duplicate_address_hints_without_trusting_them() {
        let id = "b".repeat(64);
        let addresses = [
            "0.0.0.0",
            "127.0.0.1",
            "8.8.8.8",
            "::",
            "2001:db8::1",
            "::ffff:10.1.0.2",
            "10.1.0.2",
            "10.1.0.2",
            "fd00::1",
        ];
        let ips = || addresses.iter().map(|s| s.parse().unwrap());
        assert!(hints(Some("bad-id"), Some("1"), 34177, ips()).is_empty());
        assert!(hints(Some(&id), Some("2"), 34177, ips()).is_empty());
        assert!(hints(Some(&id), Some("1"), 0, ips()).is_empty());
        let found = hints(Some(&id), Some("1"), 34177, ips());
        assert_eq!(found.len(), 2);
        assert!(found
            .iter()
            .all(|h| h.host_id == id && private_lan(h.endpoint.ip())));
    }
}
