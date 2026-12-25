//! LAN discovery over mDNS `_rc._udp.local` (plan §5, opt-in). TXT is only `h` = hex of the first
//! 8 bytes of SHA-256(DeviceId) and `v` = 1: no device names, no user names.
//! The hash is a hint for a list, never trusted: the dialer still learns the DeviceId from the probe.
use mdns_sd::{ScopedIp, ServiceDaemon, ServiceEvent, ServiceInfo};
use rc_core::{DeviceId, NetError};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const SERVICE: &str = "_rc._udp.local.";
const VERSION: &str = "1";

/// First 8 bytes of SHA-256(DeviceId).
pub fn device_hash(id: &DeviceId) -> [u8; 8] {
    let d = Sha256::digest(id.0);
    let mut h = [0u8; 8];
    h.copy_from_slice(&d[..8]);
    h
}

pub fn hash_hex(h: &[u8; 8]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hex(s: &str) -> Option<[u8; 8]> {
    if s.len() != 16 || !s.is_ascii() {
        return None;
    }
    let mut h = [0u8; 8];
    for (i, b) in h.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(h)
}

fn mdns_err(e: mdns_sd::Error) -> NetError {
    NetError::Bind(format!("mdns: {e}"))
}

/// A host found on the LAN. `addr` is the probe address to dial (`DialTarget::Addr`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanHost {
    pub addr: SocketAddr,
    pub hash: [u8; 8],
}

/// Advertises while alive; dropping it sends the goodbye and stops the mDNS thread.
pub struct Advertiser {
    daemon: ServiceDaemon,
    fullname: String,
}

/// `probe` = `Endpoint::probe_addrs()`. Unspecified IPs advertise every interface address.
pub fn advertise(id: &DeviceId, probe: &[SocketAddr]) -> Result<Advertiser, NetError> {
    let port = probe
        .first()
        .ok_or(NetError::NotSupported("no probe socket to advertise"))?
        .port();
    let ips: Vec<_> = probe
        .iter()
        .map(SocketAddr::ip)
        .filter(|ip| !ip.is_unspecified())
        .collect();
    let h = hash_hex(&device_hash(id));
    let name = format!("rc-{h}");
    let txt = [("h", h.as_str()), ("v", VERSION)];
    let mut info = ServiceInfo::new(
        SERVICE,
        &name,
        &format!("{name}.local."),
        &ips[..],
        port,
        &txt[..],
    )
    .map_err(mdns_err)?;
    if ips.is_empty() {
        info = info.enable_addr_auto();
    }
    let fullname = info.get_fullname().to_owned();
    let daemon = ServiceDaemon::new().map_err(mdns_err)?;
    if let Err(e) = daemon.register(info) {
        let _ = daemon.shutdown();
        return Err(mdns_err(e));
    }
    Ok(Advertiser { daemon, fullname })
}

impl Drop for Advertiser {
    fn drop(&mut self) {
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
    }
}

/// Listens for `wait` and returns every distinct (probe address, hash) seen.
pub async fn browse(wait: Duration) -> Result<Vec<LanHost>, NetError> {
    let daemon = ServiceDaemon::new().map_err(mdns_err)?;
    let rx = match daemon.browse(SERVICE) {
        Ok(rx) => rx,
        Err(e) => {
            let _ = daemon.shutdown();
            return Err(mdns_err(e));
        }
    };
    let found = tokio::task::spawn_blocking(move || {
        let end = Instant::now() + wait;
        let mut found: Vec<LanHost> = vec![];
        while let Ok(ev) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
            let ServiceEvent::ServiceResolved(r) = ev else {
                continue;
            };
            if r.get_property_val_str("v") != Some(VERSION) {
                continue;
            }
            let Some(hash) = r.get_property_val_str("h").and_then(parse_hex) else {
                continue;
            };
            for ip in r.get_addresses() {
                let Some(addr) = probe_addr(ip, r.get_port()) else {
                    continue;
                };
                let h = LanHost { addr, hash };
                if !found.contains(&h) {
                    found.push(h);
                }
            }
        }
        found
    })
    .await;
    let _ = daemon.shutdown();
    found.map_err(|e| NetError::Io(std::io::Error::other(e)))
}

fn probe_addr(ip: &ScopedIp, port: u16) -> Option<SocketAddr> {
    let ip = ip.to_ip_addr();
    // shortcut: iroh drops IPv6 scope IDs on send and receive, re-enable when it preserves them.
    if matches!(ip, std::net::IpAddr::V6(v6) if v6.is_unicast_link_local()) {
        return None;
    }
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_omits_link_local_ipv6() {
        let addr = |ip: &str| {
            probe_addr(
                &ScopedIp::from(ip.parse::<std::net::IpAddr>().unwrap()),
                47809,
            )
        };
        assert_eq!(addr("fe80::1"), None);
        assert_eq!(addr("fd00::1"), Some("[fd00::1]:47809".parse().unwrap()));
        assert_eq!(addr("192.0.2.1"), Some("192.0.2.1:47809".parse().unwrap()));
    }

    #[test]
    fn hash_round_trip() {
        let h = device_hash(&DeviceId([7; 32]));
        assert_eq!(parse_hex(&hash_hex(&h)), Some(h));
        assert_eq!(hash_hex(&h).len(), 16);
        assert_eq!(parse_hex("00112233445566"), None);
        assert_eq!(parse_hex("0011223344556677ff"), None);
        assert_eq!(parse_hex("001122334455667g"), None);
    }
}
