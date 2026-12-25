//! M4-TS: Tailscale for host, viewer and GUI. rc-tailnet talks to the local tailscaled.

use rc_core::{TailnetState, TailnetStatus};
use rc_transport::{DEFAULT_PROBE_PORT, DialTarget};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::sync::watch;

/// How often the GUI re-reads the local Tailscale.
pub(crate) const POLL: Duration = Duration::from_secs(5);

pub async fn status() -> Result<TailnetStatus, String> {
    rc_tailnet::Client::system()
        .status()
        .await
        .map_err(|e| e.to_string())
}

/// TailnetOnly bind IPs: `given` (--bind) if any, else this device's tailnet IPs. Err when
/// Tailscale is not connected: nothing binds (fail closed). The transport refuses non-tailnet IPs.
pub fn bind_ips(st: &TailnetStatus, given: &[IpAddr]) -> Result<Vec<IpAddr>, String> {
    if st.state != TailnetState::Running || st.self_ips.is_empty() {
        return Err("tailnet_only is on but Tailscale is not connected on this computer".into());
    }
    Ok(if given.is_empty() {
        st.self_ips.clone()
    } else {
        given.to_vec()
    })
}

#[cfg(any(windows, test))]
pub(crate) struct AddressChange {
    bound: Vec<IpAddr>,
    candidate: Option<(Vec<IpAddr>, tokio::time::Instant)>,
}

#[cfg(any(windows, test))]
impl AddressChange {
    pub(crate) fn new(mut bound: Vec<IpAddr>) -> Self {
        bound.sort_unstable();
        bound.dedup();
        Self {
            bound,
            candidate: None,
        }
    }

    pub(crate) fn stable(
        &mut self,
        status: Option<TailnetStatus>,
        now: tokio::time::Instant,
    ) -> bool {
        let Some(mut ips) = status.and_then(|s| bind_ips(&s, &[]).ok()) else {
            self.candidate = None;
            return false;
        };
        ips.sort_unstable();
        ips.dedup();
        if ips == self.bound {
            self.candidate = None;
            return false;
        }
        if let Some((candidate, since)) = &self.candidate
            && candidate == &ips
        {
            return now.duration_since(*since) >= Duration::from_secs(10);
        }
        self.candidate = Some((ips, now));
        false
    }
}

/// TailnetOnly viewer: a MagicDNS name (full or short) becomes that peer's tailnet IP from
/// tailscaled, so no DNS query leaves the app. Other targets pass unchanged.
pub fn resolve(st: &TailnetStatus, t: DialTarget) -> Result<DialTarget, String> {
    let DialTarget::Host(h) = t else { return Ok(t) };
    let (name, port) = match h.rsplit_once(':') {
        Some((n, p)) => (n, p.parse().unwrap_or(DEFAULT_PROBE_PORT)),
        None => (h.as_str(), DEFAULT_PROBE_PORT),
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    // a full MagicDNS name wins; a short name must name exactly one peer (a shared-in node
    // could carry the same first label)
    let full = |p: &&rc_core::TailnetPeer| {
        let d = p.dns_name.trim_end_matches('.').to_ascii_lowercase();
        !d.is_empty() && d == name
    };
    let short = |p: &&rc_core::TailnetPeer| {
        let d = p.dns_name.trim_end_matches('.').to_ascii_lowercase();
        !d.is_empty() && d.split('.').next() == Some(name.as_str())
    };
    let peer = match st.peers.iter().find(full) {
        Some(p) => Some(p),
        None => {
            let mut m = st.peers.iter().filter(short);
            match (m.next(), m.next()) {
                (Some(p), None) => Some(p),
                (Some(_), Some(_)) => {
                    return Err(format!(
                        "{name} matches more than one tailnet device; use the full MagicDNS name"
                    ));
                }
                _ => None,
            }
        }
    };
    let ip = peer.and_then(|p| p.ips.iter().find(|i| i.is_ipv4()).or(p.ips.first()));
    ip.map(|ip| DialTarget::Addr(SocketAddr::new(*ip, port)))
        .ok_or_else(|| format!("{name} is not a device on your tailnet"))
}

/// B11-TAILACL: a target only reachable over the tailnet (a tailnet IP, or a connection code
/// whose addresses all are): the viewer then binds its tailnet IPs only, so QUIC cannot move the
/// session onto another path.
pub fn is_tailnet_target(t: &DialTarget) -> bool {
    match t {
        DialTarget::Addr(a) => rc_core::is_tailnet_ip(a.ip()),
        DialTarget::Device { addrs, .. } => {
            !addrs.is_empty() && addrs.iter().all(|a| rc_core::is_tailnet_ip(a.ip()))
        }
        DialTarget::Host(_) | DialTarget::Short(_) => false,
    }
}

/// A dial target held only by devices signed in with this device's own Tailscale login (not
/// tagged, not shared in from another account): the viewer's own computers.
pub fn own_device(st: &TailnetStatus, t: &DialTarget) -> bool {
    let me = st.self_login.as_str();
    let mine = |ip: IpAddr| {
        let ip = ip.to_canonical();
        st.peers
            .iter()
            .any(|p| p.ips.contains(&ip) && p.login == me && p.login != "tagged-devices")
    };
    !me.is_empty()
        && match t {
            DialTarget::Addr(a) => mine(a.ip()),
            DialTarget::Device { addrs, .. } => {
                !addrs.is_empty() && addrs.iter().all(|a| mine(a.ip()))
            }
            DialTarget::Host(_) | DialTarget::Short(_) => false,
        }
}

/// B11-TAILACL: a tailnet dial this viewer can vouch for: Tailscale runs here, its status lists
/// a peer holding every target address, and the socket binds this device's tailnet IPs (the
/// returned ones). None = not checked: 100.64.0.0/10 is also carrier-grade NAT and other VPNs, so
/// a host this viewer does not know then needs the OTP.
pub fn checked_dial(st: &TailnetStatus, t: &DialTarget) -> Option<Vec<IpAddr>> {
    let ips = bind_ips(st, &[]).ok()?;
    let held = |ip: IpAddr| {
        let ip = ip.to_canonical();
        st.peers.iter().any(|p| p.ips.contains(&ip))
    };
    let ok = match t {
        DialTarget::Addr(a) => held(a.ip()),
        DialTarget::Device { addrs, .. } => !addrs.is_empty() && addrs.iter().all(|a| held(a.ip())),
        DialTarget::Host(_) | DialTarget::Short(_) => false,
    };
    ok.then_some(ips)
}

/// GUI: the local Tailscale, re-read every `POLL` (any error = not running). Ends with the receiver.
pub fn watch_status(rt: &tokio::runtime::Handle) -> watch::Receiver<TailnetStatus> {
    let (tx, rx) = watch::channel(TailnetStatus::default());
    rt.spawn(async move {
        loop {
            // a fresh client each time: on macOS the GUI app's port changes when it restarts
            let st = status().await.unwrap_or_default();
            tx.send_if_modified(|cur| {
                let changed = *cur != st;
                if changed {
                    *cur = st;
                }
                changed
            });
            tokio::select! {
                () = tokio::time::sleep(POLL) => {}
                () = tx.closed() => return,
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::TailnetPeer;

    fn st() -> TailnetStatus {
        TailnetStatus {
            state: TailnetState::Running,
            self_name: "this-pc.tail1234.ts.net".into(),
            self_ips: vec![
                "100.101.102.103".parse().unwrap(),
                "fd7a:115c:a1e0::1".parse().unwrap(),
            ],
            peers: vec![TailnetPeer {
                name: "Work-PC".into(),
                dns_name: "work-pc.tail1234.ts.net".into(),
                ips: vec![
                    "fd7a:115c:a1e0::2".parse().unwrap(),
                    "100.64.0.2".parse().unwrap(),
                ],
                os: String::new(),
                online: true,
                id: "nWORK".into(),
                login: "me@example.com".into(),
            }],
            self_login: "me@example.com".into(),
        }
    }

    #[test]
    fn own_device_needs_this_login_on_every_address() {
        let addr = |a: &str| DialTarget::Addr(a.parse().unwrap());
        let mut s = st();
        assert!(own_device(&s, &addr("100.64.0.2:47809")));
        assert!(
            !own_device(&s, &addr("100.64.0.99:47809")),
            "no peer holds it"
        );
        s.peers[0].login = "friend@example.com".into();
        assert!(!own_device(&s, &addr("100.64.0.2:47809")), "shared in");
        s.peers[0].login = String::new();
        s.self_login = String::new();
        assert!(!own_device(&s, &addr("100.64.0.2:47809")), "login unknown");
    }

    /// B11-TAILACL path fix: tailnet targets make the viewer bind its tailnet IPs only.
    #[test]
    fn tailnet_targets_are_dialed_from_the_tailnet() {
        let addr = |a: &str| DialTarget::Addr(a.parse().unwrap());
        assert!(is_tailnet_target(&addr("100.64.0.2:47809")));
        assert!(is_tailnet_target(&addr("[fd7a:115c:a1e0::2]:47809")));
        assert!(!is_tailnet_target(&addr("192.0.2.2:47809")));
        assert!(!is_tailnet_target(&addr("192.168.1.5:47809")));
        let dev = |a: &[&str]| DialTarget::Device {
            id: rc_core::DeviceId([1; 32]),
            addrs: a.iter().map(|s| s.parse().unwrap()).collect(),
        };
        assert!(is_tailnet_target(&dev(&["100.64.0.2:47810"])));
        assert!(!is_tailnet_target(&dev(&[
            "100.64.0.2:47810",
            "10.0.0.2:47810"
        ])));
        assert!(!is_tailnet_target(&dev(&[])));
        assert!(!is_tailnet_target(&DialTarget::Host("work-pc".into())));
    }

    /// Review fix: a dial is a checked tailnet one only with Tailscale running here and a peer
    /// of its status holding the target address; never from the address range alone.
    #[test]
    fn checked_dial_needs_tailscale_and_a_peer_holding_the_address() {
        let addr = |a: &str| DialTarget::Addr(a.parse().unwrap());
        let s = st();
        assert_eq!(
            checked_dial(&s, &addr("100.64.0.2:47809")),
            Some(s.self_ips.clone())
        );
        assert!(checked_dial(&s, &addr("[fd7a:115c:a1e0::2]:47809")).is_some());
        assert!(checked_dial(&s, &addr("[::ffff:100.64.0.2]:47809")).is_some());
        // in the range, but no peer holds it (CGNAT, another VPN), or this device itself
        assert_eq!(checked_dial(&s, &addr("100.64.0.99:47809")), None);
        assert_eq!(checked_dial(&s, &addr("100.101.102.103:47809")), None);
        assert_eq!(checked_dial(&s, &addr("192.168.1.5:47809")), None);
        let dev = |a: &[&str]| DialTarget::Device {
            id: rc_core::DeviceId([1; 32]),
            addrs: a.iter().map(|s| s.parse().unwrap()).collect(),
        };
        assert!(checked_dial(&s, &dev(&["100.64.0.2:47810"])).is_some());
        assert_eq!(
            checked_dial(&s, &dev(&["100.64.0.2:1", "100.64.0.9:1"])),
            None
        );
        assert_eq!(checked_dial(&s, &dev(&[])), None);
        assert_eq!(checked_dial(&s, &DialTarget::Host("work-pc".into())), None);
        // Tailscale not running here
        for down in [TailnetState::Unavailable, TailnetState::NotConnected] {
            let s = TailnetStatus {
                state: down,
                ..st()
            };
            assert_eq!(checked_dial(&s, &addr("100.64.0.2:47809")), None);
        }
    }

    #[test]
    fn changed_address_set_must_stay_ready_and_stable() {
        let bound = st();
        let mut change = AddressChange::new(bound.self_ips.clone());
        let start = tokio::time::Instant::now();
        let mut changed = st();
        changed.self_ips.push("100.120.1.4".parse().unwrap());
        assert!(!change.stable(Some(bound), start));
        assert!(!change.stable(Some(changed.clone()), start));
        assert!(!change.stable(
            Some(TailnetStatus {
                self_ips: vec![],
                ..st()
            }),
            start + POLL
        ));
        assert!(!change.stable(Some(changed.clone()), start + POLL * 2));
        changed.self_ips.reverse();
        assert!(!change.stable(Some(changed.clone()), start + POLL * 3));
        assert!(change.stable(Some(changed), start + POLL * 4));
        assert!(!change.stable(None, start + POLL * 5));
    }

    #[test]
    fn bind_selection() {
        let s = st();
        assert_eq!(bind_ips(&s, &[]).unwrap(), s.self_ips);
        let given: IpAddr = "100.101.102.103".parse().unwrap();
        assert_eq!(bind_ips(&s, &[given]).unwrap(), [given]);
        for down in [TailnetState::Unavailable, TailnetState::NotConnected] {
            let s = TailnetStatus {
                state: down,
                ..st()
            };
            assert!(bind_ips(&s, &[]).is_err(), "{down:?}");
        }
        let no_ips = TailnetStatus {
            self_ips: vec![],
            ..st()
        };
        assert!(bind_ips(&no_ips, &[]).is_err());
    }

    #[test]
    fn magicdns_names_resolve_from_tailscaled() {
        let s = st();
        let addr = |a: &str| DialTarget::Addr(a.parse().unwrap());
        for name in [
            "work-pc",
            "Work-PC.tail1234.ts.net.",
            "work-pc.tail1234.ts.net",
        ] {
            let t = DialTarget::Host(name.into());
            assert_eq!(resolve(&s, t).unwrap(), addr("100.64.0.2:47809"), "{name}");
        }
        let t = DialTarget::Host("work-pc:47900".into());
        assert_eq!(resolve(&s, t).unwrap(), addr("100.64.0.2:47900"));
        assert!(resolve(&s, DialTarget::Host("example.com".into())).is_err());
        assert!(resolve(&s, DialTarget::Host("tail1234".into())).is_err());
        assert_eq!(
            resolve(&s, addr("100.64.0.9:1")).unwrap(),
            addr("100.64.0.9:1")
        );
        // a shared-in node with the same first label: the short name is refused, full names work
        let mut s2 = st();
        s2.peers.push(TailnetPeer {
            name: "work-pc".into(),
            dns_name: "work-pc.other-tailnet.ts.net".into(),
            ips: vec!["100.64.9.9".parse().unwrap()],
            os: String::new(),
            online: true,
            id: "nSHARED".into(),
            login: "friend@example.com".into(),
        });
        assert!(resolve(&s2, DialTarget::Host("work-pc".into())).is_err());
        let full = DialTarget::Host("work-pc.other-tailnet.ts.net".into());
        assert_eq!(resolve(&s2, full).unwrap(), addr("100.64.9.9:47809"));
    }
}
