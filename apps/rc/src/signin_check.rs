//! Address-book check of the Windows sign-in service.

use super::{SERVICE_PROBE_PORT, known_key, parse_target, tailnet};
use rc_core::{CloseReason, DeviceId, NetError, TailnetStatus};
use rc_store::book::SignInOutcome as Outcome;
use rc_store::{KnownHosts, Paths};
use rc_transport::{DialTarget, Endpoint, NetMode, TransportConfig};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub(super) const QUIC_PORT: u16 = 47812;

fn service_target(target: &str) -> Option<DialTarget> {
    match parse_target(target)? {
        DialTarget::Host(name) => {
            let host = name.split_once(':').map_or(name.as_str(), |(h, _)| h);
            Some(DialTarget::Host(format!("{host}:{SERVICE_PROBE_PORT}")))
        }
        DialTarget::Addr(mut addr) => {
            addr.set_port(SERVICE_PROBE_PORT);
            Some(DialTarget::Addr(addr))
        }
        _ => None,
    }
}

fn checked_target(
    status: &TailnetStatus,
    service: &DialTarget,
) -> Result<(SocketAddr, Vec<IpAddr>), Outcome> {
    let dial = tailnet::resolve(status, service.clone()).map_err(|_| Outcome::NeedsTailnet)?;
    let DialTarget::Addr(addr) = dial else {
        return Err(Outcome::NeedsTailnet);
    };
    let bind = tailnet::checked_dial(status, &dial).ok_or(Outcome::NeedsTailnet)?;
    let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
    let os = status
        .peers
        .iter()
        .find(|p| p.ips.contains(&addr.ip()))
        .map(|p| p.os.as_str());
    if os.is_some_and(|os| {
        !os.is_empty() && !os.eq_ignore_ascii_case("unknown") && !os.eq_ignore_ascii_case("windows")
    }) {
        return Err(Outcome::NeedsLogin);
    }
    Ok((addr, bind))
}

fn remembered_key(paths: &Paths, service: &DialTarget) -> Result<DeviceId, Outcome> {
    KnownHosts::new(paths)
        .get(&known_key(service))
        .map_err(|_| Outcome::Unchecked)?
        .ok_or(Outcome::NoKey)
}

pub async fn check_signin(paths: &Paths, target: &str) -> Outcome {
    async fn run(paths: &Paths, target: &str) -> Result<(), Outcome> {
        let service = service_target(target).ok_or(Outcome::NeedsTailnet)?;
        let status = tailnet::status().await.map_err(|_| Outcome::NeedsTailnet)?;
        let (mut addr, bind_ips) = checked_target(&status, &service)?;
        let key = remembered_key(paths, &service)?;
        let local = bind_ips
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() == addr.is_ipv4())
            .ok_or(Outcome::NeedsTailnet)?;
        let announced = rc_transport::probe_tailnet_host(addr, local)
            .await
            .map_err(|_| Outcome::NoResponse)?;
        if announced != key {
            return Err(Outcome::KeyMismatch);
        }
        let secret_key =
            rc_store::load_or_create_device_key(paths).map_err(|_| Outcome::Unchecked)?;
        let ep = Endpoint::bind_dialer(TransportConfig {
            secret_key,
            mode: NetMode::TailnetOnly,
            quic_port: 0,
            probe_port: None,
            bind_ips,
            relay_urls: vec![],
            directory_url: None,
        })
        .await
        .map_err(|_| Outcome::Unchecked)?;
        addr.set_port(QUIC_PORT);
        let result = match ep
            .dial(
                DialTarget::Device {
                    id: key,
                    addrs: vec![addr],
                },
                Some(key),
            )
            .await
        {
            Ok(conn) => rc_viewer::check_signin(&*conn, key)
                .await
                .map_err(|reason| match reason {
                    CloseReason::VersionMismatch => Outcome::OlderHost,
                    CloseReason::Policy | CloseReason::Denied | CloseReason::AuthFailed => {
                        Outcome::Refused
                    }
                    CloseReason::RateLimited { .. } => Outcome::RateLimited,
                    CloseReason::Network | CloseReason::Timeout => Outcome::NoResponse,
                    CloseReason::HostKeyMismatch => Outcome::KeyMismatch,
                    _ => Outcome::Unchecked,
                }),
            Err(NetError::HostKeyMismatch) => Err(Outcome::KeyMismatch),
            Err(_) => Err(Outcome::NoResponse),
        };
        ep.close().await;
        result
    }
    match tokio::time::timeout(Duration::from_secs(15), run(paths, target)).await {
        Ok(Ok(())) => Outcome::Reachable,
        Ok(Err(result)) => result,
        Err(_) => Outcome::NoResponse,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_app_pin_cannot_stand_in_for_a_missing_service_pin() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        let known = KnownHosts::new(&paths);
        let service = service_target("work-pc").unwrap();
        known.record("work-pc:47809", &DeviceId([1; 32])).unwrap();
        assert_eq!(remembered_key(&paths, &service), Err(Outcome::NoKey));
        let key = DeviceId([2; 32]);
        known.record("work-pc:47811", &key).unwrap();
        assert_eq!(remembered_key(&paths, &service), Ok(key));
    }

    #[test]
    fn service_address_stays_on_the_named_tailnet_peer() {
        let mut status = TailnetStatus {
            state: rc_core::TailnetState::Running,
            self_ips: vec!["100.64.0.1".parse().unwrap()],
            peers: vec![rc_core::TailnetPeer {
                name: "PC".into(),
                dns_name: "work.example.ts.net".into(),
                ips: vec!["100.64.0.2".parse().unwrap()],
                os: "windows".into(),
                online: false,
                id: "nWORK".into(),
                login: "person@example.test".into(),
            }],
            ..TailnetStatus::default()
        };
        let target = service_target("work:47809").unwrap();
        let expected = ("100.64.0.2:47811".parse().unwrap(), status.self_ips.clone());
        assert_eq!(checked_target(&status, &target), Ok(expected));
        assert_eq!(known_key(&target), "work:47811");
        assert_eq!(
            known_key(&service_target("fd7a:115c:a1e0::2").unwrap()),
            "[fd7a:115c:a1e0::2]:47811"
        );
        for os in ["macos", "macOS", "linux", "iOS"] {
            status.peers[0].os = os.into();
            assert_eq!(checked_target(&status, &target), Err(Outcome::NeedsLogin));
        }
        status.peers.clear();
        assert_eq!(
            checked_target(&status, &service_target("100.64.0.2").unwrap()),
            Err(Outcome::NeedsTailnet)
        );
    }
}
