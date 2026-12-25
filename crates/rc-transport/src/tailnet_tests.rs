//! M4-TS: TailnetOnly binds and dials tailnet addresses only.

use super::*;

fn cfg(bind_ips: Vec<IpAddr>) -> TransportConfig {
    TransportConfig {
        secret_key: Zeroizing::new([7; 32]),
        mode: NetMode::TailnetOnly,
        quic_port: 0,
        probe_port: None,
        bind_ips,
        relay_urls: vec!["https://relay.example".into()],
        directory_url: Some("https://dir.example".into()),
    }
}

#[tokio::test]
async fn tailnet_only_never_binds_wildcard_or_lan() {
    for ips in [
        vec![],
        vec!["127.0.0.1".parse().unwrap()],
        vec!["0.0.0.0".parse().unwrap()],
    ] {
        let r = Endpoint::bind(cfg(ips.clone())).await;
        assert!(matches!(r, Err(NetError::Bind(_))), "{ips:?}");
    }
    let mixed = vec![
        "100.64.0.2".parse().unwrap(),
        "192.168.0.2".parse().unwrap(),
    ];
    assert!(matches!(relay_mode(&cfg(mixed)), Err(NetError::Bind(_))));
    // tailnet IPs only: no relay map even with relay_urls configured
    let ok = vec![
        "100.64.0.2".parse().unwrap(),
        "fd7a:115c:a1e0::2".parse().unwrap(),
    ];
    assert!(matches!(relay_mode(&cfg(ok)), Ok(None)));
}

#[test]
fn tailnet_only_dial_targets() {
    let a = |s: &str| DialTarget::Addr(s.parse().unwrap());
    assert!(tailnet_target(&a("100.64.0.2:47809")));
    assert!(tailnet_target(&a("[fd7a:115c:a1e0::2]:47809")));
    assert!(!tailnet_target(&a("192.168.0.2:47809")));
    assert!(!tailnet_target(&a("8.8.8.8:47809")));
    assert!(!tailnet_target(&DialTarget::Host(
        "work-pc.tail1234.ts.net".into()
    )));
    assert!(!tailnet_target(&DialTarget::Short(
        ShortId::parse("123456789").unwrap()
    )));
    let dev = |addrs: &[&str]| DialTarget::Device {
        id: DeviceId([1; 32]),
        addrs: addrs.iter().map(|s| s.parse().unwrap()).collect(),
    };
    assert!(tailnet_target(&dev(&["100.64.0.2:1"])));
    assert!(!tailnet_target(&dev(&[])));
    assert!(!tailnet_target(&dev(&["100.64.0.2:1", "1.2.3.4:1"])));
}
