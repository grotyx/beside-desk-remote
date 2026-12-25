//! M2-NET: probe policy, per-source pre-auth limit, mDNS.
use super::*;
use std::time::Duration;
use tokio::net::UdpSocket;

fn cfg(ips: &[&str]) -> TransportConfig {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).unwrap();
    TransportConfig {
        secret_key: Zeroizing::new(k),
        mode: NetMode::DirectOnly,
        quic_port: 0,
        probe_port: Some(0),
        bind_ips: ips.iter().map(|s| s.parse().unwrap()).collect(),
        relay_urls: vec![],
        directory_url: None,
    }
}

async fn probe_reply(to: SocketAddr) -> bool {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&rc_proto::probe::request([3; 16]), to)
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    tokio::time::timeout(Duration::from_millis(500), s.recv_from(&mut buf))
        .await
        .is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_silent_while_disabled() {
    let srv = Endpoint::bind(cfg(&["127.0.0.1"])).await.unwrap();
    let to = srv.probe_addrs()[0];
    assert!(probe_reply(to).await, "on by default");
    srv.set_incoming_enabled(false);
    assert!(!probe_reply(to).await, "replied while disabled");
    assert!(matches!(probe::query(to).await, Err(NetError::Timeout)));
    // a direct QUIC dial (DeviceId known) gets no TLS handshake either: no certificate leaks
    let cli = Endpoint::bind(cfg(&["127.0.0.1"])).await.unwrap();
    let direct = DialTarget::Device {
        id: srv.device_id(),
        addrs: srv.local_addrs(),
    };
    let dial = tokio::time::timeout(Duration::from_secs(3), cli.dial(direct.clone(), None)).await;
    assert!(
        !matches!(dial, Ok(Ok(_))),
        "handshake completed while incoming is off"
    );
    srv.set_incoming_enabled(true);
    assert!(probe_reply(to).await);
    let (c, s) = tokio::join!(cli.dial(direct, None), srv.accept());
    assert!(
        c.is_ok() && s.is_some(),
        "dial works again once incoming is on"
    );
    cli.close().await;
    srv.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn per_source_handshake_budget_is_independent_of_completed_connections() {
    if std::net::UdpSocket::bind("127.0.0.2:0").is_err() {
        eprintln!("SKIP: no 127.0.0.2 on this host");
        return;
    }
    let srv = Endpoint::bind(cfg(&["127.0.0.1"])).await.unwrap();
    let a = Endpoint::bind(cfg(&["127.0.0.1"])).await.unwrap();
    let b = Endpoint::bind(cfg(&["127.0.0.2"])).await.unwrap();
    let direct = || DialTarget::Device {
        id: srv.device_id(),
        addrs: srv.local_addrs(),
    };
    let mut held = vec![];
    for _ in 0..ip_limit::BURST {
        let (c, s) = tokio::join!(a.dial(direct(), None), srv.accept());
        held.push((c.unwrap(), s.unwrap()));
    }
    // Completed connections free TLS slots. The burst budget still limits new handshakes.
    let r = a.dial(direct(), None).await;
    assert!(r.is_err(), "extra connection from one IP was accepted");
    // another IP still gets in
    let (c, s) = tokio::join!(b.dial(direct(), None), srv.accept());
    assert_eq!(c.unwrap().peer().device_id, srv.device_id());
    assert_eq!(
        s.unwrap().peer().remote_addr.unwrap().ip().to_string(),
        "127.0.0.2"
    );
    for ep in [a, b, srv] {
        ep.close().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mdns_advertise_then_browse_finds_host() {
    let srv = Endpoint::bind(cfg(&[])).await.unwrap();
    let port = srv.probe_addrs()[0].port();
    let ad = match mdns::advertise(&srv.device_id(), &srv.probe_addrs()) {
        Ok(ad) => ad,
        Err(e) => panic!("advertise: {e}"),
    };
    let want = mdns::device_hash(&srv.device_id());
    let found = mdns::browse(Duration::from_secs(3)).await.unwrap();
    // ephemeral ports differ per family in this test; the v4 socket is the advertised port
    let hit = found
        .iter()
        .find(|h| h.hash == want && h.addr.is_ipv4() && h.addr.port() == port)
        .unwrap_or_else(|| panic!("not found among {found:?}"));
    // the hash is only a hint: the probe gives the full DeviceId
    let (_, id) = probe::query(hit.addr).await.unwrap();
    assert_eq!(id, srv.device_id());
    drop(ad);
    srv.close().await;
}
