use super::*;
use rc_proto::probe::{REP_LEN, REQ_LEN, parse_reply, request};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

fn random_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).unwrap();
    k
}

fn cfg(ip: &str) -> TransportConfig {
    TransportConfig {
        secret_key: Zeroizing::new(random_key()),
        mode: NetMode::DirectOnly,
        quic_port: 0,
        probe_port: Some(0),
        bind_ips: vec![ip.parse().unwrap()],
        relay_urls: vec![],
        directory_url: None,
    }
}

async fn pair(cli: &Endpoint, srv: &Endpoint) -> (Arc<dyn Connection>, Arc<dyn Connection>) {
    let t = DialTarget::Addr(srv.probe_addrs()[0]);
    let (c, s) = tokio::join!(cli.dial(t, Some(srv.device_id())), srv.accept());
    (c.unwrap(), s.unwrap())
}

fn ekm(c: &Arc<dyn Connection>, ctx: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    c.export_keying_material(b"EXPORTER-rc-auth-v1", ctx, &mut out)
        .unwrap();
    out
}

#[tokio::test]
async fn delivery_ack_stop_reset_and_close() {
    let srv = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let cli = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let (send, receive) = pair(&cli, &srv).await;
    let bound = Duration::from_secs(2);

    let mut stream = send.open_uni().await.unwrap();
    stream.write_all(b"frame").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut delivery = stream.wait_delivery();
    // The current-thread driver cannot send the FIN until this task yields.
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(delivery.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    let mut received = receive.accept_uni().await.unwrap();
    let mut payload = Vec::new();
    received.read_to_end(&mut payload).await.unwrap();
    assert_eq!(payload, b"frame");
    tokio::time::timeout(bound, delivery)
        .await
        .unwrap()
        .unwrap();
    stream.wait_delivery().await.unwrap();

    let mut stream = send.open_uni().await.unwrap();
    stream.write_all(b"head").await.unwrap();
    let mut peer = receive.accept_uni().await.unwrap();
    peer.read_exact(&mut [0; 4]).await.unwrap();
    stream.write_all(&vec![0; 512 * 1024]).await.unwrap();
    stream.shutdown().await.unwrap();
    peer.stop(1);
    // The peer can ACK all buffered bytes before STOP reaches the sender.
    if let Err(error) = tokio::time::timeout(bound, stream.wait_delivery())
        .await
        .unwrap()
    {
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }
    drop(stream);

    let mut stream = send.open_uni().await.unwrap();
    stream.write_all(b"head").await.unwrap();
    let mut peer = receive.accept_uni().await.unwrap();
    peer.read_exact(&mut [0; 4]).await.unwrap();
    peer.stop(2);
    // Observe STOP via a write before queuing FIN.
    tokio::time::timeout(bound, async {
        while stream.write_all(b"x").await.is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(
        stream.wait_delivery().await.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionReset,
    );
    drop(stream);

    // More resets than the negotiated stream limit exercise credit recycling.
    for _ in 0..40 {
        let mut reset = tokio::time::timeout(bound, send.open_uni())
            .await
            .unwrap()
            .unwrap();
        reset.flush().await.unwrap();
        reset.write_all(b"abandoned").await.unwrap();
        reset.shutdown().await.unwrap();
        reset.reset(3);
        assert_eq!(
            reset.wait_delivery().await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput,
        );
        let mut peer = tokio::time::timeout(bound, receive.accept_uni())
            .await
            .unwrap()
            .unwrap();
        peer.read_to_end(&mut Vec::new()).await.unwrap_err();
    }

    let mut stream = send.open_uni().await.unwrap();
    stream.write_all(b"undelivered").await.unwrap();
    stream.shutdown().await.unwrap();
    send.close(4, b"closed");
    tokio::time::timeout(bound, stream.wait_delivery())
        .await
        .unwrap()
        .unwrap_err();
    tokio::join!(cli.close(), srv.close());
}

async fn loopback(ip: &str) {
    let c = cfg(ip);
    let id = device_id_for(&c.secret_key);
    let srv = Endpoint::bind(c).await.unwrap();
    assert_eq!(srv.device_id(), id, "device_id_for = the bound id");
    let cli = Endpoint::bind(cfg(ip)).await.unwrap();
    assert_eq!(
        srv.ep.addr().relay_urls().count(),
        0,
        "DirectOnly must not advertise a relay"
    );
    assert!(srv.local_addrs().iter().all(|a| a.ip().to_string() == ip));

    let (c, s) = pair(&cli, &srv).await;
    assert_eq!(c.peer().device_id, srv.device_id());
    assert_eq!(s.peer().device_id, cli.device_id());
    assert_eq!(c.local_id(), cli.device_id());
    assert_eq!(s.peer().remote_addr.unwrap().ip().to_string(), ip);
    // B11-TAILACL: the local IP the connection arrived on (a tailnet identity needs it)
    let local = s.peer().local_ip.map(|l| l.to_canonical().to_string());
    assert_eq!(local.as_deref(), Some(ip));
    assert_eq!(c.peer().local_ip, None, "dial side: unknown");
    assert_eq!(c.stats().path, PathKind::Lan);

    // exporter: equal on both sides, bound to context and to the connection
    let k = ekm(&c, b"ctx");
    assert_eq!(k, ekm(&s, b"ctx"));
    assert_ne!(k, ekm(&c, b"other"));
    let (c2, s2) = pair(&cli, &srv).await;
    assert_eq!(ekm(&c2, b"ctx"), ekm(&s2, b"ctx"));
    assert_ne!(ekm(&c2, b"ctx"), k);

    // bi + uni streams through the adapter
    let (mut tx, mut rx) = c.open_bi().await.unwrap();
    tx.set_priority(10);
    tx.write_all(b"ping").await.unwrap();
    tx.shutdown().await.unwrap();
    let (mut stx, mut srx) = s.accept_bi().await.unwrap();
    let mut got = vec![];
    srx.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"ping");
    stx.write_all(b"pong").await.unwrap();
    stx.shutdown().await.unwrap();
    got.clear();
    rx.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"pong");
    let mut u = s.open_uni().await.unwrap();
    u.write_all(b"uni").await.unwrap();
    u.shutdown().await.unwrap();
    got.clear();
    c.accept_uni()
        .await
        .unwrap()
        .read_to_end(&mut got)
        .await
        .unwrap();
    assert_eq!(got, b"uni");
    tokio::time::timeout(Duration::from_secs(2), u.wait_delivery())
        .await
        .unwrap()
        .unwrap();

    assert!(
        s.max_datagram_size()
            .is_some_and(|n| n >= rc_proto::AUDIO_DATAGRAM_BYTES)
    );
    let audio = rc_proto::encode_audio(4, 9, &[1, 2, 3]);
    assert!(s.try_send_datagram(audio.clone()).unwrap());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), c.read_datagram())
            .await
            .unwrap()
            .unwrap(),
        audio
    );

    c.close(42, b"bye");
    match s.closed().await {
        NetError::Closed { code: 42, reason } => assert_eq!(reason, "bye"),
        e => panic!("closed: {e:?}"),
    }
    c2.close(0, b"");
    cli.close().await;
    srv.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn loopback_ipv4() {
    loopback("127.0.0.1").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn loopback_ipv6() {
    if std::net::UdpSocket::bind("[::1]:0").is_err() {
        eprintln!("SKIP: no ::1 on this host");
        return;
    }
    loopback("::1").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn host_target_resolves_then_probes() {
    let srv = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let cli = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let t = DialTarget::Host(format!("localhost:{}", srv.probe_addrs()[0].port()));
    let (c, s) = tokio::join!(cli.dial(t, None), srv.accept());
    assert_eq!(c.unwrap().peer().device_id, srv.device_id());
    assert_eq!(s.unwrap().peer().device_id, cli.device_id());
    cli.close().await;
    srv.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn expected_host_mismatch_rejected() {
    let srv = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let cli = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let other = DeviceId(*SecretKey::from_bytes(&random_key()).public().as_bytes());

    // probe answers with srv's id, which is not the one we expect: refused before any QUIC
    let r = cli
        .dial(DialTarget::Addr(srv.probe_addrs()[0]), Some(other))
        .await;
    assert!(matches!(r, Err(NetError::HostKeyMismatch)), "{:?}", r.err());

    // right address, wrong key: TLS refuses it
    let t = DialTarget::Device {
        id: other,
        addrs: srv.local_addrs(),
    };
    let r = cli.dial(t, None).await;
    assert!(matches!(r, Err(NetError::HostKeyMismatch)), "{:?}", r.err());

    // the failed handshake must not poison the accept loop
    let (c, _s) = pair(&cli, &srv).await;
    assert_eq!(c.peer().device_id, srv.device_id());
    cli.close().await;
    srv.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_forgery_ignored() {
    // a fake responder: wrong nonce from the right address, right nonce from another address
    let fake = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = fake.local_addr().unwrap();
    let id = DeviceId([9; 32]);
    tokio::spawn(async move {
        let mut buf = [0u8; 256];
        while let Ok((n, from)) = fake.recv_from(&mut buf).await {
            let nonce: [u8; 16] = buf[4..20].try_into().unwrap();
            assert_eq!(n, REQ_LEN);
            let _ = fake
                .send_to(&rc_proto::probe::reply([0; 16], 1, &id), from)
                .await;
            let _ = other
                .send_to(&rc_proto::probe::reply(nonce, 1, &id), from)
                .await;
            let _ = fake.send_to(&[0u8; REP_LEN - 1], from).await;
        }
    });
    let r = probe::query(addr).await;
    assert!(matches!(r, Err(NetError::Timeout)), "{r:?}");
}

async fn recv_within(s: &UdpSocket, ms: u64) -> Option<Vec<u8>> {
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_millis(ms), s.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(buf[..n].to_vec())
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_responder_size_and_rate() {
    let srv = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let to = srv.probe_addrs()[0];
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let nonce = [5u8; 16];
    s.send_to(&request(nonce), to).await.unwrap();
    let rep = recv_within(&s, 1000).await.expect("reply");
    assert_eq!(rep.len(), REP_LEN);
    assert!(
        rep.len() <= REQ_LEN,
        "reply must not be larger than the request"
    );
    let (ver, port, id) = parse_reply(&rep, &nonce).unwrap();
    assert_eq!(ver, rc_proto::PROTO_VERSION as u16);
    assert_eq!(port, srv.local_addrs()[0].port());
    assert_eq!(id, srv.device_id());

    // malformed requests get no reply
    let mut bad_magic = request(nonce);
    bad_magic[0] = b'X';
    let mut long = request(nonce).to_vec();
    long.push(0);
    for bad in [
        &request(nonce)[..REQ_LEN - 1],
        &long[..],
        &bad_magic[..],
        &[][..],
    ] {
        s.send_to(bad, to).await.unwrap();
        assert!(
            recv_within(&s, 200).await.is_none(),
            "replied to {} bytes",
            bad.len()
        );
    }

    // at most 10 replies per IP per second
    for _ in 0..20 {
        s.send_to(&request(nonce), to).await.unwrap();
    }
    let mut n = 0;
    while recv_within(&s, 300).await.is_some() {
        n += 1;
    }
    assert!((1..=10).contains(&n), "{n} replies");
    srv.close().await;
}

#[tokio::test]
async fn unsupported_modes_and_targets() {
    let mut c = cfg("127.0.0.1");
    c.mode = NetMode::TailnetOnly;
    assert!(matches!(
        Endpoint::bind(c).await,
        Err(NetError::Bind(_)) // M4: TailnetOnly binds tailnet IPs only
    ));
    for mode in [NetMode::Full, NetMode::RelayOnly] {
        let mut c = cfg("127.0.0.1");
        c.mode = mode;
        assert!(matches!(Endpoint::bind(c).await, Err(NetError::Bind(_)))); // no relay_urls
    }
    let ep = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let r = ep
        .dial(DialTarget::Short(ShortId::new(123_456_789).unwrap()), None)
        .await;
    assert!(matches!(r, Err(NetError::NotSupported(_))));
    ep.close().await;
}

#[test]
fn parse_target_cases() {
    use DialTarget::*;
    let sa = |s: &str| Some(Addr(s.parse().unwrap()));
    assert_eq!(
        parse_target("123 456 789"),
        Some(Short(ShortId::new(123_456_789).unwrap()))
    );
    assert_eq!(
        parse_target(" 123-456-789 "),
        Some(Short(ShortId::new(123_456_789).unwrap()))
    );
    assert_eq!(parse_target("192.168.0.5:5000"), sa("192.168.0.5:5000"));
    assert_eq!(parse_target("192.168.0.5"), sa("192.168.0.5:47809"));
    assert_eq!(parse_target("[fe80::1]:5000"), sa("[fe80::1]:5000"));
    assert_eq!(parse_target("[::1]"), sa("[::1]:47809"));
    assert_eq!(parse_target("::1"), sa("[::1]:47809"));
    assert_eq!(
        parse_target("my-pc.tail1234.ts.net"),
        Some(Host("my-pc.tail1234.ts.net".into()))
    );
    assert_eq!(parse_target("my-pc:5000"), Some(Host("my-pc:5000".into())));
    assert_eq!(parse_target("localhost"), Some(Host("localhost".into())));
    for bad in [
        "",
        "   ",
        "1.2.3.4:0",
        "1.2.3.4:99999",
        "host:",
        "host:0",
        "host:abc",
        "-bad.com",
        "a..b",
        "has space",
        "12345",
        "1.2.3",
        "12345678",
        "ex\u{e4}mple.com",
        "a:b:c",
    ] {
        assert_eq!(parse_target(bad), None, "{bad:?}");
    }
}

#[test]
fn classify_path_cases() {
    let k = |s: &str| classify_path(&s.parse().unwrap());
    for lan in [
        "10.1.2.3:1",
        "172.16.0.1:1",
        "192.168.1.1:1",
        "169.254.0.1:1",
        "127.0.0.1:1",
    ] {
        assert_eq!(k(lan), PathKind::Lan, "{lan}");
    }
    for lan in [
        "[fd00::1]:1",
        "[fc00::1]:1",
        "[fe80::1]:1",
        "[::1]:1",
        "[::ffff:192.168.0.1]:1",
    ] {
        assert_eq!(k(lan), PathKind::Lan, "{lan}");
    }
    for t in [
        "100.64.0.1:1",
        "100.127.255.254:1",
        "[fd7a:115c:a1e0::1]:1",
        "[::ffff:100.100.1.1]:1",
    ] {
        assert_eq!(k(t), PathKind::Tailnet, "{t}");
    }
    for d in [
        "8.8.8.8:1",
        "100.128.0.1:1",
        "100.63.255.255:1",
        "172.32.0.1:1",
        "[2001:db8::1]:1",
    ] {
        assert_eq!(k(d), PathKind::Direct, "{d}");
    }
}

/// A peer can't make us buffer more than the configured stream/window caps (security review M1).
#[tokio::test(flavor = "multi_thread")]
async fn peer_stream_and_buffer_caps() {
    let srv = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let cli = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let (c, _s) = pair(&cli, &srv).await;
    // the server never accepts: only 2 bidi streams may be opened and written
    let mut open = vec![];
    for _ in 0..2 {
        let (mut w, _r) = c.open_bi().await.unwrap();
        w.write_all(b"x").await.unwrap();
        open.push(w);
    }
    let third = tokio::time::timeout(Duration::from_millis(500), async {
        let (mut w, _r) = c.open_bi().await?;
        w.write_all(b"x").await.map_err(NetError::Io)
    })
    .await;
    assert!(third.is_err(), "third bidi stream must wait for credit");
    // one unread uni stream can't push past the 1 MiB stream window
    let mut u = c.open_uni().await.unwrap();
    let chunk = vec![0u8; 1 << 20];
    let pushed = tokio::time::timeout(Duration::from_secs(2), async {
        let mut n = 0usize;
        while u.write_all(&chunk).await.is_ok() {
            n += chunk.len();
        }
        n
    })
    .await;
    // the writer blocks on flow control; the connection must not be killed ("too many gaps")
    assert!(pushed.is_err(), "write ended early after {pushed:?} bytes");
    srv.close().await;
    cli.close().await;
}

#[test]
fn parse_target_code() {
    let c = rc_core::ConnectCode {
        device_id: DeviceId([9; 32]),
        addrs: vec!["203.0.113.9:47810".parse().unwrap()],
    };
    let s = c.encode();
    assert_eq!(
        parse_target(&format!(" {s} ")),
        Some(DialTarget::Device {
            id: c.device_id,
            addrs: c.addrs.clone()
        })
    );
    // a damaged code is refused, never looked up as the host name "rc1-..."
    let last = if s.ends_with('2') { '3' } else { '2' };
    let bad = format!("{}{last}", &s[..s.len() - 1]);
    assert_eq!(parse_target(&bad), None);
    assert_eq!(parse_target("rc1-abcde"), None);
}

/// A code dials its QUIC addresses directly (no probe) and pins its key: a dead address is
/// skipped, and a code whose key is not the one at the address fails before any auth message.
#[tokio::test(flavor = "multi_thread")]
async fn dial_by_code() {
    let mut c = cfg("127.0.0.1");
    c.probe_port = None; // no probe responder: a code needs none
    let srv = Endpoint::bind(c).await.unwrap();
    let cli = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let code = rc_core::ConnectCode {
        device_id: srv.device_id(),
        addrs: vec![dead, srv.local_addrs()[0]],
    };
    let t = parse_target(&code.encode()).unwrap();
    let (r, s) = tokio::join!(cli.dial(t, None), srv.accept());
    assert_eq!(r.unwrap().peer().device_id, srv.device_id());
    assert_eq!(s.unwrap().peer().device_id, cli.device_id());

    let other = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let forged = rc_core::ConnectCode {
        device_id: other.device_id(),
        addrs: srv.local_addrs(),
    };
    let r = cli
        .dial(parse_target(&forged.encode()).unwrap(), None)
        .await;
    assert!(matches!(r, Err(NetError::HostKeyMismatch)), "{:?}", r.err());
    for e in [srv, cli, other] {
        e.close().await;
    }
}

/// The router mapping is held only while the setting AND incoming are on (fake router).
#[tokio::test(flavor = "multi_thread")]
async fn port_mapping_follows_incoming() {
    use crate::portmap::tests::Fake;
    let gw = Fake::new(Ok(()));
    let ep = Endpoint::bind_with(cfg("0.0.0.0"), gw.clone(), Some(false))
        .await
        .unwrap();
    let st = ep.port_mapping();
    let wait = |want: PortMapState| {
        let mut st = st.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(5), st.wait_for(|s| *s == want))
                .await
                .is_ok()
        }
    };
    ep.set_port_mapping(true);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(gw.calls().is_empty(), "incoming off: no mapping");
    ep.set_incoming_enabled(true);
    assert!(wait(PortMapState::Pending).await);
    let ext: std::net::SocketAddrV4 = "198.51.100.7:40000".parse().unwrap();
    gw.ext.send_replace(Some(ext));
    // 198.51.100/24 is documentation space: reported as not reachable from the internet
    assert!(wait(PortMapState::Cgnat(ext.into())).await);
    ep.set_incoming_enabled(false);
    assert!(wait(PortMapState::Off).await);
    assert_eq!(gw.calls(), ["map", "unmap"]);
    ep.set_incoming_enabled(true);
    assert!(wait(PortMapState::Pending).await);
    gw.ext.send_replace(Some(ext));
    assert!(wait(PortMapState::Cgnat(ext.into())).await);
    ep.close().await; // releases before the task ends
    assert_eq!(gw.calls(), ["map", "unmap", "map", "unmap"]);
}

/// Relayed handshakes (no source address) never take more than half the slots.
#[test]
fn relayed_handshakes_leave_slots_for_direct() {
    let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    let relay = Arc::new(Semaphore::new(MAX_RELAYED_HANDSHAKES));
    let relayed: Vec<_> = (0..MAX_RELAYED_HANDSHAKES)
        .map(|_| handshake_slot(&slots, Some(&relay)).unwrap())
        .collect();
    assert!(
        handshake_slot(&slots, Some(&relay)).is_none(),
        "relayed share used up"
    );
    let direct: Vec<_> = (0..MAX_HANDSHAKES - MAX_RELAYED_HANDSHAKES)
        .map(|_| handshake_slot(&slots, None).unwrap())
        .collect();
    assert!(handshake_slot(&slots, None).is_none(), "all slots taken");
    drop(relayed);
    assert!(
        handshake_slot(&slots, Some(&relay)).is_some(),
        "freed share comes back"
    );
    drop(direct);
}

#[test]
fn tailnet_bind_opts_route_only_the_tailnet_prefix() {
    for (ip, prefix) in [("100.64.0.2", 10), ("fd7a:115c:a1e0::2", 48)] {
        let opts = super::bind_opts(ip.parse().unwrap(), false);
        assert_eq!(opts.prefix_len(), prefix);
        assert!(!opts.is_default_route());
    }
    assert!(super::bind_opts("0.0.0.0".parse().unwrap(), true).is_default_route());
}

#[test]
fn mapped_targets_parse_as_ipv4() {
    for raw in ["::ffff:192.0.2.1", "[::ffff:192.0.2.1]:47809"] {
        assert!(
            matches!(super::parse_target(raw), Some(super::DialTarget::Addr(a)) if a.is_ipv4() && a.port() == 47809)
        );
    }
}

#[tokio::test]
async fn dial_only_endpoint_disables_incoming_from_bind() {
    let ep = super::Endpoint::bind_dialer(cfg("127.0.0.1"))
        .await
        .unwrap();
    assert!(ep.probe_addrs().is_empty());
    assert!(ep.tasks.lock().unwrap().is_empty());
    assert!(ep.accept().await.is_none());
    assert!(!ep.probe_on.load(std::sync::atomic::Ordering::Relaxed));

    let host = Endpoint::bind(cfg("127.0.0.1")).await.unwrap();
    let (outbound, _accepted) = pair(&ep, &host).await;
    assert_eq!(outbound.peer().device_id, host.device_id());
    let incoming = host.dial(
        DialTarget::Device {
            id: ep.device_id(),
            addrs: ep.local_addrs(),
        },
        Some(ep.device_id()),
    );
    assert!(!matches!(
        tokio::time::timeout(Duration::from_millis(300), incoming).await,
        Ok(Ok(_))
    ));
}

#[tokio::test]
async fn host_bound_off_ignores_probes_and_quic_then_accepts_after_enable() {
    let host = Endpoint::bind_incoming(cfg("127.0.0.1"), false)
        .await
        .unwrap();
    let client = Endpoint::bind_dialer(cfg("127.0.0.1")).await.unwrap();
    let direct = DialTarget::Device {
        id: host.device_id(),
        addrs: host.local_addrs(),
    };
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            probe_host(host.probe_addrs()[0])
        )
        .await
        .is_err()
    );
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            client.dial(direct, Some(host.device_id()))
        )
        .await
        .is_err()
    );
    host.set_incoming_enabled(true);
    let (outbound, _) = pair(&client, &host).await;
    assert_eq!(outbound.peer().device_id, host.device_id());
}

#[tokio::test]
async fn probe_on_tailnet_binding_ignores_other_sources() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let responder = tokio::spawn(probe::respond(
        socket,
        42,
        DeviceId([1; 32]),
        Arc::new(AtomicBool::new(true)),
        true,
    ));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(&request([0; 16]), addr).await.unwrap();
    let mut reply = [0; REP_LEN];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut reply))
            .await
            .is_err()
    );
    responder.abort();
}
