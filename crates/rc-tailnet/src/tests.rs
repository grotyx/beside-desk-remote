//! Against a fake LocalAPI on a temp unix socket; never a real tailscaled.

use super::*;
use rc_core::{
    ConnStats, Connection, DeviceId, NetError, PathKind, PeerInfo, RecvStream, SendStream,
};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::UnixListener;
use tokio::task::JoinHandle;

const STATUS: &str = r#"{
  "Version": "1.90.0", "BackendState": "Running",
  "TailscaleIPs": ["100.101.102.103", "fd7a:115c:a1e0::1", "192.168.0.9"],
  "Self": {"ID": "nSELF1CNTRL", "UserID": 7, "HostName": "this-pc", "DNSName": "this-pc.tail1234.ts.net.", "TailscaleIPs": ["100.101.102.103"], "Online": true},
  "Peer": {
    "nodekey:aa": {"ID": "bad id!", "UserID": 8, "HostName": "zeta\u202e\n", "DNSName": "zeta.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.9", "8.8.8.8"], "Online": false},
    "nodekey:bb": {"ID": "nWORK1CNTRL", "UserID": 7, "HostName": "Work-PC", "OS": "windows", "DNSName": "work-pc.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.2"], "Online": true},
    "nodekey:cc": {"HostName": "bad", "DNSName": "a b.", "TailscaleIPs": null, "Online": true},
    "nodekey:dd": {"HostName": "alpha", "DNSName": "evil name;.", "TailscaleIPs": ["100.64.0.3"], "Online": false}
  },
  "User": {"7": {"ID": 7, "LoginName": "alice@example.com", "DisplayName": "Alice"},
           "8": {"ID": 8, "LoginName": "bob\u202e@example.com"}},
  "Unknown": {"Fields": [1, 2]}
}"#;

const WHOIS: &str = r#"{
  "Node": {"ID": 1, "StableID": "nWORK1CNTRL", "Name": "work-pc.tail1234.ts.net.", "Addresses": ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"],
           "Tags": ["tag:it"]},
  "UserProfile": {"ID": 2, "LoginName": "alice@example.com", "DisplayName": "Alice"},
  "CapMap": null
}"#;

fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Answers one request after another with `resps`, in order.
fn serve_each(resps: Vec<Vec<u8>>) -> (tempfile::TempDir, PathBuf, JoinHandle<()>) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("tailscaled.sock");
    let l = UnixListener::bind(&p).unwrap();
    let task = tokio::spawn(async move {
        for r in resps {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 1024];
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                let n = s.read(&mut b).await.unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&b[..n]);
            }
            let _ = s.write_all(&r).await;
            let _ = s.shutdown().await;
        }
    });
    (dir, p, task)
}

/// One-shot server: answers the first request with `resp` (None = never answers) and returns it.
fn serve(resp: Option<Vec<u8>>) -> (tempfile::TempDir, PathBuf, JoinHandle<String>) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("tailscaled.sock");
    let l = UnixListener::bind(&p).unwrap();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut req = Vec::new();
        let mut b = [0u8; 1024];
        while !req.ends_with(b"\r\n\r\n") {
            let n = s.read(&mut b).await.unwrap();
            if n == 0 {
                break;
            }
            req.extend_from_slice(&b[..n]);
        }
        match resp {
            Some(r) => {
                let _ = s.write_all(&r).await;
                let _ = s.shutdown().await;
            }
            None => std::future::pending::<()>().await,
        }
        String::from_utf8(req).unwrap()
    });
    (dir, p, task)
}

#[tokio::test]
async fn status_is_parsed_and_filtered() {
    let (_d, p, req) = serve(Some(ok(STATUS)));
    let st = Client::unix(&p).status().await.unwrap();
    let req = req.await.unwrap();
    assert!(
        req.starts_with("GET /localapi/v0/status HTTP/1.0\r\n"),
        "{req}"
    );
    assert!(req.contains("\r\nHost: local-tailscaled.sock\r\n"));
    assert_eq!(st.state, TailnetState::Running);
    assert_eq!(st.self_name, "this-pc.tail1234.ts.net");
    assert_eq!(
        st.self_ips,
        [
            "100.101.102.103".parse::<IpAddr>().unwrap(),
            "fd7a:115c:a1e0::1".parse().unwrap()
        ]
    );
    // online first, then by name; no peer without a tailnet IP; names sanitized; bad DNS names dropped
    let names: Vec<_> = st
        .peers
        .iter()
        .map(|p| (p.name.as_str(), p.dns_name.as_str(), p.online))
        .collect();
    assert_eq!(
        names,
        [
            ("Work-PC", "work-pc.tail1234.ts.net", true),
            ("alpha", "", false),
            ("zeta", "zeta.tail1234.ts.net", false),
        ]
    );
    assert_eq!(st.peers[2].ips, ["100.64.0.9".parse::<IpAddr>().unwrap()]);
    assert_eq!(st.peers[0].os, "windows");
    assert!(st.peers[2].os.is_empty());
    // B11-TAILACL: node IDs and logins from the host's own status; odd ones are left empty
    assert_eq!(st.self_login, "alice@example.com");
    let ids: Vec<_> = st
        .peers
        .iter()
        .map(|p| (p.id.as_str(), p.login.as_str()))
        .collect();
    assert_eq!(
        ids,
        [("nWORK1CNTRL", "alice@example.com"), ("", ""), ("", "")]
    );
}

#[tokio::test]
async fn logged_out_is_not_connected() {
    let (_d, p, _r) = serve(Some(ok(
        r#"{"BackendState":"NeedsLogin","TailscaleIPs":null,"Peer":null}"#,
    )));
    let st = Client::unix(&p).status().await.unwrap();
    assert_eq!(
        st,
        TailnetStatus {
            state: TailnetState::NotConnected,
            ..Default::default()
        }
    );
}

#[tokio::test]
async fn whois_names_the_node() {
    let (_d, p, req) = serve(Some(ok(WHOIS)));
    let id = Client::unix(&p)
        .whois("100.64.0.2:41641".parse().unwrap())
        .await
        .unwrap();
    let req = req.await.unwrap();
    assert!(
        req.starts_with("GET /localapi/v0/whois?proto=udp&addr=100.64.0.2%3A41641 HTTP/1.0\r\n"),
        "{req}"
    );
    assert_eq!(
        id,
        TailnetIdentity {
            login_name: "alice@example.com".into(),
            node_name: "work-pc".into(),
            tags: vec!["tag:it".into()],
            node_id: "nWORK1CNTRL".into(),
            host_login: None,
        }
    );
    let (_d, p, req) = serve(Some(ok(WHOIS)));
    let v6 = "[fd7a:115c:a1e0::2]:5".parse().unwrap();
    assert!(Client::unix(&p).whois(v6).await.is_ok());
    assert!(
        req.await
            .unwrap()
            .contains("addr=%5Bfd7a%3A115c%3Aa1e0%3A%3A2%5D%3A5 ")
    );
}

#[tokio::test]
async fn whois_for_another_address_fails() {
    let (_d, p, _r) = serve(Some(ok(WHOIS)));
    let r = Client::unix(&p)
        .whois("100.64.0.7:1".parse().unwrap())
        .await;
    assert!(matches!(r, Err(Error::Bad(_))), "{r:?}");
}

#[test]
fn whois_login_that_sanitizing_would_change_is_refused() {
    let ip: IpAddr = "100.64.0.2".parse().unwrap();
    let with = |login: &str| WHOIS.replace("alice@example.com", login);
    assert!(parse_whois(with("alice@example.com").as_bytes(), ip).is_ok());
    let long = format!("{}@example.com", "a".repeat(rc_proto::limits::LABEL_CHARS));
    // two logins sharing the first 64 chars must not both come out as the same cut name
    for login in [
        long.as_str(),
        "bob\\u202e@example.com",
        "bob\\u0007@example.com",
    ] {
        let r = parse_whois(with(login).as_bytes(), ip);
        assert!(matches!(r, Err(Error::Bad(_))), "{login:?} -> {r:?}");
    }
}

#[tokio::test]
async fn bad_answers_fail() {
    type Want = fn(&Error) -> bool;
    let cases: [(&[u8], Want); 6] = [
        (
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nno match\n",
            |e| matches!(e, Error::Bad(m) if m.contains("404")),
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{}",
            |e| matches!(e, Error::Bad(m) if m.contains("truncated")),
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
            |e| matches!(e, Error::Bad(_)),
        ),
        (b"garbage", |e| matches!(e, Error::Bad(_))),
        (b"HTTP/1.1 200 OK\r\n\r\n{\"Node\":{}}", |e| {
            matches!(e, Error::Bad(_))
        }),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n",
            |e| matches!(e, Error::TooLarge),
        ),
    ];
    for (resp, want) in cases {
        let (_d, p, _r) = serve(Some(resp.to_vec()));
        let e = Client::unix(&p)
            .whois("100.64.0.2:1".parse().unwrap())
            .await
            .unwrap_err();
        assert!(want(&e), "{:?} -> {e:?}", String::from_utf8_lossy(resp));
    }
}

#[tokio::test]
async fn oversized_body_is_refused() {
    let big = format!("{{\"Pad\":\"{}\"}}", "x".repeat(WHOIS_MAX + 10));
    let resp = format!("HTTP/1.0 200 OK\r\n\r\n{big}").into_bytes(); // no length: read to the cap
    let (_d, p, _r) = serve(Some(resp));
    let e = Client::unix(&p)
        .whois("100.64.0.2:1".parse().unwrap())
        .await
        .unwrap_err();
    assert!(matches!(e, Error::TooLarge), "{e:?}");
}

#[tokio::test]
async fn silent_server_times_out() {
    let (_d, p, _r) = serve(None);
    let c = Client::unix(&p).with_timeout(Duration::from_millis(100));
    assert!(matches!(c.status().await, Err(Error::Timeout)));
}

#[tokio::test]
async fn no_socket_is_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let c = Client::unix(dir.path().join("missing.sock"));
    assert!(matches!(c.status().await, Err(Error::Unavailable(_))));
    assert!(matches!(
        c.whois("100.64.0.2:1".parse().unwrap()).await,
        Err(Error::Unavailable(_))
    ));
}

// ---- path classification (confirm)

struct Fake(
    PeerInfo,
    PathKind,
    std::sync::Mutex<Option<(Option<std::net::IpAddr>, SocketAddr)>>,
);

#[async_trait::async_trait]
impl Connection for Fake {
    fn peer(&self) -> &PeerInfo {
        &self.0
    }
    fn local_id(&self) -> DeviceId {
        DeviceId([0; 32])
    }
    fn export_keying_material(&self, _: &[u8], _: &[u8], _: &mut [u8; 32]) -> Result<(), NetError> {
        Ok(())
    }
    async fn open_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        Err(NetError::NotSupported("fake"))
    }
    async fn accept_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        Err(NetError::NotSupported("fake"))
    }
    async fn open_uni(&self) -> Result<SendStream, NetError> {
        Err(NetError::NotSupported("fake"))
    }
    async fn accept_uni(&self) -> Result<RecvStream, NetError> {
        Err(NetError::NotSupported("fake"))
    }
    fn selected_direct_path(&self) -> Option<(Option<std::net::IpAddr>, SocketAddr)> {
        *self.2.lock().unwrap()
    }
    fn stats(&self) -> ConnStats {
        ConnStats {
            rtt: Duration::ZERO,
            path: self.1,
            lost_packets: 0,
            sent_bytes: 0,
        }
    }
    fn close(&self, _: u32, _: &[u8]) {}
    async fn closed(&self) -> NetError {
        std::future::pending().await
    }
}

/// Arrived on this host's tailnet IP (STATUS: 100.101.102.103).
fn conn(addr: Option<&str>, path: PathKind) -> Arc<dyn Connection> {
    conn_on(addr, "100.101.102.103", path)
}

fn conn_on(addr: Option<&str>, local: &str, path: PathKind) -> Arc<dyn Connection> {
    Arc::new(Fake(
        PeerInfo {
            device_id: DeviceId([1; 32]),
            remote_addr: addr.map(|a| a.parse().unwrap()),
            local_ip: Some(local.parse().unwrap()),
            tailnet: None,
        },
        path,
        std::sync::Mutex::new(addr.map(|a| (local.parse().ok(), a.parse().unwrap()))),
    ))
}

#[test]
fn viewer_path_requires_confirmation_of_the_current_ip() {
    let addr = Some("100.64.0.2:41641");
    let raw = conn(addr, PathKind::Tailnet);
    assert_eq!(
        crate::dial_path(raw.clone(), vec![]).stats().path,
        PathKind::Direct
    );
    for (ip, path) in [
        ("100.64.0.2", PathKind::Tailnet),
        ("100.64.0.3", PathKind::Direct),
    ] {
        assert_eq!(
            crate::dial_path(raw.clone(), vec![ip.parse().unwrap()])
                .stats()
                .path,
            path
        );
    }
}

#[tokio::test]
async fn confirmed_tailnet_peer_gets_identity_and_path() {
    for require in [false, true] {
        let (_d, p, _r) = serve_each(vec![ok(STATUS), ok(WHOIS)]);
        let c = confirm(
            conn(Some("100.64.0.2:41641"), PathKind::Tailnet),
            &Client::unix(&p),
            require,
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(
            c.peer().tailnet.as_ref().unwrap().login_name,
            "alice@example.com"
        );
        assert_eq!(c.stats().path, PathKind::Tailnet);
    }
}

/// B11-TAILACL: the node ID from whois and this host's own login from its status, both read by
/// the host; no status answer = no identity.
#[tokio::test]
async fn confirm_reads_node_id_and_host_login() {
    let (_d, p, _t) = serve_each(vec![ok(STATUS), ok(WHOIS)]);
    let c = confirm(
        conn(Some("100.64.0.2:41641"), PathKind::Tailnet),
        &Client::unix(&p),
        true,
    )
    .await
    .ok()
    .unwrap();
    let id = c.peer().tailnet.clone().unwrap();
    assert_eq!(id.node_id, "nWORK1CNTRL");
    assert_eq!(id.host_login.as_deref(), Some("alice@example.com"));
    // status answers garbage: no identity (fail closed), whois is not asked
    let (_d, p, _t) = serve_each(vec![ok("{"), ok(WHOIS)]);
    let c = conn(Some("100.64.0.2:41641"), PathKind::Tailnet);
    assert!(confirm(c, &Client::unix(&p), true).await.is_err());
}

/// B11-TAILACL: a local process dialing this host's own tailnet IP comes from that IP, and whois
/// would name this very node and login: no identity. Nor for a connection that did not arrive on
/// this host's tailnet IP (100.64/10 used as CGNAT space on a LAN).
#[tokio::test]
async fn own_address_or_another_interface_gets_no_identity() {
    for (from, local) in [
        ("100.101.102.103:5000", "100.101.102.103"),
        ("[::ffff:100.101.102.103]:5000", "100.101.102.103"),
        ("100.64.0.2:41641", "192.168.0.9"),
        ("100.64.0.2:41641", "100.64.0.7"),
    ] {
        // whois would confirm anything: it must not be asked
        let (_d, p, _t) = serve_each(vec![ok(STATUS), ok(WHOIS)]);
        let ts = Client::unix(&p);
        let c = conn_on(Some(from), local, PathKind::Tailnet);
        assert!(
            confirm(c.clone(), &ts, true).await.is_err(),
            "{from} on {local}"
        );
        let (_d, p, _t) = serve_each(vec![ok(STATUS), ok(WHOIS)]);
        let c = confirm(c, &Client::unix(&p), false).await.ok().unwrap();
        assert!(c.peer().tailnet.is_none());
        assert_eq!(c.stats().path, PathKind::Direct);
    }
    // no local IP known: no identity either
    let (_d, p, _t) = serve_each(vec![ok(STATUS), ok(WHOIS)]);
    let c = PeerInfo {
        device_id: DeviceId([1; 32]),
        remote_addr: Some("100.64.0.2:41641".parse().unwrap()),
        local_ip: None,
        tailnet: None,
    };
    let c: Arc<dyn Connection> = Arc::new(Fake(c, PathKind::Tailnet, std::sync::Mutex::new(None)));
    assert!(confirm(c, &Client::unix(&p), true).await.is_err());
}

#[tokio::test]
async fn unconfirmed_tailnet_range_is_direct_or_refused() {
    let dir = tempfile::tempdir().unwrap();
    let down = Client::unix(dir.path().join("none.sock")); // whois fails: Tailscale not running
    let c = confirm(
        conn(Some("100.64.0.2:41641"), PathKind::Tailnet),
        &down,
        false,
    )
    .await
    .ok()
    .unwrap();
    assert!(c.peer().tailnet.is_none());
    assert_eq!(c.stats().path, PathKind::Direct);
    // TailnetOnly fails closed
    assert!(
        confirm(
            conn(Some("100.64.0.2:41641"), PathKind::Tailnet),
            &down,
            true
        )
        .await
        .is_err()
    );
    // the node whois names does not hold this address
    let (_d, p, _r) = serve_each(vec![ok(STATUS), ok(WHOIS)]);
    let c = conn(Some("100.64.0.99:1"), PathKind::Tailnet);
    assert!(confirm(c, &Client::unix(&p), true).await.is_err());
}

#[tokio::test]
async fn other_paths_pass_unchanged_unless_required() {
    let dir = tempfile::tempdir().unwrap();
    let ts = Client::unix(dir.path().join("none.sock"));
    for (addr, path) in [
        (Some("192.168.0.5:4000"), PathKind::Lan),
        (None, PathKind::Relay),
    ] {
        let c = conn(addr, path);
        let same = confirm(c.clone(), &ts, false).await.ok().unwrap();
        assert!(same.peer().tailnet.is_none());
        assert_eq!(same.stats().path, path);
        assert!(confirm(c, &ts, true).await.is_err());
    }
    // accepted off the tailnet, later migrated into 100.64/10: no whois ran, so not "Tailnet"
    for addr in [Some("192.168.0.5:4000"), None] {
        let c = confirm(conn(addr, PathKind::Tailnet), &ts, false)
            .await
            .ok()
            .unwrap();
        assert_eq!(c.stats().path, PathKind::Direct);
    }
}

#[test]
fn tailnet_ranges() {
    for ip in [
        "100.64.0.0",
        "100.127.255.255",
        "fd7a:115c:a1e0::1",
        "::ffff:100.100.1.1",
    ] {
        assert!(is_tailnet_ip(ip.parse().unwrap()), "{ip}");
    }
    for ip in [
        "100.63.255.255",
        "100.128.0.0",
        "10.0.0.1",
        "fd7a:115c:a1e1::1",
        "8.8.8.8",
    ] {
        assert!(!is_tailnet_ip(ip.parse().unwrap()), "{ip}");
    }
}

#[test]
fn basic_auth_base64() {
    assert_eq!(base64(":tok"), "OnRvaw==");
    assert_eq!(base64(":abc12"), "OmFiYzEy");
    assert_eq!(base64(":ab"), "OmFi");
    assert_eq!(base64(":a"), "OmE=");
}

#[test]
fn mac_app_store_localapi_file_names() {
    assert_eq!(
        sameuserproof("sameuserproof-61234-abcDEF0123"),
        Some((61234, "abcDEF0123".into()))
    );
    for bad in [
        "sameuserproof-61234",
        "sameuserproof-61234-",
        "sameuserproof-x-tok",
        "sameuserproof-99999-tok",
        "sameuserproof-1-tok\r\nX: y",
        "sameuserproof-1-a-b",
        "ipnport",
    ] {
        assert_eq!(sameuserproof(bad), None, "{bad:?}");
    }
    assert!(tailscale_group("W5364U7YZB.io.tailscale.ipn.macos"));
    assert!(tailscale_group("group.io.tailscale.ipn.macos"));
    assert!(!tailscale_group("W5364U7YZB.io.tailscale.ipn.macos.evil"));
    assert!(!tailscale_group("io.tailscale.ipn.macsys"));
    let home = std::path::Path::new("/Users/u");
    let g = "/Users/u/Library/Group Containers";
    let out = format!("p42\nn{g}/W5364U7YZB.io.tailscale.ipn.macos/sameuserproof-61234-abc\n");
    assert_eq!(lsof_proof(&out, home), Some((61234, "abc".into())));
    let other =
        "n/Users/x/Library/Group Containers/W5364U7YZB.io.tailscale.ipn.macos/sameuserproof-1-a";
    assert_eq!(lsof_proof(other, home), None, "another user's home");
    assert_eq!(
        lsof_proof(&format!("n{g}/evil.app/sameuserproof-1-abc\n"), home),
        None
    );
    assert_eq!(lsof_proof("n/tmp/sameuserproof-1-abc\n", home), None);
}

/// `lsof -F pu` output: any listener this user can see (lsof without root never shows the root
/// daemon's socket) means the port is not the daemon's.
#[test]
fn macsys_port_held_by_a_visible_process_is_refused() {
    assert!(!visible_listener(""), "nothing visible: the root daemon");
    assert!(visible_listener("p83640\nu501\nf176\n"));
    assert!(!visible_listener("garbage\n"));
}

#[tokio::test]
async fn checked_path_follows_only_the_confirmed_nodes_addresses() {
    let (_d, p, _r) = serve_each(vec![ok(STATUS), ok(WHOIS)]);
    let addr = "100.64.0.2:41641".parse().unwrap();
    let own = "100.101.102.103".parse().ok();
    let inner = Arc::new(Fake(
        PeerInfo {
            device_id: DeviceId([1; 32]),
            remote_addr: Some(addr),
            local_ip: own,
            tailnet: None,
        },
        PathKind::Tailnet,
        std::sync::Mutex::new(Some((own, addr))),
    ));
    let checked = confirm(inner.clone(), &Client::unix(&p), true)
        .await
        .ok()
        .unwrap();
    for (selected, expected) in [
        (
            Some((own, "[fd7a:115c:a1e0::2]:1".parse().unwrap())),
            PathKind::Tailnet,
        ),
        (
            Some((own, "100.64.0.3:1".parse().unwrap())),
            PathKind::Direct,
        ),
        (Some(("100.64.0.7".parse().ok(), addr)), PathKind::Direct),
        (Some((None, addr)), PathKind::Direct),
        (None, PathKind::Direct),
    ] {
        *inner.2.lock().unwrap() = selected;
        assert_eq!(checked.stats().path, expected);
    }
}
