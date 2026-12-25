//! M2 exit (plan §8) on loopback: ID + OTP + consent through a local iroh relay and a local rc-directory,
//! relay-only path reported as Relay, and a lying directory fails the dial before any OTP is spent.
//! The relay is plain-HTTP `iroh-relay` (dev-dependency only); production uses https relays.

use rc::{HostOpts, NetOpts, RunningHost, ViewOpts, start_host_with, view_with};
use rc_core::{
    CloseReason, ConsentDecision, ConsentPrompt, ConsentRequest, DeviceId, HostCommand,
    InputInjector, PathKind, Permissions, PixelFormat, ScreenCapturer, ShortId, ViewerEvent,
    ViewerHandle, viewer_channels,
};
use rc_host::LocalMedia;
use rc_store::Paths;
use rc_testkit::{RecordingInjector, SyntheticCapturer};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

const WAIT: Duration = Duration::from_secs(30);
const VI: Permissions = Permissions::VIEW.union(Permissions::INPUT);

struct Infra {
    _relay: iroh_relay::server::Server,
    _db: tempfile::TempDir,
    relay_url: String,
    dir_url: String,
}

async fn infra() -> Infra {
    let mut cfg = iroh_relay::server::ServerConfig::default();
    cfg.relay = Some(iroh_relay::server::RelayConfig::new(([127, 0, 0, 1], 0)));
    let relay = iroh_relay::server::Server::spawn(cfg).await.unwrap();
    let relay_url = format!("http://{}", relay.http_addr().unwrap());
    let db = tempfile::tempdir().unwrap();
    let dir = rc_directory::Directory::open(&db.path().join("dir.sqlite3")).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir_url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(rc_directory::serve(l, dir, false));
    Infra {
        _relay: relay,
        _db: db,
        relay_url,
        dir_url,
    }
}

fn net(i: &Infra, relay_only: bool, dir_url: &str) -> NetOpts {
    NetOpts {
        relay_urls: vec![i.relay_url.clone()],
        relay_only,
        directory_url: Some(dir_url.to_owned()),
        ..Default::default()
    }
}

/// Grants VIEW|INPUT and counts how often it was asked.
#[derive(Default)]
struct CountingConsent(AtomicUsize);

#[async_trait::async_trait]
impl ConsentPrompt for CountingConsent {
    async fn ask(&self, _req: ConsentRequest) -> ConsentDecision {
        self.0.fetch_add(1, Ordering::SeqCst);
        ConsentDecision::Grant {
            permissions: VI,
            remember: false,
        }
    }
}

struct Host {
    h: RunningHost,
    _dir: tempfile::TempDir,
    consent: Arc<CountingConsent>,
    short: ShortId,
    otp: String,
}

async fn host(net: NetOpts) -> Host {
    let media = LocalMedia::new(
        Box::new(|| {
            Ok(
                Box::new(SyntheticCapturer::new(1280, 720, 15, PixelFormat::Bgra8))
                    as Box<dyn ScreenCapturer>,
            )
        }),
        Box::new(rc_codec::make_encoder),
        Box::new(|| Ok(Box::new(RecordingInjector::default()) as Box<dyn InputInjector>)),
    );
    let dir = tempfile::tempdir().unwrap();
    let opts = HostOpts {
        quic_port: 0,
        probe_port: 0,
        bind_ips: vec!["127.0.0.1".parse().unwrap()],
        label: "relay host".into(),
        incoming: true,
        lan: false,
    };
    let consent = Arc::new(CountingConsent::default());
    let h = start_host_with(
        &Paths::at(dir.path()),
        opts,
        net,
        Arc::new(media),
        consent.clone(),
    )
    .await
    .unwrap();
    let mut ids = h.short_id.clone();
    let short = tokio::time::timeout(WAIT, ids.wait_for(Option::is_some))
        .await
        .expect("host never registered")
        .unwrap()
        .unwrap();
    let otp = h
        .handle
        .status
        .borrow()
        .otp
        .as_ref()
        .unwrap()
        .code
        .to_string();
    Host {
        h,
        _dir: dir,
        consent,
        short,
        otp,
    }
}

fn start_view(dir: &tempfile::TempDir, target: String, otp: &str, net: NetOpts) -> ViewerHandle {
    let (h, side) = viewer_channels();
    let paths = Paths::at(dir.path());
    let opts = ViewOpts {
        target,
        expected_host: None,
        want: VI,
        label: "relay viewer".into(),
        unattended: false,
        tailnet_rule_only: false,
        desktop_sound: false,
        clip_send_off: false,
        clip_recv_off: false,
    };
    let otp = Zeroizing::new(otp.to_owned());
    tokio::spawn(async move { view_with(&paths, opts, net, otp, side).await });
    h
}

/// Waits for Granted and a decoded frame; panics on Closed.
async fn session_up(v: &mut ViewerHandle) {
    tokio::time::timeout(WAIT, async {
        loop {
            match v.events.recv().await.expect("events open") {
                ViewerEvent::Granted { permissions, .. } => {
                    assert_eq!(permissions, VI);
                    break;
                }
                ViewerEvent::Closed(c) => panic!("closed before grant: {c:?}"),
                _ => {}
            }
        }
        v.frames.wait_for(Option::is_some).await.unwrap();
    })
    .await
    .expect("no session");
}

async fn closed(v: &mut ViewerHandle) -> CloseReason {
    tokio::time::timeout(WAIT, async {
        loop {
            match v.events.recv().await.expect("events open") {
                ViewerEvent::Closed(r) => return r,
                ViewerEvent::Granted { .. } => panic!("granted"),
                _ => {}
            }
        }
    })
    .await
    .expect("no Closed")
}

/// Skips Direct: iroh can report an unspecified address for a moment while it opens a path.
async fn session_paths(
    v: &ViewerHandle,
    hs: &mut tokio::sync::watch::Receiver<rc_core::HostStatus>,
) -> (PathKind, PathKind) {
    let mut stats = v.stats.clone();
    tokio::time::timeout(WAIT, async {
        let viewer = stats
            .wait_for(|s| s.fps > 0.0 && s.path.is_some_and(|p| p != PathKind::Direct))
            .await
            .unwrap()
            .path
            .unwrap();
        let host = hs
            .wait_for(|s| s.sessions.len() == 1 && s.sessions[0].path != PathKind::Direct)
            .await
            .unwrap()
            .sessions[0]
            .path;
        (viewer, host)
    })
    .await
    .expect("session never reported its paths")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_id_otp_consent_session() {
    let i = infra().await;
    let host = host(net(&i, false, &i.dir_url)).await;
    // the GUI Home card reads "내 ID" from HostStatus
    let mut hs = host.h.handle.status.clone();
    tokio::time::timeout(WAIT, hs.wait_for(|s| s.short_id == Some(host.short)))
        .await
        .expect("short id never reached HostStatus")
        .unwrap();
    let vdir = tempfile::tempdir().unwrap();
    // the form a person types: "123 456 789"
    let mut v = start_view(
        &vdir,
        host.short.to_string(),
        &host.otp,
        net(&i, false, &i.dir_url),
    );
    session_up(&mut v).await;
    assert_eq!(host.consent.0.load(Ordering::SeqCst), 1);
    // iroh selects paths per endpoint. A short-ID session may stay on the relay
    // or move to a direct loopback path independently on either side.
    let (viewer_path, host_path) = session_paths(&v, &mut hs).await;
    assert!(
        matches!(viewer_path, PathKind::Relay | PathKind::Lan),
        "{viewer_path:?}"
    );
    assert!(
        matches!(host_path, PathKind::Relay | PathKind::Lan),
        "{host_path:?}"
    );
    drop(v);
    // incoming off: registration pauses and the ID is cleared; back on: registered again
    let cmds = &host.h.handle.commands;
    cmds.send(HostCommand::SetIncoming(false)).await.unwrap();
    tokio::time::timeout(WAIT, hs.wait_for(|s| s.short_id.is_none()))
        .await
        .expect("short id kept while incoming is off")
        .unwrap();
    assert_eq!(*host.h.short_id.borrow(), None);
    cmds.send(HostCommand::SetIncoming(true)).await.unwrap();
    tokio::time::timeout(WAIT, hs.wait_for(|s| s.short_id == Some(host.short)))
        .await
        .expect("not registered again")
        .unwrap();
    host.h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_only_host_runs_over_the_relay() {
    let i = infra().await;
    let host = host(net(&i, true, &i.dir_url)).await;
    // RelayOnly: no UDP socket, so no direct path can exist
    assert!(host.h.endpoint.local_addrs().is_empty());
    assert!(host.h.endpoint.probe_addrs().is_empty());
    let vdir = tempfile::tempdir().unwrap();
    let mut v = start_view(
        &vdir,
        host.short.to_string(),
        &host.otp,
        net(&i, false, &i.dir_url),
    );
    session_up(&mut v).await;
    let mut hs = host.h.handle.status.clone();
    assert_eq!(
        session_paths(&v, &mut hs).await,
        (PathKind::Relay, PathKind::Relay)
    );
    drop(v);
    host.h.shutdown().await;
}

/// Answers every request with the given lookup body.
async fn lying_directory(device_id: DeviceId, relay_url: &str) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let body = format!(r#"{{"device_id":"{device_id}","relay_url":"{relay_url}"}}"#);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let res = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(res.as_bytes()).await;
        }
    });
    url
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lying_directory_fails_before_any_otp_is_spent() {
    let i = infra().await;
    let host = host(net(&i, false, &i.dir_url)).await;
    let generation = host
        .h
        .handle
        .status
        .borrow()
        .otp
        .as_ref()
        .unwrap()
        .generation;
    let fake = DeviceId(*iroh::SecretKey::from_bytes(&[9; 32]).public().as_bytes());
    assert_ne!(fake, host.h.endpoint.device_id());
    let liar = lying_directory(fake, &i.relay_url).await;

    let vdir = tempfile::tempdir().unwrap();
    let mut v = start_view(
        &vdir,
        host.short.to_string(),
        &host.otp,
        net(&i, false, &liar),
    );
    let r = closed(&mut v).await;
    assert!(
        matches!(
            r,
            CloseReason::Timeout | CloseReason::Network | CloseReason::HostKeyMismatch
        ),
        "{r:?}"
    );
    // a directory pointing at a relay we did not configure is refused (it would learn our IP)
    let rogue = lying_directory(host.h.endpoint.device_id(), "https://rogue-relay.invalid").await;
    // The profile must outlive the spawned viewer task: a temporary TempDir was deleted while
    // the task loaded its device key there, which under load failed the dial as LocalClose.
    let rdir = tempfile::tempdir().unwrap();
    let mut v = start_view(
        &rdir,
        host.short.to_string(),
        &host.otp,
        net(&i, false, &rogue),
    );
    let r = closed(&mut v).await;
    assert!(
        matches!(r, CloseReason::Network | CloseReason::Timeout),
        "{r:?}"
    );
    // nothing reached the host: no consent, OTP untouched
    assert_eq!(host.consent.0.load(Ordering::SeqCst), 0);
    let otp = host
        .h
        .handle
        .status
        .borrow()
        .otp
        .clone()
        .expect("otp spent");
    assert_eq!(otp.generation, generation);

    // the same OTP still works through the honest directory
    let mut v = start_view(
        &vdir,
        host.short.to_string(),
        &host.otp,
        net(&i, false, &i.dir_url),
    );
    session_up(&mut v).await;
    drop(v);
    host.h.shutdown().await;
}
