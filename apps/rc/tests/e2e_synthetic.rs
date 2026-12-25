//! Host and viewer over real loopback iroh (DirectOnly), real VP9 (libvpx), SyntheticCapturer + RecordingInjector.
//! Covers the M1 exit item (1) list (plan §8): wrong OTP, deny, view-only input blocked, consent timeout,
//! held keys released after the viewer vanishes.

use rc::{HostOpts, RunningHost, ViewOpts, start_host, view};
use rc_core::{
    CloseReason, Codec, ConsentDecision, ConsentPrompt, ConsentRequest, DeviceId, EncoderConfig,
    InputEvent, InputInjector, Permissions, PixelFormat, ScreenCapturer, ViewerCommand,
    ViewerEvent, ViewerHandle, viewer_channels,
};
use rc_host::LocalMedia;
use rc_proto::{StreamKind, limits};
use rc_store::{AuditLog, Paths};
use rc_testkit::{AutoConsent, RecordingInjector, SyntheticCapturer, read_barcode};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

const WAIT: Duration = Duration::from_secs(30);

struct Rig {
    host: RunningHost,
    injector: RecordingInjector,
    /// B10-VP9: the codec of every encoder the host made (the negotiated one).
    codecs: Arc<std::sync::Mutex<Vec<Codec>>>,
    host_dir: tempfile::TempDir,
    addr: String,
    otp: String,
}

const VI: Permissions = Permissions::VIEW.union(Permissions::INPUT);

fn grant(permissions: Permissions) -> Arc<dyn ConsentPrompt> {
    Arc::new(AutoConsent(ConsentDecision::Grant {
        permissions,
        remember: false,
    }))
}

/// Never answers: the host's 60 s consent timeout decides.
struct NeverConsent;

#[async_trait::async_trait]
impl ConsentPrompt for NeverConsent {
    async fn ask(&self, _req: ConsentRequest) -> ConsentDecision {
        std::future::pending().await
    }
}

async fn rig() -> Rig {
    rig_with(grant(VI), true).await
}

async fn rig_with(consent: Arc<dyn ConsentPrompt>, incoming: bool) -> Rig {
    rig_with_size(consent, incoming, (1280, 720)).await
}

async fn rig_with_size(consent: Arc<dyn ConsentPrompt>, incoming: bool, size: (u32, u32)) -> Rig {
    rig_with_media(consent, incoming, size, |media| media).await
}

async fn rig_with_media(
    consent: Arc<dyn ConsentPrompt>,
    incoming: bool,
    size: (u32, u32),
    configure: impl FnOnce(LocalMedia) -> LocalMedia,
) -> Rig {
    let injector = RecordingInjector::default();
    let inj = injector.clone();
    let codecs = Arc::new(std::sync::Mutex::new(vec![]));
    let seen = codecs.clone();
    let media = LocalMedia::new(
        Box::new(move || {
            Ok(Box::new(SyntheticCapturer::new(
                size.0,
                size.1,
                15,
                PixelFormat::Bgra8,
            )) as Box<dyn ScreenCapturer>)
        }),
        Box::new(move |cfg: &EncoderConfig| {
            seen.lock().unwrap().push(cfg.codec);
            rc_codec::make_encoder(cfg)
        }),
        Box::new(move || Ok(Box::new(inj.clone()) as Box<dyn InputInjector>)),
    );
    let host_dir = tempfile::tempdir().unwrap();
    let opts = HostOpts {
        quic_port: 0,
        probe_port: 0,
        bind_ips: vec!["127.0.0.1".parse().unwrap()],
        label: "e2e host".into(),
        incoming,
        lan: false,
    };
    let host = start_host(
        &Paths::at(host_dir.path()),
        opts,
        Arc::new(configure(media)),
        consent,
    )
    .await
    .unwrap();
    let mut st = host.handle.status.clone();
    let s = st.wait_for(|s| s.otp.is_some()).await.unwrap();
    let addr = s.listen_addrs[0].to_string();
    let otp = s.otp.as_ref().unwrap().code.to_string();
    drop(s);
    Rig {
        host,
        injector,
        codecs,
        host_dir,
        addr,
        otp,
    }
}

fn view_opts(addr: &str, expected: Option<DeviceId>) -> ViewOpts {
    ViewOpts {
        target: addr.into(),
        expected_host: expected,
        want: VI,
        label: "e2e viewer".into(),
        unattended: false,
        tailnet_rule_only: false,
        desktop_sound: false,
        clip_send_off: false,
        clip_recv_off: false,
    }
}

fn start_view(
    dir: &tempfile::TempDir,
    addr: &str,
    otp: &str,
    expected: Option<DeviceId>,
) -> ViewerHandle {
    let (h, side) = viewer_channels();
    let paths = Paths::at(dir.path());
    let opts = view_opts(addr, expected);
    let otp = Zeroizing::new(otp.to_owned());
    tokio::spawn(async move { view(&paths, opts, otp, side).await });
    h
}

async fn closed(h: &mut ViewerHandle) -> CloseReason {
    closed_within(h, WAIT).await
}

async fn closed_within(h: &mut ViewerHandle, wait: Duration) -> CloseReason {
    tokio::time::timeout(wait, async {
        loop {
            match h.events.recv().await {
                Some(ViewerEvent::Closed(r)) => return r,
                Some(_) => {}
                None => panic!("events ended without Closed"),
            }
        }
    })
    .await
    .expect("no Closed event")
}

/// Granted permissions, or panics on Closed.
async fn granted(h: &mut ViewerHandle) -> Permissions {
    tokio::time::timeout(WAIT, async {
        loop {
            match h.events.recv().await.expect("events open") {
                ViewerEvent::Granted { permissions, .. } => return permissions,
                ViewerEvent::Closed(c) => panic!("closed before grant: {c:?}"),
                _ => {}
            }
        }
    })
    .await
    .expect("no grant")
}

/// The host's audit log, oldest first.
fn audit(host_dir: &tempfile::TempDir) -> Vec<rc_store::AuditRecord> {
    AuditLog::read_recent(&host_dir.path().join("data/audit.jsonl"), 100).unwrap()
}

fn audited(host_dir: &tempfile::TempDir, f: impl Fn(&rc_store::AuditRecord) -> bool) -> bool {
    audit(host_dir).iter().any(f)
}

const KEY_A: InputEvent = InputEvent::Key {
    usage: 0x04,
    down: true,
};

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !f() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_and_input_reach_the_other_side() {
    let r = rig().await;
    let vdir = tempfile::tempdir().unwrap();
    let host_id = r.host.endpoint.device_id();
    let mut h = start_view(&vdir, &r.addr, &r.otp, Some(host_id));

    let granted = tokio::time::timeout(WAIT, async {
        loop {
            match h.events.recv().await.expect("events open") {
                ViewerEvent::Granted {
                    permissions,
                    host_fingerprint,
                    ..
                } => return (permissions, host_fingerprint),
                ViewerEvent::Closed(c) => panic!("closed before grant: {c:?}"),
                _ => {}
            }
        }
    })
    .await
    .expect("no grant");
    assert_eq!(granted.0, Permissions::VIEW | Permissions::INPUT);
    assert_eq!(granted.1, host_id.fingerprint());

    // decoded frames carry increasing synthetic barcodes
    let mut seqs = vec![];
    tokio::time::timeout(WAIT, async {
        while seqs.len() < 5 {
            h.frames.changed().await.unwrap();
            let f = h.frames.borrow_and_update().clone().unwrap();
            assert_eq!((f.width, f.height), (1280, 720));
            let (seq, _) = read_barcode(&f).expect("barcode survives encode/decode");
            if seqs.last().is_none_or(|&l| seq > l) {
                seqs.push(seq);
            }
        }
    })
    .await
    .expect("frames");
    // B10-VP9: negotiated the host's first codec the viewer decodes: VP9 (H.264 with `h264`)
    let used = r.codecs.lock().unwrap().clone();
    assert!(
        !used.is_empty() && used.iter().all(|&c| c == rc_codec::CODECS[0]),
        "{used:?}"
    );

    h.input
        .try_send(InputEvent::Key {
            usage: 0x04,
            down: true,
        })
        .unwrap();
    let events = r.injector.events.clone();
    eventually("key down at the injector", || {
        events.lock().unwrap().contains(&InputEvent::Key {
            usage: 0x04,
            down: true,
        })
    })
    .await;

    // closing with the key still held: the host releases it
    h.commands.send(ViewerCommand::Close).await.unwrap();
    assert_eq!(closed(&mut h).await, CloseReason::LocalClose);
    let pressed = r.injector.pressed.clone();
    eventually("release_all on the host", || {
        pressed.lock().unwrap().is_empty()
    })
    .await;

    let audit = r.host_dir.path().join("data/audit.jsonl");
    r.host.shutdown().await;
    let recs = AuditLog::read_recent(&audit, 100).unwrap();
    let kinds: Vec<_> = recs.iter().map(|r| r.event["type"].clone()).collect();
    for k in ["OtpRotated", "AuthAttempt", "SessionStart", "SessionEnd"] {
        assert!(kinds.iter().any(|t| t == k), "audit has {k}: {kinds:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_otp_is_rejected() {
    let r = rig().await;
    let vdir = tempfile::tempdir().unwrap();
    let mut wrong = r.otp.clone().into_bytes();
    wrong[7] = b'0' + (wrong[7] - b'0' + 1) % 10;
    let mut h = start_view(&vdir, &r.addr, std::str::from_utf8(&wrong).unwrap(), None);
    assert_eq!(closed(&mut h).await, CloseReason::AuthFailed);
    assert!(r.injector.events.lock().unwrap().is_empty());
    r.host.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_expected_host_is_rejected() {
    let r = rig().await;
    let vdir = tempfile::tempdir().unwrap();
    let mut h = start_view(&vdir, &r.addr, &r.otp, Some(DeviceId([7; 32])));
    assert_eq!(closed(&mut h).await, CloseReason::HostKeyMismatch);
    // the OTP was not spent on the mismatched dial
    assert!(r.host.handle.status.borrow().otp.is_some());
    r.host.shutdown().await;
}

/// The real viewer keeps its reorder buffer across sender restarts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_recovers_after_video_sender_restart() {
    let r = rig_with_size(grant(Permissions::VIEW), true, (1600, 900)).await;
    let dir = tempfile::tempdir().unwrap();
    let mut h = start_view(&dir, &r.addr, &r.otp, None);
    assert_eq!(granted(&mut h).await, Permissions::VIEW);
    tokio::time::timeout(WAIT, async {
        for _ in 0..30 {
            h.frames.changed().await.unwrap();
        }
        h.commands
            .send(ViewerCommand::SetQuality(
                rc_core::QualityPreset::Responsive,
            ))
            .await
            .unwrap();
        h.frames
            .wait_for(|f| f.as_ref().is_some_and(|f| f.width == 1280))
            .await
            .unwrap();
    })
    .await
    .unwrap();
    h.commands.send(ViewerCommand::Close).await.unwrap();
    assert_eq!(closed(&mut h).await, CloseReason::LocalClose);
    r.host.shutdown().await;
}

/// The `rc view --headless` binary: OTP on stdin, session until stdin EOF.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rc_view_binary_reads_otp_from_stdin() {
    let r = rig().await;
    let home = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_besidedesk"))
        .args(["view", &r.addr, "--headless", "--profile", "e2e"])
        .env("HOME", home.path())
        .env("XDG_DATA_HOME", home.path().join("data"))
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("RC_KEYSTORE", "off") // never touch the real OS keystore from a test
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{} {}", &r.otp[..4], &r.otp[4..]).unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    let read = tokio::task::spawn_blocking(move || {
        let mut lines = stdout.lines();
        let mut seen = vec![];
        for l in lines.by_ref() {
            let l = l.unwrap();
            let done = l.starts_with("first frame");
            seen.push(l);
            if done {
                break;
            }
        }
        drop(stdin); // EOF ends the session
        let rest: Vec<String> = lines.map(Result::unwrap).collect();
        (seen, rest)
    });
    let (lines, rest) = tokio::time::timeout(2 * WAIT, read)
        .await
        .expect("rc view output")
        .unwrap();
    let status = child.wait().unwrap();
    assert!(lines.iter().any(|l| l.starts_with("granted")), "{lines:?}");
    assert!(
        lines.iter().any(|l| l == "first frame 1280x720"),
        "{lines:?}"
    );
    assert!(
        rest.iter().any(|l| l.starts_with("closed LocalClose")),
        "{rest:?}"
    );
    assert!(status.success());
    r.host.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_deny_closes_with_denied() {
    let r = rig_with(Arc::new(AutoConsent(ConsentDecision::Deny)), true).await;
    let vdir = tempfile::tempdir().unwrap();
    let mut h = start_view(&vdir, &r.addr, &r.otp, None);
    assert_eq!(closed(&mut h).await, CloseReason::Denied);
    assert!(r.injector.events.lock().unwrap().is_empty());
    assert!(audited(&r.host_dir, |e| e.event["type"] == "Consent"
        && e.event["granted"].is_null()));
    assert!(!audited(&r.host_dir, |e| e.event["type"] == "SessionStart"));
    r.host.shutdown().await;
}

/// The longest test (plan §6: 60 s without an answer = deny); the others run alongside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unanswered_consent_times_out() {
    let r = rig_with(Arc::new(NeverConsent), true).await;
    let vdir = tempfile::tempdir().unwrap();
    let mut h = start_view(&vdir, &r.addr, &r.otp, None);
    let t0 = Instant::now();
    let reason = closed_within(&mut h, limits::CONSENT_TIMEOUT + WAIT).await;
    assert_eq!(reason, CloseReason::ConsentTimeout);
    assert!(t0.elapsed() >= limits::CONSENT_TIMEOUT - Duration::from_secs(1));
    assert!(r.injector.events.lock().unwrap().is_empty());
    assert!(!audited(&r.host_dir, |e| e.event["type"] == "SessionStart"));
    r.host.shutdown().await;
}

/// View-only grant: the viewer drops its own input, and a raw Input stream is a permission violation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn view_only_input_is_never_injected() {
    let cleanup_started = Arc::new(tokio::sync::Notify::new());
    let release_cleanup = Arc::new(tokio::sync::Notify::new());
    let r = rig_with_media(grant(Permissions::VIEW), true, (1280, 720), {
        let cleanup_started = cleanup_started.clone();
        let release_cleanup = release_cleanup.clone();
        |media| {
            media.with_session_end(move || {
                let cleanup_started = cleanup_started.clone();
                let release_cleanup = release_cleanup.clone();
                async move {
                    cleanup_started.notify_one();
                    release_cleanup.notified().await;
                }
            })
        }
    })
    .await;
    let vdir = tempfile::tempdir().unwrap();
    let ep = rc_transport::Endpoint::bind(rc_transport::TransportConfig {
        secret_key: rc_store::load_or_create_device_key(&Paths::at(vdir.path())).unwrap(),
        mode: rc_transport::NetMode::DirectOnly,
        quic_port: 0,
        probe_port: None,
        bind_ips: vec![],
        relay_urls: vec![],
        directory_url: None,
    })
    .await
    .unwrap();
    let target = rc_transport::parse_target(&r.addr).unwrap();
    let conn = ep.dial(target, None).await.unwrap();
    let (mut h, side) = viewer_channels();
    let cfg = rc_viewer::ViewerConfig {
        preferences: Default::default(),
        preferences_key: None,
        want: VI,
        label: "e2e viewer".into(),
        expected_host: None,
        unattended: false,
        transfer: Default::default(),
        tailnet_checked: false,
    };
    let otp = Zeroizing::new(r.otp.clone());
    let decoders = Box::new(rc_codec::make_decoder);
    tokio::spawn(rc_viewer::run_viewer(
        conn.clone(),
        otp,
        cfg,
        decoders,
        side,
    ));
    assert_eq!(granted(&mut h).await, Permissions::VIEW);

    // the viewer UI sends input anyway; three video frames later nothing reached the injector
    h.input.try_send(KEY_A).unwrap();
    for _ in 0..3 {
        tokio::time::timeout(WAIT, h.frames.changed())
            .await
            .expect("frame")
            .unwrap();
    }
    assert!(r.injector.events.lock().unwrap().is_empty());

    // a modified viewer opening Input anyway: Bye{PermissionViolation}, audited, nothing injected
    let mut s = conn.open_uni().await.unwrap();
    s.write_all(&rc_proto::preface(StreamKind::Input))
        .await
        .unwrap();
    let m = rc_proto::input_from_core(&KEY_A, 1);
    let _ = rc_proto::write_frame(&mut s, &rc_proto::encode(&m)).await;
    tokio::time::timeout(WAIT, cleanup_started.notified())
        .await
        .unwrap();
    // Force a control write while the host is between routing and sending Bye.
    let _ = h
        .commands
        .send(ViewerCommand::SetQuality(rc_core::QualityPreset::Sharp))
        .await;
    let early = tokio::time::timeout(Duration::from_millis(350), closed(&mut h)).await;
    release_cleanup.notify_one();
    assert!(
        early.is_err(),
        "viewer closed during host cleanup: {early:?}"
    );
    assert_eq!(closed(&mut h).await, CloseReason::PermissionViolation);
    assert!(r.injector.events.lock().unwrap().is_empty());
    ep.close().await;
    r.host.shutdown().await;
    assert!(audited(&r.host_dir, |e| e.event["type"] == "ProtocolViolation"));
    assert!(audited(&r.host_dir, |e| e.event["type"] == "SessionEnd"
        && e.event["reason"] == "PermissionViolation"));
}

/// The viewer freezes mid-session with a key held (no Bye, no ReleaseAll, no QUIC close):
/// the host's heartbeat ends the session and releases every key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vanished_viewer_releases_held_keys() {
    let r = rig().await;
    let vdir = tempfile::tempdir().unwrap();
    let (mut h, side) = viewer_channels();
    let (paths, opts) = (Paths::at(vdir.path()), view_opts(&r.addr, None));
    let otp = Zeroizing::new(r.otp.clone());
    let (freeze, frozen) = tokio::sync::oneshot::channel::<()>();
    // own runtime on its own thread: blocking that thread stops every viewer task and socket at once
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            tokio::select! {
                () = view(&paths, opts, otp, side) => {}
                _ = frozen => loop { std::thread::park() },
            }
        });
    });
    assert_eq!(granted(&mut h).await, VI);
    h.input.try_send(KEY_A).unwrap();
    let pressed = r.injector.pressed.clone();
    eventually("key held on the host", || {
        !pressed.lock().unwrap().is_empty()
    })
    .await;

    freeze.send(()).unwrap();
    let t0 = Instant::now();
    eventually("release_all on the host", || {
        pressed.lock().unwrap().is_empty()
    })
    .await;
    let took = t0.elapsed();
    eprintln!("held keys released {took:?} after the viewer froze");
    // M1 exit (plan §8): no key held 5 s after the viewer goes away
    let bound = Duration::from_secs(5);
    assert!(took <= bound, "released after {took:?} > {bound:?}");
    let mut st = r.host.handle.status.clone();
    let _ = tokio::time::timeout(WAIT, st.wait_for(|s| s.sessions.is_empty()))
        .await
        .expect("session ended");
    r.host.shutdown().await;
    assert!(audited(&r.host_dir, |e| e.event["type"] == "SessionEnd"
        && e.event["reason"] == "Timeout"));
}

/// `incoming_enabled = false`: the probe stays silent (no DeviceId handed out), nothing reaches auth
/// and the OTP is not spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incoming_off_refuses_connections() {
    let r = rig_with(grant(VI), false).await;
    let vdir = tempfile::tempdir().unwrap();
    let mut h = start_view(&vdir, &r.addr, &r.otp, None);
    assert_eq!(closed(&mut h).await, CloseReason::Timeout);
    assert!(r.host.handle.status.borrow().otp.is_some());
    assert!(!audited(&r.host_dir, |e| e.event["type"] == "AuthAttempt"));
    r.host.shutdown().await;
}

#[tokio::test]
async fn window_close_finishes_input_and_control_with_a_full_event_queue() {
    use rc_proto::{Control, StreamKind, control::Body};
    use tokio::io::AsyncReadExt;

    let ep = rc_transport::Endpoint::bind(rc_transport::TransportConfig {
        secret_key: Zeroizing::new([42; 32]),
        mode: rc_transport::NetMode::DirectOnly,
        quic_port: 0,
        probe_port: Some(0),
        bind_ips: vec!["127.0.0.1".parse().unwrap()],
        relay_urls: vec![],
        directory_url: None,
    })
    .await
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::at(dir.path());
    let opts = view_opts(&ep.probe_addrs()[0].to_string(), Some(ep.device_id()));
    let (mut window, side) = viewer_channels();
    let queue = side.events.clone();
    let viewer = tokio::spawn(async move { view(&paths, opts, Zeroizing::default(), side).await });

    tokio::time::timeout(WAIT, async {
        let conn = ep.accept().await.unwrap();
        let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
        let mut preface = [0; 4];
        rx.read_exact(&mut preface).await.unwrap();
        assert_eq!(
            rc_proto::parse_preface(preface).unwrap(),
            StreamKind::Control
        );
        let hello = rc_proto::read_frame(&mut rx, limits::PREAUTH_MSG)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            rc_proto::decode::<Control>(&hello).unwrap().body,
            Some(Body::ClientHello(_))
        ));
        for body in [
            Body::ServerHello(rc_proto::ServerHello {
                opus_v1: false,
                version: rc_proto::PROTO_VERSION,
                nonce: vec![0; 32],
                method: rc_proto::AuthMethod::Pinned as i32,
                retry_after_ms: 0,
            }),
            Body::AuthResult(rc_proto::AuthResult { ok: true }),
            Body::SessionGrant(rc_proto::SessionGrant {
                session_id: vec![1; 16],
                permissions: VI.bits(),
                codecs: vec![Codec::Vp9 as i32],
                ..Default::default()
            }),
        ] {
            rc_proto::write_frame(&mut tx, &rc_proto::encode(&Control { body: Some(body) }))
                .await
                .unwrap();
        }
        assert_eq!(granted(&mut window).await, VI);
        window.input.send(KEY_A).await.unwrap();
        let mut input = conn.accept_uni().await.unwrap();
        input.read_exact(&mut preface).await.unwrap();
        assert_eq!(rc_proto::parse_preface(preface).unwrap(), StreamKind::Input);
        let read_input = async |stream: &mut rc_core::RecvStream| {
            let raw = rc_proto::read_frame(stream, limits::CONTROL_MSG)
                .await
                .unwrap()
                .unwrap();
            rc_proto::input_to_core(&rc_proto::decode(&raw).unwrap()).unwrap()
        };
        assert_eq!(read_input(&mut input).await, KEY_A);

        while queue.try_send(ViewerEvent::Notice("queued".into())).is_ok() {}
        drop(queue);
        for _ in 0..70 {
            let notice = Body::Notice(rc_proto::Notice {
                code: 0,
                text: "host notice".into(),
            });
            rc_proto::write_frame(&mut tx, &rc_proto::encode(&Control { body: Some(notice) }))
                .await
                .unwrap();
        }
        window.commands.send(ViewerCommand::Close).await.unwrap();

        assert_eq!(read_input(&mut input).await, InputEvent::ReleaseAll);
        assert!(
            rc_proto::read_frame(&mut input, limits::CONTROL_MSG)
                .await
                .unwrap()
                .is_none()
        );
        loop {
            let raw = rc_proto::read_frame(&mut rx, limits::CONTROL_MSG)
                .await
                .unwrap()
                .expect("expected Bye before FIN");
            if let Some(Body::Bye(bye)) = rc_proto::decode::<Control>(&raw).unwrap().body {
                assert_eq!(bye.reason, rc_proto::ByeReason::Unspecified as i32);
                break;
            }
        }
        assert!(
            rc_proto::read_frame(&mut rx, limits::CONTROL_MSG)
                .await
                .unwrap()
                .is_none()
        );
        conn.close(rc_proto::close_code::NORMAL, b"");
        assert_eq!(closed(&mut window).await, CloseReason::LocalClose);
        assert!(window.events.recv().await.is_none());
        viewer.await.unwrap();
    })
    .await
    .unwrap();
    ep.close().await;
}

#[path = "../../../crates/rc-host/tests/session_common.rs"]
mod session_common;

#[tokio::test(start_paused = true)]
async fn unanswered_consent_bridge_reports_timeout() {
    let (prompt, _inbox) = rc_ui::consent_bridge();
    let mut rig = session_common::rig(prompt);
    let otp = rig.otp().await;
    let (mut viewer, auth) =
        session_common::Viewer::connect(rig.dial().await, &otp, rc_core::Permissions::VIEW).await;
    auth.unwrap();
    assert!(matches!(
        viewer.recv().await,
        Some(rc_proto::control::Body::ConsentPending(_))
    ));
    assert_eq!(
        session_common::bye(&viewer.recv().await),
        Some(rc_proto::ByeReason::ConsentTimeout as i32)
    );
}
