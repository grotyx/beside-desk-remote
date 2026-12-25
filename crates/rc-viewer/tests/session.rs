//! rc-viewer against a scripted host (real rc-auth HostOtp, rc-testkit mem_pair, real libvpx VP9).
use bytes::Bytes;
use rc_auth::{EXPORTER_LABEL, HostOtp, OtpManager, OtpPolicy, Transcript};
use rc_core::{
    CaptureEvent, CaptureOpts, CloseReason, Codec, ConnectPhase, Connection, DeviceId,
    EncodedPacket, EncoderConfig, InputEvent, MouseButton, Permissions, PixelFormat, RecvStream,
    ScreenCapturer, SendStream, ViewerCommand, ViewerEvent, ViewerHandle, viewer_channels,
};
use rc_proto::control::Body;
use rc_proto::input_msg::Ev;
use rc_proto::*;
use rc_testkit::{NetProfile, SyntheticCapturer, device, mem_pair, mem_pair_split_exporter};
use rc_viewer::{ViewerConfig, run_viewer};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use zeroize::Zeroizing;

const T: Duration = Duration::from_secs(5);
const VIEWER: u8 = 1;
const HOST: u8 = 2;

fn otp_manager() -> (OtpManager, String) {
    let mut m = OtpManager::new(OtpPolicy {
        digits: 8,
        ttl: Duration::from_secs(300),
        max_failures: 3,
    });
    let code = m.rotate(Instant::now()).code.to_string();
    (m, code)
}

fn start_viewer(
    conn: Arc<dyn Connection>,
    otp: &str,
    want: Permissions,
    expected_host: Option<DeviceId>,
) -> ViewerHandle {
    start_viewer_on(conn, otp, want, expected_host, false)
}

/// `tailnet_checked`: the dialer checked this is a tailnet dial (B11-TAILACL).
fn start_viewer_on(
    conn: Arc<dyn Connection>,
    otp: &str,
    want: Permissions,
    expected_host: Option<DeviceId>,
    tailnet_checked: bool,
) -> ViewerHandle {
    let (h, side) = viewer_channels();
    let cfg = ViewerConfig {
        preferences: Default::default(),
        preferences_key: None,
        want,
        label: "test viewer".into(),
        expected_host,
        transfer: Default::default(),
        unattended: false,
        tailnet_checked,
    };
    tokio::spawn(run_viewer(
        conn,
        Zeroizing::new(otp.into()),
        cfg,
        Box::new(rc_codec::make_decoder),
        side,
    ));
    h
}

async fn next_ev(h: &mut ViewerHandle) -> ViewerEvent {
    timeout(T, h.events.recv())
        .await
        .expect("event timeout")
        .expect("events closed")
}

/// Closed must be the last event: exactly one, then the channel ends.
async fn closed(h: &mut ViewerHandle) -> CloseReason {
    loop {
        if let ViewerEvent::Closed(r) = next_ev(h).await {
            let end = timeout(T, h.events.recv())
                .await
                .expect("events not closed");
            assert!(end.is_none(), "event after Closed: {end:?}");
            return r;
        }
    }
}

struct Host {
    conn: Arc<dyn Connection>,
    w: SendStream,
    r: RecvStream,
}

impl Host {
    async fn accept(conn: Arc<dyn Connection>) -> Host {
        let (w, mut r) = timeout(T, conn.accept_bi()).await.unwrap().unwrap();
        let mut pre = [0u8; 4];
        r.read_exact(&mut pre).await.unwrap();
        assert_eq!(parse_preface(pre).unwrap(), StreamKind::Control);
        Host { conn, w, r }
    }

    async fn recv_raw(&mut self) -> (Bytes, Body) {
        let raw = timeout(T, read_frame(&mut self.r, limits::CONTROL_MSG))
            .await
            .expect("host recv timeout")
            .unwrap()
            .expect("eof");
        let body = decode::<Control>(&raw).unwrap().body.unwrap();
        (raw, body)
    }

    async fn recv(&mut self) -> Body {
        self.recv_raw().await.1
    }

    /// Next message that is not Ping / VideoFeedback (those are answered or skipped).
    async fn recv_app(&mut self) -> Body {
        loop {
            match self.recv().await {
                Body::Ping(p) => {
                    self.send(Body::Pong(Pong {
                        id: p.id,
                        t_us: p.t_us,
                    }))
                    .await
                }
                Body::VideoFeedback(_) => {}
                b => return b,
            }
        }
    }

    async fn send_raw(&mut self, b: &[u8]) {
        write_frame(&mut self.w, b).await.unwrap();
    }

    async fn send(&mut self, body: Body) {
        self.send_raw(&encode(&Control { body: Some(body) })).await;
    }

    fn server_hello(method: AuthMethod, retry_after_ms: u32) -> Vec<u8> {
        encode(&Control {
            body: Some(Body::ServerHello(ServerHello {
                opus_v1: false,
                version: PROTO_VERSION,
                nonce: vec![7; 32],
                method: method as i32,
                retry_after_ms,
            })),
        })
    }

    async fn hello(&mut self) -> Bytes {
        let (raw, ch) = self.hello_msg().await;
        assert!(
            !ch.clip_files,
            "default TransferConfig without clipboard/clip_dir must not advertise clip_files"
        );
        raw
    }

    async fn hello_msg(&mut self) -> (Bytes, ClientHello) {
        let (raw, b) = self.recv_raw().await;
        let Body::ClientHello(ch) = b else {
            panic!("want ClientHello, got {b:?}")
        };
        assert_eq!((ch.version_min, ch.version_max), (1, 1));
        assert_eq!(ch.nonce.len(), 32);
        // [Pinned, Otp?, Tailnet] only with expected_host (unit test in lib.rs)
        assert!((1..=4).contains(&ch.methods.len()), "{:?}", ch.methods);
        assert_eq!(ch.viewer_label, "test viewer");
        // B10-VP9: every decoder of the build, VP9 always
        assert_eq!(ch.codecs.first(), Some(&(CodecId::Vp9 as i32)));
        assert_eq!(ch.codecs.len(), rc_codec::CODECS.len());
        (raw, ch)
    }

    /// §4.3 steps 1–6 with the real HostOtp. Returns whether the viewer proved the OTP.
    async fn auth(&mut self, otp: &mut OtpManager) -> bool {
        let ch = self.hello().await;
        self.auth_after_hello(&ch, otp).await
    }

    async fn auth_after_hello(&mut self, ch: &[u8], otp: &mut OtpManager) -> bool {
        let sh = Self::server_hello(AuthMethod::Otp, 0);
        self.send_raw(&sh).await;
        let t = Transcript::new(&self.conn.peer().device_id, &self.conn.local_id(), ch, &sh);
        let mut e = [0u8; 32];
        self.conn
            .export_keying_material(EXPORTER_LABEL, &t.context(), &mut e)
            .unwrap();
        let Body::AuthStep(msg_a) = self.recv().await else {
            panic!("want msg_a")
        };
        let lease = otp.begin_attempt(Instant::now()).unwrap();
        let (h, msg_b) =
            HostOtp::respond(lease.secret(), t.with_exporter(e), &msg_a.payload).unwrap();
        self.send(Body::AuthStep(AuthStep { payload: msg_b })).await;
        let Body::AuthStep(vc) = self.recv().await else {
            panic!("want viewer_confirm")
        };
        let ok = match h.on_viewer_confirm(&vc.payload) {
            Ok(hc) => {
                self.send(Body::AuthStep(AuthStep {
                    payload: hc.to_vec(),
                }))
                .await;
                true
            }
            Err(_) => false,
        };
        otp.finish_attempt(lease, ok, Instant::now());
        self.send(Body::AuthResult(AuthResult { ok })).await;
        ok
    }

    async fn grant(&mut self, perms: Permissions) {
        self.grant_codecs(perms, vec![CodecId::Vp9 as i32]).await;
    }

    async fn grant_codecs(&mut self, perms: Permissions, codecs: Vec<i32>) {
        self.grant_with_clipboard(perms, codecs, false, false).await;
    }

    async fn grant_with_clipboard(
        &mut self,
        perms: Permissions,
        codecs: Vec<i32>,
        clip_files: bool,
        clip_image: bool,
    ) {
        self.send(Body::ConsentPending(ConsentPending {
            expires_in_ms: 60_000,
        }))
        .await;
        self.send(Body::SessionGrant(SessionGrant {
            host_keyboard: None,
            capture_preferences: false,
            permissions: perms.bits(),
            session_id: vec![9; 16],
            host_label: "host\u{202e}box".into(),
            displays: vec![Display {
                id: 0,
                width: 1280,
                height: 720,
                x: 0,
                y: 0,
                scale_milli: 1000,
                primary: true,
            }],
            active_display: 0,
            codecs,
            secure_desktop: false,
            clip_image,
            service_host: vec![5; 32],
            clip_files,
            transfer_limits_v2: false,
            screen_drop: false,
            screen_drop_only: false,
        }))
        .await;
    }

    async fn send_video(&self, p: &EncodedPacket) {
        let mut s = self.conn.open_uni().await.unwrap();
        let mut hb = [0u8; VIDEO_HEADER_LEN];
        VideoHeader {
            codec: p.codec as u8,
            flags: if p.keyframe { video_flags::KEY } else { 0 },
            display: 0,
            config_epoch: p.config_epoch,
            seq: p.seq,
            capture_ts_us: p.capture_ts_us,
            width: p.width,
            height: p.height,
            payload_len: p.data.len() as u32,
        }
        .write(&mut hb);
        s.write_all(&preface(StreamKind::Video)).await.unwrap();
        s.write_all(&hb).await.unwrap();
        s.write_all(&p.data).await.unwrap();
        s.shutdown().await.unwrap();
    }
}

/// Phase(Authenticating) → AwaitingConsent → Granted → Active.
async fn expect_active(h: &mut ViewerHandle) {
    assert!(matches!(
        next_ev(h).await,
        ViewerEvent::Phase(ConnectPhase::Authenticating)
    ));
    assert!(matches!(
        next_ev(h).await,
        ViewerEvent::Phase(ConnectPhase::AwaitingConsent { expires_in }) if expires_in == Duration::from_secs(60)
    ));
    match next_ev(h).await {
        ViewerEvent::Granted {
            session,
            host_label,
            host_fingerprint,
            displays,
            active,
            service_host,
            ..
        } => {
            assert_eq!(session.0, [9; 16]);
            assert_eq!(service_host, Some(DeviceId([5; 32])));
            assert_eq!(host_label, "hostbox"); // bidi override stripped
            assert_eq!(host_fingerprint, device(HOST).fingerprint());
            assert_eq!(displays.len(), 1);
            assert_eq!(active, 0);
        }
        e => panic!("want Granted, got {e:?}"),
    }
    assert!(matches!(
        next_ev(h).await,
        ViewerEvent::Phase(ConnectPhase::Active)
    ));
}

#[tokio::test]
async fn host_keyboard_is_only_an_optional_hint() {
    use rc_core::KeyboardFamily;
    for (wire, expected) in [
        (None, None),
        (Some(HostKeyboard::Mac as i32), Some(KeyboardFamily::Mac)),
        (
            Some(HostKeyboard::WindowsLinux as i32),
            Some(KeyboardFamily::WindowsLinux),
        ),
        (Some(99), None),
    ] {
        let (mut otp, code) = otp_manager();
        let (viewer, host) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
        let mut h = start_viewer(viewer, &code, Permissions::VIEW, None);
        let mut host = Host::accept(host).await;
        assert!(host.auth(&mut otp).await);
        host.send(Body::SessionGrant(SessionGrant {
            session_id: vec![9; 16],
            permissions: (Permissions::VIEW | Permissions::INPUT).bits(),
            codecs: vec![CodecId::Vp9 as i32],
            host_keyboard: wire,
            ..Default::default()
        }))
        .await;
        assert!(matches!(
            next_ev(&mut h).await,
            ViewerEvent::Phase(ConnectPhase::Authenticating)
        ));
        assert!(matches!(
            next_ev(&mut h).await,
            ViewerEvent::Granted { host_keyboard, permissions, .. }
                if host_keyboard == expected && permissions == Permissions::VIEW
        ));
        assert!(matches!(
            next_ev(&mut h).await,
            ViewerEvent::Phase(ConnectPhase::Active)
        ));
    }
}

/// Real VP9: 4 frames (seq 1 = keyframe) with barcode seq 0..3.
fn encoded_frames() -> Vec<EncodedPacket> {
    let mut cap = SyntheticCapturer::new(1280, 720, 30, PixelFormat::I420);
    cap.start(
        0,
        CaptureOpts {
            max_fps: 30,
            with_cursor: true,
        },
    )
    .unwrap();
    let mut enc = rc_codec::make_encoder(&EncoderConfig {
        codec: Codec::Vp9,
        width: 1280,
        height: 720,
        fps: 30,
        bitrate_bps: 2_000_000,
    })
    .unwrap();
    let mut out = Vec::new();
    while out.len() < 4 {
        if let CaptureEvent::Frame(f) = cap.next(Duration::from_secs(1)).unwrap()
            && let Some(mut p) = enc.encode(&f, false).unwrap()
        {
            p.seq = out.len() as u64 + 1;
            p.config_epoch = 1;
            out.push(p);
        }
    }
    assert!(out[0].keyframe && !out[1].keyframe);
    out
}

#[tokio::test]
async fn handshake_success_then_host_bye() {
    // B11-TAILACL: this viewer offers [Pinned, Otp, Tailnet]; a host without Tailscale rules
    // (an older one: Tailnet unknown to it) picks Otp as before
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    // UI may pass the code with spaces / hyphen
    let typed = format!("{} {}-", &code[..4], &code[4..]);
    let mut h = start_viewer(v, &typed, Permissions::VIEW, Some(device(HOST)));
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    assert!(otp.current(Instant::now()).is_none(), "OTP consumed");
    host.grant(Permissions::VIEW).await;
    expect_active(&mut h).await;
    // Ping arrives right after the grant
    assert!(matches!(
        host.recv().await,
        Body::Ping(_) | Body::VideoFeedback(_)
    ));
    host.send(Body::Bye(Bye {
        reason: ByeReason::Kicked as i32,
        retry_after_ms: 0,
    }))
    .await;
    assert_eq!(closed(&mut h).await, CloseReason::Kicked);
}

#[tokio::test]
async fn pinned_without_otp() {
    // host picks Pinned: no AuthStep at all, then the usual consent/grant
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let mut h = start_viewer(v, "", Permissions::VIEW, Some(device(HOST)));
    let mut host = Host::accept(hc).await;
    host.hello().await;
    host.send_raw(&Host::server_hello(AuthMethod::Pinned, 0))
        .await;
    host.send(Body::AuthResult(rc_proto::AuthResult { ok: true }))
        .await;
    host.grant(Permissions::VIEW).await;
    expect_active(&mut h).await;
    assert!(matches!(
        host.recv().await,
        Body::Ping(_) | Body::VideoFeedback(_)
    ));

    // B11-TAILACL: no OTP typed = no Otp offered; the host no longer pins us. A host without
    // Tailscale rules (older) answers Bye{Policy}, a newer one Bye{OtpRequired}: both mean
    // "type the OTP" (a notice, OtpRequired), nothing more is sent
    for bye in [ByeReason::Policy, ByeReason::OtpRequired] {
        let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
        let mut h = start_viewer(v, "", Permissions::VIEW, Some(device(HOST)));
        let mut host = Host::accept(hc).await;
        let Body::ClientHello(ch) = host.recv().await else {
            panic!("hello")
        };
        let offered = |m: AuthMethod| ch.methods.contains(&(m as i32));
        assert!(!offered(AuthMethod::Otp), "no OTP typed: none offered");
        assert!(offered(AuthMethod::Pinned) && offered(AuthMethod::Tailnet));
        let b = Bye {
            reason: bye as i32,
            retry_after_ms: 0,
        };
        host.send(Body::Bye(b)).await;
        let mut notices = vec![];
        let reason = loop {
            match next_ev(&mut h).await {
                ViewerEvent::Notice(n) => notices.push(n),
                ViewerEvent::Closed(r) => break r,
                _ => {}
            }
        };
        assert_eq!(reason, CloseReason::OtpRequired, "{bye:?}");
        assert!(notices.iter().any(|n| n.contains("one-time password")));
        let next = rc_proto::read_frame(&mut host.r, 4096).await;
        assert!(!matches!(next, Ok(Some(_))), "nothing after the refusal");
    }

    // a host picking Otp that was not offered is a downgrade: refused, no AuthStep
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let mut h = start_viewer(v, "", Permissions::VIEW, Some(device(HOST)));
    let mut host = Host::accept(hc).await;
    host.hello().await;
    host.send_raw(&Host::server_hello(AuthMethod::Otp, 0)).await;
    assert_eq!(closed(&mut h).await, CloseReason::ProtocolError);
    let next = rc_proto::read_frame(&mut host.r, 4096).await;
    assert!(!matches!(next, Ok(Some(_))), "no AuthStep");

    // unknown host off the tailnet + empty OTP: refused locally, nothing sent
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let mut h = start_viewer(v, "", Permissions::VIEW, None);
    assert_eq!(closed(&mut h).await, CloseReason::OtpRequired);
    assert!(hc.accept_bi().await.is_err(), "nothing sent");
}

/// B11-TAILACL: a host whose Tailscale rule lets us in picks Tailnet: no AuthStep, then the
/// grant (with or without its consent prompt).
#[tokio::test]
async fn tailnet_rule_without_otp() {
    for otp in ["", "12345678"] {
        let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
        let mut h = start_viewer(v, otp, Permissions::VIEW, Some(device(HOST)));
        let mut host = Host::accept(hc).await;
        host.hello().await;
        host.send_raw(&Host::server_hello(AuthMethod::Tailnet, 0))
            .await;
        host.send(Body::AuthResult(rc_proto::AuthResult { ok: true }))
            .await;
        host.grant(Permissions::VIEW).await;
        expect_active(&mut h).await;
        assert!(matches!(
            host.recv().await,
            Body::Ping(_) | Body::VideoFeedback(_)
        ));
    }
}

/// B11-TAILACL review fix: a host this viewer does not know gets the Tailscale rule only on a
/// dial the dialer checked was a tailnet one, and only with no OTP typed; an OTP typed is never
/// traded for it (SPAKE2 also proves who the host is). Not checked + no OTP: nothing is sent.
#[tokio::test]
async fn unknown_host_gets_tailnet_only_when_checked_and_no_otp_typed() {
    for (otp, checked, want) in [
        ("", true, Some(vec![AuthMethod::Tailnet])),
        ("12345678", true, Some(vec![AuthMethod::Otp])),
        ("12345678", false, Some(vec![AuthMethod::Otp])),
        ("", false, None),
    ] {
        let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
        let mut h = start_viewer_on(v, otp, Permissions::VIEW, None, checked);
        let Some(want) = want else {
            assert_eq!(closed(&mut h).await, CloseReason::OtpRequired);
            assert!(hc.accept_bi().await.is_err(), "nothing sent");
            continue;
        };
        let mut host = Host::accept(hc).await;
        let Body::ClientHello(ch) = host.recv().await else {
            panic!("hello")
        };
        let want: Vec<i32> = want.into_iter().map(|m| m as i32).collect();
        assert_eq!(ch.methods, want, "{otp:?} checked={checked}");
        // and a host picking Tailnet after an OTP was typed is a downgrade: refused
        if !otp.is_empty() {
            host.send_raw(&Host::server_hello(AuthMethod::Tailnet, 0))
                .await;
            assert_eq!(closed(&mut h).await, CloseReason::ProtocolError);
        }
    }
}

/// B10-VP9: a host that grants a codec the viewer did not offer (an older host's [H264] to a
/// VP9-only viewer, or anything unknown) ends the session as a version mismatch.
#[tokio::test]
async fn grant_with_a_codec_we_lack_is_a_version_mismatch() {
    let lacking: Vec<i32> = [CodecId::H264 as i32, 3] // 3 = AV1, reserved
        .into_iter()
        .filter(|&id| !rc_codec::CODECS.iter().any(|&c| c as i32 == id))
        .collect();
    for id in lacking {
        let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
        let mut h = start_viewer(v, "", Permissions::VIEW, Some(device(HOST)));
        let mut host = Host::accept(hc).await;
        host.hello().await;
        host.send_raw(&Host::server_hello(AuthMethod::Pinned, 0))
            .await;
        host.send(Body::AuthResult(rc_proto::AuthResult { ok: true }))
            .await;
        host.grant_codecs(Permissions::VIEW, vec![id]).await;
        assert_eq!(closed(&mut h).await, CloseReason::VersionMismatch, "{id}");
    }
}

#[tokio::test]
async fn wrong_otp_fails() {
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let wrong: String = code
        .chars()
        .map(|c| if c == '0' { '1' } else { '0' })
        .collect();
    let mut h = start_viewer(v, &wrong, Permissions::VIEW, None);
    let mut host = Host::accept(hc).await;
    assert!(!host.auth(&mut otp).await);
    assert_eq!(closed(&mut h).await, CloseReason::AuthFailed);
}

#[tokio::test]
async fn relayed_pake_fails() {
    // the two ends see different TLS exporters (PAKE relayed between two connections)
    let (v, hc) = mem_pair_split_exporter(device(VIEWER), device(HOST));
    let (mut otp, code) = otp_manager();
    let mut h = start_viewer(v, &code, Permissions::VIEW, None);
    let mut host = Host::accept(hc).await;
    assert!(!host.auth(&mut otp).await);
    assert_eq!(closed(&mut h).await, CloseReason::AuthFailed);
}

#[tokio::test]
async fn reflected_msg_a_fails() {
    // a host that does not know the OTP reflects msg_a back as msg_b
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (_, code) = otp_manager();
    let mut h = start_viewer(v, &code, Permissions::VIEW, None);
    let mut host = Host::accept(hc).await;
    host.hello().await;
    host.send_raw(&Host::server_hello(AuthMethod::Otp, 0)).await;
    let Body::AuthStep(msg_a) = host.recv().await else {
        panic!()
    };
    host.send(Body::AuthStep(msg_a)).await; // reflect msg_a
    // viewer must not send a confirm for a bad msg_b; it just fails
    assert_eq!(closed(&mut h).await, CloseReason::AuthFailed);
}

#[tokio::test]
async fn host_key_mismatch() {
    let (v, hc) = mem_pair(device(VIEWER), device(3), NetProfile::default());
    let mut h = start_viewer(v, "12345678", Permissions::VIEW, Some(device(HOST)));
    assert!(matches!(
        next_ev(&mut h).await,
        ViewerEvent::Phase(ConnectPhase::Authenticating)
    ));
    assert_eq!(closed(&mut h).await, CloseReason::HostKeyMismatch);
    assert!(hc.accept_bi().await.is_err(), "no stream opened");
}

#[tokio::test]
async fn bad_otp_input_fails_locally() {
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let mut h = start_viewer(v, "12ab5678", Permissions::VIEW, None);
    assert_eq!(closed(&mut h).await, CloseReason::AuthFailed);
    assert!(hc.accept_bi().await.is_err(), "nothing sent");
}

#[tokio::test]
async fn rate_limited() {
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let mut h = start_viewer(v, "12345678", Permissions::VIEW, None);
    let mut host = Host::accept(hc).await;
    host.hello().await;
    host.send_raw(&Host::server_hello(AuthMethod::Unspecified, 3000))
        .await;
    assert_eq!(
        closed(&mut h).await,
        CloseReason::RateLimited {
            retry_after_ms: 3000
        }
    );
}

#[tokio::test]
async fn method_downgrade_rejected() {
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let mut h = start_viewer(v, "12345678", Permissions::VIEW, None);
    let mut host = Host::accept(hc).await;
    host.hello().await;
    host.send_raw(&Host::server_hello(AuthMethod::Pinned, 0))
        .await;
    assert_eq!(closed(&mut h).await, CloseReason::ProtocolError);
}

#[tokio::test]
async fn denied_and_cancel_during_consent() {
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let mut h = start_viewer(v, &code, Permissions::VIEW, None);
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    host.send(Body::Bye(Bye {
        reason: ByeReason::Denied as i32,
        retry_after_ms: 0,
    }))
    .await;
    assert_eq!(closed(&mut h).await, CloseReason::Denied);

    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let mut h = start_viewer(v, &code, Permissions::VIEW, None);
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    host.send(Body::ConsentPending(ConsentPending {
        expires_in_ms: 60_000,
    }))
    .await;
    next_ev(&mut h).await; // Authenticating
    next_ev(&mut h).await; // AwaitingConsent
    h.commands.send(ViewerCommand::Close).await.unwrap();
    assert_eq!(closed(&mut h).await, CloseReason::LocalClose);
}

#[tokio::test]
async fn out_of_order_frames_are_reordered() {
    let pkts = encoded_frames();
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let mut h = start_viewer(v, &code, Permissions::VIEW, None);
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    host.grant(Permissions::VIEW).await;
    expect_active(&mut h).await;

    // arrival order 2, 3, 1, 4 (1 comes within the 100 ms window)
    host.send_video(&pkts[1]).await;
    host.send_video(&pkts[2]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    host.send_video(&pkts[0]).await;
    host.send_video(&pkts[3]).await;

    let want = 3; // barcode seq of the last frame
    timeout(
        T,
        h.frames.wait_for(|f| {
            f.as_ref()
                .and_then(|f| rc_testkit::read_barcode(f))
                .is_some_and(|b| b.0 == want)
        }),
    )
    .await
    .expect("frame 4 decoded")
    .unwrap();
    // decoding out of order would break the codec's references and count drops
    tokio::time::sleep(Duration::from_millis(600)).await;
    let st = h.stats.borrow().clone();
    assert_eq!(st.dropped, 0);
    // no keyframe request on a clean (reordered) stream
    loop {
        match host.recv().await {
            Body::RequestKeyframe(_) => panic!("unexpected RequestKeyframe"),
            Body::VideoFeedback(fb) if fb.last_seq == 4 => break,
            Body::Ping(p) => {
                host.send(Body::Pong(Pong {
                    id: p.id,
                    t_us: p.t_us,
                }))
                .await
            }
            _ => {}
        }
    }
    h.commands.send(ViewerCommand::Close).await.unwrap();
    assert!(matches!(host.recv_app().await, Body::Bye(_)));
    assert_eq!(closed(&mut h).await, CloseReason::LocalClose);
}

#[tokio::test]
async fn gap_requests_keyframe() {
    let pkts = encoded_frames();
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let mut h = start_viewer(v, &code, Permissions::VIEW, None);
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    host.grant(Permissions::VIEW).await;
    expect_active(&mut h).await;

    host.send_video(&pkts[0]).await;
    timeout(T, h.frames.wait_for(Option::is_some))
        .await
        .unwrap()
        .unwrap();
    // seq 2 is lost; 3, 4, 5 overflow the 2-frame reorder buffer
    for seq in 3..=5 {
        let mut p = pkts[1].clone();
        p.seq = seq;
        host.send_video(&p).await;
    }
    assert!(matches!(host.recv_app().await, Body::RequestKeyframe(_)));
    assert!(
        !h.frames.has_changed().unwrap(),
        "P-frames after a gap are not decoded"
    );

    // a fresh keyframe resumes decoding
    let mut k = pkts[0].clone();
    k.seq = 6;
    host.send_video(&k).await;
    timeout(T, h.frames.changed()).await.unwrap().unwrap();
    host.conn.close(close_code::SHUTDOWN, b"");
    assert_eq!(closed(&mut h).await, CloseReason::Shutdown);
}

#[tokio::test]
async fn mouse_moves_are_coalesced_and_release_all_sent() {
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let mut h = start_viewer(v, &code, Permissions::VIEW | Permissions::INPUT, None);
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    host.grant(Permissions::VIEW | Permissions::INPUT).await;
    expect_active(&mut h).await;

    let mut input = timeout(T, host.conn.accept_uni()).await.unwrap().unwrap();
    let mut pre = [0u8; 4];
    input.read_exact(&mut pre).await.unwrap();
    assert_eq!(parse_preface(pre).unwrap(), StreamKind::Input);

    // current-thread runtime: the viewer's input task sees this whole burst at once
    let mv = |i: u16| InputEvent::PointerAbs {
        display: 0,
        x: i,
        y: i,
    };
    for i in 0..50 {
        h.input.try_send(mv(i)).unwrap();
    }
    h.input
        .try_send(InputEvent::Button {
            button: MouseButton::Left,
            down: true,
        })
        .unwrap();
    for i in 100..150 {
        h.input.try_send(mv(i)).unwrap();
    }
    h.input
        .try_send(InputEvent::Button {
            button: MouseButton::Left,
            down: false,
        })
        .unwrap();

    let mut got = Vec::new();
    while let Some(b) = timeout(T, read_frame(&mut input, limits::INPUT_MSG))
        .await
        .unwrap()
        .unwrap()
    {
        let m: InputMsg = decode(&b).unwrap();
        got.push((m.seq, m.ev.unwrap()));
        if got.len() == 4 {
            // closing earlier may drop input that is still queued
            h.commands.send(ViewerCommand::Close).await.unwrap();
        }
    }
    let want = vec![
        (
            1,
            Ev::PointerAbs(PointerAbs {
                display: 0,
                x: 49,
                y: 49,
            }),
        ),
        (
            2,
            Ev::Button(rc_proto::Button {
                button: 1,
                down: true,
            }),
        ),
        (
            3,
            Ev::PointerAbs(PointerAbs {
                display: 0,
                x: 149,
                y: 149,
            }),
        ),
        (
            4,
            Ev::Button(rc_proto::Button {
                button: 1,
                down: false,
            }),
        ),
        (5, Ev::ReleaseAll(ReleaseAll {})), // last, before FIN
    ];
    assert_eq!(got, want);
    assert!(matches!(host.recv_app().await, Body::Bye(_)));
    assert_eq!(closed(&mut h).await, CloseReason::LocalClose);
}

#[tokio::test]
async fn input_dropped_without_permission() {
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let mut h = start_viewer(v, &code, Permissions::VIEW | Permissions::INPUT, None);
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    host.grant(Permissions::VIEW).await; // INPUT not granted
    expect_active(&mut h).await;
    for _ in 0..2000 {
        let _ = h.input.try_send(InputEvent::Scroll { dx: 0, dy: 120 });
        tokio::task::yield_now().await;
    }
    assert!(
        timeout(Duration::from_millis(200), host.conn.accept_uni())
            .await
            .is_err(),
        "no input stream without INPUT"
    );
    // INPUT granted later opens the stream
    host.send(Body::PermissionChange(PermissionChange {
        permissions: (Permissions::VIEW | Permissions::INPUT).bits(),
    }))
    .await;
    assert!(matches!(
        next_ev(&mut h).await,
        ViewerEvent::PermissionsChanged(p) if p.contains(Permissions::INPUT)
    ));
    assert!(timeout(T, host.conn.accept_uni()).await.unwrap().is_ok());
    h.commands.send(ViewerCommand::Close).await.unwrap();
    assert_eq!(closed(&mut h).await, CloseReason::LocalClose);
}

/// B9 F-MEDIA: the host reset the input stream (a revoke whose re-grant reached the viewer as one
/// unchanged permission set): the failed write is followed by a new stream while INPUT holds.
#[tokio::test]
async fn input_stream_reopens_after_a_reset() {
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let mut h = start_viewer(v, &code, Permissions::VIEW | Permissions::INPUT, None);
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    host.grant(Permissions::VIEW | Permissions::INPUT).await;
    expect_active(&mut h).await;
    let mut input = timeout(T, host.conn.accept_uni()).await.unwrap().unwrap();
    input.stop(reset_code::REVOKED);
    let reopened = timeout(T, async {
        loop {
            let _ = h.input.try_send(InputEvent::Scroll { dx: 0, dy: 120 });
            tokio::select! {
                s = host.conn.accept_uni() => return s,
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }
    })
    .await
    .expect("no new input stream");
    let mut pre = [0u8; 4];
    reopened.unwrap().read_exact(&mut pre).await.unwrap();
    assert_eq!(parse_preface(pre).unwrap(), StreamKind::Input);
    h.commands.send(ViewerCommand::Close).await.unwrap();
    assert_eq!(closed(&mut h).await, CloseReason::LocalClose);
}

/// A host claiming permissions we never asked for is clamped: a malicious host cannot switch on
/// our clipboard upload or file receive. A later request widens what it may grant.
#[tokio::test]
async fn host_cannot_grant_unrequested_permissions() {
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let mut h = start_viewer(v, &code, Permissions::VIEW, None);
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    let extra = Permissions::CLIP_VIEWER_TO_HOST | Permissions::FILE_HOST_TO_VIEWER;
    host.grant(Permissions::VIEW | Permissions::INPUT | extra)
        .await;
    let granted = loop {
        if let ViewerEvent::Granted { permissions, .. } = next_ev(&mut h).await {
            break permissions;
        }
    };
    assert_eq!(granted, Permissions::VIEW);
    assert!(matches!(
        next_ev(&mut h).await,
        ViewerEvent::Phase(ConnectPhase::Active)
    ));
    let all = (Permissions::VIEW | extra).bits();
    host.send(Body::PermissionChange(PermissionChange {
        permissions: all,
    }))
    .await;
    assert!(matches!(
        next_ev(&mut h).await,
        ViewerEvent::PermissionsChanged(p) if p == Permissions::VIEW
    ));
    h.commands
        .send(ViewerCommand::RequestPermissions(
            Permissions::CLIP_VIEWER_TO_HOST,
        ))
        .await
        .unwrap();
    assert!(matches!(host.recv_app().await, Body::PermissionRequest(_)));
    host.send(Body::PermissionChange(PermissionChange {
        permissions: all,
    }))
    .await;
    assert!(matches!(
        next_ev(&mut h).await,
        ViewerEvent::PermissionsChanged(p) if p == Permissions::VIEW | Permissions::CLIP_VIEWER_TO_HOST
    ));
    h.commands.send(ViewerCommand::Close).await.unwrap();
    assert_eq!(closed(&mut h).await, CloseReason::LocalClose);
}

/// M3 cursor stream: shape once, positions after; a bad message ends the stream and clears it.
#[tokio::test]
async fn cursor_stream_reaches_handle() {
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let mut h = start_viewer(v, &code, Permissions::VIEW, None);
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    host.grant(Permissions::VIEW).await;
    expect_active(&mut h).await;

    let shape = Arc::new(rc_core::CursorShape {
        width: 1,
        height: 1,
        hot_x: 0,
        hot_y: 0,
        bgra: vec![9, 9, 9, 255].into(),
    });
    let at = |x| rc_core::CursorState {
        display: 0,
        pos: Some((x, 5)),
        shape: Some(shape.clone()),
    };
    let mut s = host.conn.open_uni().await.unwrap();
    s.write_all(&preface(StreamKind::Cursor)).await.unwrap();
    for (x, with_shape) in [(1, true), (2, false)] {
        write_frame(&mut s, &encode(&cursor_from_core(&at(x), with_shape)))
            .await
            .unwrap();
        let got = timeout(
            T,
            h.cursor
                .wait_for(|c| c.as_ref().and_then(|c| c.pos) == Some((x, 5))),
        )
        .await
        .expect("cursor update")
        .unwrap()
        .clone();
        assert_eq!(got, Some(at(x)), "shape kept from the first message");
    }
    let mut bad = cursor_from_core(&at(3), false);
    bad.display = 300;
    write_frame(&mut s, &encode(&bad)).await.unwrap();
    timeout(T, h.cursor.wait_for(Option::is_none))
        .await
        .expect("cleared")
        .unwrap();
    h.commands.send(ViewerCommand::Close).await.unwrap();
    assert_eq!(closed(&mut h).await, CloseReason::LocalClose);
}

/// A host that did not grant `clip_image` may not open a ClipboardImage stream.
#[tokio::test]
async fn clipboard_image_without_negotiation_is_a_protocol_error() {
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let want = Permissions::VIEW | Permissions::CLIP_HOST_TO_VIEWER;
    let mut h = start_viewer(v, &code, want, None);
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    host.grant(want).await; // clip_image: false
    expect_active(&mut h).await;
    let mut s = host.conn.open_uni().await.unwrap();
    s.write_all(&preface(StreamKind::ClipboardImage))
        .await
        .unwrap();
    let b = encode(&rc_proto::ClipboardImage {
        png: vec![1],
        seq: 0,
    });
    write_frame(&mut s, &b).await.unwrap();
    assert_eq!(closed(&mut h).await, CloseReason::ProtocolError);
}

/// Text and images; an image is "no text", like arboard.
#[derive(Default)]
struct MemClip(
    std::sync::Mutex<(
        String,
        Option<rc_core::ClipImage>,
        Option<Vec<std::path::PathBuf>>,
    )>,
    std::sync::Mutex<Vec<Instant>>,
    std::sync::atomic::AtomicBool,
);
impl rc_core::Clipboard for MemClip {
    fn get_text(&self) -> Option<String> {
        Some(self.0.lock().unwrap().0.clone())
    }
    fn set_text(&self, t: &str) -> bool {
        *self.0.lock().unwrap() = (t.into(), None, None);
        true
    }
    fn get_image(&self) -> Option<Option<rc_core::ClipImage>> {
        Some(self.0.lock().unwrap().1.clone())
    }
    fn set_image(&self, i: &rc_core::ClipImage) -> bool {
        if self.2.load(std::sync::atomic::Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(150));
        }
        self.1.lock().unwrap().push(Instant::now());
        *self.0.lock().unwrap() = (String::new(), Some(i.clone()), None);
        true
    }
    fn get_files(&self) -> Option<Option<Vec<std::path::PathBuf>>> {
        Some(self.0.lock().unwrap().2.clone())
    }
    fn set_files(&self, f: &[std::path::PathBuf]) -> bool {
        let joined = f
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        *self.0.lock().unwrap() = (joined, None, Some(f.to_vec()));
        true
    }
    fn supports_files(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn viewer_coalesces_a_burst_of_clipboard_images() {
    check_image_cooldown(false).await;
}

#[tokio::test]
async fn local_copy_discards_pending_remote_image() {
    check_image_cooldown(true).await;
}

async fn check_image_cooldown(local_copy: bool) {
    use rc_core::Clipboard as _;
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let clip = Arc::new(MemClip::default());
    clip.2.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut want = Permissions::VIEW | Permissions::CLIP_HOST_TO_VIEWER;
    if local_copy {
        want |= Permissions::CLIP_VIEWER_TO_HOST;
    }
    let (mut h, side) = viewer_channels();
    let cfg = ViewerConfig {
        preferences: Default::default(),
        preferences_key: None,
        want,
        label: "test viewer".into(),
        expected_host: None,
        transfer: rc_transfer::TransferConfig {
            clipboard: Some(clip.clone()),
            ..Default::default()
        },
        unattended: false,
        tailnet_checked: false,
    };
    tokio::spawn(run_viewer(
        v,
        Zeroizing::new(code),
        cfg,
        Box::new(rc_codec::make_decoder),
        side,
    ));
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    host.grant_with_clipboard(want, vec![CodecId::Vp9 as i32], false, true)
        .await;
    expect_active(&mut h).await;
    let source = Arc::new(MemClip::default());
    let mut sync = rc_transfer::ClipSync::new(source.clone());
    sync.images = true;
    sync.baseline().await;
    let last = if local_copy { 1 } else { 10 };
    for seq in 1..=last {
        source.set_image(&rc_core::ClipImage {
            width: 1,
            height: 1,
            rgba: vec![seq as u8, 0, 0, 255],
        });
        assert!(rc_transfer::send_clip(&*host.conn, seq, sync.poll().await.unwrap()).await);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    timeout(T, async {
        while clip
            .get_image()
            .flatten()
            .is_none_or(|i| i.rgba[0] != last as u8)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("latest image applied");
    if !local_copy {
        let writes = clip.1.lock().unwrap();
        assert!(writes.len() >= 2);
        for pair in writes.windows(2) {
            assert!(pair[1].duration_since(pair[0]) >= Duration::from_millis(640));
        }
        return;
    }

    // The next remote image waits for the cooldown. A local copy during that wait wins.
    source.set_image(&rc_core::ClipImage {
        width: 1,
        height: 1,
        rgba: vec![11, 0, 0, 255],
    });
    assert!(rc_transfer::send_clip(&*host.conn, 11, sync.poll().await.unwrap()).await);
    let writes_before_copy = clip.1.lock().unwrap().len();
    clip.set_text("local copy");
    tokio::time::sleep(Duration::from_millis(750)).await;
    assert_eq!(clip.1.lock().unwrap().len(), writes_before_copy);
    assert_eq!(clip.get_text().as_deref(), Some("local copy"));
}

/// A 0.1.12 host (grant without clip_image): text crosses both ways, and the viewer never opens
/// a ClipboardImage stream, even with an image copied. (Kept under PEER_TIMEOUT.)
#[tokio::test]
async fn text_only_host_gets_text_and_never_an_image_stream() {
    use rc_core::Clipboard as _;
    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let clip = Arc::new(MemClip::default());
    clip.set_text("viewer before");
    let want =
        Permissions::VIEW | Permissions::CLIP_HOST_TO_VIEWER | Permissions::CLIP_VIEWER_TO_HOST;
    let (mut h, side) = viewer_channels();
    let cfg = ViewerConfig {
        preferences: Default::default(),
        preferences_key: None,
        want,
        label: "test viewer".into(),
        expected_host: None,
        transfer: rc_transfer::TransferConfig {
            clipboard: Some(clip.clone()),
            ..Default::default()
        },
        unattended: false,
        tailnet_checked: false,
    };
    tokio::spawn(run_viewer(
        v,
        Zeroizing::new(code),
        cfg,
        Box::new(rc_codec::make_decoder),
        side,
    ));
    let mut host = Host::accept(hc).await;
    assert!(host.auth(&mut otp).await);
    host.grant(want).await; // clip_image: false
    expect_active(&mut h).await;

    // host → viewer text, as 0.1.12 sends it
    let mut s = host.conn.open_uni().await.unwrap();
    s.write_all(&preface(StreamKind::Clipboard)).await.unwrap();
    let b = encode(&ClipboardText {
        text: "from old host".into(),
        seq: 0,
    });
    write_frame(&mut s, &b).await.unwrap();
    s.shutdown().await.unwrap();
    let got = || clip.get_text().unwrap();
    timeout(T, async {
        while got() != "from old host" {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("host → viewer");

    // viewer → host: an image is copied (two polls), then text; only the text comes
    clip.set_image(&rc_core::ClipImage {
        width: 1,
        height: 1,
        rgba: vec![1, 2, 3, 4],
    });
    tokio::time::sleep(Duration::from_millis(1300)).await;
    clip.set_text("from viewer");
    let m = timeout(T, async {
        loop {
            let mut s = host.conn.accept_uni().await.unwrap();
            let mut pre = [0u8; 4];
            s.read_exact(&mut pre).await.unwrap();
            match parse_preface(pre).unwrap() {
                StreamKind::ClipboardImage => panic!("image stream to a text-only host"),
                StreamKind::Clipboard => {
                    let b = read_frame(&mut s, limits::CLIPBOARD_MSG)
                        .await
                        .unwrap()
                        .unwrap();
                    break decode::<ClipboardText>(&b).unwrap();
                }
                _ => {} // input
            }
        }
    })
    .await
    .expect("viewer text");
    assert_eq!((m.text.as_str(), m.seq), ("from viewer", 0));
}

/// A 0.1.15 host (SessionGrant with `clip_files: false`): viewer never sends `ClipboardFiles`
/// when files are copied, and rejects an unnegotiated `ClipboardFiles` from that host.
#[tokio::test]
async fn old_host_without_clip_files_gets_no_clip_files_and_cannot_send_them() {
    check_unnegotiated_files(true, false).await;

    // Unnegotiated tagged FileOffer { clip_seq != 0 } from a 0.1.15 host is ALSO a ProtocolError
    let want = Permissions::all().normalize();
    let (v2, hc2) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp2, code2) = otp_manager();
    let mut h2 = start_viewer(v2, &code2, want, None);
    let mut host2 = Host::accept(hc2).await;
    assert!(host2.auth(&mut otp2).await);
    host2.grant(want).await; // clip_files: false
    expect_active(&mut h2).await;
    host2
        .send(Body::FileOffer(rc_proto::FileOffer {
            id: 2,
            name: "a.txt".into(),
            size: 1,
            blake3: vec![0; 32],
            clip_seq: 1,
            ..Default::default()
        }))
        .await;
    assert_eq!(closed(&mut h2).await, CloseReason::ProtocolError);
}

#[tokio::test]
async fn host_cannot_grant_file_clipboard_without_local_staging() {
    check_unnegotiated_files(false, true).await;
}

async fn check_unnegotiated_files(local_files: bool, host_files: bool) {
    use rc_core::Clipboard as _;
    let dir = std::env::temp_dir().join(format!(
        "rc-viewer-clipfiles-{}-{local_files}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    if !local_files {
        std::fs::write(dir.join("clip"), b"blocked").unwrap();
    }
    let f = dir.join("doc.txt");
    std::fs::write(&f, b"hi").unwrap();

    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let clip = Arc::new(MemClip::default());
    clip.set_text("viewer before");
    let want = Permissions::all().normalize();
    let (mut h, side) = viewer_channels();
    let cfg = ViewerConfig {
        preferences: Default::default(),
        preferences_key: None,
        want,
        label: "test viewer".into(),
        expected_host: None,
        transfer: rc_transfer::TransferConfig {
            clipboard: Some(clip.clone()),
            receive_dir: Some(dir.join("rx")),
            clip_dir: Some(dir.join("clip")),
            ..Default::default()
        },
        unattended: false,
        tailnet_checked: false,
    };
    tokio::spawn(run_viewer(
        v,
        Zeroizing::new(code),
        cfg,
        Box::new(rc_codec::make_decoder),
        side,
    ));
    let mut host = Host::accept(hc).await;
    let (ch_raw, ch) = host.hello_msg().await;
    assert_eq!(ch.clip_files, local_files);
    if !local_files {
        std::fs::remove_file(dir.join("clip")).unwrap();
    }
    assert!(host.auth_after_hello(&ch_raw, &mut otp).await);
    host.grant_with_clipboard(want, vec![CodecId::Vp9 as i32], host_files, false)
        .await;
    expect_active(&mut h).await;

    tokio::time::sleep(Duration::from_millis(700)).await;
    clip.set_files(std::slice::from_ref(&f));

    // Only legacy ClipboardText arrives (accompanying path text), never ClipboardFiles on Control
    let no_clip_files = tokio::time::timeout(Duration::from_millis(1200), async {
        loop {
            match host.recv().await {
                Body::ClipboardFiles(_) => panic!("sent ClipboardFiles without negotiation"),
                Body::FileOffer(o) if o.clip_seq != 0 => {
                    panic!("sent tagged FileOffer without negotiation")
                }
                _ => {}
            }
        }
    })
    .await;
    assert!(no_clip_files.is_err());

    // Unnegotiated ClipboardFiles from the host is a ProtocolError
    host.send(Body::ClipboardFiles(rc_proto::ClipboardFiles {
        drop_at: None,
        seq: 1,
        roots: vec!["a.txt".into()],
        dirs: vec![],
        files: 1,
        bytes: 1,
    }))
    .await;
    assert_eq!(closed(&mut h).await, CloseReason::ProtocolError);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn viewer_clipboard_files_replacement_guard_switch_toggle_and_sender_cancel() {
    use rc_core::Clipboard as _;
    let dir = std::env::temp_dir().join(format!(
        "rc-viewer-clipguard-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let rx_dir = dir.join("rx");
    let clip_dir = dir.join("clip");
    std::fs::create_dir_all(&rx_dir).unwrap();
    let src_file = dir.join("viewer-src.txt");
    std::fs::write(&src_file, b"viewer outgoing").unwrap();

    let (v, hc) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let clip = Arc::new(MemClip::default());
    clip.set_text("viewer initial");
    let want = Permissions::all().normalize();
    let (mut h, side) = viewer_channels();
    let cfg = ViewerConfig {
        preferences: Default::default(),
        preferences_key: None,
        want,
        label: "test viewer".into(),
        expected_host: None,
        transfer: rc_transfer::TransferConfig {
            clipboard: Some(clip.clone()),
            receive_dir: Some(rx_dir.clone()),
            clip_dir: Some(clip_dir.clone()),
            clip_send_off: true, // receive-only initially
            clip_recv_off: false,
        },
        unattended: false,
        tailnet_checked: false,
    };
    tokio::spawn(run_viewer(
        v,
        Zeroizing::new(code),
        cfg,
        Box::new(rc_codec::make_decoder),
        side,
    ));
    let mut host = Host::accept(hc).await;
    let (ch_raw, ch) = host.hello_msg().await;
    assert!(ch.clip_files && ch.transfer_limits_v2);
    assert!(host.auth_after_hello(&ch_raw, &mut otp).await);
    host.send(Body::ConsentPending(ConsentPending {
        expires_in_ms: 60_000,
    }))
    .await;
    host.send(Body::SessionGrant(SessionGrant {
        host_keyboard: None,
        capture_preferences: false,
        permissions: want.bits(),
        session_id: vec![9; 16],
        host_label: "host\u{202e}box".into(),
        displays: vec![Display {
            id: 0,
            width: 1280,
            height: 720,
            x: 0,
            y: 0,
            scale_milli: 1000,
            primary: true,
        }],
        active_display: 0,
        codecs: vec![CodecId::Vp9 as i32],
        secure_desktop: false,
        clip_image: true,
        service_host: vec![5; 32],
        clip_files: true,
        transfer_limits_v2: false,
        screen_drop: false,
        screen_drop_only: false,
    }))
    .await;
    expect_active(&mut h).await;

    // 1) Batch A (seq=1) -> replaced by Batch B (seq=2), stale/0 manifests ignored, then local
    // copy on viewer BEFORE Batch B completes -> Batch B discarded and local copy preserved!
    host.send(Body::ClipboardFiles(ClipboardFiles {
        drop_at: None,
        seq: 1,
        roots: vec!["a.txt".into()],
        dirs: vec![],
        files: 1,
        bytes: 4,
    }))
    .await;
    host.send(Body::FileOffer(FileOffer {
        id: 2,
        name: "a.txt".into(),
        size: 4,
        blake3: vec![0x11; 32],
        clip_seq: 1,
        ..Default::default()
    }))
    .await;
    assert!(matches!(host.recv_app().await, Body::FileAccept(a) if a.id == 2));

    host.send(Body::ClipboardFiles(ClipboardFiles {
        drop_at: None,
        seq: 2,
        roots: vec!["b.txt".into()],
        dirs: vec![],
        files: 1,
        bytes: 4,
    }))
    .await;
    assert!(matches!(host.recv_app().await, Body::FileCancel(c) if c.id == 2));

    // Stale/zero manifests must not cancel seq=2
    for bad in [0, 1] {
        host.send(Body::ClipboardFiles(ClipboardFiles {
            drop_at: None,
            seq: bad,
            roots: vec!["stale.txt".into()],
            dirs: vec![],
            files: 1,
            bytes: 4,
        }))
        .await;
    }
    let b_payload = b"BBBB";
    let mut b_hash = [0u8; 32];
    // Known BLAKE3 of b"BBBB": compute via Files or empty file (`size: 0` has well-known BLAKE3!)
    // Actually let's test seq=2 with a 0-byte file whose BLAKE3 is exact:
    b_hash.copy_from_slice(&[
        0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc, 0xc9,
        0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca, 0xe4, 0x1f,
        0x32, 0x62,
    ]);
    let _ = b_payload;
    host.send(Body::ClipboardFiles(ClipboardFiles {
        drop_at: None,
        seq: 3,
        roots: vec!["b.txt".into()],
        dirs: vec![],
        files: 1,
        bytes: 0,
    }))
    .await;
    host.send(Body::FileOffer(FileOffer {
        id: 4,
        name: "b.txt".into(),
        size: 0,
        blake3: b_hash.to_vec(),
        clip_seq: 3,
        ..Default::default()
    }))
    .await;
    assert!(matches!(host.recv_app().await, Body::FileAccept(a) if a.id == 4));

    // User copies locally on viewer (in receive-only mode!) before stream finishes
    clip.set_text("viewer local wins");
    if let Ok(mut fs) = host.conn.open_uni().await {
        let _ = fs.write_all(&preface(StreamKind::File)).await;
        let _ = write_frame(&mut fs, &encode(&FileData { id: 4, offset: 0 })).await;
        let _ = fs.shutdown().await;
    }
    let reply = host.recv_app().await;
    assert!(
        matches!(&reply, Body::FileDone(d) if d.id == 4 && d.ok)
            || matches!(&reply, Body::FileCancel(c) if c.id == 4),
        "expected FileDone(4) or FileCancel(4), got {reply:?}"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(clip.get_text().unwrap(), "viewer local wins");
    assert_eq!(clip.get_files(), Some(None));

    // 2) Toggling `receive: false` mid-batch cancels active offer and deletes stage
    host.send(Body::ClipboardFiles(ClipboardFiles {
        drop_at: None,
        seq: 4,
        roots: vec!["mid.txt".into()],
        dirs: vec![],
        files: 1,
        bytes: 8,
    }))
    .await;
    host.send(Body::FileOffer(FileOffer {
        id: 6,
        name: "mid.txt".into(),
        size: 8,
        blake3: vec![0x22; 32],
        clip_seq: 4,
        ..Default::default()
    }))
    .await;
    assert!(matches!(host.recv_app().await, Body::FileAccept(a) if a.id == 6));
    h.clipboard_sync.send_replace(Some((true, false)));
    assert!(matches!(host.recv_app().await, Body::FileCancel(c) if c.id == 6));
    h.clipboard_sync.send_replace(Some((true, true)));

    // 3) The viewer can cancel the outgoing batch by sequence without touching clipboard sync.
    tokio::time::sleep(Duration::from_millis(650)).await; // baseline poll
    clip.set_files(std::slice::from_ref(&src_file));
    let out_seq = loop {
        if let Body::ClipboardFiles(cf) = host.recv_app().await {
            break cf.seq;
        }
    };
    let outgoing =
        clipboard_status(&mut h, rc_core::DataDirection::ViewerToHost, out_seq, false).await;
    assert_eq!((outgoing.roots, outgoing.bytes, outgoing.done), (1, 15, 0));
    h.commands
        .send(ViewerCommand::CancelClipboardFiles {
            direction: rc_core::DataDirection::ViewerToHost,
            seq: out_seq,
        })
        .await
        .unwrap();
    let saw_batch_cancel = timeout(T, async {
        loop {
            if let Body::ClipboardFilesCancel(c) = host.recv_app().await
                && c.seq == out_seq
            {
                break true;
            }
        }
    })
    .await
    .expect("ClipboardFilesCancel sent");
    assert!(saw_batch_cancel);

    let stage_dirs = std::fs::read_dir(&clip_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_type().is_ok_and(|t| t.is_dir())
                && e.file_name().to_str().is_some_and(|n| n.starts_with("p-"))
        })
        .flat_map(|p| std::fs::read_dir(p.path()).into_iter().flatten().flatten())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .count();
    assert_eq!(stage_dirs, 0, "no leftover stage directories");
    assert!(std::fs::read_dir(&rx_dir).unwrap().next().is_none());

    // The incoming result is Done only after the clipboard has the published paths.
    host.send(Body::ClipboardFiles(ClipboardFiles {
        drop_at: None,
        seq: 5,
        roots: vec!["ready".into()],
        dirs: vec!["ready".into()],
        files: 0,
        bytes: 0,
    }))
    .await;
    let result = clipboard_status(&mut h, rc_core::DataDirection::HostToViewer, 5, true).await;
    assert_eq!(result.state, rc_core::TransferState::Done);
    assert!(clip.get_files().unwrap().unwrap()[0].is_dir());

    h.commands.send(ViewerCommand::Close).await.unwrap();
    assert_eq!(closed(&mut h).await, CloseReason::LocalClose);
    let _ = std::fs::remove_dir_all(&dir);
}

async fn clipboard_status(
    h: &mut rc_core::ViewerHandle,
    direction: rc_core::DataDirection,
    seq: u64,
    complete: bool,
) -> rc_core::ClipboardFileStatus {
    loop {
        match next_ev(h).await {
            ViewerEvent::ClipboardFiles(status)
                if status.direction == direction
                    && status.seq == seq
                    && status.state.is_final() == complete =>
            {
                return status;
            }
            ViewerEvent::Closed(reason) => {
                panic!("session closed before clipboard status: {reason:?}")
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn old_host_does_not_negotiate_sound_or_receive_new_controls() {
    let (v, h) = mem_pair(device(VIEWER), device(HOST), NetProfile::default());
    let (mut otp, code) = otp_manager();
    let want = Permissions::VIEW | Permissions::AUDIO;
    let mut handle = start_viewer(v, &code, want, None);
    let mut old = Host::accept(h).await;
    let (raw, hello) = old.hello_msg().await;
    assert!(hello.opus_v1);
    assert_eq!(hello.want_permissions, want.bits());
    assert!(old.auth_after_hello(&raw, &mut otp).await);
    old.grant(want).await; // Ignore a reserved bit even if the old endpoint echoes it.
    loop {
        if let ViewerEvent::Granted {
            permissions,
            sound_supported,
            ..
        } = next_ev(&mut handle).await
        {
            assert_eq!(permissions, Permissions::VIEW);
            assert!(!sound_supported);
            break;
        }
    }
    handle
        .commands
        .send(ViewerCommand::RequestPermissions(Permissions::AUDIO))
        .await
        .unwrap();
    handle
        .commands
        .send(ViewerCommand::RequestPermissions(Permissions::INPUT))
        .await
        .unwrap();
    assert!(matches!(old.recv_app().await, Body::PermissionRequest(req)
        if req.permissions == Permissions::INPUT.bits()));
    handle.commands.send(ViewerCommand::Close).await.unwrap();
    assert!(matches!(old.recv_app().await, Body::Bye(_)));
}
