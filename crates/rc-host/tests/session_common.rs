//! Shared rig for the session_* tests: host on one end of mem_pair, a scripted viewer (real rc-auth) on the other.
#![allow(dead_code)]

use rc_auth::{EXPORTER_LABEL, OtpPolicy, RatePolicy, Transcript, ViewerOtp};
use rc_core::{
    AuditEvent, Connection, ConsentDecision, ConsentPrompt, ConsentRequest, DisplayInfo,
    EncodedPacket, HostCommand, HostHandle, InputError, InputEvent, MediaBackend, MediaError,
    NetError, NoPins, Permissions, PinStore, RecvStream, SendStream, SessionId, VideoCtl,
    VideoStart,
};
use rc_host::{HostDeps, HostPolicy, spawn_host};
use rc_proto::control::Body;
use rc_proto::{AuthMethod, StreamKind};
use rc_testkit::{AutoConsent, FakeClock, MemAudit, NetProfile, device, mem_pair};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

type Selected = Result<Option<Arc<dyn MediaBackend>>, MediaError>;
#[derive(Default)]
pub struct FakeMedia {
    view_steps: Mutex<std::collections::VecDeque<tokio::sync::oneshot::Receiver<Selected>>>,
    pub attempts: Mutex<Vec<tokio::time::Instant>>,
    pub input_checks: AtomicUsize,
    pub injected: Mutex<Vec<InputEvent>>,
    pub activity: std::sync::atomic::AtomicU64,
    pub activity_reads: AtomicUsize,
    pub before_inject: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    pub unguarded_input: std::sync::atomic::AtomicBool,
    pub focus: AtomicUsize,
    pub releases: AtomicUsize,
    /// true = input_supported() false (a ScreenCast-only Wayland portal)
    pub view_only: std::sync::atomic::AtomicBool,
    /// One sender per start_video call, with the display it was started on.
    pub video: Mutex<Vec<(u8, mpsc::Sender<EncodedPacket>)>>,
    pub fail_video: Mutex<Option<(u8, usize)>>,
    pub empty_video: Mutex<Option<u8>>,
    /// M3-MON: None = one 1280x720 display.
    pub layout: Mutex<Option<Vec<DisplayInfo>>>,
    pub stable_display: Mutex<Option<u8>>,
    pub hang_layout: std::sync::atomic::AtomicBool,
    pub hung_probes: AtomicUsize,
    pub ctls: Mutex<Vec<VideoCtl>>,
    /// B5-HEADLESS: true = displays() fails with NoDisplay (no monitor attached).
    pub no_display: std::sync::atomic::AtomicBool,
    /// B6-SECDESK: true = can follow the secure desktop (the service's SYSTEM agent).
    pub secure_ok: std::sync::atomic::AtomicBool,
    /// B6-SECDESK: every secure_desktop(follow) call, in order.
    pub follow: Mutex<Vec<bool>>,
    /// B6-SECDESK: Ctrl+Alt+Del sent.
    pub sas: AtomicUsize,
    /// B7-SECFIX: input runs as SYSTEM (the service's agent).
    pub secure_only: std::sync::atomic::AtomicBool,
    /// B9 F-MEDIA: true = the host user stopped sharing (displays() fails with PermissionDenied).
    pub sharing_stopped: std::sync::atomic::AtomicBool,
    /// B9 F-MEDIA: session_end() calls (the last session ended).
    pub session_ends: AtomicUsize,
}

impl FakeMedia {
    pub fn next_view(&self) -> tokio::sync::oneshot::Sender<Selected> {
        let (send, recv) = tokio::sync::oneshot::channel();
        self.view_steps.lock().unwrap().push_back(recv);
        send
    }
}

#[async_trait::async_trait]
impl MediaBackend for FakeMedia {
    async fn authorized_view(&self) -> Selected {
        self.attempts
            .lock()
            .unwrap()
            .push(tokio::time::Instant::now());
        let step = self.view_steps.lock().unwrap().pop_front();
        match step {
            Some(step) => step.await.expect("scripted media result"),
            None => Ok(None),
        }
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>, MediaError> {
        if self.hang_layout.load(Ordering::SeqCst) {
            self.hung_probes.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        }
        if self.sharing_stopped.load(Ordering::SeqCst) {
            return Err(MediaError::PermissionDenied("test".into()));
        }
        if self.no_display.load(Ordering::SeqCst) {
            return Err(MediaError::NoDisplay("test".into()));
        }
        if let Some(l) = self.layout.lock().unwrap().clone() {
            return Ok(l);
        }
        Ok(vec![DisplayInfo {
            id: 0,
            width: 1280,
            height: 720,
            x: 0,
            y: 0,
            scale_milli: 1000,
            primary: true,
        }])
    }
    fn stable_display(&self) -> Option<u8> {
        *self.stable_display.lock().unwrap()
    }

    async fn start_video(
        &self,
        cfg: VideoStart,
    ) -> Result<mpsc::Receiver<EncodedPacket>, MediaError> {
        if let Some((id, remaining)) = &mut *self.fail_video.lock().unwrap()
            && *id == cfg.display
            && *remaining > 0
        {
            *remaining -= 1;
            return Err(MediaError::NoDisplay("test start failure".into()));
        }
        let (tx, rx) = mpsc::channel(2);
        if *self.empty_video.lock().unwrap() != Some(cfg.display) {
            self.video.lock().unwrap().push((cfg.display, tx));
        }
        Ok(rx)
    }
    async fn video_ctl(&self, ctl: VideoCtl) -> Result<(), MediaError> {
        self.ctls.lock().unwrap().push(ctl);
        Ok(())
    }
    fn supports_guarded_drop(&self) -> bool {
        !self.unguarded_input.load(Ordering::SeqCst)
    }
    async fn begin_drop(&self, _: rc_core::DropPoint) -> Option<(u64, rc_core::PointerActivity)> {
        let serial = self.activity.load(Ordering::SeqCst);
        self.activity_reads.fetch_add(1, Ordering::SeqCst);
        Some((
            self.focus.load(Ordering::SeqCst) as u64,
            rc_core::PointerActivity { serial, at: None },
        ))
    }
    async fn click_drop(
        &self,
        at: rc_core::DropPoint,
        target: u64,
        activity: rc_core::PointerActivity,
    ) -> bool {
        if self.focus.load(Ordering::SeqCst) as u64 != target
            || self.activity.load(Ordering::SeqCst) != activity.serial
        {
            return false;
        }
        let _ = self
            .inject(InputEvent::PointerAbs {
                display: at.display,
                x: at.x,
                y: at.y,
            })
            .await;
        for down in [true, false] {
            let _ = self
                .inject(InputEvent::Button {
                    button: rc_core::MouseButton::Left,
                    down,
                })
                .await;
        }
        true
    }
    async fn paste_drop(&self, target: u64, activity: rc_core::PointerActivity) -> bool {
        if self.focus.load(Ordering::SeqCst) as u64 != target
            || self.activity.load(Ordering::SeqCst) != activity.serial
        {
            return false;
        }
        let modifier = if cfg!(target_os = "macos") {
            0xe3
        } else {
            0xe0
        };
        for (usage, down) in [
            (modifier, true),
            (0x19, true),
            (0x19, false),
            (modifier, false),
        ] {
            if self.inject(InputEvent::Key { usage, down }).await.is_err() {
                return false;
            }
        }
        true
    }
    async fn inject(&self, ev: InputEvent) -> Result<(), InputError> {
        if let Some(probe) = self.before_inject.lock().unwrap().as_ref() {
            probe();
        }
        self.injected.lock().unwrap().push(ev);
        Ok(())
    }
    async fn release_all(&self) -> Result<(), InputError> {
        self.releases.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn input_supported(&self) -> bool {
        self.input_checks.fetch_add(1, Ordering::SeqCst);
        !self.view_only.load(Ordering::SeqCst)
    }
    async fn secure_desktop(&self, follow: bool) -> bool {
        self.follow.lock().unwrap().push(follow);
        follow && self.secure_ok.load(Ordering::SeqCst)
    }
    async fn send_sas(&self) -> Result<(), InputError> {
        self.sas.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn secure_sessions_only(&self) -> bool {
        self.secure_only.load(Ordering::SeqCst)
    }
    async fn session_end(&self) {
        self.session_ends.fetch_add(1, Ordering::SeqCst);
    }
}

/// Never answers (the UI left the prompt open).
pub struct NeverConsent;

#[async_trait::async_trait]
impl ConsentPrompt for NeverConsent {
    async fn ask(&self, _req: ConsentRequest) -> ConsentDecision {
        std::future::pending().await
    }
}

pub fn grant(p: Permissions) -> Arc<dyn ConsentPrompt> {
    Arc::new(AutoConsent(ConsentDecision::Grant {
        permissions: p,
        remember: false,
    }))
}

/// B11-TAILACL: rules in memory; `broken` = unreadable (the host must then apply none).
#[derive(Default)]
pub struct MemRules {
    pub rules: Mutex<rc_core::TailnetRules>,
    pub broken: std::sync::atomic::AtomicBool,
    pub reads: AtomicUsize,
    pub before_write: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub before_read: Mutex<Option<RulesReadHook>>,
}

type RulesReadHook = Box<dyn Fn(usize) + Send>;

impl rc_core::TailnetRuleStore for MemRules {
    fn rules(&self) -> Result<rc_core::TailnetRules, String> {
        let reads = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(hook) = self.before_read.lock().unwrap().as_ref() {
            hook(reads);
        }
        if self.broken.load(Ordering::SeqCst) {
            return Err("corrupt".into());
        }
        Ok(self.rules.lock().unwrap().clone())
    }
    fn set_rules(&self, r: &rc_core::TailnetRules) -> Result<(), String> {
        if let Some(hook) = self.before_write.lock().unwrap().take() {
            hook();
        }
        *self.rules.lock().unwrap() = r.clone();
        Ok(())
    }
}

type AuditHook = Box<dyn FnOnce() + Send>;

#[derive(Default)]
pub struct SessionAudit {
    log: MemAudit,
    pub before_pin_reverted: Mutex<Option<AuditHook>>,
}

impl std::ops::Deref for SessionAudit {
    type Target = MemAudit;

    fn deref(&self) -> &Self::Target {
        &self.log
    }
}

impl rc_core::AuditSink for SessionAudit {
    fn append(&self, event: AuditEvent) -> Result<(), rc_core::AuditError> {
        if matches!(
            event,
            AuditEvent::AdmissionWriteReverted { node_id: None, .. }
        ) {
            let hook = self.before_pin_reverted.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        self.log.append(event)
    }
}

pub struct Rig {
    pub host: HostHandle,
    pub conns: mpsc::Sender<Arc<dyn Connection>>,
    pub media: Arc<FakeMedia>,
    pub audit: Arc<SessionAudit>,
    pub clock: Arc<FakeClock>,
    pub task: tokio::task::JoinHandle<()>,
    /// B11-TAILACL: the host's Tailscale access rules (default: none apply).
    pub rules: Arc<MemRules>,
}

pub fn rig(consent: Arc<dyn ConsentPrompt>) -> Rig {
    rig_pins(consent, Arc::new(NoPins))
}

pub fn rig_pins(consent: Arc<dyn ConsentPrompt>, pins: Arc<dyn PinStore>) -> Rig {
    rig_full(consent, pins, Default::default())
}

pub fn rig_full(
    consent: Arc<dyn ConsentPrompt>,
    pins: Arc<dyn PinStore>,
    transfer: rc_transfer::TransferConfig,
) -> Rig {
    rig_with(consent, pins, transfer, Arc::new(rc_core::NoUnattended))
}

pub fn rig_with(
    consent: Arc<dyn ConsentPrompt>,
    pins: Arc<dyn PinStore>,
    transfer: rc_transfer::TransferConfig,
    unattended: Arc<dyn rc_core::UnattendedStore>,
) -> Rig {
    rig_sessions(consent, pins, transfer, unattended, 1)
}

/// `rig_with` taking up to `max_sessions` sessions at once.
pub fn rig_sessions(
    consent: Arc<dyn ConsentPrompt>,
    pins: Arc<dyn PinStore>,
    transfer: rc_transfer::TransferConfig,
    unattended: Arc<dyn rc_core::UnattendedStore>,
    max_sessions: u8,
) -> Rig {
    let (conns, conns_rx) = mpsc::channel(8);
    let media = Arc::new(FakeMedia::default());
    let audit = Arc::new(SessionAudit::default());
    let clock = FakeClock::new();
    let rules = Arc::new(MemRules::default());
    let deps = HostDeps {
        device_id: device(2),
        conns: conns_rx,
        media: media.clone(),
        consent,
        audit: audit.clone(),
        pins,
        clock: clock.clone(),
        transfer,
        unattended,
        tailnet_rules: rules.clone(),
    };
    let policy = HostPolicy {
        max_sessions,
        otp: OtpPolicy {
            digits: 8,
            ttl: Duration::from_secs(300),
            max_failures: 3,
        },
        rate: RatePolicy {
            base: Duration::from_secs(1),
            max: Duration::from_secs(900),
        },
        video: VideoStart {
            codec: rc_core::Codec::Vp9,
            display: 0,
            max_width: 1920,
            max_height: 1080,
            fps: 30,
            bitrate_bps: 4_000_000,
        },
        codecs: rc_codec::CODECS.to_vec(),
        host_label: "Test host".into(),
        service_host: || Some(rc_core::DeviceId([7; 32])),
        listen_addrs: vec!["127.0.0.1:47809".parse().unwrap()],
    };
    let (host, task) = spawn_host(deps, policy);
    Rig {
        host,
        conns,
        media,
        audit,
        clock,
        task,
        rules,
    }
}

impl Rig {
    pub async fn otp(&mut self) -> String {
        self.host
            .commands
            .send(HostCommand::RotateOtp)
            .await
            .unwrap();
        let s = self
            .host
            .status
            .wait_for(|s| s.otp.is_some())
            .await
            .unwrap();
        s.otp.as_ref().unwrap().code.to_string()
    }
    pub fn has_otp(&self) -> bool {
        self.host.status.borrow().otp.is_some()
    }
    /// Viewer side of a fresh mem_pair whose host side was handed to the host.
    pub async fn dial(&self) -> Arc<dyn Connection> {
        let (v, h) = mem_pair(device(1), device(2), NetProfile::default());
        self.conns.send(h).await.unwrap();
        v
    }
    pub fn hold_session_start(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        *self.audit.before_session_start.lock().unwrap() = Some(Box::new(move || {
            entered.send(()).unwrap();
            resume.recv().unwrap();
        }));
        (waiting, release)
    }

    pub async fn revoke_device(&self, peer: rc_core::DeviceId) {
        self.host
            .commands
            .send(HostCommand::RevokeDevice(peer))
            .await
            .unwrap();
        eventually(|| {
            self.events().iter().any(
                |ev| matches!(ev, AuditEvent::PinRemoved { peer: revoked } if *revoked == peer),
            )
        })
        .await;
    }

    pub fn events(&self) -> Vec<AuditEvent> {
        self.audit.events.lock().unwrap().clone()
    }
    pub fn injected(&self) -> usize {
        self.media.injected.lock().unwrap().len()
    }
    pub fn releases(&self) -> usize {
        self.media.releases.load(Ordering::SeqCst)
    }
}

pub fn wrong(otp: &str) -> String {
    if otp == "00000000" {
        "11111111"
    } else {
        "00000000"
    }
    .into()
}

/// The host's close code as the viewer sees it.
pub async fn close_code(conn: &Arc<dyn Connection>) -> u32 {
    match tokio::time::timeout(Duration::from_secs(30), conn.closed()).await {
        Ok(NetError::Closed { code, .. }) => code,
        other => panic!("not closed by host: {other:?}"),
    }
}

/// Polls `f` until true (≤ 2 s).
pub async fn eventually(mut f: impl FnMut() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition never became true");
}

pub struct Viewer {
    pub conn: Arc<dyn Connection>,
    pub tx: SendStream,
    pub rx: RecvStream,
    input: Option<(SendStream, u64)>,
    pub offer_sound: bool,
    pub host_sound: bool,
}

impl Viewer {
    pub async fn open(conn: Arc<dyn Connection>) -> Self {
        let (mut tx, rx) = conn.open_bi().await.unwrap();
        tx.write_all(&rc_proto::preface(StreamKind::Control))
            .await
            .unwrap();
        Viewer {
            conn,
            tx,
            rx,
            input: None,
            offer_sound: false,
            host_sound: false,
        }
    }

    pub async fn send(&mut self, body: Body) {
        let b = rc_proto::encode(&rc_proto::Control { body: Some(body) });
        rc_proto::write_frame(&mut self.tx, &b).await.unwrap();
    }

    pub async fn recv_raw(&mut self) -> Option<(Vec<u8>, Body)> {
        let b = rc_proto::read_frame(&mut self.rx, rc_proto::limits::CONTROL_MSG)
            .await
            .ok()??;
        let c: rc_proto::Control = rc_proto::decode(&b).ok()?;
        Some((b.to_vec(), c.body?))
    }

    /// Next control message, skipping the host's Pings.
    pub async fn recv(&mut self) -> Option<Body> {
        loop {
            match self.recv_raw().await? {
                (_, Body::Ping(_)) => continue,
                (_, b) => return Some(b),
            }
        }
    }

    pub async fn hello(&mut self, want: Permissions) -> Vec<u8> {
        self.hello_with(want, &[AuthMethod::Otp]).await
    }

    pub async fn hello_with(&mut self, want: Permissions, methods: &[AuthMethod]) -> Vec<u8> {
        self.hello_codecs(want, methods, &[rc_proto::CodecId::Vp9 as i32])
            .await
    }

    /// B10-VP9: ClientHello advertising `codecs` (empty = an older viewer, H.264 only).
    pub async fn hello_codecs(
        &mut self,
        want: Permissions,
        methods: &[AuthMethod],
        codecs: &[i32],
    ) -> Vec<u8> {
        let h = rc_proto::ClientHello {
            opus_v1: self.offer_sound,
            preferred_display: None,
            initial_quality: 0,
            version_min: 1,
            version_max: 1,
            nonce: vec![7; 32],
            methods: methods.iter().map(|m| *m as i32).collect(),
            want_permissions: want.bits(),
            viewer_label: "Viewer\u{202e}".into(),
            codecs: codecs.to_vec(),
            clip_image: false, // an older viewer
            clip_files: false,
            transfer_limits_v2: false,
            screen_drop: false,
        };
        let b = rc_proto::encode(&rc_proto::Control {
            body: Some(Body::ClientHello(h)),
        });
        rc_proto::write_frame(&mut self.tx, &b).await.unwrap();
        b
    }

    /// Full viewer handshake. Err = the message that ended it (ServerHello with retry, AuthResult{false}, Bye).
    pub async fn connect(
        conn: Arc<dyn Connection>,
        otp: &str,
        want: Permissions,
    ) -> (Self, Result<(), Body>) {
        Self::connect_methods(conn, otp, want, &[AuthMethod::Otp]).await
    }

    /// `connect` offering `methods` (the host must pick Otp).
    pub async fn connect_methods(
        conn: Arc<dyn Connection>,
        otp: &str,
        want: Permissions,
        methods: &[AuthMethod],
    ) -> (Self, Result<(), Body>) {
        let mut v = Viewer::open(conn).await;
        let r = v.auth(otp, want, methods).await;
        (v, r)
    }

    pub async fn connect_sound(
        conn: Arc<dyn Connection>,
        otp: &str,
        want: Permissions,
    ) -> (Self, Result<(), Body>) {
        let mut v = Viewer::open(conn).await;
        v.offer_sound = true;
        let r = v.auth(otp, want, &[AuthMethod::Otp]).await;
        (v, r)
    }

    #[allow(clippy::result_large_err)] // test helper: the test looks at the Body it got
    async fn auth(
        &mut self,
        otp: &str,
        want: Permissions,
        methods: &[AuthMethod],
    ) -> Result<(), Body> {
        let ch = self.hello_with(want, methods).await;
        let (sh, body) = self.recv_raw().await.expect("ServerHello");
        match &body {
            Body::ServerHello(s) if s.retry_after_ms == 0 => self.host_sound = s.opus_v1,
            _ => return Err(body),
        }
        let t = Transcript::new(&self.conn.local_id(), &self.conn.peer().device_id, &ch, &sh);
        let mut e = [0u8; 32];
        self.conn
            .export_keying_material(EXPORTER_LABEL, &t.context(), &mut e)
            .unwrap();
        let (mut st, msg_a) = ViewerOtp::start(otp, t.with_exporter(e)).unwrap();
        self.send(Body::AuthStep(rc_proto::AuthStep { payload: msg_a }))
            .await;
        let msg_b = match self.recv().await.expect("msg_b") {
            Body::AuthStep(s) => s.payload,
            other => return Err(other),
        };
        let vc = st.on_msg_b(&msg_b).unwrap();
        self.send(Body::AuthStep(rc_proto::AuthStep {
            payload: vc.to_vec(),
        }))
        .await;
        let hc = match self.recv().await.expect("host confirm") {
            Body::AuthStep(s) => s.payload,
            other => return Err(other),
        };
        st.on_host_confirm(&hc).expect("host proves the same OTP");
        match self.recv().await.expect("AuthResult") {
            Body::AuthResult(r) if r.ok => Ok(()),
            other => Err(other),
        }
    }

    /// After auth: ConsentPending, then SessionGrant (Ok) or whatever came instead (Err).
    #[allow(clippy::result_large_err)] // test helper: the test looks at the Body it got
    pub async fn until_grant(&mut self) -> Result<rc_proto::SessionGrant, Option<Body>> {
        match self.recv().await {
            Some(Body::ConsentPending(p)) => assert_eq!(p.expires_in_ms, 60_000),
            other => return Err(other),
        }
        match self.recv().await {
            Some(Body::SessionGrant(g)) => Ok(g),
            other => Err(other),
        }
    }

    pub async fn open_uni(&self, kind: StreamKind) -> SendStream {
        let mut s = self.conn.open_uni().await.unwrap();
        s.write_all(&rc_proto::preface(kind)).await.unwrap();
        s
    }

    /// Sends one event on the (lazily opened) Input stream. Err once the host revoked it.
    pub async fn input(&mut self, ev: InputEvent) -> Result<(), rc_proto::ProtoError> {
        if self.input.is_none() {
            self.input = Some((self.open_uni(StreamKind::Input).await, 0));
        }
        let (s, seq) = self.input.as_mut().unwrap();
        *seq += 1;
        let m = rc_proto::input_from_core(&ev, *seq);
        rc_proto::write_frame(s, &rc_proto::encode(&m)).await
    }
}

pub fn session_id(g: &rc_proto::SessionGrant) -> SessionId {
    SessionId(g.session_id.as_slice().try_into().unwrap())
}

pub fn bye(b: &Option<Body>) -> Option<i32> {
    match b {
        Some(Body::Bye(b)) => Some(b.reason),
        _ => None,
    }
}

pub const KEY_A: InputEvent = InputEvent::Key {
    usage: 4,
    down: true,
};
/// Host side of a mem_pair with what rc-tailnet `confirm` would have set (identity) and a path
/// the test can move.
pub struct TailConn {
    pub inner: Arc<dyn rc_core::Connection>,
    pub peer: rc_core::PeerInfo,
    pub path: Arc<Mutex<rc_core::PathKind>>,
    pub path_reads: Option<Arc<Mutex<std::collections::VecDeque<rc_core::PathKind>>>>,
}

#[async_trait::async_trait]
impl rc_core::Connection for TailConn {
    fn peer(&self) -> &rc_core::PeerInfo {
        &self.peer
    }
    fn local_id(&self) -> rc_core::DeviceId {
        self.inner.local_id()
    }
    fn export_keying_material(
        &self,
        l: &[u8],
        c: &[u8],
        out: &mut [u8; 32],
    ) -> Result<(), rc_core::NetError> {
        self.inner.export_keying_material(l, c, out)
    }
    async fn open_bi(
        &self,
    ) -> Result<(rc_core::SendStream, rc_core::RecvStream), rc_core::NetError> {
        self.inner.open_bi().await
    }
    async fn accept_bi(
        &self,
    ) -> Result<(rc_core::SendStream, rc_core::RecvStream), rc_core::NetError> {
        self.inner.accept_bi().await
    }
    async fn open_uni(&self) -> Result<rc_core::SendStream, rc_core::NetError> {
        self.inner.open_uni().await
    }
    async fn accept_uni(&self) -> Result<rc_core::RecvStream, rc_core::NetError> {
        self.inner.accept_uni().await
    }
    fn stats(&self) -> rc_core::ConnStats {
        rc_core::ConnStats {
            path: self
                .path_reads
                .as_ref()
                .and_then(|path| path.lock().unwrap().pop_front())
                .unwrap_or_else(|| *self.path.lock().unwrap()),
            ..self.inner.stats()
        }
    }
    fn close(&self, code: u32, reason: &[u8]) {
        self.inner.close(code, reason)
    }
    async fn closed(&self) -> rc_core::NetError {
        self.inner.closed().await
    }
}
