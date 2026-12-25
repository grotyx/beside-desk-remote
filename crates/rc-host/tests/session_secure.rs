//! B6-SECDESK: the secure desktop (sign-in screen, lock screen, UAC prompts) and Ctrl+Alt+Del,
//! only for an unattended session of a device whose access profile allows it, and only on media
//! that can follow it (the service's SYSTEM agent). Everyone else keeps pause + notice.
//! Own test binary: `rc_core::platform_status()` is process-wide.

#[path = "session_common.rs"]
mod common;

use bytes::Bytes;
use common::*;
use rc_core::{
    AuditEvent, CloseReason, Codec, ConnStats, ConnectPhase, Connection, DeviceAccess, DeviceId,
    EncodedPacket, HostCommand, NetError, PeerInfo, Permissions, PinLookup, PinStore, RecvStream,
    SendStream, UnattendedLock, UnattendedStore, ViewerCommand, ViewerEvent, ViewerHandle,
    platform_status, viewer_channels,
};
use rc_testkit::{NetProfile, device, mem_pair};
use rc_viewer::{ViewerConfig, run_viewer};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use zeroize::Zeroizing;

const PW: &str = "unattended secret 1";
const VI: Permissions = Permissions::VIEW.union(Permissions::INPUT);

/// The tests change platform_status(): one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn record() -> Vec<u8> {
    static R: OnceLock<Zeroizing<Vec<u8>>> = OnceLock::new();
    R.get_or_init(|| rc_auth::unattended_record(PW).unwrap())
        .to_vec()
}

/// Unattended access on with PW.
#[derive(Default)]
struct Store(Mutex<UnattendedLock>);

impl UnattendedStore for Store {
    fn record(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        Ok(Some(Zeroizing::new(record())))
    }
    fn set_record(&self, _r: Option<&[u8]>) -> Result<(), String> {
        Ok(())
    }
    fn lockout(&self) -> Result<UnattendedLock, String> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn save_lockout(&self, l: &UnattendedLock) -> Result<(), String> {
        *self.0.lock().unwrap() = l.clone();
        Ok(())
    }
}

/// device(1) pinned with this access profile.
struct Pins(DeviceAccess);

impl PinLookup for Pins {
    fn is_pinned(&self, peer: &DeviceId) -> bool {
        *peer == device(1)
    }
    fn access(&self, peer: &DeviceId) -> Option<DeviceAccess> {
        self.is_pinned(peer).then(|| self.0.clone().normalize())
    }
}

impl PinStore for Pins {
    fn remember(&self, _peer: &DeviceId, _label: &str) -> Result<(), String> {
        Ok(())
    }
}

/// `bit` = the device's "secure desktop" access; `can` = the media can follow (service agent).
fn host(bit: bool, can: bool, consent: Arc<dyn rc_core::ConsentPrompt>) -> Rig {
    host_max(bit, can, consent, 1)
}

fn host_max(bit: bool, can: bool, consent: Arc<dyn rc_core::ConsentPrompt>, max: u8) -> Rig {
    let access = DeviceAccess {
        permissions: VI,
        sound_allowed: true,
        secure_desktop: bit,
        ..Default::default()
    };
    let r = rig_sessions(
        consent,
        Arc::new(Pins(access)),
        Default::default(),
        Arc::new(Store::default()),
        max,
    );
    r.media.secure_ok.store(can, Ordering::SeqCst);
    r
}

/// mem_pair host side that counts the streams the host opens (= video frames: no cursor,
/// clipboard or files here).
struct Counted(Arc<dyn Connection>, Arc<AtomicUsize>);

#[async_trait::async_trait]
impl Connection for Counted {
    fn peer(&self) -> &PeerInfo {
        self.0.peer()
    }
    fn local_id(&self) -> DeviceId {
        self.0.local_id()
    }
    fn export_keying_material(
        &self,
        l: &[u8],
        c: &[u8],
        out: &mut [u8; 32],
    ) -> Result<(), NetError> {
        self.0.export_keying_material(l, c, out)
    }
    async fn open_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.0.open_bi().await
    }
    async fn accept_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.0.accept_bi().await
    }
    async fn open_uni(&self) -> Result<SendStream, NetError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.open_uni().await
    }
    async fn accept_uni(&self) -> Result<RecvStream, NetError> {
        self.0.accept_uni().await
    }
    fn stats(&self) -> ConnStats {
        self.0.stats()
    }
    fn close(&self, code: u32, reason: &[u8]) {
        self.0.close(code, reason)
    }
    fn max_datagram_size(&self) -> Option<usize> {
        self.0.max_datagram_size()
    }

    async fn closed(&self) -> NetError {
        self.0.closed().await
    }
}

fn keyframe() -> EncodedPacket {
    EncodedPacket {
        display: 0,
        codec: Codec::H264,
        seq: 0,
        config_epoch: 0,
        capture_ts_us: 0,
        keyframe: true,
        width: 1280,
        height: 720,
        data: Bytes::from_static(b"\0\0\0\x01x"),
    }
}

/// The real rc-viewer in unattended mode. -> (handle, the host offered the secure desktop)
async fn connect(r: &Rig) -> (ViewerHandle, bool) {
    let mut h = dial(r, Default::default()).await;
    let secure = granted(&mut h).await;
    (h, secure)
}

/// Starts the real rc-viewer in unattended mode; `frames` counts what the host sends it.
async fn dial(r: &Rig, frames: Arc<AtomicUsize>) -> ViewerHandle {
    dial_want(r, frames, VI).await
}

async fn dial_want(r: &Rig, frames: Arc<AtomicUsize>, want: Permissions) -> ViewerHandle {
    let (v, hc) = mem_pair(device(1), device(2), NetProfile::default());
    r.conns.send(Arc::new(Counted(hc, frames))).await.unwrap();
    let (h, side) = viewer_channels();
    let cfg = ViewerConfig {
        preferences: rc_core::ViewPreferences {
            sound: rc_core::SoundPreferences {
                muted: true,
                ..Default::default()
            },
            ..Default::default()
        },
        preferences_key: None,
        want,
        label: "unattended viewer".into(),
        expected_host: Some(device(2)),
        unattended: true,
        transfer: Default::default(),
        tailnet_checked: false,
    };
    tokio::spawn(run_viewer(
        v,
        Zeroizing::new(PW.into()),
        cfg,
        Box::new(rc_codec::make_decoder),
        side,
    ));
    h
}

/// -> the host offered the secure desktop
async fn granted(h: &mut ViewerHandle) -> bool {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match h.events.recv().await.expect("events") {
                ViewerEvent::SecureDesktop => return true,
                ViewerEvent::Phase(ConnectPhase::Active) => return false,
                ViewerEvent::Closed(c) => panic!("closed: {c:?}"),
                _ => {}
            }
        }
    })
    .await
    .expect("grant")
}

async fn closed(h: &mut ViewerHandle) -> CloseReason {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let ViewerEvent::Closed(c) = h.events.recv().await.expect("events") {
                return c;
            }
        }
    })
    .await
    .expect("closed")
}

fn switches(r: &Rig) -> Vec<bool> {
    r.events()
        .iter()
        .filter_map(|e| match e {
            AuditEvent::DesktopSwitch { secure, .. } => Some(*secure),
            _ => None,
        })
        .collect()
}

fn violations(r: &Rig) -> usize {
    r.events()
        .iter()
        .filter(|e| matches!(e, AuditEvent::ProtocolViolation { .. }))
        .count()
}

#[tokio::test]
async fn locked_pc_unattended_session_sees_and_controls_the_secure_desktop() {
    let _one = SERIAL.lock().await;
    platform_status().send_modify(|s| s.secure_desktop = true); // locked before the connect
    let r = host(true, true, Arc::new(NeverConsent));
    let (h, secure) = connect(&r).await;
    assert!(secure, "grant says secure_desktop");
    assert_eq!(r.media.follow.lock().unwrap().as_slice(), &[true]);
    // already on the lock screen at the start: recorded once, after the session start
    eventually(|| switches(&r) == [true]).await;
    let ev = r.events();
    let start = ev
        .iter()
        .position(|e| matches!(e, AuditEvent::SessionStart { .. }));
    let sw = ev
        .iter()
        .position(|e| matches!(e, AuditEvent::DesktopSwitch { .. }));
    assert!(start < sw, "{ev:?}");
    assert!(
        !r.host.status.borrow().sessions[0].input_paused,
        "not paused"
    );

    // control on the lock screen, then Ctrl+Alt+Del: audited before it is sent
    h.input.send(KEY_A).await.unwrap();
    eventually(|| r.media.injected.lock().unwrap().contains(&KEY_A)).await;
    h.commands
        .send(ViewerCommand::SecureAttention)
        .await
        .unwrap();
    eventually(|| r.media.sas.load(Ordering::SeqCst) == 1).await;
    assert!(
        r.events()
            .iter()
            .any(|e| matches!(e, AuditEvent::SecureAttention { .. }))
    );
    // a second press at once is throttled, not a violation
    h.commands
        .send(ViewerCommand::SecureAttention)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(r.media.sas.load(Ordering::SeqCst), 1);

    // signed in: the switch back is recorded too
    platform_status().send_modify(|s| s.secure_desktop = false);
    eventually(|| switches(&r) == [true, false]).await;

    // session over: the agent goes back to pausing on the secure desktop
    let id = r.host.status.borrow().sessions[0].id;
    r.host
        .commands
        .send(HostCommand::EndSession(id))
        .await
        .unwrap();
    eventually(|| r.media.follow.lock().unwrap().as_slice() == [true, false]).await;
    assert_eq!(violations(&r), 0);
}

#[tokio::test]
async fn no_access_bit_or_no_service_means_pause_and_no_ctrl_alt_del() {
    let _one = SERIAL.lock().await;
    platform_status().send_modify(|s| s.secure_desktop = false);
    for (bit, can) in [(false, true), (true, false)] {
        let r = host(bit, can, Arc::new(NeverConsent));
        let (mut h, secure) = connect(&r).await;
        assert!(!secure, "bit {bit} media {can}");
        // the profile is checked before the media is asked
        let asked: &[bool] = if bit { &[true] } else { &[] };
        assert_eq!(r.media.follow.lock().unwrap().as_slice(), asked);

        platform_status().send_modify(|s| s.secure_desktop = true);
        eventually(|| {
            r.host
                .status
                .borrow()
                .sessions
                .first()
                .is_some_and(|s| s.input_paused)
        })
        .await;
        assert!(switches(&r).is_empty(), "nothing shown, nothing to record");

        // Ctrl+Alt+Del from a session not granted it: ended as a violation, nothing sent
        h.commands
            .send(ViewerCommand::SecureAttention)
            .await
            .unwrap();
        assert_eq!(closed(&mut h).await, CloseReason::PermissionViolation);
        assert_eq!(r.media.sas.load(Ordering::SeqCst), 0);
        assert_eq!(violations(&r), 1);
        platform_status().send_modify(|s| s.secure_desktop = false);
    }
}

#[tokio::test]
async fn attended_session_never_follows_even_for_an_allowed_device() {
    let _one = SERIAL.lock().await;
    platform_status().send_modify(|s| s.secure_desktop = false);
    let mut r = host(true, true, grant(VI));
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, VI).await;
    res.expect("auth ok");
    let g = v.until_grant().await.expect("granted");
    assert!(!g.secure_desktop, "OTP + consent: never the secure desktop");
    assert!(r.media.follow.lock().unwrap().is_empty());
    v.send(rc_proto::control::Body::SecureAttention(
        rc_proto::SecureAttention {},
    ))
    .await;
    eventually(|| violations(&r) == 1).await;
    assert_eq!(r.media.sas.load(Ordering::SeqCst), 0);
}

fn refused(r: &Rig) -> bool {
    r.events()
        .iter()
        .any(|e| matches!(e, AuditEvent::Consent { granted: None, .. }))
}

fn started(r: &Rig) -> bool {
    r.events()
        .iter()
        .any(|e| matches!(e, AuditEvent::SessionStart { .. }))
}

/// B7-SECFIX: the service's agent injects as SYSTEM (no UIPI between it and elevated windows), so
/// that host takes only devices allowed on the secure desktop, and only while it can follow it.
#[tokio::test]
async fn system_input_host_takes_only_devices_allowed_on_the_secure_desktop() {
    let _one = SERIAL.lock().await;
    platform_status().send_modify(|s| s.secure_desktop = false);
    for (bit, can) in [(false, true), (true, false)] {
        let r = host(bit, can, Arc::new(NeverConsent));
        r.media.secure_only.store(true, Ordering::SeqCst);
        let mut h = dial(&r, Default::default()).await;
        assert_eq!(
            closed(&mut h).await,
            CloseReason::Policy,
            "bit {bit} media {can}"
        );
        assert!(!started(&r), "bit {bit} media {can}");
        assert_eq!(
            refused(&r),
            !bit,
            "a device without the bit: refusal audited"
        );
    }

    // A code generated before switching the backend to service mode is still refused.
    let mut r = host(true, true, grant(VI));
    let otp = r.otp().await;
    r.media.secure_only.store(true, Ordering::SeqCst);
    let (_, res) = Viewer::connect_sound(r.dial().await, &otp, VI | Permissions::AUDIO).await;
    let why = res.expect_err("OTP refused before authentication");
    assert_eq!(bye(&Some(why)), Some(rc_proto::ByeReason::Policy as i32));
    assert!(!started(&r));

    // the device allowed on the secure desktop gets in
    let r = host(true, true, Arc::new(NeverConsent));
    r.media.secure_only.store(true, Ordering::SeqCst);
    let mut viewer = dial_want(&r, Default::default(), VI | Permissions::AUDIO).await;
    let (permissions, sound_supported) = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(ViewerEvent::Granted {
                permissions,
                sound_supported,
                ..
            }) = viewer.events.recv().await
            {
                break (permissions, sound_supported);
            }
        }
    })
    .await
    .expect("sign-in service session");
    assert_eq!(permissions, VI);
    assert!(!sound_supported);
    assert!(granted(&mut viewer).await);
}

/// B7-SECFIX: the media follows the secure desktop for one session; another session sharing it
/// gets no frame while the secure desktop is up, then resumes with a keyframe.
#[tokio::test]
async fn only_the_secure_session_gets_frames_of_the_secure_desktop() {
    let _one = SERIAL.lock().await;
    platform_status().send_modify(|s| s.secure_desktop = false);
    let mut r = host_max(true, true, grant(VI), 2);
    let a = Arc::new(AtomicUsize::new(0));
    let mut ha = dial(&r, a.clone()).await;
    assert!(granted(&mut ha).await, "unattended + allowed: follows");
    eventually(|| r.media.video.lock().unwrap().len() == 1).await;

    // a second session of the same device, by OTP + consent: never follows
    let otp = r.otp().await;
    let b = Arc::new(AtomicUsize::new(0));
    let (v, hc) = mem_pair(device(1), device(2), NetProfile::default());
    r.conns
        .send(Arc::new(Counted(hc, b.clone())))
        .await
        .unwrap();
    let (mut vb, res) = Viewer::connect(v, &otp, VI).await;
    res.expect("auth ok");
    assert!(!vb.until_grant().await.expect("granted").secure_desktop);
    eventually(|| r.media.video.lock().unwrap().len() == 2).await;
    let send = |i: usize| {
        let tx = r.media.video.lock().unwrap()[i].1.clone();
        async move { tx.send(keyframe()).await.unwrap() }
    };

    platform_status().send_modify(|s| s.secure_desktop = true);
    send(0).await;
    send(1).await;
    eventually(|| a.load(Ordering::SeqCst) == 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(b.load(Ordering::SeqCst), 0, "no secure-desktop frame");

    platform_status().send_modify(|s| s.secure_desktop = false);
    send(1).await;
    eventually(|| b.load(Ordering::SeqCst) == 1).await;
}

/// B7-SECFIX: following is counted; it stops when the last session that follows ends.
#[tokio::test]
async fn following_stops_with_the_last_secure_session() {
    let _one = SERIAL.lock().await;
    platform_status().send_modify(|s| s.secure_desktop = false);
    let r = host_max(true, true, Arc::new(NeverConsent), 2);
    let (_h1, s1) = connect(&r).await;
    let (_h2, s2) = connect(&r).await;
    assert!(s1 && s2);
    let ids: Vec<_> = r
        .host
        .status
        .borrow()
        .sessions
        .iter()
        .map(|s| s.id)
        .collect();
    let end = |id| r.host.commands.send(HostCommand::EndSession(id));
    end(ids[0]).await.unwrap();
    eventually(|| r.host.status.borrow().sessions.len() == 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(r.media.follow.lock().unwrap().as_slice(), &[true, true]);
    end(ids[1]).await.unwrap();
    eventually(|| r.media.follow.lock().unwrap().as_slice() == [true, true, false]).await;
}
