//! M4 unattended access: PinnedPassword = pin AND OPAQUE AND local enablement (decision #8),
//! persistent lockout (plan §6), revoke, host-local on/off.

#[path = "session_common.rs"]
mod common;

use common::*;
use rc_auth::{EXPORTER_LABEL, Transcript, ViewerPassword};
use rc_core::PathKind;
use rc_core::{
    AuditEvent, AuthKind, CloseReason, ConsentDecision, ConsentPrompt, ConsentRequest,
    DeviceAccess, DeviceId, HostCommand, LOCK_MS, NoUnattended, Permissions, PinLookup, PinStore,
    UnattendedLock, UnattendedStore, ViewerEvent, viewer_channels,
};
use rc_proto::control::Body;
use rc_proto::{AuthMethod, ByeReason};
use rc_testkit::{NetProfile, device, mem_pair};
use rc_viewer::{ViewerConfig, run_viewer};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

const PW: &str = "unattended secret 1";
const VI: Permissions = Permissions::VIEW.union(Permissions::INPUT);

/// One registration for the whole file (Argon2id).
fn record() -> Vec<u8> {
    static R: OnceLock<Zeroizing<Vec<u8>>> = OnceLock::new();
    R.get_or_init(|| rc_auth::unattended_record(PW).unwrap())
        .to_vec()
}

type Gate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

#[derive(Default)]
struct MemStore {
    record: Mutex<Option<Vec<u8>>>,
    lock: Mutex<UnattendedLock>,
    /// set_record applies the change, then fails (a keystore that loses the read-back or delete)
    fail: AtomicBool,
    /// the next record() says so on .0, then waits for .1 (a slow keystore read)
    gate: Mutex<Option<Gate>>,
}

impl UnattendedStore for MemStore {
    fn record(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        let gate = self.gate.lock().unwrap().take();
        if let Some((entered, wait)) = gate {
            entered.send(()).unwrap();
            wait.recv().unwrap();
        }
        Ok(self.record.lock().unwrap().clone().map(Zeroizing::new))
    }
    fn set_record(&self, r: Option<&[u8]>) -> Result<(), String> {
        *self.record.lock().unwrap() = r.map(<[u8]>::to_vec);
        if self.fail.load(SeqCst) {
            return Err("keystore failed".into());
        }
        Ok(())
    }
    fn lockout(&self) -> Result<UnattendedLock, String> {
        Ok(self.lock.lock().unwrap().clone())
    }
    fn save_lockout(&self, l: &UnattendedLock) -> Result<(), String> {
        *self.lock.lock().unwrap() = l.clone();
        Ok(())
    }
}

impl MemStore {
    fn on() -> Arc<Self> {
        let s = Arc::new(Self::default());
        *s.record.lock().unwrap() = Some(record());
        s
    }
    fn failures(&self) -> usize {
        self.lock.lock().unwrap().failures_ms.len()
    }
}

/// Pinned ids, one access profile shared by all of them and the last whois login (B6-PERMS).
#[derive(Default)]
struct MemPins(
    Mutex<Vec<DeviceId>>,
    Mutex<DeviceAccess>,
    Mutex<Option<String>>,
    Mutex<Option<Gate>>,
);
impl PinLookup for MemPins {
    fn is_pinned(&self, peer: &DeviceId) -> bool {
        self.0.lock().unwrap().contains(peer)
    }
    fn access(&self, peer: &DeviceId) -> Option<DeviceAccess> {
        self.is_pinned(peer)
            .then(|| self.1.lock().unwrap().clone().normalize())
    }
}
impl PinStore for MemPins {
    fn remember(&self, _peer: &DeviceId, _label: &str) -> Result<(), String> {
        Ok(())
    }
    fn set_access(&self, peer: &DeviceId, a: DeviceAccess) -> Result<bool, String> {
        if let Some((entered, wait)) = self.3.lock().unwrap().take() {
            entered.send(()).unwrap();
            let _ = wait.recv();
        }
        let pinned = self.is_pinned(peer);
        if pinned {
            *self.1.lock().unwrap() = a;
        }
        Ok(pinned)
    }
    fn seen_tailnet(&self, peer: &DeviceId, login: &str) -> Result<(), String> {
        if self.is_pinned(peer) {
            *self.2.lock().unwrap() = Some(login.into());
        }
        Ok(())
    }
}

impl MemPins {
    fn new() -> Arc<Self> {
        Arc::new(MemPins(
            Mutex::new(vec![device(1)]),
            Default::default(),
            Default::default(),
            Default::default(),
        ))
    }
    fn set(&self, p: Permissions) {
        self.1.lock().unwrap().permissions = p;
    }
}

/// Viewer device(1) is pinned; nobody answers consent (an unattended session must not ask).
fn host(store: Arc<dyn UnattendedStore>) -> (Rig, Arc<MemPins>) {
    let pins = MemPins::new();
    let r = rig_with(
        Arc::new(NeverConsent),
        pins.clone(),
        Default::default(),
        store,
    );
    (r, pins)
}

/// How a scripted PinnedPassword attempt ended.
#[derive(Clone, Debug, PartialEq)]
enum End {
    /// AuthResult{true}
    Ok,
    /// refused before ServerHello: Bye reason
    Bye(i32),
    /// ServerHello carried retry_after_ms
    Limited(u32),
    /// our KE2 check failed (wrong password): we sent nothing more
    ViewerFailed,
    /// host answered AuthResult{false}
    Rejected,
    /// PinnedTailnet: AuthResult{true} without a password (§12 #11 B)
    NoPassword,
}

enum Ke3 {
    Real,
    Garbage,
}

async fn attempt(r: &Rig, dev: u8, pw: &str, ke3: Ke3) -> (Viewer, End) {
    attempt_want(r, dev, pw, ke3, VI).await
}

async fn attempt_want(r: &Rig, dev: u8, pw: &str, ke3: Ke3, want: Permissions) -> (Viewer, End) {
    let (vc, hc) = mem_pair(device(dev), device(2), NetProfile::default());
    r.conns.send(hc).await.unwrap();
    attempt_on(vc, Some(pw), ke3, want, &[AuthMethod::PinnedPassword]).await
}

/// One unattended attempt on a dialed connection. `pw` None = no password (PinnedTailnet only).
async fn attempt_on(
    vc: Arc<dyn rc_core::Connection>,
    pw: Option<&str>,
    ke3: Ke3,
    want: Permissions,
    methods: &[AuthMethod],
) -> (Viewer, End) {
    let mut v = Viewer::open(vc).await;
    let ch = v.hello_with(want, methods).await;
    let (sh, body) = v.recv_raw().await.expect("answer");
    match body {
        Body::ServerHello(s) if s.retry_after_ms > 0 => {
            let ms = s.retry_after_ms;
            return (v, End::Limited(ms));
        }
        Body::ServerHello(s) if s.method == AuthMethod::PinnedTailnet as i32 => {
            return match v.recv().await {
                Some(Body::AuthResult(a)) if a.ok => (v, End::NoPassword),
                other => panic!("unexpected {other:?}"),
            };
        }
        Body::ServerHello(s) => assert_eq!(s.method, AuthMethod::PinnedPassword as i32),
        Body::Bye(b) => return (v, End::Bye(b.reason)),
        other => panic!("unexpected {other:?}"),
    }
    let pw = pw.expect("the host chose the password");
    let t = Transcript::new(&v.conn.local_id(), &v.conn.peer().device_id, &ch, &sh);
    let mut e = [0u8; 32];
    v.conn
        .export_keying_material(EXPORTER_LABEL, &t.context(), &mut e)
        .unwrap();
    let (st, ke1) = ViewerPassword::start(pw, t.with_exporter(e)).unwrap();
    v.send(Body::AuthStep(rc_proto::AuthStep { payload: ke1 }))
        .await;
    let Some(Body::AuthStep(ke2)) = v.recv().await else {
        panic!("KE2")
    };
    let ke3 = match ke3 {
        Ke3::Garbage => vec![0u8; 64],
        Ke3::Real => match st.on_ke2(&ke2.payload) {
            Ok(k) => k,
            Err(_) => {
                let _ = v.tx.shutdown().await; // what rc-viewer does: send nothing, go
                return (v, End::ViewerFailed);
            }
        },
    };
    v.send(Body::AuthStep(rc_proto::AuthStep { payload: ke3 }))
        .await;
    match v.recv().await {
        Some(Body::AuthResult(a)) if a.ok => (v, End::Ok),
        Some(Body::AuthResult(_)) => (v, End::Rejected),
        other => panic!("unexpected {other:?}"),
    }
}

fn attempts(r: &Rig) -> Vec<bool> {
    r.events()
        .iter()
        .filter_map(|e| match e {
            AuditEvent::AuthAttempt {
                method: AuthKind::PinnedPassword,
                ok,
                ..
            } => Some(*ok),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn pin_and_password_grant_without_consent_and_show_the_banner() {
    let store = MemStore::on();
    store.lock.lock().unwrap().failures_ms = vec![1]; // an old failure: success resets it
    let (r, _pins) = host(store.clone());
    // the real rc-viewer (unattended mode) against the real host loop
    let (v, hc) = mem_pair(device(1), device(2), NetProfile::default());
    r.conns.send(hc).await.unwrap();
    let (mut h, side) = viewer_channels();
    let cfg = ViewerConfig {
        preferences: Default::default(),
        preferences_key: None,
        want: Permissions::all(),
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
    let perms = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match h.events.recv().await.expect("events") {
                ViewerEvent::Granted { permissions, .. } => return permissions,
                ViewerEvent::Closed(c) => panic!("closed: {c:?}"),
                _ => {}
            }
        }
    })
    .await
    .expect("grant");
    assert_eq!(perms, VI, "view + control only, no clipboard/files");
    // the session banner lists it like any other session
    let st = r.host.status.borrow().clone();
    assert_eq!(st.sessions.len(), 1);
    assert_eq!(st.sessions[0].peer, device(1));
    assert_eq!(attempts(&r), vec![true]);
    assert!(
        !r.events()
            .iter()
            .any(|e| matches!(e, AuditEvent::Consent { .. }))
    );
    assert_eq!(*store.lock.lock().unwrap(), UnattendedLock::default());
}

#[tokio::test]
async fn wrong_password_is_refused_and_counted() {
    let store = MemStore::on();
    let (r, _pins) = host(store.clone());
    let (_v, end) = attempt(&r, 1, "not the password", Ke3::Real).await;
    assert_eq!(end, End::ViewerFailed);
    eventually(|| attempts(&r) == vec![false]).await;
    assert_eq!(store.failures(), 1);
    assert!(r.host.status.borrow().sessions.is_empty());
}

#[tokio::test]
async fn password_backoff_is_per_device_and_does_not_inherit_otp_backoff() {
    let store = MemStore::on();
    let (mut r, pins) = host(store.clone());
    pins.0.lock().unwrap().push(device(3));
    let otp = r.otp().await;
    let (failed, result) = Viewer::connect(r.dial().await, &wrong(&otp), VI).await;
    assert!(matches!(result, Err(Body::AuthResult(a)) if !a.ok));
    close_code(&failed.conn).await;

    let (first, failed) = attempt(&r, 1, PW, Ke3::Garbage).await;
    assert_eq!(failed, End::Rejected);
    close_code(&first.conn).await;
    eventually(|| attempts(&r) == [false]).await;
    for _ in 0..2 {
        let (v, same) = attempt(&r, 1, PW, Ke3::Real).await;
        assert!(matches!(same, End::Limited(ms) if ms > 0));
        close_code(&v.conn).await;
    }
    assert_eq!(
        r.events()
            .iter()
            .filter(|e| matches!(
                e, AuditEvent::RateLimited { peer, retry_after_ms: 1000, .. } if *peer == device(1)
            ))
            .count(),
        1
    );
    let (_, other) = attempt(&r, 3, PW, Ke3::Real).await;
    assert_eq!(other, End::Ok);
    assert_eq!(store.failures(), 1);
}

#[tokio::test]
async fn unknown_device_with_the_right_password_is_refused() {
    let store = MemStore::on();
    let (r, _pins) = host(store.clone());
    let (_v, end) = attempt(&r, 9, PW, Ke3::Real).await;
    assert_eq!(end, End::Bye(ByeReason::Policy as i32));
    assert_eq!(store.failures(), 0, "never got to try");
    assert!(attempts(&r).is_empty());
}

#[tokio::test]
async fn unattended_off_is_refused_the_same_way() {
    let (r, _pins) = host(Arc::new(MemStore::default()));
    let (_v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert_eq!(end, End::Bye(ByeReason::Policy as i32));
    // and without any store at all
    let (r, _pins) = host(Arc::new(NoUnattended));
    let (_v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert_eq!(end, End::Bye(ByeReason::Policy as i32));
}

#[tokio::test]
async fn five_failures_lock_out_across_a_restart() {
    let store = MemStore::on();
    let (r, _pins) = host(store.clone());
    for i in 0..5 {
        let (v, end) = attempt(&r, 1, PW, Ke3::Garbage).await;
        assert_eq!(end, End::Rejected, "attempt {i}");
        close_code(&v.conn).await;
        r.clock.advance(Duration::from_secs(20)); // past the password backoff
    }
    eventually(|| attempts(&r).len() == 5).await;
    assert!(r.events().iter().any(|e| matches!(
        e,
        AuditEvent::RateLimited {
            retry_after_ms: LOCK_MS,
            ..
        }
    )));
    // the right password does not help while locked
    let (_v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert!(
        matches!(end, End::Limited(ms) if ms > 0 && u64::from(ms) <= LOCK_MS),
        "{end:?}"
    );
    // restart: a new host on the same store is still locked
    r.host.commands.send(HostCommand::Shutdown).await.unwrap();
    let (r, _pins) = host(store.clone());
    let (v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert!(matches!(end, End::Limited(_)), "{end:?}");
    close_code(&v.conn).await;
    // 15 minutes after the lock started it opens again
    // the first host's clock ran 100 s ahead (the advances above)
    r.clock
        .advance(Duration::from_millis(LOCK_MS) + Duration::from_secs(100));
    let (_v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert_eq!(end, End::Ok);
}

#[tokio::test]
async fn revoke_ends_the_session_and_refuses_the_device() {
    let store = MemStore::on();
    let (r, pins) = host(store.clone());
    let (mut v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert_eq!(end, End::Ok);
    let Some(Body::SessionGrant(_)) = v.recv().await else {
        panic!("grant without consent")
    };
    // UI: remove the pin, then tell the host
    pins.0.lock().unwrap().clear();
    r.host
        .commands
        .send(HostCommand::RevokeDevice(device(1)))
        .await
        .unwrap();
    assert_eq!(bye(&v.recv().await), Some(ByeReason::Kicked as i32));
    eventually(|| r.host.status.borrow().sessions.is_empty()).await;
    assert!(
        r.events()
            .iter()
            .any(|e| matches!(e, AuditEvent::PinRemoved { peer } if *peer == device(1)))
    );
    let (_v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert_eq!(end, End::Bye(ByeReason::Policy as i32));
}

async fn set(r: &Rig, pw: Option<&str>) -> Result<(), String> {
    let (reply, rx) = oneshot::channel();
    let password = pw.map(|p| Zeroizing::new(p.to_owned()));
    r.host
        .commands
        .send(HostCommand::SetUnattended { password, reply })
        .await
        .unwrap();
    rx.await.unwrap()
}

#[tokio::test]
async fn local_on_off_through_the_host() {
    let store = Arc::new(MemStore::default());
    let (r, _pins) = host(store.clone());
    assert!(set(&r, Some("short")).await.is_err());
    assert!(store.record.lock().unwrap().is_none());
    set(&r, Some(PW)).await.unwrap();
    assert!(store.record.lock().unwrap().is_some());
    let (mut v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert_eq!(end, End::Ok);
    let Some(Body::SessionGrant(_)) = v.recv().await else {
        panic!("grant")
    };
    eventually(|| !r.host.status.borrow().sessions.is_empty()).await;
    // never changed from inside a session (a remote viewer could drive the local UI)
    assert!(set(&r, Some("another password")).await.is_err());
    // turning off is always allowed
    set(&r, None).await.unwrap();
    assert!(store.record.lock().unwrap().is_none());
    let changes: Vec<_> = r
        .events()
        .iter()
        .filter_map(|e| match e {
            AuditEvent::UnattendedChanged { enabled } => Some(*enabled),
            _ => None,
        })
        .collect();
    assert_eq!(changes, vec![true, false]);
    // a store that cannot keep it (no OS keystore): refused, nothing audited
    let (r, _pins) = host(Arc::new(NoUnattended));
    assert!(set(&r, Some(PW)).await.is_err());
    assert!(
        !r.events()
            .iter()
            .any(|e| matches!(e, AuditEvent::UnattendedChanged { .. }))
    );
}

#[tokio::test]
async fn turning_off_ends_unattended_sessions_and_keeps_attended_ones() {
    // attended (OTP + consent) session: stays when unattended access is turned off
    let pins = MemPins::new();
    let mut r = rig_with(grant(VI), pins, Default::default(), MemStore::on());
    let otp = r.otp().await;
    let (mut a, auth) = Viewer::connect(r.dial().await, &otp, VI).await;
    auth.unwrap();
    a.until_grant().await.unwrap();
    set(&r, None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(r.host.status.borrow().sessions.len(), 1, "attended stays");
    assert!(
        !r.events()
            .iter()
            .any(|e| matches!(e, AuditEvent::SessionEnd { .. }))
    );

    // unattended session: ends with Policy, audited as its SessionEnd
    let (r, _pins) = host(MemStore::on());
    let (mut v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert_eq!(end, End::Ok);
    let Some(Body::SessionGrant(g)) = v.recv().await else {
        panic!("grant")
    };
    eventually(|| !r.host.status.borrow().sessions.is_empty()).await;
    set(&r, None).await.unwrap();
    assert_eq!(bye(&v.recv().await), Some(ByeReason::Policy as i32));
    eventually(|| r.host.status.borrow().sessions.is_empty()).await;
    let sid = session_id(&g);
    eventually(|| {
        r.events().iter().any(|e| {
            matches!(e, AuditEvent::SessionEnd { session, reason: CloseReason::Policy } if *session == sid)
        })
    })
    .await;
}

fn unattended_changes(r: &Rig) -> Vec<bool> {
    r.events()
        .iter()
        .filter_map(|e| match e {
            AuditEvent::UnattendedChanged { enabled } => Some(*enabled),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_failed_change_still_ends_sessions_and_is_audited() {
    let store = MemStore::on();
    let (r, _pins) = host(store.clone());
    let (mut v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert_eq!(end, End::Ok);
    let Some(Body::SessionGrant(_)) = v.recv().await else {
        panic!("grant")
    };
    eventually(|| !r.host.status.borrow().sessions.is_empty()).await;
    // off: the marker is gone, the keystore delete failed
    store.fail.store(true, SeqCst);
    assert!(set(&r, None).await.is_err());
    assert_eq!(bye(&v.recv().await), Some(ByeReason::Policy as i32));
    eventually(|| r.host.status.borrow().sessions.is_empty()).await;
    // a new password stored, then the read-back failed: it is in effect, so it is recorded
    *store.record.lock().unwrap() = Some(record());
    assert!(set(&r, Some("another password")).await.is_err());
    assert_ne!(*store.record.lock().unwrap(), Some(record()));
    // a refusal that changed nothing: no record
    assert!(set(&r, Some("short")).await.is_err());
    assert_eq!(unattended_changes(&r), [false, true]);
}

// ---- B6-PERMS: per-device access profile (§12 #10)

/// Records (requested, suggested) of every prompt; answers with `answer` (None = deny).
struct Seen {
    answer: Option<Permissions>,
    seen: Mutex<Vec<(Permissions, Permissions)>>,
}

#[async_trait::async_trait]
impl ConsentPrompt for Seen {
    async fn ask(&self, req: ConsentRequest) -> ConsentDecision {
        self.seen
            .lock()
            .unwrap()
            .push((req.requested, req.suggested));
        match self.answer {
            Some(permissions) => ConsentDecision::Grant {
                permissions,
                remember: false,
            },
            None => ConsentDecision::Deny,
        }
    }
}

fn seen(answer: Option<Permissions>) -> Arc<Seen> {
    Arc::new(Seen {
        answer,
        seen: Mutex::new(vec![]),
    })
}

/// The next PermissionChange from the host (layout, notices and the like skipped).
async fn next_perms(v: &mut Viewer) -> Permissions {
    loop {
        match v.recv().await {
            Some(Body::PermissionChange(p)) => {
                return Permissions::from_bits_truncate(p.permissions);
            }
            Some(_) => {}
            None => panic!("closed"),
        }
    }
}

async fn request(v: &mut Viewer, p: Permissions) {
    let b = Body::PermissionRequest(rc_proto::PermissionRequest {
        permissions: p.bits(),
    });
    v.send(b).await;
}

const ALL: Permissions = Permissions::all().difference(Permissions::AUDIO);
const CLIP_OUT: Permissions = Permissions::CLIP_HOST_TO_VIEWER;
const CLIP_IN: Permissions = Permissions::CLIP_VIEWER_TO_HOST;

#[tokio::test]
async fn unattended_grant_is_the_device_profile() {
    let (r, pins) = host(MemStore::on());
    let profile = Permissions::VIEW | CLIP_OUT | Permissions::FILE_HOST_TO_VIEWER;
    pins.set(profile);
    // the viewer asks for everything; the host gives the profile
    let (mut v, end) = attempt_want(&r, 1, PW, Ke3::Real, ALL).await;
    assert_eq!(end, End::Ok);
    let Some(Body::SessionGrant(g)) = v.recv().await else {
        panic!("grant")
    };
    assert_eq!(g.permissions, profile.bits());
    drop(v);
    eventually(|| r.host.status.borrow().sessions.is_empty()).await;
    // and never more than asked for
    let (mut v, end) = attempt_want(&r, 1, PW, Ke3::Real, VI).await;
    assert_eq!(end, End::Ok);
    let Some(Body::SessionGrant(g)) = v.recv().await else {
        panic!("grant")
    };
    assert_eq!(g.permissions, Permissions::VIEW.bits());
}

#[tokio::test]
async fn unattended_file_session_can_add_a_scoped_view_without_prompt() {
    let consent = seen(None);
    let pins = MemPins::new();
    let file = Permissions::FILE_HOST_TO_VIEWER;
    pins.set(file | Permissions::VIEW);
    let r = rig_with(consent.clone(), pins, Default::default(), MemStore::on());
    let (mut v, end) = attempt_want(&r, 1, PW, Ke3::Real, file).await;
    assert_eq!(end, End::Ok);
    assert!(matches!(v.recv().await, Some(Body::SessionGrant(g)) if g.displays.is_empty()));
    assert!(r.media.attempts.lock().unwrap().is_empty());
    let scoped = Arc::new(FakeMedia::default());
    assert!(r.media.next_view().send(Ok(Some(scoped.clone()))).is_ok());
    request(&mut v, file | Permissions::VIEW).await;
    assert_eq!(next_perms(&mut v).await, file | Permissions::VIEW);
    eventually(|| !scoped.video.lock().unwrap().is_empty()).await;
    assert!(consent.seen.lock().unwrap().is_empty());
    assert_eq!(scoped.input_checks.load(SeqCst), 0);
}

#[tokio::test]
async fn unattended_requests_are_granted_only_within_the_profile() {
    let consent = seen(None);
    let pins = MemPins::new();
    pins.set(VI | CLIP_IN);
    let r = rig_with(consent.clone(), pins, Default::default(), MemStore::on());
    let (mut v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert_eq!(end, End::Ok);
    let Some(Body::SessionGrant(g)) = v.recv().await else {
        panic!("grant")
    };
    assert_eq!(g.permissions, VI.bits());
    // in the profile: no prompt
    request(&mut v, CLIP_IN).await;
    assert_eq!(next_perms(&mut v).await, VI | CLIP_IN);
    assert!(consent.seen.lock().unwrap().is_empty());
    // outside it: the consent sheet as before (nobody there = deny)
    request(&mut v, Permissions::FILE_VIEWER_TO_HOST).await;
    assert_eq!(next_perms(&mut v).await, VI | CLIP_IN);
    assert_eq!(consent.seen.lock().unwrap().len(), 1);
    // taken away by the host user: asked again, not given back silently
    let sid = session_id(&g);
    r.host
        .commands
        .send(HostCommand::ReducePermissions {
            session: sid,
            keep: VI,
        })
        .await
        .unwrap();
    assert_eq!(next_perms(&mut v).await, VI);
    r.clock.advance(Duration::from_secs(60)); // past the deny cooldown
    request(&mut v, CLIP_IN).await;
    assert_eq!(next_perms(&mut v).await, VI);
    assert_eq!(consent.seen.lock().unwrap().len(), 2);
    // every expansion is audited
    assert!(r.events().iter().any(|e| matches!(
        e,
        AuditEvent::PermissionChange { permissions, .. } if *permissions == VI | CLIP_IN
    )));
}

#[tokio::test]
async fn attended_consent_pre_checks_the_profile_and_still_asks() {
    let consent = seen(Some(Permissions::VIEW | CLIP_OUT));
    let pins = MemPins::new();
    pins.set(Permissions::VIEW | CLIP_OUT | Permissions::FILE_HOST_TO_VIEWER);
    let mut r = rig_with(consent.clone(), pins, Default::default(), MemStore::on());
    let otp = r.otp().await;
    let (mut v, auth) = Viewer::connect(r.dial().await, &otp, ALL).await;
    auth.unwrap();
    let g = v.until_grant().await.unwrap();
    assert_eq!(g.permissions, (Permissions::VIEW | CLIP_OUT).bits());
    assert_eq!(
        consent.seen.lock().unwrap()[0],
        (
            ALL,
            Permissions::VIEW | CLIP_OUT | Permissions::FILE_HOST_TO_VIEWER
        ),
        "profile pre-checked, no INPUT"
    );
    // attended: a request inside the profile still asks
    request(&mut v, Permissions::FILE_HOST_TO_VIEWER).await;
    next_perms(&mut v).await;
    assert_eq!(consent.seen.lock().unwrap().len(), 2);
}

async fn set_access(r: &Rig, peer: DeviceId, a: DeviceAccess) -> Result<(), String> {
    let (reply, rx) = oneshot::channel();
    r.host
        .commands
        .send(HostCommand::SetAccess {
            peer,
            access: a,
            reply,
        })
        .await
        .unwrap();
    rx.await.unwrap()
}

#[tokio::test]
async fn access_is_changed_locally_only_without_sessions_and_audited() {
    let (r, pins) = host(MemStore::on());
    let full = DeviceAccess {
        permissions: Permissions::all(),
        secure_desktop: true,
        ..Default::default()
    };
    set_access(&r, device(1), full.clone()).await.unwrap();
    let stored = pins.1.lock().unwrap().clone();
    assert_eq!(stored.permissions, ALL, "normalized");
    assert!(stored.secure_desktop);
    assert!(r.events().iter().any(|e| matches!(
        e,
        AuditEvent::AccessChanged { peer, permissions, secure_desktop: true, .. }
            if *peer == device(1) && *permissions == ALL
    )));
    assert!(set_access(&r, device(9), full).await.is_err(), "not pinned");
    // refused while a session runs
    let (mut v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert_eq!(end, End::Ok);
    let Some(Body::SessionGrant(_)) = v.recv().await else {
        panic!("grant")
    };
    eventually(|| !r.host.status.borrow().sessions.is_empty()).await;
    assert!(
        set_access(&r, device(1), DeviceAccess::default())
            .await
            .is_err()
    );
    assert_eq!(pins.1.lock().unwrap().permissions, ALL, "unchanged");
}

// ---- §12 #11: Tailscale identity rules for unattended access

const ME: &str = "me@example.com";

/// What the host's whois said about the observed address.
#[derive(Clone, Copy, Debug)]
enum Whois {
    Me,
    Other,
    Failed,
}

/// Dial with `path` / `whois`; `pw` None = no password (PinnedTailnet only).
async fn dial_tailnet(
    r: &Rig,
    path: PathKind,
    whois: Whois,
    pw: Option<&str>,
) -> (Viewer, End, Arc<Mutex<PathKind>>) {
    let (vc, hc) = mem_pair(device(1), device(2), NetProfile::default());
    let login = match whois {
        Whois::Me => Some(ME),
        Whois::Other => Some("eve@example.com"),
        Whois::Failed => None, // confirm() leaves no identity
    };
    let mut peer = hc.peer().clone();
    peer.tailnet = login.map(|l| rc_core::TailnetIdentity {
        login_name: l.into(),
        node_name: "laptop".into(),
        tags: vec![],
        node_id: "nLAPTOP".into(),
        host_login: Some(ME.into()),
    });
    let path = Arc::new(Mutex::new(path));
    let hc: Arc<dyn rc_core::Connection> = Arc::new(TailConn {
        inner: hc,
        peer,
        path_reads: None,
        path: path.clone(),
    });
    r.conns.send(hc).await.unwrap();
    let methods: &[AuthMethod] = match pw {
        Some(_) => &[AuthMethod::PinnedTailnet, AuthMethod::PinnedPassword],
        None => &[AuthMethod::PinnedTailnet],
    };
    let (v, end) = attempt_on(vc, pw, Ke3::Real, VI, methods).await;
    (v, end, path)
}

/// Ends a granted session and waits until the host has no session left.
async fn finish(r: &Rig, mut v: Viewer) {
    let Some(Body::SessionGrant(_)) = v.recv().await else {
        panic!("grant")
    };
    drop(v);
    eventually(|| r.host.status.borrow().sessions.is_empty()).await;
}

#[tokio::test]
async fn tailscale_rules_accept_refuse_matrix() {
    let policy = End::Bye(ByeReason::Policy as i32);
    for (a, b) in [(false, false), (true, false), (true, true), (false, true)] {
        let (r, pins) = host(MemStore::on());
        {
            let mut acc = pins.1.lock().unwrap();
            acc.tailnet_login = a.then(|| ME.to_owned());
            acc.tailnet_no_password = b; // without A this is normalized away
        }
        for path in [PathKind::Lan, PathKind::Tailnet] {
            for whois in [Whois::Me, Whois::Other, Whois::Failed] {
                for pw in [Some(PW), None] {
                    let ok_tailnet = path == PathKind::Tailnet && matches!(whois, Whois::Me);
                    let want = match (a, b, pw) {
                        (true, true, _) if ok_tailnet => End::NoPassword,
                        (true, _, _) if !ok_tailnet => policy.clone(),
                        (_, _, Some(_)) => End::Ok,
                        (_, _, None) => policy.clone(),
                    };
                    let (v, end, _) = dial_tailnet(&r, path, whois, pw).await;
                    let case = format!("A {a} B {b} {path:?} {whois:?} password {}", pw.is_some());
                    assert_eq!(end, want, "{case}");
                    if matches!(end, End::Ok | End::NoPassword) {
                        finish(&r, v).await;
                    }
                }
            }
        }
        let no_pw = r.events().iter().any(|e| {
            matches!(
                e,
                AuditEvent::AuthAttempt {
                    method: AuthKind::PinnedTailnet,
                    ok: true,
                    ..
                }
            )
        });
        assert_eq!(no_pw, a && b, "A {a} B {b}");
    }
}

#[tokio::test]
async fn access_change_during_a_handshake_refuses_the_unattended_grant() {
    let store = MemStore::on();
    let (r, pins) = host(store.clone());
    {
        let mut acc = pins.1.lock().unwrap();
        acc.tailnet_login = Some(ME.to_owned());
        acc.tailnet_no_password = true;
    }
    let (entered_tx, entered) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *store.gate.lock().unwrap() = Some((entered_tx, wait));
    let change = async {
        // the handshake read the profile (B: no password) and now reads the record
        tokio::task::spawn_blocking(move || entered.recv().unwrap())
            .await
            .unwrap();
        let a = DeviceAccess {
            tailnet_login: Some(ME.to_owned()),
            tailnet_no_password: false,
            ..pins.1.lock().unwrap().clone()
        };
        set_access(&r, device(1), a).await.unwrap(); // no session listed yet
        release.send(()).unwrap();
    };
    let ((mut v, end, _), ()) =
        tokio::join!(dial_tailnet(&r, PathKind::Tailnet, Whois::Me, None), change);
    assert_eq!(end, End::NoPassword, "decided on the old profile");
    assert_eq!(bye(&v.recv().await), Some(ByeReason::Policy as i32));
    assert!(r.host.status.borrow().sessions.is_empty());
}

#[tokio::test]
async fn pending_unattended_grant_waits_for_device_access_write() {
    let (r, pins) = host(MemStore::on());
    pins.set(VI);
    let (started, release_audit) = r.hold_session_start();
    let (mut v, end) = attempt(&r, 1, PW, Ke3::Real).await;
    assert_eq!(end, End::Ok);
    started.await.unwrap();

    let (entered, writing) = std::sync::mpsc::channel();
    let (release_write, wait) = std::sync::mpsc::channel();
    *pins.3.lock().unwrap() = Some((entered, wait));
    let (reply, done) = oneshot::channel();
    r.host
        .commands
        .send(HostCommand::SetAccess {
            peer: device(1),
            access: DeviceAccess {
                permissions: Permissions::VIEW,
                ..Default::default()
            },
            reply,
        })
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || writing.recv().unwrap())
        .await
        .unwrap();
    release_audit.send(()).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), v.until_grant())
            .await
            .is_err()
    );
    release_write.send(()).unwrap();
    done.await.unwrap().unwrap();
    assert_eq!(
        bye(&v.until_grant().await.unwrap_err()),
        Some(ByeReason::Policy as i32)
    );
}

#[tokio::test]
async fn a_remembered_device_holds_one_preauth_slot() {
    let (r, pins) = host(MemStore::on());
    pins.0.lock().unwrap().push(device(3));
    let from = |key, ip: &str| -> (Arc<dyn rc_core::Connection>, Arc<dyn rc_core::Connection>) {
        let (vc, hc) = mem_pair(device(key), device(2), NetProfile::default());
        let mut peer = hc.peer().clone();
        peer.remote_addr = Some(std::net::SocketAddr::new(ip.parse().unwrap(), 5000));
        let path = Arc::new(Mutex::new(PathKind::Lan));
        (
            vc,
            Arc::new(TailConn {
                inner: hc,
                peer,
                path_reads: None,
                path,
            }),
        )
    };
    let (idle, h) = from(1, "10.0.0.1");
    r.conns.send(h).await.unwrap();
    let mut idle = Viewer::open(idle).await;
    idle.hello_with(VI, &[AuthMethod::PinnedPassword]).await;
    assert!(matches!(idle.recv().await, Some(Body::ServerHello(_))));

    let (second, h) = from(1, "10.0.0.2");
    r.conns.send(h).await.unwrap();
    assert_eq!(close_code(&second).await, rc_proto::close_code::POLICY);
    let (other, h) = from(3, "10.0.0.1");
    r.conns.send(h).await.unwrap();
    let (_v, end) = attempt_on(
        other,
        Some(PW),
        Ke3::Real,
        VI,
        &[AuthMethod::PinnedPassword],
    )
    .await;
    assert_eq!(
        end,
        End::Ok,
        "another remembered key at the same source still gets in"
    );
}

#[tokio::test]
async fn tailscale_bound_session_ends_when_it_leaves_the_tailnet() {
    let (r, pins) = host(MemStore::on());
    {
        let mut acc = pins.1.lock().unwrap();
        acc.tailnet_login = Some(ME.into());
        acc.tailnet_no_password = true;
    }
    let (mut v, end, path) = dial_tailnet(&r, PathKind::Tailnet, Whois::Me, None).await;
    assert_eq!(end, End::NoPassword);
    let Some(Body::SessionGrant(_)) = v.recv().await else {
        panic!("grant without consent")
    };
    // the host recorded the login its own whois saw (what the local UI may bind to)
    eventually(|| pins.2.lock().unwrap().as_deref() == Some(ME)).await;
    *path.lock().unwrap() = PathKind::Direct; // QUIC path migrated off the tailnet
    assert_eq!(bye(&v.recv().await), Some(ByeReason::Policy as i32));
    eventually(|| r.host.status.borrow().sessions.is_empty()).await;
}

#[tokio::test]
async fn unbound_unattended_session_survives_a_path_change() {
    let (r, _pins) = host(MemStore::on());
    let (mut v, end, path) = dial_tailnet(&r, PathKind::Tailnet, Whois::Me, Some(PW)).await;
    assert_eq!(end, End::Ok);
    let Some(Body::SessionGrant(_)) = v.recv().await else {
        panic!("grant")
    };
    *path.lock().unwrap() = PathKind::Direct;
    tokio::time::sleep(Duration::from_millis(2500)).await; // past a ping tick
    assert_eq!(r.host.status.borrow().sessions.len(), 1);
}
