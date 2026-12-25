//! M2-PIN: PinLookup drives the consent defaults (decision #9), `remember` pins, Pinned auth (plan §4.3).
//! Consent is asked for pinned devices too.

#[path = "session_common.rs"]
mod common;

use common::*;
use rc_core::{
    AuditEvent, AuthKind, ConsentDecision, ConsentPrompt, ConsentRequest, DeviceId, Permissions,
    PinLookup, PinStore,
};
use rc_proto::control::Body;
use rc_proto::{AuthMethod, close_code};
use rc_testkit::device;
use std::sync::{Arc, Mutex};

const VI: Permissions = Permissions::VIEW.union(Permissions::INPUT);

#[derive(Default)]
struct MemPins(Mutex<Vec<(DeviceId, String)>>);

impl PinLookup for MemPins {
    fn is_pinned(&self, peer: &DeviceId) -> bool {
        self.0.lock().unwrap().iter().any(|(d, _)| d == peer)
    }
}

impl PinStore for MemPins {
    /// New pins only here: an existing pin must go through `refresh`.
    fn remember(&self, peer: &DeviceId, label: &str) -> Result<(), String> {
        let mut v = self.0.lock().unwrap();
        if !v.iter().any(|(d, _)| d == peer) {
            v.push((*peer, label.into()));
        }
        Ok(())
    }
    fn insert_granted(
        self: Arc<Self>,
        peer: &DeviceId,
        label: &str,
        _: Permissions,
        _: Option<&str>,
    ) -> Result<Option<rc_core::PinUndo>, String> {
        self.remember(peer, label)?;
        Ok(Some(Box::new(|| Ok(false))))
    }
    /// Like rc-store: the label claimed now is not stored (SEC-AUTHZ-6).
    fn refresh(&self, _peer: &DeviceId, _label: &str) -> Result<(), String> {
        Ok(())
    }
}

fn pinned(id: DeviceId) -> Arc<MemPins> {
    Arc::new(MemPins(Mutex::new(vec![(id, "old".into())])))
}

/// Grants VIEW|INPUT with `remember`, records (first_seen, suggested) of every request.
struct Recording {
    remember: bool,
    seen: Mutex<Vec<(bool, Permissions)>>,
}

#[async_trait::async_trait]
impl ConsentPrompt for Recording {
    async fn ask(&self, req: ConsentRequest) -> ConsentDecision {
        self.seen
            .lock()
            .unwrap()
            .push((req.first_seen, req.suggested));
        ConsentDecision::Grant {
            permissions: VI,
            remember: self.remember,
        }
    }
}

fn recording(remember: bool) -> Arc<Recording> {
    Arc::new(Recording {
        remember,
        seen: Mutex::new(vec![]),
    })
}

fn kinds(r: &Rig) -> Vec<&'static str> {
    r.events()
        .iter()
        .map(|e| match e {
            AuditEvent::AuthAttempt {
                method: AuthKind::Pinned,
                ..
            } => "auth-pinned",
            AuditEvent::AuthAttempt { .. } => "auth-otp",
            AuditEvent::Consent { .. } => "consent",
            AuditEvent::PinAdded { .. } => "pin-added",
            AuditEvent::SessionStart { .. } => "start",
            _ => "other",
        })
        .filter(|k| *k != "other")
        .collect()
}

#[tokio::test(start_paused = true)]
async fn pinned_viewer_gets_input_suggested_and_is_still_asked() {
    let c = recording(false);
    let pins = pinned(device(1));
    let mut r = rig_pins(c.clone(), pins.clone());
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, VI).await;
    res.unwrap();
    v.until_grant().await.unwrap();
    assert_eq!(
        *c.seen.lock().unwrap(),
        [(false, VI)],
        "first_seen=false, INPUT pre-checked"
    );
    // the pin keeps the label it was pinned with, no new PinAdded
    assert_eq!(pins.0.lock().unwrap()[0].1, "old");
    assert!(!kinds(&r).contains(&"pin-added"));
}

#[tokio::test(start_paused = true)]
async fn unknown_viewer_warned_and_remember_pins_it() {
    let c = recording(true);
    let pins = Arc::new(MemPins::default());
    let mut r = rig_pins(c.clone(), pins.clone());
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, VI).await;
    res.unwrap();
    v.until_grant().await.unwrap();
    assert_eq!(*c.seen.lock().unwrap(), [(true, Permissions::VIEW)]);
    eventually(|| pins.is_pinned(&device(1))).await;
    assert_eq!(
        kinds(&r),
        ["auth-otp", "consent", "start", "pin-added"],
        "pin audited before it is used"
    );
}

#[tokio::test(start_paused = true)]
async fn pinned_method_skips_otp_but_not_consent() {
    let c = recording(false);
    let mut r = rig_pins(c.clone(), pinned(device(1)));
    let otp = r.otp().await;
    let (failed, result) = Viewer::connect(r.dial().await, &wrong(&otp), VI).await;
    assert!(matches!(result, Err(Body::AuthResult(a)) if !a.ok));
    close_code(&failed.conn).await;
    let mut v = Viewer::open(r.dial().await).await;
    v.hello_with(VI, &[AuthMethod::Pinned, AuthMethod::Otp])
        .await;
    match v.recv().await {
        Some(Body::ServerHello(s)) => assert_eq!(s.method, AuthMethod::Pinned as i32),
        other => panic!("{other:?}"),
    }
    assert!(matches!(v.recv().await, Some(Body::AuthResult(a)) if a.ok));
    v.until_grant().await.unwrap();
    assert_eq!(c.seen.lock().unwrap().len(), 1, "consent still asked");
    assert!(r.has_otp(), "OTP not used");
    assert_eq!(kinds(&r), ["auth-otp", "auth-pinned", "consent", "start"]);
}

#[tokio::test(start_paused = true)]
async fn pinned_method_refused_for_unpinned_viewer() {
    // offered with OTP: falls back to OTP
    let mut r = rig_pins(recording(false), Arc::new(MemPins::default()));
    let _otp = r.otp().await;
    let mut v = Viewer::open(r.dial().await).await;
    v.hello_with(VI, &[AuthMethod::Pinned, AuthMethod::Otp])
        .await;
    match v.recv().await {
        Some(Body::ServerHello(s)) => assert_eq!(s.method, AuthMethod::Otp as i32),
        other => panic!("{other:?}"),
    }
    // offered alone: refused
    let mut v = Viewer::open(r.dial().await).await;
    v.hello_with(VI, &[AuthMethod::Pinned]).await;
    assert!(!matches!(v.recv().await, Some(Body::ServerHello(_))));
    assert_eq!(close_code(&v.conn).await, close_code::POLICY);
}

#[tokio::test]
async fn revoke_during_session_start_audit_refuses_pinned_grant() {
    let pins = pinned(device(1));
    let r = rig_pins(recording(true), pins.clone());
    let (waiting, release) = r.hold_session_start();

    let mut v = Viewer::open(r.dial().await).await;
    v.hello_with(VI, &[AuthMethod::Pinned]).await;
    assert!(matches!(v.recv().await, Some(Body::ServerHello(_))));
    assert!(matches!(v.recv().await, Some(Body::AuthResult(a)) if a.ok));
    assert!(matches!(v.recv().await, Some(Body::ConsentPending(_))));
    tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .unwrap()
        .unwrap();

    pins.0.lock().unwrap().clear();
    r.revoke_device(device(1)).await;
    release.send(()).unwrap();

    assert_eq!(
        bye(&v.until_grant().await.unwrap_err()),
        Some(rc_proto::ByeReason::Policy as i32)
    );
    assert!(r.host.status.borrow().sessions.is_empty());
    assert!(!pins.is_pinned(&device(1)));
}
