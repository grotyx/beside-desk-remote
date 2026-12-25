//! H1 acceptance: grant, stream kind ↔ Permissions, reduction, disconnect release (plan §9).

#[path = "session_common.rs"]
mod common;

use common::*;
use rc_core::{
    AuditEvent, CloseReason, ConnStats, Connection, DeviceId, HostCommand, InputEvent, NetError,
    PathKind, PeerInfo, Permissions, RecvStream, SendStream,
};
use rc_proto::control::Body;
use rc_proto::{ByeReason, StreamKind, close_code};
use std::sync::{Arc, Mutex};
use std::time::Duration;

async fn session(r: &mut Rig, want: Permissions) -> (Viewer, rc_proto::SessionGrant) {
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, want).await;
    res.expect("auth ok");
    let g = v.until_grant().await.expect("granted");
    (v, g)
}

#[tokio::test]
async fn grant_is_audited_and_published() {
    let mut r = rig(grant(Permissions::VIEW | Permissions::INPUT));
    // the viewer asks for VIEW only: the grant never exceeds the request
    let (_v, g) = session(&mut r, Permissions::VIEW).await;
    assert_eq!(g.permissions, Permissions::VIEW.bits());
    assert_eq!(g.session_id.len(), 16);
    assert_eq!(g.host_keyboard().family(), rc_core::KeyboardFamily::local());
    assert_eq!((g.host_label.as_str(), g.displays.len()), ("Test host", 1));
    let id = session_id(&g);
    assert!(r.events().iter().any(|e| matches!(
        e,
        AuditEvent::SessionStart { session, permissions, .. }
            if *session == id && *permissions == Permissions::VIEW
    )));
    let st = r.host.status.borrow().clone();
    assert_eq!(st.sessions.len(), 1);
    assert_eq!(st.sessions[0].label, "Viewer", "label is sanitized");
    assert_eq!(st.listen_addrs, ["127.0.0.1:47809".parse().unwrap()]);
}

#[tokio::test]
async fn host_without_input_grants_view_only() {
    let mut r = rig(grant(Permissions::VIEW | Permissions::INPUT));
    r.media
        .view_only
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (_v, g) = session(&mut r, Permissions::VIEW | Permissions::INPUT).await;
    assert_eq!(
        g.permissions,
        Permissions::VIEW.bits(),
        "no control claimed"
    );
    assert!(r.events().iter().any(|e| matches!(
        e,
        AuditEvent::Consent { granted: Some(p), .. } if *p == (Permissions::VIEW | Permissions::INPUT)
    )));
}

#[tokio::test]
async fn view_only_input_stream_is_permission_violation() {
    let mut r = rig(grant(Permissions::VIEW | Permissions::INPUT));
    let (mut v, g) = session(&mut r, Permissions::VIEW).await;
    let _s = v.open_uni(StreamKind::Input).await;
    assert_eq!(
        bye(&v.recv().await),
        Some(ByeReason::PermissionViolation as i32)
    );
    assert_eq!(close_code(&v.conn).await, close_code::POLICY);
    let id = session_id(&g);
    eventually(|| {
        r.events().iter().any(|e| {
            matches!(e, AuditEvent::SessionEnd { session, reason }
            if *session == id && *reason == CloseReason::PermissionViolation)
        })
    })
    .await;
    assert!(
        r.events()
            .iter()
            .any(|e| matches!(e, AuditEvent::ProtocolViolation { .. }))
    );
    assert_eq!(r.injected(), 0);
    assert!(r.releases() >= 1);
}

/// M3-IME: committed IME text is input like keys (Input stream, INPUT); over 1 KiB is a violation.
#[tokio::test]
async fn ime_text_is_input_and_size_limited() {
    let mut r = rig(grant(Permissions::VIEW | Permissions::INPUT));
    let (mut v, _) = session(&mut r, Permissions::VIEW | Permissions::INPUT).await;
    v.input(InputEvent::Text("한글".into())).await.unwrap();
    eventually(|| r.injected() == 1).await;
    assert_eq!(
        r.media.injected.lock().unwrap()[0],
        InputEvent::Text("한글".into())
    );
    let _ = v.input(InputEvent::Text("가".repeat(342))).await; // 1026 bytes
    assert_eq!(bye(&v.recv().await), Some(ByeReason::ProtocolError as i32));
    assert_eq!(r.injected(), 1);
}

#[tokio::test]
async fn reduction_takes_effect_immediately() {
    let mut r = rig(grant(Permissions::VIEW | Permissions::INPUT));
    let (mut v, g) = session(&mut r, Permissions::VIEW | Permissions::INPUT).await;
    assert_eq!(
        g.permissions,
        (Permissions::VIEW | Permissions::INPUT).bits()
    );
    v.input(KEY_A).await.unwrap();
    eventually(|| r.injected() == 1).await;

    let id = session_id(&g);
    let keep = Permissions::VIEW;
    r.host
        .commands
        .send(HostCommand::ReducePermissions { session: id, keep })
        .await
        .unwrap();
    match v.recv().await {
        Some(Body::PermissionChange(p)) => assert_eq!(p.permissions, keep.bits()),
        other => panic!("expected PermissionChange, got {other:?}"),
    }
    // the host applied the reduction before telling the viewer
    assert!(r.releases() >= 1, "keys released on revoke");
    assert_eq!(r.host.status.borrow().sessions[0].permissions, keep);
    let up = InputEvent::Key {
        usage: 4,
        down: false,
    };
    let _ = v.input(up).await; // the stream is stopped; nothing may arrive
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(r.injected(), 1);
    assert!(r.events().iter().any(|e| matches!(
        e,
        AuditEvent::PermissionChange { session, permissions } if *session == id && *permissions == keep
    )));
}

#[tokio::test]
async fn paused_input_is_not_injected() {
    let mut r = rig(grant(Permissions::VIEW | Permissions::INPUT));
    let (mut v, g) = session(&mut r, Permissions::VIEW | Permissions::INPUT).await;
    let session = session_id(&g);
    r.host
        .commands
        .send(HostCommand::PauseInput {
            session,
            paused: true,
        })
        .await
        .unwrap();
    assert!(matches!(v.recv().await, Some(Body::Notice(n)) if n.code == 1));
    v.input(KEY_A).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(r.injected(), 0);
    assert!(r.host.status.borrow().sessions[0].input_paused);
}

#[tokio::test]
async fn disconnect_releases_all_input() {
    let mut r = rig(grant(Permissions::VIEW | Permissions::INPUT));
    let (mut v, g) = session(&mut r, Permissions::VIEW | Permissions::INPUT).await;
    v.input(KEY_A).await.unwrap();
    eventually(|| r.injected() == 1).await;
    let before = r.releases();
    v.conn.close(0, b"gone");
    let id = session_id(&g);
    eventually(|| {
        r.releases() > before
            && r.host.status.borrow().sessions.is_empty()
            && r.events()
                .iter()
                .any(|e| matches!(e, AuditEvent::SessionEnd { session, .. } if *session == id))
    })
    .await;
}

#[tokio::test]
async fn second_viewer_is_busy_and_shutdown_ends_session() {
    let mut r = rig(grant(Permissions::VIEW));
    let (mut v, _g) = session(&mut r, Permissions::VIEW).await;
    // before auth a busy host looks like an idle one: a wrong OTP gets AuthResult{false}, not Busy
    let otp = r.otp().await;
    let (v2, res) = Viewer::connect(r.dial().await, &wrong(&otp), Permissions::VIEW).await;
    assert!(
        matches!(res, Err(Body::AuthResult(ref a)) if !a.ok),
        "{res:?}"
    );
    // AuthResult precedes both starting backoff and releasing the pre-auth slot.
    assert_eq!(close_code(&v2.conn).await, close_code::AUTH);

    // Busy only after the dialer proved the OTP (which it then has used up).
    r.clock.advance(Duration::from_secs(1)); // backoff after the failure above
    let (mut v3, res) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW).await;
    res.expect("auth ok");
    assert_eq!(
        bye(&v3.until_grant().await.err().flatten()),
        Some(ByeReason::Busy as i32)
    );
    assert!(!r.has_otp());

    r.host.commands.send(HostCommand::Shutdown).await.unwrap();
    assert_eq!(bye(&v.recv().await), Some(ByeReason::Shutdown as i32));
    assert_eq!(close_code(&v.conn).await, close_code::SHUTDOWN);
    tokio::time::timeout(Duration::from_secs(5), r.task)
        .await
        .expect("host loop ends")
        .unwrap();
}

/// Grants the session (first ask), denies every later expansion, counts asks.
struct GrantThenDeny(std::sync::atomic::AtomicU32);

#[async_trait::async_trait]
impl rc_core::ConsentPrompt for GrantThenDeny {
    async fn ask(&self, _req: rc_core::ConsentRequest) -> rc_core::ConsentDecision {
        if self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            rc_core::ConsentDecision::Grant {
                permissions: Permissions::VIEW,
                remember: false,
            }
        } else {
            rc_core::ConsentDecision::Deny
        }
    }
}

#[tokio::test]
async fn denied_expansion_has_a_cooldown() {
    let consent = std::sync::Arc::new(GrantThenDeny(Default::default()));
    let mut r = rig(consent.clone());
    let (mut v, _g) = session(&mut r, Permissions::VIEW).await;
    for _ in 0..3 {
        let b = Body::PermissionRequest(rc_proto::PermissionRequest {
            permissions: (Permissions::VIEW | Permissions::INPUT).bits(),
        });
        v.send(b).await;
        match v.recv().await {
            Some(Body::PermissionChange(p)) => assert_eq!(p.permissions, Permissions::VIEW.bits()),
            other => panic!("expected PermissionChange, got {other:?}"),
        }
    }
    // session grant + one denied expansion; the two repeats inside the cooldown never prompt
    assert_eq!(consent.0.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// mem_pair host side whose reported path the test switches (hole punching after the grant).
struct PathConn(Arc<dyn Connection>, Arc<Mutex<PathKind>>);

#[async_trait::async_trait]
impl Connection for PathConn {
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
        self.0.open_uni().await
    }
    async fn accept_uni(&self) -> Result<RecvStream, NetError> {
        self.0.accept_uni().await
    }
    fn stats(&self) -> ConnStats {
        let path = *self.1.lock().unwrap();
        ConnStats {
            path,
            ..self.0.stats()
        }
    }
    fn close(&self, code: u32, reason: &[u8]) {
        self.0.close(code, reason)
    }
    async fn closed(&self) -> NetError {
        self.0.closed().await
    }
}

#[tokio::test]
async fn session_path_follows_the_connection() {
    let mut r = rig(grant(Permissions::VIEW));
    let otp = r.otp().await;
    let path = Arc::new(Mutex::new(PathKind::Relay));
    let (v, h) = rc_testkit::mem_pair(
        rc_testkit::device(1),
        rc_testkit::device(2),
        rc_testkit::NetProfile::default(),
    );
    let h: Arc<dyn Connection> = Arc::new(PathConn(h, path.clone()));
    r.conns.send(h).await.unwrap();
    let (mut v, res) = Viewer::connect(v, &otp, Permissions::VIEW).await;
    res.expect("auth ok");
    v.until_grant().await.expect("granted");
    assert_eq!(r.host.status.borrow().sessions[0].path, PathKind::Relay);
    *path.lock().unwrap() = PathKind::Lan;
    let mut st = r.host.status.clone();
    tokio::time::timeout(
        Duration::from_secs(10),
        st.wait_for(|s| s.sessions.first().map(|i| i.path) == Some(PathKind::Lan)),
    )
    .await
    .expect("host banner kept the relay path")
    .unwrap();
}
