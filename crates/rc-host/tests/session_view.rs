//! View authorization owns provisioning, capture, and its teardown.
#[path = "session_common.rs"]
mod common;

use common::*;
use rc_core::{AuditEvent, DisplayInfo, HostCommand, MediaError, Permissions};
use rc_proto::control::Body;
use std::sync::{Arc, atomic::Ordering::SeqCst};
use std::time::Duration;

const FILE: Permissions = Permissions::FILE_HOST_TO_VIEWER;
const CONTROL: Permissions = Permissions::VIEW.union(Permissions::INPUT);

fn output() -> Arc<FakeMedia> {
    let media = Arc::new(FakeMedia::default());
    *media.layout.lock().unwrap() = Some(vec![DisplayInfo {
        id: 255,
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
        scale_milli: 1000,
        primary: true,
    }]);
    media
}

async fn connect(r: &mut Rig, want: Permissions) -> Viewer {
    let otp = r.otp().await;
    let (v, res) = Viewer::connect(r.dial().await, &otp, want).await;
    res.unwrap();
    v
}

async fn request(v: &mut Viewer, want: Permissions) {
    v.send(Body::PermissionRequest(rc_proto::PermissionRequest {
        permissions: want.bits(),
    }))
    .await;
}

async fn wait_for_virtual_display(v: &mut Viewer) {
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            match v.recv_raw().await.expect("connection open").1 {
                Body::Ping(p) => {
                    v.send(Body::Pong(rc_proto::Pong {
                        id: p.id,
                        t_us: p.t_us,
                    }))
                    .await
                }
                Body::DisplayList(list) => {
                    assert_eq!(list.active, 255);
                    return;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("virtual display");
}

#[tokio::test]
async fn view_expansion_revoke_and_disconnect_release_only_the_scoped_backend() {
    let all = FILE | Permissions::VIEW;
    let mut r = rig(grant(all));
    let mut viewer = connect(&mut r, FILE).await;
    let grant = viewer.until_grant().await.unwrap();
    assert!(grant.displays.is_empty());
    assert!(r.media.attempts.lock().unwrap().is_empty());
    let id = session_id(&grant);
    for disconnect in [false, true] {
        let scoped = output();
        assert!(r.media.next_view().send(Ok(Some(scoped.clone()))).is_ok());
        request(&mut viewer, all).await;
        wait_for_virtual_display(&mut viewer).await;
        eventually(|| !scoped.video.lock().unwrap().is_empty()).await;
        assert_eq!(scoped.input_checks.load(SeqCst), 0);
        if disconnect {
            viewer.conn.close(0, b"transport gone");
        } else {
            r.host
                .commands
                .send(HostCommand::ReducePermissions {
                    session: id,
                    keep: FILE,
                })
                .await
                .unwrap();
        }
        eventually(|| scoped.session_ends.load(SeqCst) == 1).await;
    }
    assert!(r.media.video.lock().unwrap().is_empty());
}

#[tokio::test]
async fn idle_shutdown_leaves_a_granted_session_running() {
    let mut r = rig(grant(FILE));
    let mut viewer = connect(&mut r, FILE).await;
    viewer.until_grant().await.unwrap();
    let (reply, result) = tokio::sync::oneshot::channel();
    r.host
        .commands
        .send(HostCommand::ShutdownIfIdle(reply))
        .await
        .unwrap();
    assert!(!result.await.unwrap());
    assert_eq!(r.host.status.borrow().sessions.len(), 1);
}

#[tokio::test]
async fn agent_timeout_and_manual_kick_have_distinct_wire_reasons() {
    for failure in [true, false] {
        let mut r = rig(grant(FILE));
        let mut viewer = connect(&mut r, FILE).await;
        let id = session_id(&viewer.until_grant().await.unwrap());
        let (command, reason) = if failure {
            (HostCommand::MediaTimeout(id), rc_proto::ByeReason::Timeout)
        } else {
            (HostCommand::EndSession(id), rc_proto::ByeReason::Kicked)
        };
        r.host.commands.send(command).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(msg) = viewer.recv().await {
                if let Body::Bye(b) = msg {
                    assert_eq!(b.reason, reason as i32);
                    return;
                }
            }
            panic!("expected a Bye");
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn pending_expansion_is_cancelled_on_revoke_and_host_stop() {
    let all = FILE | CONTROL;
    let mut r = rig(grant(all));
    let mut viewer = connect(&mut r, FILE).await;
    let id = session_id(&viewer.until_grant().await.unwrap());
    for shutdown in [false, true] {
        let mut stalled = r.media.next_view();
        request(&mut viewer, all).await;
        let n = if shutdown { 2 } else { 1 };
        eventually(|| r.media.attempts.lock().unwrap().len() == n).await;
        let cmd = if shutdown {
            HostCommand::Shutdown
        } else {
            HostCommand::ReducePermissions {
                session: id,
                keep: FILE,
            }
        };
        r.host.commands.send(cmd).await.unwrap();
        tokio::time::timeout(Duration::from_millis(700), stalled.closed())
            .await
            .expect("control must interrupt setup");
    }
}

#[tokio::test]
async fn no_display_preserves_input_and_every_retry_error_backs_off() {
    let mut r = rig(grant(CONTROL));
    for e in [
        MediaError::NoDisplay("pending".into()),
        MediaError::Busy,
        MediaError::Unavailable("bus".into()),
    ] {
        assert!(r.media.next_view().send(Err(e)).is_ok());
    }
    let scoped = output();
    assert!(r.media.next_view().send(Ok(Some(scoped.clone()))).is_ok());
    let mut viewer = connect(&mut r, CONTROL).await;
    let g = viewer.until_grant().await.unwrap();
    assert!(g.displays.is_empty());
    assert_eq!(g.permissions, CONTROL.bits());
    viewer.input(KEY_A).await.unwrap();
    assert_eq!(r.injected(), 0);
    wait_for_virtual_display(&mut viewer).await;
    assert!(
        r.media
            .attempts
            .lock()
            .unwrap()
            .windows(2)
            .all(|pair| pair[1] - pair[0] >= Duration::from_secs(2))
    );
    viewer.input(KEY_A).await.unwrap();
    eventually(|| !scoped.injected.lock().unwrap().is_empty()).await;
}

#[tokio::test]
async fn approved_consent_is_audited_even_when_setup_fails() {
    for (error, reason) in [
        (MediaError::Busy, rc_proto::ByeReason::Busy),
        (
            MediaError::Unavailable("capture failed".into()),
            rc_proto::ByeReason::Policy,
        ),
    ] {
        let mut r = rig(grant(CONTROL));
        assert!(r.media.next_view().send(Err(error)).is_ok());
        let mut v = connect(&mut r, CONTROL).await;
        assert_eq!(
            bye(&v.until_grant().await.unwrap_err()),
            Some(reason as i32)
        );
        assert!(r.events().iter().any(|e| matches!(e,
            AuditEvent::Consent { granted: Some(p), .. } if *p == CONTROL
        )));
        assert!(
            !r.events()
                .iter()
                .any(|e| matches!(e, AuditEvent::SessionStart { .. }))
        );
    }
}

#[tokio::test]
async fn failed_session_start_audit_ends_media() {
    let mut r = rig(grant(CONTROL));
    let step = r.media.next_view();
    let mut v = connect(&mut r, CONTROL).await;
    eventually(|| !r.media.attempts.lock().unwrap().is_empty()).await;
    r.audit.fail.store(true, SeqCst);
    let scoped = output();
    assert!(step.send(Ok(Some(scoped.clone()))).is_ok());
    assert_eq!(
        bye(&v.until_grant().await.unwrap_err()),
        Some(rc_proto::ByeReason::Policy as i32)
    );
    assert_eq!(scoped.session_ends.load(SeqCst), 1);
    v.conn.close(0, b"");
}

#[tokio::test]
async fn disconnect_during_initial_setup_cancels_before_grant() {
    let mut r = rig(grant(CONTROL));
    let mut stalled = r.media.next_view();
    let viewer = connect(&mut r, CONTROL).await;
    eventually(|| !r.media.attempts.lock().unwrap().is_empty()).await;
    assert!(r.events().iter().any(|e| matches!(e,
        AuditEvent::Consent { granted: Some(p), .. } if *p == CONTROL
    )));
    viewer.conn.close(0, b"disconnected before grant");
    tokio::time::timeout(Duration::from_millis(700), stalled.closed())
        .await
        .unwrap();
    assert!(r.host.status.borrow().sessions.is_empty());
}
