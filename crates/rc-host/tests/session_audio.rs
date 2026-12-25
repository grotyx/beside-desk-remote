#[path = "session_common.rs"]
mod common;

use common::*;
use rc_core::{HostCommand, Permissions as P};
use rc_proto::{AudioListen, AudioStatus, ByeReason, PermissionRequest, control::Body};

fn request(perms: P) -> Body {
    Body::PermissionRequest(PermissionRequest {
        permissions: perms.bits(),
    })
}

fn listen(enabled: bool, generation: u64) -> Body {
    Body::AudioListen(AudioListen {
        enabled,
        generation,
    })
}

async fn perms(viewer: &mut Viewer) -> P {
    loop {
        if let Body::PermissionChange(change) = viewer.recv().await.expect("permission change") {
            return rc_proto::perms_from_wire(change.permissions);
        }
    }
}

#[tokio::test]
async fn old_viewer_cannot_receive_or_expand_sound_even_with_reserved_bit_set() {
    let want = P::VIEW | P::INPUT | P::AUDIO;
    let mut r = rig(grant(want));
    let otp = r.otp().await;
    let (mut v, auth) = Viewer::connect(r.dial().await, &otp, want).await;
    auth.unwrap();
    assert!(!v.host_sound);
    let g = v.until_grant().await.unwrap();
    assert_eq!(g.permissions, (want - P::AUDIO).bits());
    v.send(request(P::AUDIO)).await;
    assert_eq!(perms(&mut v).await, want - P::AUDIO);
    v.send(listen(true, 1)).await;
    assert!(
        matches!(v.recv().await, Some(Body::Bye(b)) if b.reason == ByeReason::ProtocolError as i32)
    );
}

#[tokio::test]
async fn sound_listen_without_a_grant_is_rejected() {
    let mut r = rig(grant(P::VIEW));
    let otp = r.otp().await;
    let (mut v, auth) = Viewer::connect_sound(r.dial().await, &otp, P::VIEW | P::AUDIO).await;
    auth.unwrap();
    assert!(v.host_sound);
    assert_eq!(v.until_grant().await.unwrap().permissions, P::VIEW.bits());
    v.send(listen(true, 1)).await;
    assert!(
        matches!(v.recv().await, Some(Body::Bye(b)) if b.reason == ByeReason::PermissionViolation as i32)
    );
}

#[tokio::test]
async fn removing_view_stops_sound_and_old_listen_cannot_restart_it() {
    let want = P::VIEW | P::AUDIO | P::FILE_VIEWER_TO_HOST;
    let mut r = rig(grant(want));
    let otp = r.otp().await;
    let (mut v, auth) = Viewer::connect_sound(r.dial().await, &otp, want).await;
    auth.unwrap();
    let g = v.until_grant().await.unwrap();
    assert!(v.host_sound);
    assert_eq!(g.permissions, want.bits());
    v.send(listen(true, 1)).await;
    // Fake screen has not delivered a first frame. The host must never open a sound device here.
    assert!(matches!(v.recv().await, Some(Body::AudioState(s))
        if s.generation == 1 && s.epoch == 0 && s.status == AudioStatus::Paused as i32));
    let session = rc_core::SessionId(g.session_id.try_into().unwrap());
    r.host
        .commands
        .send(HostCommand::ReducePermissions {
            session,
            keep: want - P::VIEW,
        })
        .await
        .unwrap();
    assert_eq!(perms(&mut v).await, P::FILE_VIEWER_TO_HOST);
    v.send(listen(true, 1)).await; // stale
    v.send(listen(true, 2)).await; // current but disallowed
    loop {
        if let Some(Body::AudioState(s)) = v.recv().await {
            assert_ne!(s.status, AudioStatus::Playing as i32);
            if s.generation == 2 {
                assert_eq!(s.status, AudioStatus::Denied as i32);
                break;
            }
        }
    }
}

struct SoundPin;

impl rc_core::PinLookup for SoundPin {
    fn is_pinned(&self, peer: &rc_core::DeviceId) -> bool {
        *peer == rc_testkit::device(1)
    }

    fn access(&self, peer: &rc_core::DeviceId) -> Option<rc_core::DeviceAccess> {
        self.is_pinned(peer).then_some(rc_core::DeviceAccess {
            sound_allowed: true,
            ..Default::default()
        })
    }
}

impl rc_core::PinStore for SoundPin {
    fn remember(&self, _: &rc_core::DeviceId, _: &str) -> Result<(), String> {
        Ok(())
    }
}

struct AcceptSuggested(P);

#[async_trait::async_trait]
impl rc_core::ConsentPrompt for AcceptSuggested {
    async fn ask(&self, req: rc_core::ConsentRequest) -> rc_core::ConsentDecision {
        rc_core::ConsentDecision::Grant {
            permissions: if req.current.is_empty() {
                req.suggested - self.0
            } else {
                req.suggested
            },
            remember: false,
        }
    }
}

#[tokio::test]
async fn keeping_only_view_removes_sound_during_its_grant() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::timeout;

    let initial = P::VIEW | P::INPUT;
    let mut r = rig_pins(Arc::new(AcceptSuggested(P::empty())), Arc::new(SoundPin));
    let otp = r.otp().await;
    let (mut v, auth) = Viewer::connect_sound(r.dial().await, &otp, initial).await;
    auth.unwrap();
    let g = v.until_grant().await.unwrap();
    assert_eq!(g.permissions, initial.bits());

    let (entered, started) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *r.audit.before_permission_change.lock().unwrap() = Some(Box::new(move || {
        entered.send(()).unwrap();
        let _ = wait.recv();
    }));
    v.send(request(P::AUDIO)).await;
    let deadline = Duration::from_secs(2);
    timeout(deadline, started).await.unwrap().unwrap();
    r.host
        .commands
        .send(HostCommand::ReducePermissions {
            session: session_id(&g),
            keep: P::VIEW,
        })
        .await
        .unwrap();
    // The host processes commands in order. Wait until it has forwarded the reduction.
    r.host
        .commands
        .send(HostCommand::SetIncoming(false))
        .await
        .unwrap();
    timeout(deadline, r.host.status.wait_for(|s| !s.incoming_enabled))
        .await
        .unwrap()
        .unwrap();
    release.send(()).unwrap();

    assert_eq!(
        timeout(deadline, perms(&mut v)).await.unwrap(),
        initial | P::AUDIO
    );
    assert_eq!(timeout(deadline, perms(&mut v)).await.unwrap(), P::VIEW);
}

#[tokio::test]
async fn sound_stopped_by_the_host_is_unchecked_in_the_next_prompt() {
    use std::sync::Arc;

    let want = P::VIEW | P::AUDIO;
    let mut r = rig_pins(Arc::new(AcceptSuggested(P::empty())), Arc::new(SoundPin));
    let otp = r.otp().await;
    let (mut v, auth) = Viewer::connect_sound(r.dial().await, &otp, want).await;
    auth.unwrap();
    let g = v.until_grant().await.unwrap();
    assert_eq!(g.permissions, want.bits());
    r.host
        .commands
        .send(HostCommand::ReducePermissions {
            session: session_id(&g),
            keep: P::VIEW,
        })
        .await
        .unwrap();
    assert_eq!(perms(&mut v).await, P::VIEW);

    v.send(request(P::AUDIO)).await;
    assert_eq!(perms(&mut v).await, P::VIEW);
    assert!(r.events().iter().any(|event| matches!(
        event,
        rc_core::AuditEvent::Consent {
            requested,
            granted: Some(granted),
            ..
        } if *requested == want && *granted == P::VIEW
    )));
}

#[tokio::test]
async fn sound_unchecked_at_connect_stays_unchecked_in_the_next_prompt() {
    use std::sync::Arc;

    let want = P::VIEW | P::AUDIO;
    let mut r = rig_pins(Arc::new(AcceptSuggested(P::AUDIO)), Arc::new(SoundPin));
    let otp = r.otp().await;
    let (mut v, auth) = Viewer::connect_sound(r.dial().await, &otp, want).await;
    auth.unwrap();
    assert_eq!(v.until_grant().await.unwrap().permissions, P::VIEW.bits());

    v.send(request(P::AUDIO)).await;
    assert_eq!(perms(&mut v).await, P::VIEW);
}
