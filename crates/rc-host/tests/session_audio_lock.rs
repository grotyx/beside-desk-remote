#[path = "session_common.rs"]
mod common;

use common::*;
use rc_core::{Permissions as P, platform_status};
use rc_proto::{AudioListen, AudioStatus, control::Body};

#[tokio::test]
async fn secure_desktop_pauses_audio_and_preserves_the_grant() {
    let want = P::VIEW | P::AUDIO;
    let mut r = rig(grant(want));
    let otp = r.otp().await;
    let (mut v, auth) = Viewer::connect_sound(r.dial().await, &otp, want).await;
    auth.unwrap();
    assert_eq!(v.until_grant().await.unwrap().permissions, want.bits());

    platform_status().send_modify(|s| s.secure_desktop = true);
    v.send(Body::AudioListen(AudioListen {
        enabled: true,
        generation: 1,
    }))
    .await;
    loop {
        match v.recv().await.expect("audio pause") {
            Body::PermissionChange(change) => assert_eq!(change.permissions, want.bits()),
            Body::AudioState(state) => {
                assert_eq!(state.status, AudioStatus::Paused as i32);
                assert_eq!(state.epoch, 0);
                break;
            }
            _ => {}
        }
    }
    platform_status().send_modify(|s| s.secure_desktop = false);

    // The fake screen has no live frame, so the host must stay paused without opening a device.
    v.send(Body::PermissionRequest(rc_proto::PermissionRequest {
        permissions: want.bits(),
    }))
    .await;
    loop {
        if let Body::PermissionChange(change) = v.recv().await.expect("permission change") {
            assert_eq!(change.permissions, want.bits());
            break;
        }
    }
}
