//! M3-WIN: host OS conditions reach the viewer (secure desktop pause, UIPI-blocked window).
//! Own test binary: `rc_core::platform_status()` is process-wide.

#[path = "session_common.rs"]
mod common;

use common::*;
use rc_core::{Permissions, platform_status};
use rc_proto::control::Body;
use std::time::Duration;

async fn notice(v: &mut Viewer) -> rc_proto::Notice {
    loop {
        match v.recv().await {
            Some(Body::Notice(n)) => return n,
            Some(Body::Ping(_)) => {}
            other => panic!("expected Notice, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn secure_desktop_pauses_input_and_uipi_is_reported() {
    let mut r = rig(grant(Permissions::VIEW | Permissions::INPUT));
    let otp = r.otp().await;
    let want = Permissions::VIEW | Permissions::INPUT;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, want).await;
    res.expect("auth ok");
    v.until_grant().await.expect("granted");
    v.input(KEY_A).await.unwrap();
    eventually(|| r.injected() == 1).await;

    let before = r.releases();
    platform_status().send_modify(|s| s.secure_desktop = true);
    let n = notice(&mut v).await;
    assert_eq!(n.code, 2, "CAPTURE_PAUSED");
    assert!(n.text.contains("secure"), "{}", n.text);
    eventually(|| r.host.status.borrow().sessions[0].input_paused).await;
    assert!(r.releases() > before, "held keys released on pause");
    v.input(KEY_A).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(r.injected(), 1, "no input while the secure desktop is up");

    let before = r.releases();
    platform_status().send_modify(|s| s.secure_desktop = false);
    eventually(|| !r.host.status.borrow().sessions[0].input_paused).await;
    assert!(r.releases() > before, "released again on resume");
    v.input(KEY_A).await.unwrap();
    eventually(|| r.injected() == 2).await;

    platform_status().send_modify(|s| s.input_blocked += 1);
    let n = loop {
        let n = notice(&mut v).await;
        if n.code != 2 {
            break n;
        }
    };
    assert_eq!(n.code, 4, "HOST_PERMISSION_MISSING");
    assert!(n.text.contains("administrator"), "{}", n.text);
}
