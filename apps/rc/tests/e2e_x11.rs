//! Real X11 capturer + XTEST injector on an Xvfb display, over loopback iroh.
//! Run: `env -u DISPLAY xvfb-run -a cargo test -p rc --test e2e_x11 -- --ignored`
#![cfg(target_os = "linux")]

use rc::{HostOpts, ViewOpts, local_media, start_host, view};
use rc_core::{
    CloseReason, ConsentDecision, InputEvent, Permissions, ViewerCommand, ViewerEvent,
    viewer_channels,
};
use rc_store::Paths;
use rc_testkit::AutoConsent;
use std::sync::Arc;
use std::time::Duration;
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::ConnectionExt as _;
use zeroize::Zeroizing;

const WAIT: Duration = Duration::from_secs(30);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs an X server (xvfb-run)"]
async fn x11_screen_and_pointer_round_trip() {
    let (x, screen) = x11rb::connect(None).expect("X display");
    let root = x.setup().roots[screen].clone();
    let (w, hgt) = (
        u32::from(root.width_in_pixels),
        u32::from(root.height_in_pixels),
    );

    let host_dir = tempfile::tempdir().unwrap();
    let consent = AutoConsent(ConsentDecision::Grant {
        permissions: Permissions::VIEW | Permissions::INPUT,
        remember: false,
    });
    let opts = HostOpts {
        quic_port: 0,
        probe_port: 0,
        bind_ips: vec!["127.0.0.1".parse().unwrap()],
        label: "x11 host".into(),
        incoming: true,
        lan: false,
    };
    let host = start_host(
        &Paths::at(host_dir.path()),
        opts,
        local_media(),
        Arc::new(consent),
    )
    .await
    .unwrap();
    let mut st = host.handle.status.clone();
    let s = st.wait_for(|s| s.otp.is_some()).await.unwrap();
    let (addr, otp) = (
        s.listen_addrs[0].to_string(),
        s.otp.as_ref().unwrap().code.clone(),
    );
    drop(s);

    let vdir = tempfile::tempdir().unwrap();
    let (mut h, side) = viewer_channels();
    let vpaths = Paths::at(vdir.path());
    let vopts = ViewOpts {
        target: addr,
        expected_host: Some(host.endpoint.device_id()),
        want: Permissions::VIEW | Permissions::INPUT,
        label: "x11 viewer".into(),
        unattended: false,
        tailnet_rule_only: false,
        desktop_sound: false,
        clip_send_off: false,
        clip_recv_off: false,
    };
    tokio::spawn(async move { view(&vpaths, vopts, Zeroizing::new(otp.to_string()), side).await });

    tokio::time::timeout(WAIT, async {
        loop {
            match h.events.recv().await.expect("events open") {
                ViewerEvent::Granted { .. } => return,
                ViewerEvent::Closed(c) => panic!("closed before grant: {c:?}"),
                _ => {}
            }
        }
    })
    .await
    .expect("grant");

    tokio::time::timeout(WAIT, h.frames.changed())
        .await
        .expect("first frame")
        .unwrap();
    let f = h.frames.borrow_and_update().clone().unwrap();
    assert_eq!((f.width, f.height), (w, hgt), "frame = X screen size");

    // normalized pointer -> XTEST -> the X server's pointer
    let (nx, ny) = (16384u16, 49152u16);
    let px = |n: u16, len: u32| ((u64::from(n) * u64::from(len - 1) + 32767) / 65535) as i16;
    let want = (px(nx, w), px(ny, hgt));
    h.input
        .try_send(InputEvent::PointerAbs {
            display: 0,
            x: nx,
            y: ny,
        })
        .unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            let p = x.query_pointer(root.root).unwrap().reply().unwrap();
            if (p.root_x, p.root_y) == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("pointer moved on the X server");

    h.commands.send(ViewerCommand::Close).await.unwrap();
    let reason = tokio::time::timeout(WAIT, async {
        loop {
            if let ViewerEvent::Closed(r) = h.events.recv().await.expect("events open") {
                return r;
            }
        }
    })
    .await
    .expect("Closed");
    assert_eq!(reason, CloseReason::LocalClose);
    host.shutdown().await;
}
