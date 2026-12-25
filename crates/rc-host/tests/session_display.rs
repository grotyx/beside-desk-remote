//! M3-MON: SelectDisplay (ReleaseAll, restart on the new display, new epoch + keyframe, seq goes
//! on), pointer input only on the shown display, layout changes as DisplayList.

#[path = "session_common.rs"]
mod common;

use bytes::Bytes;
use common::*;
use rc_core::{Codec, Connection, DisplayInfo, EncodedPacket, InputEvent, Permissions, VideoCtl};
use rc_proto::control::Body;
use rc_proto::{StreamKind, VIDEO_HEADER_LEN, VideoHeader};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;

fn display(id: u8, x: i32, width: u32, primary: bool) -> DisplayInfo {
    DisplayInfo {
        id,
        width,
        height: 720,
        x,
        y: 0,
        scale_milli: 1000,
        primary,
    }
}

fn pkt(display: u8, width: u16, keyframe: bool) -> EncodedPacket {
    EncodedPacket {
        display,
        codec: Codec::H264,
        seq: 0,
        config_epoch: 0,
        capture_ts_us: 0,
        keyframe,
        width,
        height: 720,
        data: Bytes::from_static(b"\0\0\0\x01x"),
    }
}

async fn next_video(conn: &Arc<dyn Connection>) -> VideoHeader {
    let mut s = conn.accept_uni().await.unwrap();
    let mut b = [0u8; 4 + VIDEO_HEADER_LEN];
    s.read_exact(&mut b).await.unwrap();
    let pre = rc_proto::parse_preface(b[..4].try_into().unwrap());
    assert_eq!(pre.unwrap(), StreamKind::Video);
    VideoHeader::parse(b[4..].try_into().unwrap()).unwrap()
}

/// Sends `p` on the n-th started video (waits for the host to start it).
async fn push(r: &Rig, n: usize, p: EncodedPacket) -> u8 {
    eventually(|| r.media.video.lock().unwrap().len() > n).await;
    let (d, tx) = r.media.video.lock().unwrap()[n].clone();
    tx.send(p).await.unwrap();
    d
}

fn pointer(display: u8) -> InputEvent {
    InputEvent::PointerAbs {
        display,
        x: 100,
        y: 100,
    }
}

async fn display_list(v: &mut Viewer) -> rc_proto::DisplayList {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), v.recv()).await {
            Ok(Some(Body::DisplayList(d))) => return d,
            Ok(Some(Body::Pong(_) | Body::Notice(_))) => {}
            other => panic!("expected DisplayList, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn select_display_switches_video_and_input() {
    let all = Permissions::VIEW | Permissions::INPUT;
    let mut r = rig(grant(all));
    let two = vec![display(0, 0, 1280, true), display(1, 1280, 1920, false)];
    *r.media.layout.lock().unwrap() = Some(two);
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, all).await;
    res.unwrap();
    let g = v.until_grant().await.unwrap();
    assert_eq!((g.displays.len(), g.active_display), (2, 0));

    // display 0 streams in epoch 1
    assert_eq!(push(&r, 0, pkt(0, 1280, true)).await, 0);
    let h = next_video(&v.conn).await;
    assert_eq!((h.display, h.config_epoch, h.seq, h.width), (0, 1, 1, 1280));

    // pointer on a display the viewer does not see is dropped
    v.input(pointer(1)).await.unwrap();
    v.input(pointer(0)).await.unwrap();
    eventually(|| r.injected() == 1).await;
    assert_eq!(r.media.injected.lock().unwrap()[0], pointer(0));

    let released = r.releases();
    v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display: 1 }))
        .await;
    // Restart on display 1 with a forced keyframe; a P-frame of a new display is not sent.
    assert_eq!(push(&r, 1, pkt(1, 1920, false)).await, 1);
    assert!(
        r.releases() > released,
        "held input released before the switch"
    );
    eventually(|| {
        let c = r.media.ctls.lock().unwrap();
        c.iter().any(|c| matches!(c, VideoCtl::ForceKeyframe))
    })
    .await;
    push(&r, 1, pkt(1, 1920, true)).await;
    let d = display_list(&mut v).await;
    assert_eq!((d.displays.len(), d.active), (2, 1));
    let h = next_video(&v.conn).await;
    assert_eq!((h.display, h.config_epoch, h.seq, h.width), (1, 2, 2, 1920));

    v.input(pointer(0)).await.unwrap();
    v.input(pointer(1)).await.unwrap();
    eventually(|| r.injected() == 2).await;
    assert_eq!(r.media.injected.lock().unwrap()[1], pointer(1));

    // unknown display: nothing restarts, the reply is the layout
    r.clock.advance(Duration::from_secs(1));
    v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display: 7 }))
        .await;
    let d = display_list(&mut v).await;
    assert_eq!(d.active, 1);
    assert_eq!(r.media.video.lock().unwrap().len(), 2);

    // display 1 unplugged: the viewer gets the new layout (host poll, every 2 s)
    *r.media.layout.lock().unwrap() = Some(vec![display(0, 0, 1280, true)]);
    push(&r, 2, pkt(0, 1280, true)).await;
    let d = display_list(&mut v).await;
    assert_eq!((d.displays.len(), d.active), (1, 0));
}

async fn notice(v: &mut Viewer) -> rc_proto::Notice {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), v.recv()).await {
            Ok(Some(Body::Notice(n))) => return n,
            Ok(Some(Body::Pong(_) | Body::Ping(_))) => {}
            other => panic!("expected Notice, got {other:?}"),
        }
    }
}

/// B5-HEADLESS: a host with no monitor still grants the session (empty layout), tells the viewer
/// why there is no picture (repeated) and the Home screen; once a monitor appears the viewer gets
/// the layout and capture starts again on its own.
#[tokio::test]
async fn no_display_waits_for_a_monitor() {
    use std::sync::atomic::Ordering;
    let mut r = rig(grant(Permissions::VIEW));
    r.media.no_display.store(true, Ordering::SeqCst);
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW).await;
    res.unwrap();
    let g = v.until_grant().await.unwrap();
    assert!(g.displays.is_empty());
    let n = notice(&mut v).await;
    assert_eq!(n.code, rc_proto::notice_code::NO_DISPLAY);
    let mut st = r.host.status.clone();
    st.wait_for(|s| s.sessions.first().is_some_and(|i| i.no_display))
        .await
        .unwrap();
    // repeated while it lasts (the viewer shows a notice for 5 s)
    assert_eq!(notice(&mut v).await.code, rc_proto::notice_code::NO_DISPLAY);
    let started = r.media.video.lock().unwrap().len();

    r.media.no_display.store(false, Ordering::SeqCst);
    let d = display_list(&mut v).await;
    assert_eq!((d.displays.len(), d.active), (1, 0));
    st.wait_for(|s| s.sessions.first().is_some_and(|i| !i.no_display))
        .await
        .unwrap();
    // capture restarted; its first frame goes out as a keyframe of a new epoch
    assert_eq!(push(&r, started, pkt(0, 1280, true)).await, 0);
    let h = next_video(&v.conn).await;
    assert_eq!((h.display, h.width), (0, 1280));
    assert!(h.flags & rc_proto::video_flags::KEY != 0);
}

#[tokio::test(start_paused = true)]
async fn remembered_monitor_is_first_and_returns_after_renumbering() {
    let want = Permissions::VIEW;
    let mut r = rig(grant(want));
    let primary = display(0, 0, 1280, true);
    let mut remembered = display(1, 1280, 900, false);
    remembered.height = 1600;
    *r.media.layout.lock().unwrap() = Some(vec![primary.clone(), remembered.clone()]);
    let otp = r.otp().await;
    let (mut h, side) = rc_core::viewer_channels();
    tokio::spawn(rc_viewer::run_viewer(
        r.dial().await,
        zeroize::Zeroizing::new(otp),
        rc_viewer::ViewerConfig {
            want,
            label: "viewer".into(),
            expected_host: None,
            transfer: Default::default(),
            unattended: false,
            tailnet_checked: false,
            preferences_key: None,
            preferences: rc_core::ViewPreferences {
                display: Some(remembered.geometry()),
                ..Default::default()
            },
        },
        Box::new(rc_codec::make_decoder),
        side,
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match h.events.recv().await.unwrap() {
                rc_core::ViewerEvent::Granted {
                    active,
                    capture_preferences,
                    ..
                } => {
                    assert_eq!(active, 1);
                    assert!(capture_preferences);
                    break;
                }
                rc_core::ViewerEvent::Closed(reason) => panic!("closed before grant: {reason:?}"),
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    eventually(|| !r.media.video.lock().unwrap().is_empty()).await;
    assert_eq!(r.media.video.lock().unwrap()[0].0, 1);
    *r.media.layout.lock().unwrap() = Some(vec![primary.clone()]);
    tokio::time::advance(Duration::from_secs(2)).await;
    eventually(|| r.media.video.lock().unwrap().len() == 2).await;
    assert_eq!(push(&r, 1, pkt(0, 1280, true)).await, 0);
    remembered.id = 7;
    remembered.x = -900;
    *r.media.layout.lock().unwrap() = Some(vec![primary, remembered]);
    tokio::time::advance(Duration::from_secs(2)).await;
    eventually(|| r.media.video.lock().unwrap().len() == 3).await;
    assert_eq!(r.media.video.lock().unwrap()[2].0, 7);
}

#[tokio::test(start_paused = true)]
async fn selected_monitor_stays_selected_when_its_resolution_changes() {
    let want = Permissions::VIEW;
    let mut r = rig(grant(want));
    let primary = display(0, 0, 1920, true);
    let selected = display(1, 1920, 1600, false);
    *r.media.layout.lock().unwrap() = Some(vec![primary.clone(), selected.clone()]);
    let otp = r.otp().await;
    let (mut v, result) = Viewer::connect(r.dial().await, &otp, want).await;
    result.unwrap();
    assert_eq!(v.until_grant().await.unwrap().active_display, 0);
    assert_eq!(push(&r, 0, pkt(0, 1920, true)).await, 0);
    let _ = next_video(&v.conn).await;
    v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display: 1 }))
        .await;
    assert_eq!(push(&r, 1, pkt(1, 1600, true)).await, 1);
    assert_eq!(display_list(&mut v).await.active, 1);
    let _ = next_video(&v.conn).await;

    let mut resized = display(7, selected.x, 1280, false);
    *r.media.layout.lock().unwrap() = Some(vec![primary.clone(), resized.clone()]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(push(&r, 2, pkt(7, 1280, true)).await, 7);
    assert_eq!(display_list(&mut v).await.active, 7);

    // The old geometry still takes priority when its original size uniquely reappears.
    resized.id = 8;
    let moved = display(9, 3200, selected.width, false);
    *r.media.layout.lock().unwrap() = Some(vec![primary, resized, moved]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(push(&r, 3, pkt(9, 1600, true)).await, 9);
    assert_eq!(display_list(&mut v).await.active, 9);
}

#[tokio::test(start_paused = true)]
async fn owned_display_keeps_streaming_when_a_real_display_takes_its_old_origin() {
    let want = Permissions::VIEW;
    let mut r = rig(grant(want));
    *r.media.stable_display.lock().unwrap() = Some(0);
    *r.media.layout.lock().unwrap() = Some(vec![display(0, 0, 1920, true)]);
    let otp = r.otp().await;
    let (mut v, result) = Viewer::connect(r.dial().await, &otp, want).await;
    result.unwrap();
    assert_eq!(v.until_grant().await.unwrap().active_display, 0);
    assert_eq!(push(&r, 0, pkt(0, 1920, true)).await, 0);
    let _ = next_video(&v.conn).await;

    *r.media.layout.lock().unwrap() = Some(vec![
        display(0, -1920, 1920, true),
        display(1, 0, 1920, false),
    ]);
    tokio::time::advance(Duration::from_secs(2)).await;
    let layout = display_list(&mut v).await;
    assert_eq!((layout.displays.len(), layout.active), (2, 0));
    assert_eq!(r.media.video.lock().unwrap().len(), 1);

    v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display: 1 }))
        .await;
    assert_eq!(push(&r, 1, pkt(1, 1920, true)).await, 1);
    assert_eq!(display_list(&mut v).await.active, 1);
}

async fn failed_switch(failures: usize) -> (Rig, Viewer) {
    let want = Permissions::VIEW;
    let mut r = rig(grant(want));
    *r.media.layout.lock().unwrap() = Some(vec![
        display(0, 0, 1280, true),
        display(1, 1280, 1920, false),
    ]);
    *r.media.fail_video.lock().unwrap() = Some((1, failures));
    let otp = r.otp().await;
    let (mut v, result) = Viewer::connect(r.dial().await, &otp, want).await;
    result.unwrap();
    assert_eq!(v.until_grant().await.unwrap().active_display, 0);
    assert_eq!(push(&r, 0, pkt(0, 1280, true)).await, 0);
    v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display: 1 }))
        .await;
    assert_eq!(display_list(&mut v).await.active, 0);
    assert_eq!(r.media.video.lock().unwrap()[1].0, 0);
    (r, v)
}

#[tokio::test(start_paused = true)]
async fn failed_display_recovers_on_the_next_pick() {
    let (r, mut v) = failed_switch(1).await;
    r.clock.advance(Duration::from_millis(250));
    v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display: 1 }))
        .await;
    assert_eq!(push(&r, 2, pkt(1, 1920, true)).await, 1);
    assert_eq!(display_list(&mut v).await.active, 1);
}

#[tokio::test(start_paused = true)]
async fn failed_display_recovers_automatically() {
    let (r, mut v) = failed_switch(1).await;
    r.clock.advance(Duration::from_secs(5));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(push(&r, 2, pkt(1, 1920, true)).await, 1);
    assert_eq!(display_list(&mut v).await.active, 1);
}

#[tokio::test(start_paused = true)]
async fn broken_display_retries_with_growing_backoff() {
    let (r, mut v) = failed_switch(usize::MAX).await;
    r.clock.advance(Duration::from_secs(4));
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(r.media.video.lock().unwrap().len(), 2);
    v.send(Body::Ping(rc_proto::Ping { id: 1, t_us: 0 })).await;
    r.clock.advance(Duration::from_secs(1));
    assert_eq!(display_list(&mut v).await.active, 0);
    assert_eq!(r.media.video.lock().unwrap().len(), 3);
    v.send(Body::Ping(rc_proto::Ping { id: 2, t_us: 0 })).await;
    r.clock.advance(Duration::from_secs(9));
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(r.media.video.lock().unwrap().len(), 3);
    v.send(Body::Ping(rc_proto::Ping { id: 3, t_us: 0 })).await;
    r.clock.advance(Duration::from_secs(1));
    assert_eq!(display_list(&mut v).await.active, 0);
    assert_eq!(r.media.video.lock().unwrap().len(), 4);
}

#[tokio::test(start_paused = true)]
async fn switch_that_exits_before_first_packet_keeps_previous_display() {
    let want = Permissions::VIEW;
    let mut r = rig(grant(want));
    *r.media.layout.lock().unwrap() = Some(vec![
        display(0, 0, 1280, true),
        display(1, 1280, 1920, false),
    ]);
    *r.media.empty_video.lock().unwrap() = Some(1);
    let otp = r.otp().await;
    let (mut v, result) = Viewer::connect(r.dial().await, &otp, want).await;
    result.unwrap();
    assert_eq!(v.until_grant().await.unwrap().active_display, 0);
    push(&r, 0, pkt(0, 1280, true)).await;
    assert_eq!(next_video(&v.conn).await.display, 0);
    v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display: 1 }))
        .await;
    assert_eq!(display_list(&mut v).await.active, 0);
    assert_eq!(push(&r, 1, pkt(0, 1280, true)).await, 0);
    assert_eq!(next_video(&v.conn).await.display, 0);

    *r.media.empty_video.lock().unwrap() = None;
    r.clock.advance(Duration::from_secs(4));
    v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display: 0 }))
        .await;
    assert_eq!(display_list(&mut v).await.active, 0);
    r.clock.advance(Duration::from_secs(5));
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(r.media.video.lock().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn newer_pick_supersedes_stalled_switch_and_applies_queued_quality() {
    let want = Permissions::VIEW;
    let mut r = rig(grant(want));
    *r.media.layout.lock().unwrap() = Some(vec![
        display(0, 0, 1280, true),
        display(1, 1280, 1920, false),
    ]);
    let otp = r.otp().await;
    let (mut v, result) = Viewer::connect(r.dial().await, &otp, want).await;
    result.unwrap();
    v.until_grant().await.unwrap();
    push(&r, 0, pkt(0, 1280, true)).await;
    assert_eq!(next_video(&v.conn).await.display, 0);

    v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display: 1 }))
        .await;
    eventually(|| r.media.video.lock().unwrap().len() == 2).await;
    v.send(Body::VideoPrefs(rc_proto::VideoPrefs {
        quality: 1,
        ..Default::default()
    }))
    .await;
    v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display: 0 }))
        .await;
    assert_eq!(push(&r, 2, pkt(0, 1280, true)).await, 0);
    assert_eq!(display_list(&mut v).await.active, 0);
    eventually(|| r.media.video.lock().unwrap().len() == 4).await;
    assert_eq!(r.media.video.lock().unwrap()[3].0, 0);
}

#[tokio::test(start_paused = true)]
async fn stalled_switch_applies_only_the_latest_pick_after_the_interval() {
    let want = Permissions::VIEW;
    let mut r = rig(grant(want));
    *r.media.layout.lock().unwrap() = Some(vec![
        display(0, 0, 1280, true),
        display(1, 1280, 1920, false),
        display(2, 3200, 1600, false),
    ]);
    let otp = r.otp().await;
    let (mut v, result) = Viewer::connect(r.dial().await, &otp, want).await;
    result.unwrap();
    v.until_grant().await.unwrap();
    push(&r, 0, pkt(0, 1280, true)).await;
    assert_eq!(next_video(&v.conn).await.display, 0);

    v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display: 1 }))
        .await;
    eventually(|| r.media.video.lock().unwrap().len() == 2).await;
    let released = r.releases();
    for display in [0, 1, 2] {
        v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display }))
            .await;
    }
    v.send(Body::Ping(rc_proto::Ping { id: 72, t_us: 0 })).await;
    while !matches!(v.recv().await.unwrap(), Body::Pong(pong) if pong.id == 72) {}
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(r.releases(), released);
    assert_eq!(r.media.video.lock().unwrap().len(), 2);

    // The queued pick applies well before the next two-second layout poll.
    tokio::time::timeout(Duration::from_millis(250), async {
        assert_eq!(push(&r, 2, pkt(2, 1600, true)).await, 2);
        assert_eq!(display_list(&mut v).await.active, 2);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn explicit_pick_wins_over_restarting_the_finished_display() {
    let want = Permissions::VIEW;
    let mut r = rig(grant(want));
    *r.media.layout.lock().unwrap() = Some(vec![
        display(0, 0, 1280, true),
        display(1, 1280, 1920, false),
    ]);
    let otp = r.otp().await;
    let (mut v, result) = Viewer::connect(r.dial().await, &otp, want).await;
    result.unwrap();
    assert_eq!(v.until_grant().await.unwrap().active_display, 0);
    push(&r, 0, pkt(0, 1280, true)).await;
    let before = next_video(&v.conn).await;
    assert_eq!(before.display, 0);

    r.media.video.lock().unwrap().clear();
    tokio::time::sleep(Duration::from_millis(100)).await;
    v.send(Body::SelectDisplay(rc_proto::SelectDisplay { display: 1 }))
        .await;
    assert_eq!(push(&r, 0, pkt(1, 1920, true)).await, 1);
    assert_eq!(display_list(&mut v).await.active, 1);
    let after = next_video(&v.conn).await;
    assert_eq!(after.seq, before.seq + 1);
    assert_eq!(after.config_epoch, before.config_epoch + 1);
}

#[tokio::test(start_paused = true)]
async fn finished_capture_waits_for_layout_after_monitor_unplug() {
    let want = Permissions::VIEW;
    let mut r = rig(grant(want));
    let monitor = display(1, 1280, 1920, false);
    *r.media.layout.lock().unwrap() = Some(vec![display(0, 0, 1280, true), monitor.clone()]);
    let otp = r.otp().await;
    let (mut v, result) = Viewer::connect(r.dial().await, &otp, want).await;
    result.unwrap();
    v.until_grant().await.unwrap();
    push(&r, 0, pkt(0, 1280, true)).await;
    assert_eq!(next_video(&v.conn).await.display, 0);

    *r.media.layout.lock().unwrap() = Some(vec![monitor]);
    r.media.video.lock().unwrap().clear();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(push(&r, 0, pkt(1, 1920, true)).await, 1);
    loop {
        match v.recv().await.unwrap() {
            Body::DisplayList(list) if list.active == 1 => break,
            Body::Notice(n) => assert_ne!(n.code, rc_proto::notice_code::CAPTURE_PAUSED),
            _ => {}
        }
    }
}

#[tokio::test(start_paused = true)]
async fn hung_display_probe_does_not_hold_up_control() {
    use std::sync::atomic::Ordering;

    let want = Permissions::VIEW;
    let mut r = rig(grant(want));
    let otp = r.otp().await;
    let (mut v, result) = Viewer::connect(r.dial().await, &otp, want).await;
    result.unwrap();
    v.until_grant().await.unwrap();
    r.media.hang_layout.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(r.media.hung_probes.load(Ordering::SeqCst), 1);
    v.send(Body::Ping(rc_proto::Ping { id: 71, t_us: 0 })).await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while let Some(body) = v.recv().await {
            if matches!(body, Body::Pong(pong) if pong.id == 71) {
                return;
            }
        }
        panic!("closed before pong");
    })
    .await
    .unwrap();
    r.host
        .commands
        .send(rc_core::HostCommand::Shutdown)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), &mut r.task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn viewer_reorders_video_across_capture_and_permission_restarts() {
    use rc_core::{
        Frame, HostCommand, MediaError, PixelFormat, VideoDecoder, ViewerCommand, ViewerEvent,
    };
    use std::sync::atomic::Ordering::SeqCst;

    struct Decoder;
    impl VideoDecoder for Decoder {
        fn decode(&mut self, p: &EncodedPacket) -> Result<Option<Frame>, MediaError> {
            Ok(Some(Frame {
                display: p.display,
                width: 2,
                height: 2,
                format: PixelFormat::I420,
                data: Bytes::from_static(&[0; 6]),
                offsets: [0, 4, 5],
                strides: [2, 1, 1],
                capture_ts_us: p.capture_ts_us,
            }))
        }
    }

    let files = Permissions::FILE_HOST_TO_VIEWER;
    let want = Permissions::VIEW | files;
    let mut r = rig(grant(want));
    *r.media.layout.lock().unwrap() = Some(vec![
        display(0, 0, 1280, true),
        display(1, 1280, 1280, false),
    ]);
    let otp = r.otp().await;
    let (mut h, side) = rc_core::viewer_channels();
    tokio::spawn(rc_viewer::run_viewer(
        r.dial().await,
        zeroize::Zeroizing::new(otp),
        rc_viewer::ViewerConfig {
            want,
            label: "viewer".into(),
            expected_host: None,
            transfer: Default::default(),
            unattended: false,
            tailnet_checked: false,
            preferences_key: None,
            preferences: Default::default(),
        },
        Box::new(|_| Ok(Box::new(Decoder))),
        side,
    ));
    tokio::time::timeout(Duration::from_secs(20), async {
        let session = loop {
            if let ViewerEvent::Granted { session, .. } = h.events.recv().await.unwrap() {
                break session;
            }
        };
        let mut stamp = 0;
        macro_rules! frame {
            ($run:expr, $display:expr) => {{
                stamp += 1;
                let mut packet = pkt($display, 1280, true);

                packet.capture_ts_us = stamp;
                assert_eq!(push(&r, $run, packet).await, $display);
                h.frames.wait_for(|f| f.as_ref().is_some_and(|f| f.capture_ts_us == stamp))
                    .await.unwrap();
            }};
        }
        for _ in 0..20 {
            frame!(0, 0);
        }

        h.commands.send(ViewerCommand::SelectDisplay(1)).await.unwrap();
        frame!(1, 1);

        // Losing the capture closes its frame channel even though the monitor still exists.
        r.media.video.lock().unwrap().clear();
        frame!(0, 1);

        let mut status = r.host.status.clone();
        r.media.no_display.store(true, SeqCst);
        status.wait_for(|s| s.sessions[0].no_display).await.unwrap();
        r.media.no_display.store(false, SeqCst);
        frame!(1, 1);

        r.host.commands.send(HostCommand::ReducePermissions { session, keep: files }).await.unwrap();
        loop {
            if matches!(h.events.recv().await.unwrap(), ViewerEvent::PermissionsChanged(p) if p == files) {
                break;
            }
        }
        h.commands.send(ViewerCommand::RequestPermissions(Permissions::VIEW)).await.unwrap();
        frame!(2, 1);
        h.commands.send(ViewerCommand::Close).await.unwrap();
    }).await.unwrap();
}
