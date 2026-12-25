//! B9 F-MEDIA: video that ends by itself restarts (with backoff, the viewer told), sharing stopped
//! by the host user ends the session, oversize displays and packets do not break the viewer.

#[path = "session_common.rs"]
mod common;

use bytes::Bytes;
use common::*;
use rc_core::{AuditEvent, CloseReason, Codec, DisplayInfo, EncodedPacket, Permissions, VideoCtl};
use rc_proto::control::Body;
use rc_proto::{StreamKind, VIDEO_HEADER_LEN, VideoHeader};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::AsyncReadExt;

fn pkt(keyframe: bool, len: usize) -> EncodedPacket {
    EncodedPacket {
        display: 0,
        codec: Codec::H264,
        seq: 0,
        config_epoch: 0,
        capture_ts_us: 0,
        keyframe,
        width: 1280,
        height: 720,
        data: Bytes::from(vec![1; len]),
    }
}

async fn session(r: &mut Rig) -> Viewer {
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW).await;
    res.unwrap();
    v.until_grant().await.unwrap();
    v
}

async fn notice(v: &mut Viewer) -> rc_proto::Notice {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), v.recv()).await {
            Ok(Some(Body::Notice(n))) => return n,
            Ok(Some(Body::Pong(_) | Body::DisplayList(_))) => {}
            other => panic!("expected Notice, got {other:?}"),
        }
    }
}

fn started(r: &Rig) -> usize {
    r.media.video.lock().unwrap().len()
}

/// Ends the n-th video's packet stream (capture or encoder failed).
fn fail_video(r: &Rig, n: usize) {
    let closed = tokio::sync::mpsc::channel(1).0;
    drop(std::mem::replace(
        &mut r.media.video.lock().unwrap()[n].1,
        closed,
    ));
}

#[tokio::test]
async fn failed_video_restarts_with_backoff() {
    let mut r = rig(grant(Permissions::VIEW));
    let mut v = session(&mut r).await;
    eventually(|| started(&r) == 1).await;

    // first failure: restarted at the next layout poll, the viewer told why the picture froze
    fail_video(&r, 0);
    assert_eq!(notice(&mut v).await.code, 2); // CAPTURE_PAUSED
    eventually(|| started(&r) == 2).await;

    // failing again at once: the next try waits (2 s on the host clock)
    fail_video(&r, 1);
    assert_eq!(notice(&mut v).await.code, 2);
    assert!(
        !alive_until(&mut v, 2500, || started(&r) > 2).await,
        "backoff"
    );
    r.clock.advance(Duration::from_secs(2));
    assert!(alive_until(&mut v, 5000, || started(&r) == 3).await);
}

/// Waits up to `ms` for `f`, pinging the host meanwhile (it ends a silent viewer at PEER_TIMEOUT).
async fn alive_until(v: &mut Viewer, ms: u64, f: impl Fn() -> bool) -> bool {
    for i in 0..ms / 100 {
        if f() {
            return true;
        }
        if i % 10 == 0 {
            v.send(Body::Ping(rc_proto::Ping { id: i, t_us: 0 })).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    f()
}

#[tokio::test]
async fn sharing_stopped_on_the_host_ends_the_session() {
    let mut r = rig(grant(Permissions::VIEW));
    let mut v = session(&mut r).await;
    r.media.sharing_stopped.store(true, Ordering::SeqCst);
    assert_eq!(notice(&mut v).await.code, 4); // HOST_PERMISSION_MISSING
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let end = r.events().into_iter().any(|e| {
                matches!(
                    e,
                    AuditEvent::SessionEnd {
                        reason: CloseReason::Kicked,
                        ..
                    }
                )
            });
            if end && r.media.session_ends.load(Ordering::SeqCst) == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("session ended (Kicked) and media told");
    // one probe, no restart of the video against the user's stop
    assert_eq!(started(&r), 1);
}

#[tokio::test]
async fn oversize_display_is_clamped_for_the_viewer() {
    let mut r = rig(grant(Permissions::VIEW));
    let huge = DisplayInfo {
        id: 0,
        width: 10240,
        height: 5760,
        x: 0,
        y: 0,
        scale_milli: 1000,
        primary: true,
    };
    *r.media.layout.lock().unwrap() = Some(vec![huge]);
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW).await;
    res.unwrap();
    let g = v.until_grant().await.unwrap();
    let d = rc_proto::display_to_core(&g.displays[0]).expect("viewer accepts it");
    assert_eq!((d.width, d.height), (7680, 4320));
}

async fn next_video(v: &Viewer) -> VideoHeader {
    let mut s = v.conn.accept_uni().await.unwrap();
    let mut b = [0u8; 4 + VIDEO_HEADER_LEN];
    s.read_exact(&mut b).await.unwrap();
    let pre = rc_proto::parse_preface(b[..4].try_into().unwrap());
    assert_eq!(pre.unwrap(), StreamKind::Video);
    VideoHeader::parse(b[4..].try_into().unwrap()).unwrap()
}

#[tokio::test]
async fn oversize_packet_asks_for_a_keyframe() {
    let mut r = rig(grant(Permissions::VIEW));
    let v = session(&mut r).await;
    eventually(|| started(&r) == 1).await;
    let tx = r.media.video.lock().unwrap()[0].1.clone();
    tx.send(pkt(true, 5)).await.unwrap();
    assert_eq!(next_video(&v).await.seq, 1);
    let keys = || {
        let c = r.media.ctls.lock().unwrap();
        c.iter()
            .filter(|c| matches!(c, VideoCtl::ForceKeyframe))
            .count()
    };
    let before = keys();
    tx.send(pkt(false, rc_proto::limits::VIDEO_PAYLOAD + 1))
        .await
        .unwrap();
    eventually(|| keys() > before).await;
    // the P-frame after the gap would not decode: only the keyframe goes out, numbered next
    tx.send(pkt(false, 5)).await.unwrap();
    tx.send(pkt(true, 5)).await.unwrap();
    let h = next_video(&v).await;
    assert_eq!(h.seq, 2);
    assert!(h.flags & rc_proto::video_flags::KEY != 0);
}
