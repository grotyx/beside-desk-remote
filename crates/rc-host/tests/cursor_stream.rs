//! M3-IME: a capturer that reports the cursor gets with_cursor = false, and its pointer goes out
//! on one Cursor stream (shape once, then positions) that ends with the video.

use rc_core::{
    CaptureEvent, CaptureOpts, CursorShape, CursorState, DisplayInfo, EncoderConfig, MediaError,
    PixelFormat, ScreenCapturer, VideoStart,
};
use rc_host::{LocalMedia, VideoSender};
use rc_proto::{CursorMsg, StreamKind, parse_preface};
use rc_testkit::{NetProfile, RecordingInjector, SyntheticCapturer, device, mem_pair};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

const T: Duration = Duration::from_secs(5);

/// Pointer walks right one step per `next`; the shape never changes.
struct CursorCap {
    inner: SyntheticCapturer,
    shape: Arc<CursorShape>,
    x: u16,
}

impl ScreenCapturer for CursorCap {
    fn displays(&mut self) -> Result<Vec<DisplayInfo>, MediaError> {
        self.inner.displays()
    }
    fn start(&mut self, d: u8, o: CaptureOpts) -> Result<(), MediaError> {
        assert!(!o.with_cursor, "cursor must not be drawn into the video");
        self.inner.start(d, o)
    }
    fn next(&mut self, t: Duration) -> Result<CaptureEvent, MediaError> {
        self.inner.next(t)
    }
    fn stop(&mut self) {
        self.inner.stop();
    }
    fn reports_cursor(&self) -> bool {
        true
    }
    fn cursor(&mut self) -> Option<CursorState> {
        self.x = self.x.checked_add(1)?;
        Some(CursorState {
            display: 0,
            pos: Some((self.x, 7)),
            shape: Some(self.shape.clone()),
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cursor_stream_follows_the_video() {
    let shape = Arc::new(CursorShape {
        width: 2,
        height: 1,
        hot_x: 1,
        hot_y: 0,
        bgra: vec![1, 2, 3, 255, 0, 0, 0, 0].into(),
    });
    let s = shape.clone();
    let media = Arc::new(LocalMedia::new(
        Box::new(move || {
            Ok(Box::new(CursorCap {
                inner: SyntheticCapturer::new(1280, 128, 30, PixelFormat::I420),
                shape: s.clone(),
                x: 0,
            }) as Box<dyn ScreenCapturer>)
        }),
        Box::new(|c: &EncoderConfig| rc_codec::make_encoder(c)),
        Box::new(|| Ok(Box::new(RecordingInjector::default()) as _)),
    ));
    let (h, v) = mem_pair(device(1), device(2), NetProfile::default());
    let start = VideoStart {
        codec: rc_core::Codec::Vp9,
        display: 0,
        max_width: 1920,
        max_height: 1080,
        fps: 30,
        bitrate_bps: 1_000_000,
    };
    let sender = VideoSender::spawn(h, media, start);

    // first non-video stream is the cursor stream
    let cursor_stream = async || loop {
        let mut s = timeout(T, v.accept_uni()).await.unwrap().unwrap();
        let mut pre = [0u8; 4];
        s.read_exact(&mut pre).await.unwrap();
        if parse_preface(pre).unwrap() == StreamKind::Cursor {
            break s;
        }
    };
    let read = async |s: &mut rc_core::RecvStream| {
        let b = timeout(T, rc_proto::read_frame(s, rc_proto::CURSOR_MSG))
            .await
            .unwrap()
            .unwrap();
        b.map(|b| rc_proto::decode::<CursorMsg>(&b).unwrap())
    };
    let mut s = cursor_stream().await;
    let first = read(&mut s).await.unwrap();
    let c = rc_proto::cursor_to_core(&first, None).unwrap();
    assert_eq!(c.shape.as_deref(), Some(&*shape));
    let (x0, y) = c.pos.unwrap();
    assert_eq!(y, 7);
    // later messages: newer positions, no shape
    let mut last = x0;
    for _ in 0..5 {
        let m = read(&mut s).await.unwrap();
        assert!(m.shape.is_none() && m.visible);
        assert!(m.x > u32::from(last));
        last = m.x as u16;
    }

    // display switch = a new capture run with its own pointer channel: a new stream follows it
    sender.select_display(0);
    let mut s = timeout(T, cursor_stream())
        .await
        .expect("no new cursor stream");
    let m = read(&mut s).await.unwrap();
    assert!(
        m.shape.is_some() && m.visible,
        "a new stream starts with the shape"
    );
    read(&mut s).await.unwrap();

    // video stopped (VIEW revoked / session over) = cursor stream gone
    sender.stop().await;
    timeout(T, async {
        loop {
            match rc_proto::read_frame(&mut s, rc_proto::CURSOR_MSG).await {
                Ok(Some(_)) => continue,
                other => return other.map(|_| ()),
            }
        }
    })
    .await
    .expect("cursor stream did not end") // reset (Err) or FIN (Ok)
    .ok();
}
