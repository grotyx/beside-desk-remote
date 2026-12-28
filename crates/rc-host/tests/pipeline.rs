//! H2 acceptance (plan §9): LocalMedia → VideoSender → mem_pair under NetProfile degradation.

use bytes::Bytes;
use rc_core::{
    CaptureEvent, CaptureOpts, Codec, ConnStats, Connection, DeviceId, DisplayInfo, EncodedPacket,
    EncoderConfig, EncoderFactory, Frame, InputEvent, MediaBackend, MediaError, NetError, PathKind,
    PeerInfo, PixelFormat, QuicSend, RecvStream, ScreenCapturer, SendStream, VideoEncoder,
    VideoStart,
};
use rc_host::{LocalMedia, VideoSender};
use rc_proto::{StreamKind, VIDEO_HEADER_LEN, VideoFeedback, VideoHeader, parse_preface};
use rc_testkit::{
    NetProfile, RecordingInjector, SyntheticCapturer, device, mem_pair, read_barcode,
};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWrite};

const W: u32 = 1280;
const H: u32 = 128;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap()
}

// ── capturer that counts frames (to prove drop-before-encode)
struct CountingCap(SyntheticCapturer, Arc<AtomicUsize>);
impl ScreenCapturer for CountingCap {
    fn displays(&mut self) -> Result<Vec<DisplayInfo>, MediaError> {
        self.0.displays()
    }
    fn start(&mut self, d: u8, o: CaptureOpts) -> Result<(), MediaError> {
        self.0.start(d, o)
    }
    fn next(&mut self, t: Duration) -> Result<CaptureEvent, MediaError> {
        let ev = self.0.next(t)?;
        if matches!(ev, CaptureEvent::Frame(_)) {
            self.1.fetch_add(1, Ordering::Relaxed);
        }
        Ok(ev)
    }
    fn stop(&mut self) {
        self.0.stop();
    }
}

// ── fake encoder: packet size from the configured rate (or fixed), keyframe on force/first/set_rate
struct SizedEnc {
    bps: u32,
    fps: u32,
    fixed: Option<usize>,
    key: bool,
    encodes: Arc<AtomicUsize>,
    rates: Arc<Mutex<Vec<u32>>>,
}
impl VideoEncoder for SizedEnc {
    fn encode(&mut self, f: &Frame, force: bool) -> Result<Option<EncodedPacket>, MediaError> {
        self.encodes.fetch_add(1, Ordering::Relaxed);
        let len = self
            .fixed
            .unwrap_or((self.bps / 8 / self.fps.max(1)) as usize);
        let keyframe = force || std::mem::take(&mut self.key);
        Ok(Some(EncodedPacket {
            display: f.display,
            codec: Codec::H264,
            seq: 0,
            config_epoch: 0,
            capture_ts_us: f.capture_ts_us,
            keyframe,
            width: f.width as u16,
            height: f.height as u16,
            data: Bytes::from(vec![0u8; len.max(1)]),
        }))
    }
    fn set_rate(&mut self, bps: u32, fps: u32) -> Result<(), MediaError> {
        lock(&self.rates).push(bps);
        (self.bps, self.fps, self.key) = (bps, fps, true);
        Ok(())
    }
}

#[derive(Default, Clone)]
struct Counters {
    captured: Arc<AtomicUsize>,
    encodes: Arc<AtomicUsize>,
    rates: Arc<Mutex<Vec<u32>>>,
}

fn sized_encoder(c: &Counters, fixed: Option<usize>) -> EncoderFactory {
    let c = c.clone();
    Box::new(move |cfg: &EncoderConfig| {
        Ok(Box::new(SizedEnc {
            bps: cfg.bitrate_bps,
            fps: cfg.fps,
            fixed,
            key: true,
            encodes: c.encodes.clone(),
            rates: c.rates.clone(),
        }) as Box<dyn VideoEncoder>)
    })
}

fn real_encoder() -> EncoderFactory {
    Box::new(|cfg: &EncoderConfig| rc_codec::make_encoder(cfg))
}

fn media(c: &Counters, enc: EncoderFactory, fps: u32, inj: RecordingInjector) -> Arc<LocalMedia> {
    let captured = c.captured.clone();
    Arc::new(LocalMedia::new(
        Box::new(move || {
            let cap = SyntheticCapturer::new(W, H, fps, PixelFormat::I420);
            Ok(Box::new(CountingCap(cap, captured.clone())) as Box<dyn ScreenCapturer>)
        }),
        enc,
        Box::new(move || Ok(Box::new(inj.clone()) as _)),
    ))
}

fn start(bitrate_bps: u32, fps: u32) -> VideoStart {
    VideoStart {
        codec: rc_core::Codec::Vp9,
        display: 0,
        max_width: 1920,
        max_height: 1080,
        fps,
        bitrate_bps,
    }
}

// ── host-side Connection wrapper that tracks open video streams (= in flight)
#[derive(Default)]
struct Gauge {
    cur: AtomicUsize,
    max: AtomicUsize,
    delivery_waits: AtomicUsize,
    resets: AtomicUsize,
    ack_delay: Option<Duration>,
    rtt: Duration,
    migrated_rtt: Mutex<Option<Duration>>,
    same_kind: bool,
}
struct CountConn(Arc<dyn Connection>, Arc<Gauge>);
struct CountSend(SendStream, Arc<Gauge>);
impl AsyncWrite for CountSend {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}
#[async_trait::async_trait]
impl QuicSend for CountSend {
    fn reset(&mut self, code: u32) {
        self.1.resets.fetch_add(1, Ordering::SeqCst);
        self.0.reset(code);
    }
    fn set_priority(&mut self, p: i32) {
        self.0.set_priority(p);
    }
    async fn wait_delivery(&mut self) -> io::Result<()> {
        if let Some(delay) = self.1.ack_delay {
            self.1.delivery_waits.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(delay).await;
        }
        self.0.wait_delivery().await
    }
}
impl Drop for CountSend {
    fn drop(&mut self) {
        self.1.cur.fetch_sub(1, Ordering::SeqCst);
    }
}
#[async_trait::async_trait]
impl Connection for CountConn {
    fn peer(&self) -> &PeerInfo {
        self.0.peer()
    }
    fn local_id(&self) -> DeviceId {
        self.0.local_id()
    }
    fn export_keying_material(&self, l: &[u8], c: &[u8], o: &mut [u8; 32]) -> Result<(), NetError> {
        self.0.export_keying_material(l, c, o)
    }
    async fn open_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.0.open_bi().await
    }
    async fn accept_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.0.accept_bi().await
    }
    async fn open_uni(&self) -> Result<SendStream, NetError> {
        let s = self.0.open_uni().await?;
        let n = self.1.cur.fetch_add(1, Ordering::SeqCst) + 1;
        self.1.max.fetch_max(n, Ordering::SeqCst);
        Ok(Box::new(CountSend(s, self.1.clone())))
    }
    async fn accept_uni(&self) -> Result<RecvStream, NetError> {
        self.0.accept_uni().await
    }
    fn stats(&self) -> ConnStats {
        let mut stats = self.0.stats();
        if let Some(rtt) = *lock(&self.1.migrated_rtt) {
            stats.path = if self.1.same_kind {
                PathKind::Direct
            } else {
                PathKind::Relay
            };
            stats.rtt = rtt;
        } else if self.1.ack_delay.is_some() {
            stats.path = PathKind::Direct;
            stats.rtt = self.1.rtt;
        }
        stats
    }
    fn selected_direct_path(&self) -> Option<(Option<std::net::IpAddr>, std::net::SocketAddr)> {
        let migrated = self.1.same_kind && lock(&self.1.migrated_rtt).is_some();
        let port = if migrated { 2 } else { 1 };
        Some((None, ([192, 0, 2, 1], port).into()))
    }
    fn close(&self, code: u32, reason: &[u8]) {
        self.0.close(code, reason)
    }
    async fn closed(&self) -> NetError {
        self.0.closed().await
    }
}

// ── viewer side: read every video stream; None = stream reset / incomplete
struct Got {
    h: VideoHeader,
    data: Vec<u8>,
}
type Log = Arc<Mutex<Vec<Option<Got>>>>;

async fn read_stream(mut r: RecvStream) -> Result<Got, rc_proto::ProtoError> {
    let mut pre = [0u8; 4];
    r.read_exact(&mut pre).await?;
    assert_eq!(parse_preface(pre)?, StreamKind::Video);
    let mut hb = [0u8; VIDEO_HEADER_LEN];
    r.read_exact(&mut hb).await?;
    let h = VideoHeader::parse(&hb)?;
    let mut data = vec![0u8; h.payload_len as usize];
    r.read_exact(&mut data).await?;
    assert_eq!(r.read(&mut [0u8; 1]).await?, 0, "FIN after payload");
    Ok(Got { h, data })
}

fn viewer(conn: Arc<dyn Connection>) -> Log {
    let log = Log::default();
    let l = log.clone();
    tokio::spawn(async move {
        while let Ok(r) = conn.accept_uni().await {
            let l = l.clone();
            tokio::spawn(async move {
                let g = read_stream(r).await.ok();
                lock(&l).push(g);
            });
        }
    });
    log
}

fn delivered(log: &Log) -> Vec<(u64, bool, u32)> {
    let mut v: Vec<_> = lock(log)
        .iter()
        .flatten()
        .map(|g| {
            (
                g.h.seq,
                g.h.flags & rc_proto::video_flags::KEY != 0,
                g.h.config_epoch,
            )
        })
        .collect();
    v.sort();
    v
}

async fn run(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clean_link_end_to_end_with_real_codec() {
    let (h, v) = mem_pair(device(1), device(2), NetProfile::default());
    let log = viewer(v);
    let c = Counters::default();
    let sender = VideoSender::spawn(
        h,
        media(&c, real_encoder(), 30, Default::default()),
        start(4_000_000, 30),
    );
    run(800).await;
    sender.force_keyframe();
    run(700).await;
    sender.stop().await;
    run(100).await;

    let got = delivered(&log);
    assert!(got.len() >= 20, "only {} frames", got.len());
    let seqs: Vec<u64> = got.iter().map(|g| g.0).collect();
    assert_eq!(
        seqs,
        (1..=got.len() as u64).collect::<Vec<_>>(),
        "seq from 1, no gaps"
    );
    assert!(got[0].1, "first frame is a keyframe");
    assert!(
        got[1..].iter().any(|g| g.1),
        "force_keyframe produced an IDR"
    );
    assert!(got.iter().all(|g| g.2 == 1), "one epoch");

    let mut frames: Vec<_> = lock(&log).drain(..).flatten().collect();
    frames.sort_by_key(|g| g.h.seq);
    let mut dec = rc_codec::make_decoder(Codec::Vp9).unwrap();
    let mut last = None;
    for g in frames {
        let pkt = EncodedPacket {
            display: g.h.display,
            codec: Codec::Vp9,
            seq: g.h.seq,
            config_epoch: g.h.config_epoch,
            capture_ts_us: g.h.capture_ts_us,
            keyframe: g.h.flags & 1 != 0,
            width: g.h.width,
            height: g.h.height,
            data: Bytes::from(g.data),
        };
        if let Some(f) = dec.decode(&pkt).unwrap() {
            let (cap_seq, ts) = read_barcode(&f).expect("barcode survives VP9");
            assert_eq!(ts, g.h.capture_ts_us & ((1 << 48) - 1));
            // A forced keyframe repeats the last picture when no new one is ready.
            assert!(last.is_none_or(|l| cap_seq >= l));
            last = Some(cap_seq);
        }
    }
    assert!(last.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn degraded_link_keeps_two_in_flight_and_drops_before_encode() {
    let net = NetProfile {
        delay: Duration::from_millis(50),
        jitter: Duration::from_millis(20),
        video_reset_prob: 0.0, // resets are covered by the gap test; here every frame is slow, none lost
        bandwidth_bps: Some(8_000_000),
        ..Default::default()
    };
    let (h, v) = mem_pair(device(1), device(2), net);
    let gauge = Arc::new(Gauge::default());
    let log = viewer(v);
    let c = Counters::default();
    // A 100 kB frame overflows the 64 KiB stream window, so each stays in flight ~115-135 ms:
    // two streams carry ~16 fps of the 30 fps captured, the rest must be dropped before encode.
    let m = media(&c, sized_encoder(&c, Some(100_000)), 30, Default::default());
    let sender = VideoSender::spawn(
        Arc::new(CountConn(h, gauge.clone())),
        m,
        start(4_000_000, 30),
    );
    run(2_000).await;
    sender.stop().await;
    run(100).await;

    assert_eq!(
        gauge.max.load(Ordering::SeqCst),
        2,
        "in-flight limit reached, never exceeded"
    );
    assert_eq!(
        gauge.cur.load(Ordering::SeqCst),
        0,
        "stop resets in-flight streams"
    );
    let (captured, encoded) = (
        c.captured.load(Ordering::Relaxed),
        c.encodes.load(Ordering::Relaxed),
    );
    assert!(captured >= 40, "captured {captured}");
    assert!(
        encoded * 10 < captured * 7,
        "drop before encode: {encoded} of {captured}"
    );
    let ok = lock(&log).iter().flatten().count();
    assert!(ok >= 15, "frames still delivered: {ok}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_gap_the_next_frame_is_a_keyframe() {
    let net = NetProfile {
        delay: Duration::from_millis(20),
        jitter: Duration::from_millis(20),
        video_reset_prob: 0.05,
        bandwidth_bps: None,
        ..Default::default()
    };
    let (h, v) = mem_pair(device(1), device(2), net);
    let log = viewer(v);
    let c = Counters::default();
    let sender = VideoSender::spawn(
        h,
        media(&c, real_encoder(), 30, Default::default()),
        start(4_000_000, 30),
    );
    run(4_000).await;
    sender.stop().await;
    run(200).await;

    let got = delivered(&log);
    let max = got.last().map_or(0, |g| g.0);
    let have: std::collections::BTreeSet<u64> = got.iter().map(|g| g.0).collect();
    let gaps: Vec<u64> = (1..max).filter(|s| !have.contains(s)).collect();
    assert!(gaps.len() >= 3, "profile produced gaps: {gaps:?}");
    for n in gaps {
        // Only a frame already in flight when `n` failed (≤ VIDEO_IN_FLIGHT - 1) may precede the keyframe.
        let non_key = got.iter().filter(|g| g.0 > n).take_while(|g| !g.1).count();
        assert!(
            non_key < rc_proto::limits::VIDEO_IN_FLIGHT,
            "gap {n}: {non_key} P-frames before key in {got:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aimd_bitrate_converges_below_link_capacity() {
    // Per-stream 1 Mbit/s with a 64 KiB window: frames above ~80 kB miss the deadline, i.e. ~3.2 Mbit/s at 5 fps.
    let net = NetProfile {
        delay: Duration::from_millis(10),
        bandwidth_bps: Some(1_000_000),
        ..Default::default()
    };
    let (h, v) = mem_pair(device(1), device(2), net);
    let log = viewer(v);
    let c = Counters::default();
    let m = media(&c, sized_encoder(&c, None), 10, Default::default());
    let stats = h.clone();
    let sender = VideoSender::spawn(h, m, start(12_000_000, 10));
    for _ in 0..60 {
        run(250).await;
        let last_seq = delivered(&log).last().map_or(0, |g| g.0);
        let fb = VideoFeedback {
            last_seq,
            ..Default::default()
        };
        sender.on_feedback(&fb, stats.stats().rtt);
    }
    sender.stop().await;

    let rates = lock(&c.rates).clone();
    assert!(rates.len() >= 6, "{rates:?}");
    assert!(
        rates[0] < 12_000_000,
        "first change is a decrease: {rates:?}"
    );
    let tail = &rates[rates.len() - 4..];
    assert!(
        tail.iter().all(|r| (1_500_000..=4_500_000).contains(r)),
        "converged near capacity: {rates:?}"
    );
    assert!(
        rates.windows(2).any(|w| w[1] > w[0]),
        "additive increase after decrease: {rates:?}"
    );
}

#[tokio::test]
async fn displays_inject_and_release_reach_the_injector() {
    let inj = RecordingInjector::default();
    let m = media(&Counters::default(), real_encoder(), 30, inj.clone());
    assert_eq!(m.displays().await.unwrap()[0].width, W);
    m.release_all().await.unwrap(); // no injector yet: nothing to release
    let ev = InputEvent::Key {
        usage: 4,
        down: true,
    };
    m.inject(ev.clone()).await.unwrap();
    m.release_all().await.unwrap();
    assert_eq!(lock(&inj.events)[0], ev);
    assert!(lock(&inj.pressed).is_empty());
}

struct GatedServiceMedia {
    ready: tokio::sync::Notify,
    packets: Mutex<Option<tokio::sync::mpsc::Sender<EncodedPacket>>>,
    controls: tokio::sync::mpsc::UnboundedSender<rc_core::VideoCtl>,
}

#[async_trait::async_trait]
impl MediaBackend for GatedServiceMedia {
    async fn displays(&self) -> Result<Vec<DisplayInfo>, MediaError> {
        Ok(vec![])
    }
    async fn start_video(
        &self,
        _: VideoStart,
    ) -> Result<tokio::sync::mpsc::Receiver<EncodedPacket>, MediaError> {
        self.ready.notified().await;
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        *lock(&self.packets) = Some(tx);
        Ok(rx)
    }
    async fn video_ctl(&self, ctl: rc_core::VideoCtl) -> Result<(), MediaError> {
        let _ = self.controls.send(ctl);
        Ok(())
    }
    async fn inject(&self, _: InputEvent) -> Result<(), rc_core::InputError> {
        Ok(())
    }
    async fn release_all(&self) -> Result<(), rc_core::InputError> {
        Ok(())
    }
    fn secure_sessions_only(&self) -> bool {
        true
    }
}

fn gated_service() -> (
    Arc<GatedServiceMedia>,
    tokio::sync::mpsc::UnboundedReceiver<rc_core::VideoCtl>,
    VideoSender,
) {
    let (host, _) = mem_pair(device(1), device(2), NetProfile::default());
    gated_video(host, 30)
}

fn gated_video(
    host: Arc<dyn Connection>,
    fps: u32,
) -> (
    Arc<GatedServiceMedia>,
    tokio::sync::mpsc::UnboundedReceiver<rc_core::VideoCtl>,
    VideoSender,
) {
    let (controls, ctl) = tokio::sync::mpsc::unbounded_channel();
    let media = Arc::new(GatedServiceMedia {
        ready: tokio::sync::Notify::new(),
        packets: Mutex::new(None),
        controls,
    });
    let video = VideoSender::spawn_for(host, media.clone(), start(4_000_000, fps), true);
    (media, ctl, video)
}

fn packet(display: u8, keyframe: bool) -> EncodedPacket {
    EncodedPacket {
        codec: Codec::Vp9,
        display,
        keyframe,
        config_epoch: 0,
        seq: 0,
        capture_ts_us: 0,
        width: 2,
        height: 2,
        data: Bytes::from_static(b"frame"),
    }
}

#[tokio::test(start_paused = true)]
async fn delivery_credit_admits_recovery_and_display_switch_and_bounds_eof() {
    use rc_core::VideoCtl;
    let (host, viewer) = mem_pair(device(1), device(2), NetProfile::default());
    let gauge = Arc::new(Gauge {
        rtt: Duration::from_millis(110),
        ack_delay: Some(Duration::from_secs(30)),
        ..Gauge::default()
    });
    let (media, mut ctl, video) = gated_video(Arc::new(CountConn(host, gauge.clone())), 30);
    let next = async || {
        let stream = tokio::time::timeout(Duration::from_millis(100), viewer.accept_uni())
            .await
            .unwrap()
            .unwrap();
        read_stream(stream).await.unwrap().h
    };
    media.ready.notify_one();
    tokio::task::yield_now().await;
    let packets = lock(&media.packets).clone().unwrap();
    for n in 0..5 {
        packets.send(packet(0, n == 0)).await.unwrap();
        assert_eq!(next().await.seq, n + 1);
    }
    packets.send(packet(0, false)).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(40), viewer.accept_uni())
            .await
            .is_err()
    );
    assert_eq!(gauge.delivery_waits.load(Ordering::SeqCst), 5);

    video.on_feedback(
        &VideoFeedback {
            dropped: 1,
            ..Default::default()
        },
        gauge.rtt,
    );
    video.force_keyframe();
    assert!(matches!(
        ctl.recv().await,
        Some(VideoCtl::SetRate {
            bitrate_bps: 3_000_000,
            ..
        })
    ));
    assert!(matches!(ctl.recv().await, Some(VideoCtl::ForceKeyframe)));
    packets.send(packet(0, true)).await.unwrap();
    assert_eq!(next().await.flags, rc_proto::video_flags::KEY);

    video.select_display(1);
    media.ready.notify_one();
    assert!(matches!(ctl.recv().await, Some(VideoCtl::ForceKeyframe)));
    let packets = lock(&media.packets).take().unwrap();
    for n in 0..4 {
        packets.send(packet(1, n == 0)).await.unwrap();
        let got = next().await;
        assert_eq!(got.display, 1);
        assert_eq!(
            got.flags,
            if n == 0 {
                rc_proto::video_flags::KEY
            } else {
                0
            }
        );
    }
    drop(packets);
    assert!(matches!(
        tokio::time::timeout(Duration::from_millis(151), ctl.recv())
            .await
            .unwrap(),
        Some(VideoCtl::Stop),
    ));
    video.stop().await;
}

#[tokio::test(start_paused = true)]
async fn withheld_acks_expire_regular_and_recovery_credit() {
    use rc_core::VideoCtl;
    use tokio::time::{sleep, timeout};

    let (host, peer) = mem_pair(device(1), device(2), NetProfile::default());
    let gauge = Arc::new(Gauge {
        rtt: Duration::from_millis(110),
        ack_delay: Some(Duration::MAX),
        ..Gauge::default()
    });
    let (media, mut ctl, video) = gated_video(Arc::new(CountConn(host, gauge.clone())), 30);
    let next = async || {
        let stream = timeout(Duration::from_millis(100), peer.accept_uni())
            .await
            .unwrap()
            .unwrap();
        read_stream(stream).await.unwrap().h
    };
    media.ready.notify_one();
    tokio::task::yield_now().await;
    let packets = lock(&media.packets).take().unwrap();

    packets.send(packet(0, true)).await.unwrap();
    assert_eq!(next().await.seq, 1);
    for group in 0..3 {
        for n in 2..=5 {
            packets.send(packet(0, false)).await.unwrap();
            assert_eq!(next().await.seq, group * 6 + n);
            sleep(Duration::from_millis(15)).await;
        }
        video.force_keyframe();
        assert!(matches!(ctl.recv().await, Some(VideoCtl::ForceKeyframe)));
        packets.send(packet(0, true)).await.unwrap();
        assert_eq!(next().await.seq, (group + 1) * 6);
        assert_eq!(gauge.cur.load(Ordering::SeqCst), 6);

        // The first group queues a second request while its recovery credit is occupied.
        // In later groups the pump itself must force exactly one key on expiry.
        if group == 0 {
            video.force_keyframe();
            assert!(matches!(ctl.recv().await, Some(VideoCtl::ForceKeyframe)));
            packets.send(packet(0, true)).await.unwrap();
        }
        assert!(
            timeout(Duration::from_secs(3), peer.accept_uni())
                .await
                .is_err()
        );
        if group != 0 {
            assert!(matches!(
                timeout(Duration::from_millis(1200), ctl.recv())
                    .await
                    .unwrap(),
                Some(VideoCtl::ForceKeyframe)
            ));
            packets.send(packet(0, true)).await.unwrap();
        }

        let stream = timeout(Duration::from_millis(1200), peer.accept_uni())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            read_stream(stream).await.unwrap().h.seq,
            (group + 1) * 6 + 1
        );
        sleep(Duration::from_millis(100)).await;
        assert_eq!(
            gauge.resets.load(Ordering::SeqCst),
            (group as usize + 1) * 6
        );
        assert_eq!(gauge.cur.load(Ordering::SeqCst), 1);
        assert!(ctl.try_recv().is_err());
    }
    assert_eq!(gauge.max.load(Ordering::SeqCst), 6);
    video.stop().await;
}

#[tokio::test(start_paused = true)]
async fn fast_capture_eof_drains_queued_tail() {
    let (host, peer) = mem_pair(
        device(1),
        device(2),
        NetProfile {
            stream_window: Some(64),
            ..NetProfile::default()
        },
    );
    let (media, _ctl, video) = gated_video(host, 30);
    media.ready.notify_one();
    tokio::task::yield_now().await;
    let packets = lock(&media.packets).take().unwrap();
    let mut inflight = Vec::new();
    for n in 0..4 {
        let mut p = packet(0, n == 0);
        p.data = Bytes::from_static(&[0; 128]);
        packets.send(p).await.unwrap();
        if n < 2 {
            inflight.push(peer.accept_uni().await.unwrap());
        }
    }
    drop(packets);
    for n in 0..4 {
        let stream = if inflight.is_empty() {
            tokio::time::timeout(Duration::from_millis(100), peer.accept_uni())
                .await
                .unwrap()
                .unwrap()
        } else {
            inflight.remove(0)
        };
        assert_eq!(read_stream(stream).await.unwrap().h.seq, n + 1);
    }
    video.stop().await;
}

#[tokio::test(start_paused = true)]
async fn path_change_restarts_credit_rtt_history() {
    for same_kind in [false, true] {
        credit_after_path_change(same_kind).await;
    }
}

async fn credit_after_path_change(same_kind: bool) {
    let (host, peer) = mem_pair(device(1), device(2), NetProfile::default());
    let gauge = Arc::new(Gauge {
        rtt: Duration::from_millis(110),
        same_kind,
        ack_delay: Some(Duration::MAX),
        ..Gauge::default()
    });
    let (media, _ctl, video) = gated_video(Arc::new(CountConn(host, gauge.clone())), 30);
    media.ready.notify_one();
    tokio::task::yield_now().await;
    let packets = lock(&media.packets).take().unwrap();
    packets.send(packet(0, true)).await.unwrap();
    let next = async || {
        let stream = tokio::time::timeout(Duration::from_millis(100), peer.accept_uni())
            .await
            .unwrap()
            .unwrap();
        read_stream(stream).await.unwrap().h
    };
    assert_eq!(next().await.seq, 1);
    *lock(&gauge.migrated_rtt) = Some(Duration::from_millis(350));
    for n in 2..=13 {
        packets.send(packet(0, false)).await.unwrap();
        assert_eq!(next().await.seq, n);
    }
    assert_eq!(gauge.max.load(Ordering::SeqCst), 13);
    video.stop().await;
}

#[tokio::test(start_paused = true)]
async fn healthy_long_delivery_credit_preserves_start_rate_and_fps() {
    for (rtt_ms, fps) in [(250, 60), (350, 30), (450, 30)] {
        let (host, peer) = mem_pair(device(1), device(2), NetProfile::default());
        let rtt = Duration::from_millis(rtt_ms);
        let gauge = Arc::new(Gauge {
            rtt,
            ack_delay: Some(rtt + Duration::from_millis(25)),
            ..Gauge::default()
        });
        let (media, mut ctl, video) = gated_video(Arc::new(CountConn(host, gauge.clone())), fps);
        let frames = viewer(peer);
        media.ready.notify_one();
        tokio::task::yield_now().await;
        let packets = lock(&media.packets).clone().unwrap();
        for n in 0..fps * 3 {
            packets.try_send(packet(0, n == 0)).unwrap();
            tokio::time::sleep(Duration::from_secs(1) / fps).await;
            if n % (fps / 4) == 0 {
                video.on_feedback(&VideoFeedback::default(), rtt);
            }
        }
        video.stop().await;
        assert!(gauge.delivery_waits.load(Ordering::SeqCst) > fps as usize * 2);
        assert_eq!(delivered(&frames).len(), fps as usize * 3);
        while let Ok(command) = ctl.try_recv() {
            if let rc_core::VideoCtl::SetRate {
                bitrate_bps,
                fps: requested,
            } = command
            {
                assert!(bitrate_bps >= 4_000_000, "{rtt_ms} ms: {bitrate_bps}");
                assert_eq!(requested, fps);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_stalled_video_pump_receives_only_the_latest_rate_and_one_keyframe() {
    use rc_core::VideoCtl;
    let (media, mut ctl, video) = gated_service();
    for _ in 0..4 {
        video.on_feedback(
            &VideoFeedback {
                dropped: 1,
                ..Default::default()
            },
            Duration::ZERO,
        );
        video.force_keyframe();
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        media.ready.notify_one();
        assert!(matches!(
            ctl.recv().await,
            Some(VideoCtl::SetRate {
                bitrate_bps: 2_250_000,
                ..
            })
        ));
        assert!(matches!(ctl.recv().await, Some(VideoCtl::ForceKeyframe)));
        video.stop().await;
        assert!(matches!(ctl.recv().await, Some(VideoCtl::Stop)));
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn service_video_stop_finishes_when_start_is_wedged() {
    let (_media, mut ctl, video) = gated_service();
    tokio::time::timeout(Duration::from_secs(26), video.stop())
        .await
        .unwrap();
    assert!(matches!(ctl.recv().await, Some(rc_core::VideoCtl::Stop)));
}
