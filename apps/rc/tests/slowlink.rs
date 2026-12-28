//! Adaptive synthetic video over real loopback QUIC, with a real VideoSender and viewer session.

use rc_core::{
    Codec, ConnStats, Connection, DeviceId, DisplayInfo, EncodedPacket, Frame, InputError,
    InputEvent, MediaBackend, MediaError, NetError, PeerInfo, Permissions, PixelFormat, QuicSend,
    RecvStream, SendStream, VideoCtl, VideoDecoder, VideoStart, ViewerCommand, ViewerEvent,
    viewer_channels,
};
use rc_host::VideoSender;
use rc_proto::{AuthMethod, Control, StreamKind, control::Body, limits};
use rc_transport::{Endpoint, NetMode, TransportConfig};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWrite};
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

const BITRATE: u32 = 4_000_000;
const RUN: Duration = Duration::from_secs(40);
const SETUP_WAIT: Duration = Duration::from_secs(25);
const CLOSE_WAIT: Duration = Duration::from_secs(3);
const KEYFRAME_SCALE: usize = 4;

struct Source {
    clock: Instant,
    settings: watch::Sender<(u32, u32, u64)>,
    lowest_target: AtomicU32,
    lowest_fps: AtomicU32,
    final_target: AtomicU32,
}

#[async_trait::async_trait]
impl MediaBackend for Source {
    async fn displays(&self) -> Result<Vec<DisplayInfo>, MediaError> {
        Ok(vec![])
    }

    async fn start_video(
        &self,
        cfg: VideoStart,
    ) -> Result<mpsc::Receiver<EncodedPacket>, MediaError> {
        let (tx, rx) = mpsc::channel(2);
        let clock = self.clock;
        let mut settings = self.settings.subscribe();
        tokio::spawn(async move {
            let mut fps = cfg.fps;
            let mut last_key = None;
            let mut next = tokio::time::Instant::now();
            loop {
                tokio::select! {
                    () = tx.closed() => break,
                    () = tokio::time::sleep_until(next) => {
                        if let Ok(permit) = tx.try_reserve() {
                            let (bps, rate, key) = *settings.borrow_and_update();
                            fps = rate;
                            let keyframe = last_key != Some(key);
                            last_key = Some(key);
                            let size = (bps / 8 / fps) as usize;
                            // Model the burst of an IDR carrying a full image and codec headers.
                            let size = if keyframe { size * KEYFRAME_SCALE } else { size };
                            permit.send(EncodedPacket {
                                display: cfg.display,
                                codec: cfg.codec,
                                seq: 0,
                                config_epoch: 0,
                                capture_ts_us: clock.elapsed().as_micros() as u64,
                                keyframe,
                                width: 2,
                                height: 2,
                                data: vec![0; size].into(),
                            });
                        }
                        let period = Duration::from_secs(1) / fps;
                        next += period;
                        if next <= tokio::time::Instant::now() {
                            next = tokio::time::Instant::now() + period;
                        }
                    }
                }
            }
        });
        Ok(rx)
    }

    async fn video_ctl(&self, ctl: VideoCtl) -> Result<(), MediaError> {
        match ctl {
            VideoCtl::SetRate { bitrate_bps, fps } => {
                self.lowest_target.fetch_min(bitrate_bps, Relaxed);
                self.lowest_fps.fetch_min(fps, Relaxed);
                self.final_target.store(bitrate_bps, Relaxed);
                // VP9 updates its rate in place. Only an explicit recovery request
                // forces the next synthetic frame to be a keyframe.
                self.settings.send_modify(|setting| {
                    (setting.0, setting.1) = (bitrate_bps, fps);
                });
            }
            VideoCtl::ForceKeyframe => {
                self.settings
                    .send_modify(|setting| setting.2 = setting.2.wrapping_add(1));
            }
            VideoCtl::Stop => {}
        }
        Ok(())
    }

    async fn inject(&self, _: InputEvent) -> Result<(), InputError> {
        Ok(())
    }

    async fn release_all(&self) -> Result<(), InputError> {
        Ok(())
    }
}

struct Decoder {
    last_seq: u64,
    gaps: Arc<AtomicUsize>,
    delivered: Arc<AtomicUsize>,
}

impl VideoDecoder for Decoder {
    fn decode(&mut self, packet: &EncodedPacket) -> Result<Option<Frame>, MediaError> {
        if packet.seq != self.last_seq + 1 {
            self.gaps.fetch_add(1, Relaxed);
        }
        self.last_seq = packet.seq;
        self.delivered.fetch_add(packet.data.len(), Relaxed);
        Ok(Some(Frame {
            display: packet.display,
            width: 2,
            height: 2,
            format: PixelFormat::I420,
            data: vec![0; 6].into(),
            offsets: [0, 4, 5],
            strides: [2, 1, 1],
            capture_ts_us: packet.capture_ts_us,
        }))
    }
}

// Only VideoSender uses this wrapper. Count video streams with a locally queued FIN.
#[derive(Default)]
struct SendCounts {
    attempts: AtomicUsize,
    opened: AtomicUsize,
    sent: AtomicUsize,
    keys: AtomicUsize,
    resets: AtomicUsize,
}

struct CountConn(Arc<dyn Connection>, Arc<SendCounts>);

struct CountSend {
    stream: SendStream,
    counts: Arc<SendCounts>,
    offset: usize,
    keyframe: bool,
}

impl AsyncWrite for CountSend {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut *self.stream).poll_write(cx, data);
        if let Poll::Ready(Ok(written)) = result {
            // The key flag is byte 2 of VideoHeader, after the four-byte preface.
            if let Some(index) = 6usize.checked_sub(self.offset)
                && index < written
            {
                self.keyframe = data[index] & rc_proto::video_flags::KEY != 0;
            }
            self.offset += written;
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut *self.stream).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.counts.sent.fetch_add(1, Relaxed);
            self.counts
                .keys
                .fetch_add(usize::from(self.keyframe), Relaxed);
        }
        result
    }
}

#[async_trait::async_trait]
impl QuicSend for CountSend {
    fn reset(&mut self, code: u32) {
        self.counts.resets.fetch_add(1, Relaxed);
        self.stream.reset(code);
    }

    fn set_priority(&mut self, priority: i32) {
        self.stream.set_priority(priority);
    }

    async fn wait_delivery(&mut self) -> std::io::Result<()> {
        self.stream.wait_delivery().await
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

    fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        out: &mut [u8; 32],
    ) -> Result<(), NetError> {
        self.0.export_keying_material(label, context, out)
    }

    async fn open_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.0.open_bi().await
    }

    async fn accept_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.0.accept_bi().await
    }

    async fn open_uni(&self) -> Result<SendStream, NetError> {
        self.1.attempts.fetch_add(1, Relaxed);
        let stream = self.0.open_uni().await?;
        self.1.opened.fetch_add(1, Relaxed);
        Ok(Box::new(CountSend {
            stream,
            counts: self.1.clone(),
            offset: 0,
            keyframe: false,
        }))
    }

    async fn accept_uni(&self) -> Result<RecvStream, NetError> {
        self.0.accept_uni().await
    }

    fn stats(&self) -> ConnStats {
        self.0.stats()
    }

    fn close(&self, code: u32, reason: &[u8]) {
        self.0.close(code, reason);
    }

    async fn closed(&self) -> NetError {
        self.0.closed().await
    }
}

async fn endpoint(key: u8) -> Result<Endpoint, NetError> {
    Endpoint::bind(TransportConfig {
        secret_key: Zeroizing::new([key; 32]),
        mode: NetMode::DirectOnly,
        quic_port: 0,
        probe_port: Some(0),
        bind_ips: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        relay_urls: vec![],
        directory_url: None,
    })
    .await
}

async fn read_control(rx: &mut RecvStream) -> Option<Body> {
    let raw = rc_proto::read_frame(rx, limits::CONTROL_MSG).await.ok()??;
    rc_proto::decode::<Control>(&raw).ok()?.body
}

async fn send_control(tx: &mut SendStream, body: Body) -> bool {
    rc_proto::write_frame(tx, &rc_proto::encode(&Control { body: Some(body) }))
        .await
        .is_ok()
}

async fn grant_view(conn: &dyn Connection) -> Result<(SendStream, RecvStream), String> {
    let (mut tx, mut rx) = conn.accept_bi().await.map_err(|error| error.to_string())?;
    tx.set_priority(10);
    let mut preface = [0; 4];
    rx.read_exact(&mut preface)
        .await
        .map_err(|error| error.to_string())?;
    if rc_proto::parse_preface(preface).ok() != Some(StreamKind::Control)
        || !matches!(read_control(&mut rx).await, Some(Body::ClientHello(_)))
    {
        return Err("missing viewer hello".into());
    }
    for body in [
        Body::ServerHello(rc_proto::ServerHello {
            version: rc_proto::PROTO_VERSION,
            nonce: vec![0; 32],
            method: AuthMethod::Pinned as i32,
            ..Default::default()
        }),
        Body::AuthResult(rc_proto::AuthResult { ok: true }),
        Body::SessionGrant(rc_proto::SessionGrant {
            session_id: vec![1; 16],
            permissions: Permissions::VIEW.bits(),
            codecs: vec![Codec::Vp9 as i32],
            ..Default::default()
        }),
    ] {
        if !send_control(&mut tx, body).await {
            return Err("grant write failed".into());
        }
    }
    Ok((tx, rx))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "40-second loopback measurement for external netem runs"]
async fn measure_slowlink_video() {
    // Retry a fresh pair if a probe, handshake or grant was lost during setup.
    for attempt in 1..=2 {
        match tokio::time::timeout(SETUP_WAIT, setup()).await {
            Ok(Ok(session)) => {
                measure(session, attempt).await;
                return;
            }
            Ok(Err(error)) => eprintln!("slow-link setup attempt {attempt}: {error}"),
            Err(_) => eprintln!("slow-link setup attempt {attempt}: timed out"),
        }
    }
    print_stats(&mut Stats::default(), Totals::default(), "setup_failed", 2);
}

struct Session {
    server: Endpoint,
    client: Endpoint,
    host: Arc<dyn Connection>,
    tx: SendStream,
    rx: RecvStream,
    ui: rc_core::ViewerHandle,
    viewer: tokio::task::JoinHandle<()>,
    gaps: Arc<AtomicUsize>,
    delivered: Arc<AtomicUsize>,
}

async fn setup() -> Result<Session, String> {
    let server = endpoint(41).await.map_err(|error| error.to_string())?;
    let client = endpoint(42).await.map_err(|error| error.to_string())?;
    let addr = server
        .probe_addrs()
        .first()
        .copied()
        .ok_or("probe socket unavailable")?;
    let target = rc_transport::DialTarget::Addr(addr);
    let expected_host = Some(server.device_id());
    let (viewer, host) = tokio::try_join!(client.dial(target, expected_host), async {
        server
            .accept()
            .await
            .ok_or_else(|| NetError::Dial("accept closed".into()))
    })
    .map_err(|error| error.to_string())?;

    let (mut ui, side) = viewer_channels();
    let gaps = Arc::new(AtomicUsize::new(0));
    let delivered = Arc::new(AtomicUsize::new(0));
    let decoder_gaps = gaps.clone();
    let decoder_delivered = delivered.clone();
    let viewer = tokio::spawn(rc_viewer::run_viewer(
        viewer,
        Zeroizing::default(),
        rc_viewer::ViewerConfig {
            preferences: Default::default(),
            preferences_key: None,
            want: Permissions::VIEW,
            label: "slow-link measurement".into(),
            expected_host,
            transfer: Default::default(),
            unattended: false,
            tailnet_checked: false,
        },
        Box::new(move |_| {
            Ok(Box::new(Decoder {
                last_seq: 0,
                gaps: decoder_gaps.clone(),
                delivered: decoder_delivered.clone(),
            }))
        }),
        side,
    ));
    let (tx, rx) = grant_view(host.as_ref()).await?;
    loop {
        match ui.events.recv().await {
            Some(ViewerEvent::Granted { permissions, .. }) if permissions == Permissions::VIEW => {
                break;
            }
            Some(ViewerEvent::Closed(reason)) => return Err(format!("viewer closed: {reason:?}")),
            None => return Err("viewer events closed".into()),
            _ => {}
        }
    }
    Ok(Session {
        server,
        client,
        host,
        tx,
        rx,
        ui,
        viewer,
        gaps,
        delivered,
    })
}

#[derive(Default)]
struct Stats {
    ages: Vec<Duration>,
    rtts: Vec<Duration>,
    pauses: usize,
    pause_total: Duration,
    longest_stall: Duration,
}

#[derive(Default)]
struct Totals {
    sent: usize,
    resets: usize,
    open_timeouts: usize,
    keys: usize,
    viewer_dropped: u32,
    gaps: usize,
    requests: usize,
    delivered_bps: u64,
    lowest_target_bps: u32,
    lowest_fps: u32,
    final_fps: u32,
    final_target_bps: u32,
}

async fn measure(session: Session, attempt: usize) {
    let Session {
        server,
        client,
        host,
        mut tx,
        mut rx,
        mut ui,
        viewer,
        gaps,
        delivered,
    } = session;
    let counts = Arc::new(SendCounts::default());
    let requests = Arc::new(AtomicUsize::new(0));
    let host_requests = requests.clone();
    let clock = Instant::now();
    let fps =
        option_env!("RC_SLOWLINK_FPS").map_or(30, |fps| fps.parse().expect("RC_SLOWLINK_FPS"));
    let source = Arc::new(Source {
        clock,
        settings: watch::Sender::new((BITRATE, fps, 0)),
        lowest_target: AtomicU32::new(BITRATE),
        lowest_fps: AtomicU32::new(fps),
        final_target: AtomicU32::new(BITRATE),
    });
    let sender = VideoSender::spawn(
        Arc::new(CountConn(host.clone(), counts.clone())),
        source.clone(),
        VideoStart {
            codec: Codec::Vp9,
            display: 0,
            max_width: 2,
            max_height: 2,
            fps,
            bitrate_bps: BITRATE,
        },
    );
    let (rtt_tx, mut rtt_rx) = mpsc::unbounded_channel();
    let control = tokio::spawn(async move {
        let mut last_request: Option<Instant> = None;
        while let Some(body) = read_control(&mut rx).await {
            match body {
                Body::Ping(ping) => {
                    if !send_control(
                        &mut tx,
                        Body::Pong(rc_proto::Pong {
                            id: ping.id,
                            t_us: ping.t_us,
                        }),
                    )
                    .await
                    {
                        break;
                    }
                }
                Body::VideoFeedback(feedback) => {
                    let rtt = host.stats().rtt;
                    if !rtt.is_zero() {
                        let _ = rtt_tx.send(rtt);
                    }
                    sender.on_feedback(&feedback, rtt);
                }
                Body::RequestKeyframe(_) => {
                    host_requests.fetch_add(1, Relaxed);
                    if last_request
                        .is_none_or(|last| last.elapsed() >= limits::KEYFRAME_REQ_MIN_INTERVAL)
                    {
                        sender.force_keyframe();
                        last_request = Some(Instant::now());
                    }
                }
                Body::Bye(_) => break,
                _ => {}
            }
        }
        sender.stop().await;
    });

    let mut stats = Stats::default();
    let mut previous = None;
    let result = tokio::time::timeout(RUN, async {
        while ui.frames.changed().await.is_ok() {
            let frame = ui.frames.borrow_and_update();
            let now = Instant::now();
            if let Some(frame) = &*frame {
                stats.ages.push(
                    now.duration_since(clock)
                        .saturating_sub(Duration::from_micros(frame.capture_ts_us)),
                );
                let last = previous.replace(now);
                let interval = now.duration_since(last.unwrap_or(clock));
                stats.longest_stall = stats.longest_stall.max(interval);
                if last.is_some() && interval > Duration::from_millis(300) {
                    stats.pauses += 1;
                    stats.pause_total += interval;
                }
            }
        }
    })
    .await;
    stats.longest_stall = stats.longest_stall.max(
        clock
            .elapsed()
            .min(RUN)
            .saturating_sub(previous.unwrap_or(clock).duration_since(clock)),
    );
    while let Ok(rtt) = rtt_rx.try_recv() {
        stats.rtts.push(rtt);
    }
    let totals = Totals {
        sent: counts.sent.load(Relaxed),
        resets: counts.resets.load(Relaxed),
        open_timeouts: counts
            .attempts
            .load(Relaxed)
            .saturating_sub(counts.opened.load(Relaxed)),
        keys: counts.keys.load(Relaxed),
        viewer_dropped: ui.stats.borrow().dropped,
        gaps: gaps.load(Relaxed),
        requests: requests.load(Relaxed),
        delivered_bps: delivered.load(Relaxed) as u64 * 8 / RUN.as_secs(),
        lowest_target_bps: source.lowest_target.load(Relaxed),
        lowest_fps: source.lowest_fps.load(Relaxed),
        final_fps: source.settings.borrow().1,
        final_target_bps: source.final_target.load(Relaxed),
    };
    let status = if result.is_err() {
        "ok"
    } else {
        "viewer_closed"
    };
    print_stats(&mut stats, totals, status, attempt);

    let _ = tokio::time::timeout(CLOSE_WAIT, ui.commands.send(ViewerCommand::Close)).await;
    let _ = tokio::time::timeout(CLOSE_WAIT, async {
        let _ = tokio::join!(viewer, control);
    })
    .await;
    let _ = tokio::time::timeout(CLOSE_WAIT, async {
        tokio::join!(client.close(), server.close());
    })
    .await;
}

fn print_stats(stats: &mut Stats, totals: Totals, status: &str, attempt: usize) {
    stats.ages.sort_unstable();
    stats.rtts.sort_unstable();
    let ms = |d: Duration| d.as_secs_f64() * 1_000.0;
    let percentile = |samples: &[Duration], p: usize| {
        samples
            .get((samples.len() * p).div_ceil(100).saturating_sub(1))
            .map_or_else(|| "n/a".to_owned(), |&age| format!("{:.1}", ms(age)))
    };
    println!(
        "frames_sent={} frames_shown={} gaps={} keyframe_requests={} pauses_over_300ms={} pause_total_ms={:.1} age_median_ms={} age_p95_ms={} age_max_ms={} delivered_bps={} lowest_target_bps={} final_target_bps={} lowest_fps={} final_fps={} max_video_stall_ms={:.1} rtt_p95_ms={} rtt_max_ms={} stream_resets={} opens_without_stream={} keyframes_sent={} viewer_dropped={} status={status} setup_attempt={attempt}",
        totals.sent,
        stats.ages.len(),
        totals.gaps,
        totals.requests,
        stats.pauses,
        ms(stats.pause_total),
        percentile(&stats.ages, 50),
        percentile(&stats.ages, 95),
        percentile(&stats.ages, 100),
        totals.delivered_bps,
        totals.lowest_target_bps,
        totals.final_target_bps,
        totals.lowest_fps,
        totals.final_fps,
        ms(stats.longest_stall),
        percentile(&stats.rtts, 95),
        percentile(&stats.rtts, 100),
        totals.resets,
        totals.open_timeouts,
        totals.keys,
        totals.viewer_dropped,
    );
}
