//! LocalMedia: capture/encode threads, drop-before-encode (plan §2.3). Owner: H2.

use crate::rate::EncodeRate;
use rc_core::{
    CaptureEvent, CaptureOpts, CapturerFactory, CursorState, DisplayId, DisplayInfo, EncodedPacket,
    EncoderConfig, EncoderFactory, Frame, InjectorFactory, InputError, InputEvent, InputInjector,
    MediaBackend, MediaError, PixelFormat, VideoCtl, VideoEncoder, VideoStart,
};
use rc_proto::limits;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};

const POLL: Duration = Duration::from_millis(100);
const FULL_RETRY: Duration = Duration::from_millis(5);
const DISPLAY_PROBE_WAIT: Duration = Duration::from_secs(3);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Shared by the capture thread, the encode thread and `video_ctl`.
#[derive(Default)]
struct Slot {
    frame: Option<Frame>, // latest captured frame only; overwriting it = dropping before encode
    force_key: bool,
    rate: Option<(u32, u32)>,
    stop: bool,
    capture_done: bool,
    packets: Option<mpsc::WeakSender<EncodedPacket>>,
}
type Shared = Arc<(Mutex<Slot>, Condvar)>;

fn set(s: &Shared, f: impl FnOnce(&mut Slot)) {
    f(&mut lock(&s.0));
    s.1.notify_all();
}

type Injector = Arc<Mutex<Option<Box<dyn InputInjector>>>>;
/// Set when the host user stopped sharing (capturer: PermissionDenied mid-capture). Until the
/// last session ends nothing probes or captures again, so no portal is reopened behind their back.
type Stopped = Arc<Mutex<Option<String>>>;
/// Cursor stream of a capture run; None = the capturer draws the cursor into the video.
type CursorRx = Option<watch::Receiver<Option<CursorState>>>;

type ViewResult = Result<Option<Arc<dyn MediaBackend>>, MediaError>;
type ViewFuture = std::pin::Pin<Box<dyn Future<Output = ViewResult> + Send>>;
type EndView = Box<dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;
type ViewFactory = Box<dyn Fn() -> ViewFuture + Send + Sync>;

pub struct LocalMedia {
    view_factory: Option<ViewFactory>,
    end_view: Option<EndView>,
    input_gate: Option<Arc<std::sync::atomic::AtomicBool>>,
    input_check: Option<Arc<dyn Fn(bool) -> bool + Send + Sync>>,
    stable_display: Option<Box<dyn Fn() -> Option<DisplayId> + Send + Sync>>,
    cap: Arc<CapturerFactory>,
    display_probe: Arc<Semaphore>,
    enc: Arc<EncoderFactory>,
    inj: Arc<InjectorFactory>,
    injector: Injector,
    video: Mutex<Option<Shared>>,
    cursor: Mutex<CursorRx>,
    stopped: Stopped,
}

impl LocalMedia {
    pub fn video_queue_depths(&self) -> Option<(usize, usize)> {
        let video = self.video.try_lock().ok()?;
        let slot = video.as_ref()?.0.try_lock().ok()?;
        let packets = slot.packets.as_ref()?.upgrade()?;
        Some((
            usize::from(slot.frame.is_some()),
            packets.max_capacity() - packets.capacity(),
        ))
    }

    pub fn new(cap: CapturerFactory, enc: EncoderFactory, inj: InjectorFactory) -> Self {
        Self {
            view_factory: None,
            end_view: None,
            input_gate: None,
            input_check: None,
            stable_display: None,
            cap: Arc::new(cap),
            display_probe: Arc::new(Semaphore::new(1)),
            enc: Arc::new(enc),
            inj: Arc::new(inj),
            injector: Arc::default(),
            video: Mutex::default(),
            cursor: Mutex::default(),
            stopped: Stopped::default(),
        }
    }
}

impl LocalMedia {
    pub fn with_view_factory<F: Future<Output = ViewResult> + Send + 'static>(
        mut self,
        factory: impl Fn() -> F + Send + Sync + 'static,
    ) -> Self {
        self.view_factory = Some(Box::new(move || Box::pin(factory())));
        self
    }

    pub fn with_input_gate(mut self, gate: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.input_gate = Some(gate);
        self
    }

    /// Recheck topology before input. The flag permits rearming on a new input grant.
    pub fn with_input_check(
        mut self,
        check: impl Fn(bool) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.input_check = Some(Arc::new(check));
        self
    }

    pub fn with_stable_display(
        mut self,
        display: impl Fn() -> Option<DisplayId> + Send + Sync + 'static,
    ) -> Self {
        self.stable_display = Some(Box::new(display));
        self
    }

    /// Await release of resources owned by a scoped VIEW backend.
    pub fn with_session_end<F, Fut>(mut self, end: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.end_view = Some(Box::new(move || Box::pin(end())));
        self
    }

    /// Runs `f` on the injector, created (with the display layout) on first use. An injector that
    /// fails with Os (X server gone, SendInput refused) is dropped and made anew next time. One
    /// that fails with PermissionDenied (Wayland: EIS/portal closed by the compositor or user) is
    /// dropped and the media is marked stopped: nothing reopens the portal until the session ends.
    async fn with_injector(
        &self,
        f: impl FnOnce(&mut dyn InputInjector) -> Result<(), InputError> + Send + 'static,
    ) -> Result<(), InputError> {
        if let Some(why) = lock(&self.stopped).clone() {
            return Err(InputError::PermissionDenied(why));
        }
        let (cap, make, injector) = (self.cap.clone(), self.inj.clone(), self.injector.clone());
        let stopped = self.stopped.clone();
        tokio::task::spawn_blocking(move || {
            let mut g = lock(&injector);
            // creation and use share the error handling below (a closed portal is terminal either way)
            let r = (|| {
                if g.is_none() {
                    let mut i = make()?;
                    // no monitor yet: the layout arrives with the next display poll
                    let d = match probe_displays(&cap) {
                        Err(MediaError::NoDisplay(_)) => Vec::new(),
                        r => r.map_err(|e| InputError::Unavailable(e.to_string()))?,
                    };
                    i.set_layout(&d)?;
                    *g = Some(i);
                }
                f(g.as_mut().expect("created above").as_mut())
            })();
            match &r {
                Err(InputError::Os(_)) => *g = None,
                Err(InputError::PermissionDenied(why)) => {
                    *g = None;
                    *lock(&stopped) = Some(why.clone());
                }
                _ => {}
            }
            r
        })
        .await
        .map_err(|e| InputError::Os(e.to_string()))?
    }
}

fn probe_displays(cap: &CapturerFactory) -> Result<Vec<DisplayInfo>, MediaError> {
    cap()?.displays()
}

fn thread(name: &str, f: impl FnOnce() + Send + 'static) -> Result<(), MediaError> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(f)
        .map(drop)
        .map_err(|e| MediaError::Os(e.to_string()))
}

#[async_trait::async_trait]
impl MediaBackend for LocalMedia {
    async fn authorized_view(&self) -> Result<Option<Arc<dyn MediaBackend>>, MediaError> {
        let Some(factory) = &self.view_factory else {
            return Ok(None);
        };
        factory().await
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>, MediaError> {
        // shortcut: a hung display server holds this backend's slot until it replies, use a
        // deadline-aware capture API when the platform supports cancelling layout queries.
        let permit = tokio::time::timeout(
            DISPLAY_PROBE_WAIT,
            self.display_probe.clone().acquire_owned(),
        )
        .await
        .map_err(|_| MediaError::Os("display probe busy".into()))?
        .expect("the display probe slot never closes");
        if let Some(why) = lock(&self.stopped).clone() {
            return Err(MediaError::PermissionDenied(why));
        }
        let (cap, injector) = (self.cap.clone(), self.injector.clone());
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let d = probe_displays(&cap)?;
            if let Some(i) = lock(&injector).as_mut() {
                i.set_layout(&d)
                    .map_err(|e| MediaError::Os(e.to_string()))?;
            }
            Ok(d)
        })
        .await
        .map_err(|e| MediaError::Os(e.to_string()))?
    }

    async fn start_video(
        &self,
        cfg: VideoStart,
    ) -> Result<mpsc::Receiver<EncodedPacket>, MediaError> {
        if let Some(why) = lock(&self.stopped).clone() {
            return Err(MediaError::PermissionDenied(why));
        }
        let shared = Shared::default();
        if let Some(old) = lock(&self.video).replace(shared.clone()) {
            set(&old, |s| s.stop = true);
        }
        let (ready_tx, ready_rx) = oneshot::channel();
        let (cap, s, inj) = (self.cap.clone(), shared.clone(), self.injector.clone());
        let stopped = self.stopped.clone();
        thread("rc-capture", move || {
            capture_loop(&cap, cfg, &s, &inj, ready_tx, &stopped);
            set(&s, |slot| slot.capture_done = true);
        })?;
        *lock(&self.cursor) = ready_rx
            .await
            .map_err(|_| MediaError::Os("capture thread exited".into()))??;
        let (tx, rx) = mpsc::channel(limits::VIDEO_IN_FLIGHT);
        lock(&shared.0).packets = Some(tx.downgrade());
        let enc = self.enc.clone();
        thread("rc-encode", move || {
            encode_loop(&enc, cfg, &shared, &tx);
            set(&shared, |s| s.stop = true);
        })?;
        Ok(rx)
    }

    async fn video_ctl(&self, ctl: VideoCtl) -> Result<(), MediaError> {
        if let Some(s) = lock(&self.video).as_ref() {
            set(s, |s| match ctl {
                VideoCtl::SetRate { bitrate_bps, fps } => s.rate = Some((bitrate_bps, fps)),
                VideoCtl::ForceKeyframe => s.force_key = true,
                VideoCtl::Stop => s.stop = true,
            });
        }
        Ok(())
    }

    async fn inject(&self, ev: InputEvent) -> Result<(), InputError> {
        let check = self.input_check.clone();
        self.with_injector(move |i| {
            if !matches!(ev, InputEvent::ReleaseAll)
                && check.as_ref().is_some_and(|check| !check(false))
            {
                i.release_all()?;
                return Err(InputError::Unavailable("shared output changed".into()));
            }
            i.inject(&ev)
        })
        .await
    }

    fn supports_guarded_drop(&self) -> bool {
        lock(&self.injector)
            .as_ref()
            .is_some_and(|i| i.supports_guarded_drop())
    }

    async fn cancel_drop(&self, target: u64, activity: rc_core::PointerActivity) {
        let injector = self.injector.clone();
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(i) = lock(&injector).as_mut() {
                i.cancel_drop(target, activity);
            }
        })
        .await;
    }

    async fn begin_drop(&self, at: rc_core::DropPoint) -> Option<(u64, rc_core::PointerActivity)> {
        let injector = self.injector.clone();
        let check = self.input_check.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = lock(&injector);
            if check.as_ref().is_some_and(|check| !check(false)) {
                return None;
            }
            let i = guard.as_mut()?;
            let target = i.drop_target(at)?;
            let serial = i.activity_stamp()?;
            Some((target, rc_core::PointerActivity { serial, at: None }))
        })
        .await
        .ok()
        .flatten()
    }

    async fn click_drop(
        &self,
        at: rc_core::DropPoint,
        target: u64,
        activity: rc_core::PointerActivity,
    ) -> bool {
        let injector = self.injector.clone();
        let check = self.input_check.clone();
        tokio::task::spawn_blocking(move || {
            let mut injector = lock(&injector);
            if check.as_ref().is_some_and(|check| !check(false)) {
                return false;
            }
            injector
                .as_mut()
                .is_some_and(|i| i.click_drop(at, target, activity))
        })
        .await
        .unwrap_or(false)
    }

    async fn paste_drop(&self, target: u64, activity: rc_core::PointerActivity) -> bool {
        let injector = self.injector.clone();
        let check = self.input_check.clone();
        tokio::task::spawn_blocking(move || {
            let mut injector = lock(&injector);
            if check.as_ref().is_some_and(|check| !check(false)) {
                return false;
            }
            injector
                .as_mut()
                .is_some_and(|i| i.paste_drop(target, activity))
        })
        .await
        .unwrap_or(false)
    }

    fn input_suspended(&self) -> bool {
        self.input_gate
            .as_ref()
            .is_some_and(|g| !g.load(std::sync::atomic::Ordering::Acquire))
            || self.input_check.as_ref().is_some_and(|check| !check(false))
    }

    async fn input_supported(&self) -> bool {
        if let Some(check) = &self.input_check
            && (!check(true) || self.displays().await.is_err() || !check(false))
        {
            return false;
        }
        self.input_gate
            .as_ref()
            .is_none_or(|g| g.load(std::sync::atomic::Ordering::Acquire))
            && self.with_injector(|_| Ok(())).await.is_ok()
    }

    fn stable_display(&self) -> Option<DisplayId> {
        self.stable_display.as_ref().and_then(|display| display())
    }

    async fn cursor(&self) -> CursorRx {
        lock(&self.cursor).clone()
    }

    async fn release_all(&self) -> Result<(), InputError> {
        let injector = self.injector.clone();
        tokio::task::spawn_blocking(move || {
            lock(&injector).as_mut().map_or(Ok(()), |i| i.release_all())
        })
        .await
        .map_err(|e| InputError::Os(e.to_string()))?
    }

    async fn session_end(&self) {
        let capture = if self.end_view.is_some() {
            let capture = lock(&self.video).take();
            if let Some(capture) = &capture {
                set(capture, |s| s.stop = true);
            }
            capture
        } else {
            None
        };
        *lock(&self.stopped) = None;
        let injector = self.injector.clone();
        // Dropping it may block (X11 flush, EIS socket + portal session close).
        let _ = tokio::task::spawn_blocking(move || {
            drop(lock(&injector).take());
            if let Some(capture) = capture {
                // Give native stop callbacks a deadline before releasing the view.
                let _ = capture.1.wait_timeout_while(
                    lock(&capture.0),
                    Duration::from_secs(6),
                    |slot| !slot.capture_done,
                );
            }
        })
        .await;
        if let Some(end) = &self.end_view {
            end().await;
        }
    }
}

fn capture_loop(
    cap: &CapturerFactory,
    cfg: VideoStart,
    s: &Shared,
    injector: &Injector,
    ready: oneshot::Sender<Result<CursorRx, MediaError>>,
    stopped: &Stopped,
) {
    let started = cap().and_then(|mut c| {
        let opts = CaptureOpts {
            max_fps: cfg.fps,
            with_cursor: !c.reports_cursor(), // M3: own stream when the capturer can report it
        };
        c.start(cfg.display, opts).map(|()| c)
    });
    let (cursor_tx, cursor_rx) = watch::channel(None);
    let (res, cap) = match started {
        Ok(c) => (Ok(c.reports_cursor().then_some(cursor_rx)), Some(c)),
        Err(e) => (Err(e), None),
    };
    let (Ok(()), Some(mut c)) = (ready.send(res), cap) else {
        return;
    };
    while !lock(&s.0).stop {
        let ev = c.next(POLL);
        if let Some(cur) = c.cursor() {
            cursor_tx.send_replace(Some(cur));
        }
        match ev {
            Ok(CaptureEvent::Frame(f)) => set(s, |s| s.frame = Some(f)),
            // resolution / rotation / DPI / display added or removed: pointer mapping follows at
            // once; the new frame size alone bumps the video epoch (new encoder = keyframe).
            Ok(CaptureEvent::DisplaysChanged(d)) => {
                if let Some(i) = lock(injector).as_mut() {
                    let _ = i.set_layout(&d);
                }
            }
            Ok(CaptureEvent::Idle) => {}
            Err(MediaError::PermissionDenied(why)) => {
                *lock(stopped) = Some(why);
                break;
            }
            Ok(CaptureEvent::Lost(_)) | Err(_) => break,
        }
    }
    c.stop();
    set(s, |s| s.stop = true);
}

fn encode_loop(
    make: &EncoderFactory,
    cfg: VideoStart,
    s: &Shared,
    tx: &mpsc::Sender<EncodedPacket>,
) {
    let (mut bps, mut fps) = (cfg.bitrate_bps, cfg.fps.max(1));
    let mut enc: Option<Box<dyn VideoEncoder>> = None;
    let mut format = None;
    let mut encode_rate = EncodeRate::default();
    let chosen = (
        cfg.max_width.min(limits::MAX_WIDTH),
        cfg.max_height.min(limits::MAX_HEIGHT),
    );
    let mut last: Option<Frame> = None; // re-encoded as IDR when a keyframe is forced on a static screen
    let mut want_key = false; // kept until the encoder really emits a keyframe (it may skip frames)
    let mut next = Instant::now();
    loop {
        std::thread::sleep(next.saturating_duration_since(Instant::now()));
        let frame = {
            let mut g = lock(&s.0);
            loop {
                if g.stop || tx.is_closed() {
                    return;
                }
                want_key |= std::mem::take(&mut g.force_key);
                if let Some(r) = g.rate.take() {
                    if fps != r.1.max(1) {
                        encode_rate.reset_samples();
                    }
                    (bps, fps) = (r.0, r.1.max(1));
                    if let Some(e) = enc.as_mut()
                        && e.set_rate(bps, fps).is_err()
                    {
                        return;
                    }
                }
                let ready = g.frame.is_some() || (want_key && last.is_some());
                // Receiver full: leave the frame in the slot, where newer captures replace it unencoded.
                if ready && tx.capacity() > 0 {
                    break g.frame.take();
                }
                if ready {
                    encode_rate.reset_samples();
                }
                let wait = if ready { FULL_RETRY } else { POLL };
                g =
                    s.1.wait_timeout(g, wait)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
            }
        };
        let fresh = frame.is_some();
        let frame = frame.or_else(|| last.clone()).expect("ready");
        let started = Instant::now();
        let period = Duration::from_secs(1) / fps;
        next = started + period;
        last = Some(frame.clone());
        // Bgra8 is scaled down to the cap by the encoder; other formats are encoded as they come.
        let big = frame.width > limits::MAX_WIDTH || frame.height > limits::MAX_HEIGHT;
        if big && frame.format != PixelFormat::Bgra8 {
            continue;
        }
        let size = (frame.width, frame.height);
        let scalable = frame.format == PixelFormat::Bgra8;
        if format.is_some_and(|(previous, _, _)| previous != size) {
            encode_rate = EncodeRate::default();
        }
        let caps = if scalable {
            encode_rate.caps(size, chosen)
        } else {
            chosen
        };
        let key = (size, caps, frame.format);
        if format != Some(key) {
            let c = EncoderConfig {
                codec: cfg.codec,
                width: caps.0,
                height: caps.1,
                fps,
                bitrate_bps: bps,
            };
            match make(&c) {
                Ok(e) => {
                    let reason = match format {
                        None => "capture started",
                        Some((previous, _, _)) if previous != size => "capture size changed",
                        Some(_) => "capture format or encode cap changed",
                    };
                    rc_core::diagnostics::encoder_created(
                        "capture pipeline",
                        reason,
                        size,
                        &format!("codec={:?} fps={fps} bitrate_bps={bps}", cfg.codec),
                    );
                    enc = Some(e);
                    format = Some(key);
                    want_key = true;
                }
                Err(_) => return,
            }
        }
        let Some(e) = enc.as_mut() else { return };
        let packet = e.encode(&frame, want_key);
        let delivered = matches!(&packet, Ok(Some(_)));
        if scalable && fresh {
            let now = Instant::now();
            let pending = lock(&s.0).frame.is_some();
            encode_rate.observe(now, now - started, period, pending, delivered);
        } else {
            encode_rate.reset_samples();
        }
        match packet {
            Ok(Some(pkt)) => {
                want_key &= !pkt.keyframe;
                // Only this thread sends and capacity was > 0, so the only error is a closed receiver.
                if tx.try_send(pkt).is_err() {
                    return;
                }
            }
            Ok(None) => {}
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn media(cap: CapturerFactory) -> LocalMedia {
        LocalMedia::new(
            cap,
            Box::new(|_| unreachable!("only probing displays")),
            Box::new(|| unreachable!("only probing displays")),
        )
    }

    fn capturer() -> Result<Box<dyn rc_core::ScreenCapturer>, MediaError> {
        Ok(Box::new(rc_testkit::SyntheticCapturer::new(
            1280,
            720,
            15,
            PixelFormat::Bgra8,
        )))
    }

    struct GatedProbe {
        media: Arc<LocalMedia>,
        calls: Arc<AtomicUsize>,
        running: oneshot::Receiver<()>,
        release: std::sync::mpsc::Sender<()>,
    }

    fn gated_probe() -> GatedProbe {
        let calls = Arc::new(AtomicUsize::new(0));
        let (started, running) = oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let gate = Mutex::new(Some((started, blocked)));
        let backend = Arc::new(media(Box::new({
            let calls = calls.clone();
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                if let Some((started, blocked)) = lock(&gate).take() {
                    let _ = started.send(());
                    let _ = blocked.recv();
                }
                capturer()
            }
        })));
        GatedProbe {
            media: backend,
            calls,
            running,
            release,
        }
    }

    #[tokio::test]
    async fn concurrent_display_probes_both_succeed() {
        let GatedProbe {
            media,
            calls,
            running,
            release,
        } = gated_probe();
        let first = tokio::spawn({
            let media = media.clone();
            async move { media.displays().await }
        });
        running.await.unwrap();
        let mut next = std::pin::pin!(media.displays());
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut next)
                .await
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        release.send(()).unwrap();
        assert_eq!(next.await.unwrap(), first.await.unwrap().unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cancelled_hung_probe_keeps_slot_and_waiter_times_out() {
        let GatedProbe {
            media: backend,
            calls,
            running,
            release,
        } = gated_probe();
        let first = tokio::spawn({
            let media = backend.clone();
            async move { media.displays().await }
        });
        running.await.unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        let start = Instant::now();
        let result = tokio::time::timeout(DISPLAY_PROBE_WAIT * 2, backend.displays())
            .await
            .expect("a hung worker must not hold the caller indefinitely");
        assert!(matches!(result, Err(MediaError::Os(reason)) if reason == "display probe busy"));
        assert!(start.elapsed() >= DISPLAY_PROBE_WAIT);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let separate = media(Box::new(capturer));
        assert!(separate.displays().await.is_ok());
        release.send(()).unwrap();
    }
}
