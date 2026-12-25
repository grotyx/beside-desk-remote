mod desktop;

pub(crate) use desktop::Desktop;

use rc_audio::{AudioError, CaptureSink, Encoder, FRAME_SAMPLES, MAX_PACKET_BYTES, RoleLock};
use rc_core::{Connection, HostStatus, PathKind};
use rc_proto::AudioStatus;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::watch;

const TICK: Duration = Duration::from_millis(20);
const SILENT_FRAMES: u32 = 25;
type PcmFrame = [f32; FRAME_SAMPLES];

#[repr(u8)]
enum Gate {
    Waiting,
    Live,
    Closed,
}

#[derive(Clone, Default)]
pub(crate) struct Cutoff(Arc<Mutex<u64>>);

impl Cutoff {
    pub fn revoke(&self) {
        *crate::lock(&self.0) += 1;
    }

    pub fn revision(&self) -> u64 {
        *crate::lock(&self.0)
    }
}

pub(crate) struct Retry {
    at: Option<Instant>,
    delay: Duration,
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            at: None,
            delay: Duration::from_secs(1),
        }
    }
}

impl Retry {
    pub fn defer(&mut self, now: Instant) {
        self.at = Some(now + self.delay);
        self.delay = (self.delay * 2).min(Duration::from_secs(30));
    }

    pub fn pause(&mut self, now: Instant) {
        self.at = Some(now + Duration::from_secs(1));
    }

    pub fn played_since(&mut self, since: Instant, now: Instant) {
        if now.duration_since(since) >= Duration::from_secs(3) {
            *self = Self::default();
        }
    }

    pub fn ready(&self, now: Instant) -> bool {
        self.at.is_none_or(|at| now >= at)
    }
}

pub(crate) struct CaptureRun {
    gate: Arc<AtomicU8>,
    status: watch::Receiver<Result<AudioStatus, AudioError>>,
    cutoff: Cutoff,
    task: Option<tokio::task::JoinHandle<Result<AudioStatus, AudioError>>>,
    pub epoch: u32,
    pub announced: Option<Instant>,
}

impl CaptureRun {
    pub fn start(
        conn: Arc<dyn Connection>,
        epoch: u32,
        view: watch::Receiver<bool>,
        tailnet_bound: bool,
        (cutoff, revision): (Cutoff, u64),
        desktop: Arc<Desktop>,
        host_status: watch::Sender<HostStatus>,
    ) -> Self {
        let gate = Arc::new(AtomicU8::new(Gate::Waiting as u8));
        let worker = Worker {
            conn,
            epoch,
            view,
            tailnet_bound,
            gate: gate.clone(),
            cutoff: cutoff.clone(),
            revision,
        };
        let (report, status) = watch::channel(Ok(AudioStatus::Unknown));
        #[cfg(target_os = "macos")]
        let launch_status = report.clone();
        let capture = move || {
            let result = capture_status(worker.capture(&desktop, &report, &host_status));
            let _ = report.send_replace(result);
            result
        };
        #[cfg(not(target_os = "macos"))]
        let task = tokio::task::spawn_blocking(capture);
        // ScreenCaptureKit teardown can outlive the Tokio runtime. The native worker
        // keeps the role reserved while its task reports completion to the session.
        #[cfg(target_os = "macos")]
        let task = {
            let (done, result) = tokio::sync::oneshot::channel();
            if std::thread::Builder::new()
                .name("audio-capture".into())
                .spawn(move || {
                    let _ = done.send(capture());
                })
                .is_err()
            {
                let _ = launch_status.send_replace(Err(AudioError::NoDevice));
            }
            tokio::spawn(async move { result.await.unwrap_or(Err(AudioError::NoDevice)) })
        };
        Self {
            gate,
            cutoff,
            task: Some(task),
            status,
            epoch,
            announced: None,
        }
    }

    pub fn stop(mut self) -> tokio::task::JoinHandle<Result<AudioStatus, AudioError>> {
        self.task.take().expect("capture task")
    }

    pub fn status(&self) -> Result<AudioStatus, AudioError> {
        *self.status.borrow()
    }

    pub fn enable(&mut self, now: Instant) {
        self.gate.store(Gate::Live as u8, Ordering::Release);
        self.announced = Some(now);
    }
}

impl Drop for CaptureRun {
    fn drop(&mut self) {
        // Serialize closing with an in-flight datagram send.
        let _send = crate::lock(&self.cutoff.0);
        self.gate.store(Gate::Closed as u8, Ordering::Release);
    }
}

struct Worker {
    conn: Arc<dyn Connection>,
    epoch: u32,
    view: watch::Receiver<bool>,
    tailnet_bound: bool,
    gate: Arc<AtomicU8>,
    cutoff: Cutoff,
    revision: u64,
}

impl Worker {
    fn live_view(&self) -> bool {
        self.view.has_changed().is_ok()
            && *self.view.borrow()
            && !rc_core::platform_status().borrow().secure_desktop
            && (!self.tailnet_bound || self.conn.stats().path == PathKind::Tailnet)
    }

    fn closed(&self) -> bool {
        self.gate.load(Ordering::Acquire) == Gate::Closed as u8
            || self.cutoff.revision() != self.revision
    }

    fn capture(
        &self,
        desktop: &Desktop,
        report: &watch::Sender<Result<AudioStatus, AudioError>>,
        host_status: &watch::Sender<HostStatus>,
    ) -> Result<AudioStatus, AudioError> {
        if self.closed() || !self.live_view() {
            return Ok(AudioStatus::Paused);
        }
        if !desktop.unlocked() {
            return Ok(AudioStatus::Paused);
        }
        if self.closed() {
            return Ok(AudioStatus::Stopped);
        }
        let _role = RoleLock::acquire()?;
        let mut encoder = Encoder::new()?;
        let (frames, pending) = std::sync::mpsc::sync_channel(2);
        let (failure, failed) = std::sync::mpsc::sync_channel(1);
        let capture = rc_audio::capture(
            self.sink(frames),
            Box::new(move |e| {
                let _ = failure.try_send(e);
            }),
        )?;
        let result = if self.closed() {
            Ok(AudioStatus::Stopped)
        } else if !self.live_view() || !desktop.unlocked() {
            Ok(AudioStatus::Paused)
        } else {
            let _ = report.send_replace(Ok(AudioStatus::Playing));
            self.pump(
                pending,
                &failed,
                || desktop.unlocked(),
                |pcm, packet| encoder.encode(pcm, packet),
            )
        };
        finish_capture(capture, &failed, result, host_status)
    }

    fn sink(&self, frames: SyncSender<PcmFrame>) -> CaptureSink {
        let gate = self.gate.clone();
        let mut frame = [0.0; FRAME_SAMPLES];
        let mut size = 0;
        Box::new(move |mut samples| {
            if gate.load(Ordering::Acquire) != Gate::Live as u8 {
                size = 0;
                return;
            }
            while !samples.is_empty() {
                let n = samples.len().min(FRAME_SAMPLES - size);
                frame[size..size + n].copy_from_slice(&samples[..n]);
                size += n;
                samples = &samples[n..];
                if size == FRAME_SAMPLES {
                    let _ = frames.try_send(frame);
                    size = 0;
                }
            }
        })
    }

    fn pump(
        &self,
        pending: Receiver<PcmFrame>,
        failed: &Receiver<AudioError>,
        unlocked: impl Fn() -> bool,
        mut encode: impl FnMut(&[f32], &mut [u8]) -> Result<usize, AudioError>,
    ) -> Result<AudioStatus, AudioError> {
        let mut seq = 0u32;
        let mut silent = 0u32;
        let mut last = Instant::now();
        let mut wall = SystemTime::now();
        loop {
            let samples = pending.recv_timeout(TICK);
            let now = Instant::now();
            let wall_now = SystemTime::now();
            // A wall-clock jump also catches suspend on platforms where Instant stops.
            let wall_gap = wall_now
                .duration_since(wall)
                .unwrap_or_else(|e| e.duration());
            if now.duration_since(last) > Duration::from_secs(1)
                || wall_gap > Duration::from_secs(1)
            {
                return Ok(AudioStatus::Paused);
            }
            last = now;
            wall = wall_now;
            if self.closed() {
                return Ok(AudioStatus::Stopped);
            }
            if !self.live_view() || !unlocked() {
                return Ok(AudioStatus::Paused);
            }
            if let Ok(error) = failed.try_recv() {
                return Err(error);
            }
            let Ok(samples) = samples else {
                if matches!(
                    samples,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
                ) {
                    return Err(AudioError::NoDevice);
                }
                continue;
            };
            let Some(next) = seq.checked_add(1) else {
                return Ok(AudioStatus::Paused);
            };
            if samples.iter().all(|sample| *sample == 0.0) {
                silent = silent.saturating_add(1);
            } else {
                silent = 0;
            }
            if silent <= SILENT_FRAMES {
                let mut packet = [0; MAX_PACKET_BYTES];
                let size = encode(&samples, &mut packet)?;
                let live = crate::lock(&self.cutoff.0);
                if self.gate.load(Ordering::Acquire) == Gate::Live as u8
                    && *live == self.revision
                    && self.live_view()
                    && (cfg!(windows) || unlocked())
                    && self
                        .conn
                        .try_send_datagram(rc_proto::encode_audio(self.epoch, seq, &packet[..size]))
                        .is_err()
                {
                    return Err(AudioError::NoDevice);
                }
            }
            seq = next;
        }
    }
}

fn capture_status(result: Result<AudioStatus, AudioError>) -> Result<AudioStatus, AudioError> {
    match result {
        Err(AudioError::DesktopPaused) => Ok(AudioStatus::Paused),
        result => result,
    }
}

fn finish_capture(
    capture: Box<dyn rc_audio::Capture>,
    failed: &Receiver<AudioError>,
    result: Result<AudioStatus, AudioError>,
    host_status: &watch::Sender<HostStatus>,
) -> Result<AudioStatus, AudioError> {
    if let Err(error) = capture.finish() {
        if error != AudioError::Denied {
            host_status.send_modify(|s| s.last_error = Some(format!("audio stop failed: {error}")));
        }
        return Err(error);
    }
    if failed.try_recv() == Ok(AudioError::Denied) {
        return Err(AudioError::Denied);
    }
    result
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rc_testkit::{NetProfile, device, mem_pair};
    use std::sync::atomic::{AtomicBool, Ordering};

    pub(crate) fn host_status() -> watch::Sender<rc_core::HostStatus> {
        watch::channel(rc_core::HostStatus {
            device_id: rc_testkit::device(1),
            short_id: None,
            listen_addrs: vec![],
            incoming_enabled: true,
            otp: None,
            sessions: vec![],
            last_error: None,
            clip_over_limit: 0,
        })
        .0
    }

    #[test]
    fn capture_retries_back_off_from_one_second_to_thirty() {
        let mut retry = Retry::default();
        let mut now = Instant::now();
        assert!(retry.ready(now));
        for seconds in [1, 2, 4, 8, 16, 30, 30] {
            retry.defer(now);
            now += Duration::from_secs(seconds);
            assert!(!retry.ready(now - Duration::from_millis(1)));
            assert!(retry.ready(now));
        }
        assert!(Retry::default().ready(now));
    }

    #[test]
    fn desktop_pauses_are_fixed_and_sustained_capture_resets_device_backoff() {
        let mut retry = Retry::default();
        let mut now = Instant::now();
        retry.defer(now);
        for _ in 0..6 {
            retry.pause(now);
            assert!(!retry.ready(now + Duration::from_millis(999)));
            now += Duration::from_secs(1);
            assert!(retry.ready(now));
        }

        retry.played_since(now - Duration::from_secs(2), now);
        retry.defer(now);
        assert!(!retry.ready(now + Duration::from_secs(1)));
        retry.played_since(now, now + Duration::from_secs(3));
        now += Duration::from_secs(3);
        retry.defer(now);
        assert!(retry.ready(now + Duration::from_secs(1)));
    }

    #[test]
    fn desktop_interruption_pauses_but_unsupported_stays_terminal() {
        assert_eq!(
            capture_status(Err(AudioError::DesktopPaused)),
            Ok(AudioStatus::Paused)
        );
        assert_eq!(
            capture_status(Err(AudioError::Unsupported)),
            Err(AudioError::Unsupported)
        );
    }

    #[test]
    fn only_native_stop_failure_sets_host_error() {
        struct FakeCapture(Result<(), AudioError>);

        impl rc_audio::Capture for FakeCapture {
            fn finish(self: Box<Self>) -> Result<(), AudioError> {
                self.0
            }
        }

        for (finish, runtime, expected) in [
            (
                Err(AudioError::NoDevice),
                Ok(AudioStatus::Stopped),
                Some("audio stop failed: system audio device is unavailable"),
            ),
            (Ok(()), Err(AudioError::DeviceChanged), None),
            (Err(AudioError::Denied), Ok(AudioStatus::Paused), None),
        ] {
            let status = host_status();
            let (_failure, failed) = std::sync::mpsc::sync_channel(1);
            assert_eq!(
                finish_capture(Box::new(FakeCapture(finish)), &failed, runtime, &status),
                finish.and(runtime)
            );
            assert_eq!(status.borrow().last_error.as_deref(), expected);
        }
    }

    #[test]
    fn teardown_denial_overrides_stop() {
        let (failure, failed) = std::sync::mpsc::sync_channel(1);
        failure.send(AudioError::Denied).unwrap();
        let (capture, _) = rc_audio::fake::capture(Box::new(|_| {}), Box::new(|_| {}));
        let status = host_status();
        assert_eq!(
            finish_capture(capture, &failed, Ok(AudioStatus::Stopped), &status),
            Err(AudioError::Denied)
        );
        assert!(status.borrow().last_error.is_none());
    }

    #[tokio::test]
    async fn fake_capture_sends_only_after_playing_and_stops_at_revocation_or_lock() {
        for lock in [false, true] {
            let (host, viewer) = mem_pair(device(2), device(1), NetProfile::default());
            let (_showing, view) = watch::channel(true);
            let cutoff = Cutoff::default();
            let gate = Arc::new(AtomicU8::new(Gate::Waiting as u8));
            let unlocked = Arc::new(AtomicBool::new(true));
            let worker = Worker {
                conn: host,
                epoch: 3,
                view,
                tailnet_bound: false,
                gate: gate.clone(),
                cutoff: cutoff.clone(),
                revision: cutoff.revision(),
            };
            let (frames, pending) = std::sync::mpsc::sync_channel(2);
            let (_device, driver) = rc_audio::fake::capture(worker.sink(frames), Box::new(|_| {}));
            let (_failure, failed) = std::sync::mpsc::sync_channel(1);
            let os = unlocked.clone();
            let task = tokio::task::spawn_blocking(move || {
                worker.pump(
                    pending,
                    &failed,
                    || os.load(Ordering::SeqCst),
                    |_, packet| {
                        packet[0] = 0xff;
                        Ok(1)
                    },
                )
            });
            driver.send(&[1.0; FRAME_SAMPLES]);
            assert!(
                tokio::time::timeout(TICK * 2, viewer.read_datagram())
                    .await
                    .is_err()
            );
            {
                let _send = crate::lock(&cutoff.0);
                gate.store(Gate::Live as u8, Ordering::Release);
                driver.send(&[1.0; FRAME_SAMPLES]);
            }
            let packet = tokio::time::timeout(Duration::from_secs(1), viewer.read_datagram())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(rc_proto::decode_audio(&packet), Some((3, 0, &[0xff][..])));

            if lock {
                unlocked.store(false, Ordering::SeqCst);
            } else {
                cutoff.revoke();
            }
            driver.send(&[1.0; FRAME_SAMPLES]);
            let status = task.await.unwrap().unwrap();
            assert_eq!(
                status,
                if lock {
                    AudioStatus::Paused
                } else {
                    AudioStatus::Stopped
                }
            );
            assert!(!matches!(
                tokio::time::timeout(TICK * 2, viewer.read_datagram()).await,
                Ok(Ok(_))
            ));
        }
    }
}
