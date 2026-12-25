use rc_audio::{AudioError, Player, RoleLock};
use rc_core::{Connection, SoundPreferences, SoundStatus, ViewerEvent};
use rc_proto::{AudioListen, AudioState, AudioStatus, control::Body};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

const PACKET_QUEUE: usize = 8;

struct PlaybackSource {
    player: Player,
    packets: std::sync::mpsc::Receiver<Vec<u8>>,
    epoch: Arc<AtomicU32>,
    volume: Arc<AtomicU8>,
}

impl PlaybackSource {
    fn render(&mut self, samples: &mut [f32]) {
        let epoch = self.epoch.load(Ordering::Acquire);
        self.player.set_epoch(epoch);
        for packet in self.packets.try_iter().take(PACKET_QUEUE) {
            if let Some((epoch, seq, opus)) = rc_proto::decode_audio(&packet) {
                self.player.push(epoch, seq, opus);
            }
        }
        self.player
            .set_volume(f32::from(self.volume.load(Ordering::Relaxed)) / 100.0);
        self.player.render(samples);
        if self.epoch.load(Ordering::Acquire) != epoch {
            samples.fill(0.0);
        }
    }
}

enum OutputEvent {
    Stop,
    Failed(AudioError),
}

struct Playback {
    packets: std::sync::mpsc::SyncSender<Vec<u8>>,
    epoch: Arc<AtomicU32>,
    volume: Arc<AtomicU8>,
    stop: std::sync::mpsc::Sender<OutputEvent>,
    status: watch::Receiver<Result<bool, AudioError>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Playback {
    fn start(preferences: SoundPreferences) -> Self {
        let (packets, pending) = std::sync::mpsc::sync_channel(PACKET_QUEUE);
        let epoch = Arc::new(AtomicU32::new(0));
        let active_epoch = epoch.clone();
        let volume = Arc::new(AtomicU8::new(preferences.volume.min(100)));
        let level = volume.clone();
        let (stop, commands) = std::sync::mpsc::channel();
        let on_end = stop.clone();
        let (report, status) = watch::channel(Ok(false));
        let task = tokio::task::spawn_blocking(move || {
            let result = (|| {
                let _role = RoleLock::acquire()?;
                let mut source = PlaybackSource {
                    player: Player::new()?,
                    packets: pending,
                    epoch: active_epoch,
                    volume: level,
                };
                let _output = rc_audio::output(
                    Box::new(move |samples| source.render(samples)),
                    Box::new(move |error| {
                        let _ = on_end.send(OutputEvent::Failed(error));
                    }),
                )?;
                let _ = report.send_replace(Ok(true));
                if let Ok(OutputEvent::Failed(error)) = commands.recv() {
                    return Err(error);
                }
                Ok(())
            })();
            let _ = report.send_replace(result.map(|()| false));
        });
        Self {
            packets,
            epoch,
            volume,
            stop,
            status,
            task: Some(task),
        }
    }

    fn stop(mut self) -> tokio::task::JoinHandle<()> {
        self.task.take().expect("playback task")
    }
}

impl Drop for Playback {
    fn drop(&mut self) {
        self.epoch.store(0, Ordering::Release);
        let _ = self.stop.send(OutputEvent::Stop);
    }
}

pub(crate) struct Audio {
    pub supported: bool,
    preferences: SoundPreferences,
    generation: u64,
    listening: bool,
    output: Option<Playback>,
    output_stopping: Option<tokio::task::JoinHandle<()>>,
    start_pending: bool,
    status: SoundStatus,
    packets: watch::Sender<Option<std::sync::mpsc::SyncSender<Vec<u8>>>>,
    retry_at: Option<Instant>,
    backoff: Duration,
    playing_since: Option<Instant>,
}

impl Audio {
    pub fn new(preferences: SoundPreferences, supported: bool) -> Self {
        Self {
            preferences,
            supported,
            generation: 0,
            listening: false,
            output: None,
            output_stopping: None,
            start_pending: false,
            status: SoundStatus::Ready,
            packets: watch::channel(None).0,
            retry_at: None,
            backoff: Duration::from_secs(1),
            playing_since: None,
        }
    }

    pub fn pending(&self) -> bool {
        self.output.is_some() || self.retry_at.is_some() || self.start_pending
    }

    pub fn receive_task(&self, conn: Arc<dyn Connection>) -> impl Future<Output = ()> + use<> {
        let packets = self.packets.subscribe();
        async move {
            while let Ok(bytes) = conn.read_datagram().await {
                if rc_proto::decode_audio(&bytes).is_some()
                    && let Some(packets) = packets.borrow().as_ref()
                {
                    let _ = packets.try_send(bytes);
                }
            }
        }
    }

    pub fn start(&mut self) {
        self.start_with(Playback::start);
    }

    fn start_with(&mut self, start: impl FnOnce(SoundPreferences) -> Playback) {
        if !self.supported || self.preferences.muted || self.output.is_some() {
            return;
        }
        self.retry_at = None;
        self.start_pending = self
            .output_stopping
            .as_ref()
            .is_some_and(|task| !task.is_finished());
        if self.start_pending {
            return;
        }
        self.output_stopping = None;
        let playback = start(self.preferences);
        self.packets.send_replace(Some(playback.packets.clone()));
        self.output = Some(playback);
    }

    pub fn stop(&mut self) -> Option<Body> {
        self.retry_at = None;
        self.playing_since = None;
        self.start_pending = false;
        self.packets.send_replace(None);
        if let Some(output) = self.output.take() {
            self.output_stopping = Some(output.stop());
        }
        self.listening.then(|| self.listen(false))
    }

    pub fn update(
        &mut self,
        preferences: SoundPreferences,
        granted: bool,
        retry: bool,
    ) -> Option<Body> {
        let unmute = self.preferences.muted && !preferences.muted;
        self.preferences = preferences;
        if preferences.muted {
            return self.stop();
        }
        if let Some(playback) = &self.output {
            playback
                .volume
                .store(preferences.volume.min(100), Ordering::Relaxed);
        } else if granted && (unmute || retry) {
            self.backoff = Duration::from_secs(1);
            self.start();
        }
        None
    }

    fn reset_backoff(&mut self, now: Instant) {
        if self
            .playing_since
            .is_some_and(|since| now.duration_since(since) >= Duration::from_secs(3))
        {
            self.backoff = Duration::from_secs(1);
        }
    }

    pub fn poll(&mut self, events: &mpsc::Sender<ViewerEvent>) -> Option<Body> {
        let now = Instant::now();
        self.reset_backoff(now);
        if self.start_pending || self.retry_at.is_some_and(|at| now >= at) {
            self.start();
        }
        let status = *self.output.as_ref()?.status.borrow();
        match status {
            Ok(true) if !self.listening => Some(self.listen(true)),
            Ok(_) => None,
            Err(error) => {
                let off = self.stop();
                if error == AudioError::RolePending {
                    self.retry_at = Some(now + Duration::from_millis(100));
                    return off;
                }
                let status = if error == AudioError::Busy {
                    SoundStatus::Busy
                } else {
                    SoundStatus::Unavailable
                };
                self.report(events, status);
                if matches!(error, AudioError::DeviceChanged | AudioError::NoDevice) {
                    self.retry_at = Some(now + self.backoff);
                    self.backoff = (self.backoff * 2).min(Duration::from_secs(30));
                }
                off
            }
        }
    }

    pub fn on_state(&mut self, state: AudioState, events: &mpsc::Sender<ViewerEvent>) {
        let wire_status = AudioStatus::try_from(state.status);
        if state.generation == 0 && wire_status == Ok(AudioStatus::NoDevice) && !self.listening {
            self.report(events, SoundStatus::Unavailable);
            return;
        }
        if !self.listening || state.generation != self.generation {
            return;
        }
        let lock_state_unknown = wire_status == Ok(AudioStatus::Paused) && state.lock_state_unknown;
        let status = match wire_status {
            Ok(AudioStatus::Playing)
                if u32::try_from(state.epoch).is_ok_and(|epoch| epoch != 0) =>
            {
                SoundStatus::Playing
            }
            Ok(AudioStatus::Busy) => SoundStatus::Busy,
            Ok(AudioStatus::Denied) => SoundStatus::Denied,
            Ok(AudioStatus::Congested) => SoundStatus::Congested,
            Ok(AudioStatus::Paused) if lock_state_unknown => SoundStatus::Unavailable,
            Ok(AudioStatus::Paused) => SoundStatus::Paused,
            Ok(AudioStatus::NoDevice) => SoundStatus::Unavailable,
            _ => SoundStatus::Stopped,
        };
        if let Some(output) = &self.output {
            let epoch = if status == SoundStatus::Playing {
                state.epoch as u32
            } else {
                0
            };
            if output.epoch.swap(epoch, Ordering::AcqRel) != epoch {
                self.playing_since = (epoch != 0).then(Instant::now);
            }
        }
        if !lock_state_unknown
            && matches!(
                status,
                SoundStatus::Busy
                    | SoundStatus::Unavailable
                    | SoundStatus::Denied
                    | SoundStatus::Stopped
            )
        {
            self.listening = false;
            self.stop();
        }
        self.report(events, status);
    }

    pub fn report(&mut self, events: &mpsc::Sender<ViewerEvent>, status: SoundStatus) {
        if status != self.status {
            self.status = status;
            let _ = events.try_send(ViewerEvent::Sound(status));
        }
    }

    fn listen(&mut self, enabled: bool) -> Body {
        self.generation += 1;
        self.listening = enabled;
        Body::AudioListen(AudioListen {
            generation: self.generation,
            enabled,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_audio::{Encoder, FRAME_SAMPLES, MAX_PACKET_BYTES};

    #[test]
    fn cleanup_unavailable_is_reported_without_an_active_listen() {
        let mut audio = Audio::new(Default::default(), true);
        let (events, mut received) = mpsc::channel(2);
        audio.on_state(
            AudioState {
                generation: 4,
                status: AudioStatus::NoDevice as i32,
                ..Default::default()
            },
            &events,
        );
        assert!(received.try_recv().is_err());
        audio.on_state(
            AudioState {
                status: AudioStatus::NoDevice as i32,
                ..Default::default()
            },
            &events,
        );
        assert!(matches!(
            received.try_recv(),
            Ok(ViewerEvent::Sound(SoundStatus::Unavailable))
        ));
    }

    #[tokio::test]
    async fn quick_stop_start_waits_for_the_previous_output_task() {
        let (stop, stopped) = std::sync::mpsc::channel();
        let (release, releasing) = std::sync::mpsc::channel();
        let (closing, closed) = tokio::sync::oneshot::channel();
        let task = tokio::task::spawn_blocking(move || {
            assert!(matches!(stopped.recv(), Ok(OutputEvent::Stop)));
            closing.send(()).unwrap();
            releasing.recv().unwrap();
        });
        let mut audio = Audio::new(SoundPreferences::default(), true);
        audio.output = Some(Playback {
            packets: std::sync::mpsc::sync_channel(PACKET_QUEUE).0,
            epoch: Arc::new(AtomicU32::new(1)),
            volume: Arc::new(AtomicU8::new(75)),
            stop,
            status: watch::channel(Ok(true)).1,
            task: Some(task),
        });
        audio.stop();
        closed.await.unwrap();
        audio.start_with(|_| panic!("started before the old output closed"));
        assert!(audio.start_pending);
        release.send(()).unwrap();
        audio.output_stopping.as_mut().unwrap().await.unwrap();

        audio.start_with(|_| Playback {
            packets: std::sync::mpsc::sync_channel(PACKET_QUEUE).0,
            epoch: Arc::new(AtomicU32::new(0)),
            volume: Arc::new(AtomicU8::new(75)),
            stop: std::sync::mpsc::channel().0,
            status: watch::channel(Ok(true)).1,
            task: Some(tokio::spawn(async {})),
        });
        assert!(audio.output.is_some());
        assert!(!audio.start_pending);
    }

    #[test]
    fn unknown_host_lock_state_reports_unavailable_and_keeps_listening() {
        let mut audio = Audio::new(SoundPreferences::default(), true);
        audio.listen(true);
        let (events, mut rx) = mpsc::channel(2);
        audio.on_state(
            AudioState {
                generation: audio.generation,
                epoch: 0,
                status: AudioStatus::Paused as i32,
                lock_state_unknown: true,
            },
            &events,
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(ViewerEvent::Sound(SoundStatus::Unavailable))
        ));
        assert!(audio.listening);

        audio.on_state(
            AudioState {
                generation: audio.generation,
                epoch: 1,
                status: AudioStatus::Playing as i32,
                lock_state_unknown: false,
            },
            &events,
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(ViewerEvent::Sound(SoundStatus::Playing))
        ));
    }

    #[test]
    fn sustained_playing_resets_output_backoff() {
        let now = Instant::now();
        let mut audio = Audio::new(SoundPreferences::default(), true);
        audio.backoff = Duration::from_secs(30);
        audio.playing_since = Some(now);
        audio.reset_backoff(now + Duration::from_secs(2));
        assert_eq!(audio.backoff, Duration::from_secs(30));
        audio.stop();
        audio.reset_backoff(now + Duration::from_secs(3));
        assert_eq!(audio.backoff, Duration::from_secs(30));

        let resumed = now + Duration::from_secs(4);
        audio.playing_since = Some(resumed);
        audio.reset_backoff(resumed + Duration::from_secs(3));
        assert_eq!(audio.backoff, Duration::from_secs(1));
    }

    #[test]
    fn playback_discards_buffered_and_late_packets_after_epoch_change() {
        let (send, packets) = std::sync::mpsc::sync_channel(PACKET_QUEUE);
        let epoch = Arc::new(AtomicU32::new(1));
        let mut source = PlaybackSource {
            player: Player::new().unwrap(),
            packets,
            epoch: epoch.clone(),
            volume: Arc::new(AtomicU8::new(75)),
        };
        let mut packet = [0; MAX_PACKET_BYTES];
        let size = Encoder::new()
            .unwrap()
            .encode(&[0.25; FRAME_SAMPLES], &mut packet)
            .unwrap();
        let mut pcm = [0.0; FRAME_SAMPLES];
        send.try_send(rc_proto::encode_audio(1, 0, &packet[..size]))
            .unwrap();
        source.render(&mut pcm);
        source.player.render_at(
            std::time::Instant::now() + Duration::from_millis(60),
            &mut pcm,
        );
        assert!(pcm.iter().any(|sample| *sample != 0.0));

        epoch.store(2, Ordering::Release);
        send.try_send(rc_proto::encode_audio(1, 1, &packet[..size]))
            .unwrap();
        source.render(&mut pcm);
        source.player.render_at(
            std::time::Instant::now() + Duration::from_millis(60),
            &mut pcm,
        );
        assert_eq!(pcm, [0.0; FRAME_SAMPLES]);
    }
}
