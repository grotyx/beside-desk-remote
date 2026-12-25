use crate::SyntheticCapturer;
use rc_core::{
    AuditError, AuditEvent, AuditSink, CaptureEvent, CaptureOpts, Clock, CloseReason, ConnectPhase,
    ConsentDecision, ConsentPrompt, ConsentRequest, DisplayInfo, HostCommand, HostHandle,
    HostStatus, InputError, InputEvent, InputInjector, Permissions, PixelFormat, ScreenCapturer,
    SessionId, ViewerCommand, ViewerEvent, ViewerHandle, ViewerStats, viewer_channels,
};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Records every event. `pressed` holds key usages and, for mouse buttons, `0x8000 | button`.
#[derive(Clone, Default)]
pub struct RecordingInjector {
    pub events: Arc<Mutex<Vec<InputEvent>>>,
    pub pressed: Arc<Mutex<BTreeSet<u16>>>,
}

impl InputInjector for RecordingInjector {
    fn set_layout(&mut self, _displays: &[DisplayInfo]) -> Result<(), InputError> {
        Ok(())
    }
    fn inject(&mut self, ev: &InputEvent) -> Result<(), InputError> {
        let mut pressed = lock(&self.pressed);
        match ev {
            InputEvent::Key { usage, down } => {
                if *down {
                    pressed.insert(*usage);
                } else {
                    pressed.remove(usage);
                }
            }
            InputEvent::Button { button, down } => {
                let k = 0x8000 | *button as u16;
                if *down {
                    pressed.insert(k);
                } else {
                    pressed.remove(&k);
                }
            }
            InputEvent::ReleaseAll => pressed.clear(),
            _ => {}
        }
        lock(&self.events).push(ev.clone());
        Ok(())
    }
    fn release_all(&mut self) -> Result<(), InputError> {
        self.inject(&InputEvent::ReleaseAll)
    }
}

/// Manual clock: time moves only through `advance`.
pub struct FakeClock {
    base: Instant,
    base_ms: u64,
    offset: Mutex<Duration>,
}

impl FakeClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            base: Instant::now(),
            base_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64),
            offset: Mutex::new(Duration::ZERO),
        })
    }
    pub fn advance(&self, d: Duration) {
        *lock(&self.offset) += d;
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Instant {
        self.base + *lock(&self.offset)
    }
    fn unix_ms(&self) -> u64 {
        self.base_ms + lock(&self.offset).as_millis() as u64
    }
}

pub struct AutoConsent(pub ConsentDecision);

#[async_trait::async_trait]
impl ConsentPrompt for AutoConsent {
    async fn ask(&self, _req: ConsentRequest) -> ConsentDecision {
        self.0
    }
}

#[derive(Default)]
pub struct MemAudit {
    pub events: Mutex<Vec<AuditEvent>>,
    pub fail: AtomicBool,
    pub before_session_start: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub before_tailnet_admitted: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub before_tailnet_key_bound: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub before_permission_change: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub before_pin_added: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl AuditSink for MemAudit {
    fn append(&self, ev: AuditEvent) -> Result<(), AuditError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(AuditError("MemAudit.fail set".into()));
        }
        let before = match ev {
            AuditEvent::SessionStart { .. } => lock(&self.before_session_start).take(),
            AuditEvent::TailnetAdmitted { .. } => lock(&self.before_tailnet_admitted).take(),
            AuditEvent::TailnetKeyBound { .. } => lock(&self.before_tailnet_key_bound).take(),
            AuditEvent::PinAdded { .. } => lock(&self.before_pin_added).take(),
            AuditEvent::PermissionChange { .. } => lock(&self.before_permission_change).take(),
            _ => None,
        };
        if let Some(before) = before {
            before();
        }
        lock(&self.events).push(ev);
        Ok(())
    }
}

/// UI development: the test side of a `HostHandle` (no network).
pub struct FakeHostCtl {
    pub status: watch::Sender<HostStatus>,
    pub commands: mpsc::Receiver<HostCommand>,
}

pub fn fake_host_handle(initial: HostStatus) -> (HostHandle, FakeHostCtl) {
    let (status_tx, status_rx) = watch::channel(initial);
    let (cmd_tx, cmd_rx) = mpsc::channel(32);
    (
        HostHandle {
            commands: cmd_tx,
            status: status_rx,
        },
        FakeHostCtl {
            status: status_tx,
            commands: cmd_rx,
        },
    )
}

pub struct FakeViewerScript {
    pub phases: Vec<(Duration, ConnectPhase)>,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    /// Measured from the start of the script.
    pub close_after: Option<(Duration, CloseReason)>,
}

/// Plays `phases`, then Granted, then SyntheticCapturer(I420) frames. Runs on its own thread so it needs no
/// tokio runtime. A `Close` command or dropping the handle ends it; `Closed` is always the last event.
pub fn fake_viewer(script: FakeViewerScript) -> ViewerHandle {
    let (handle, mut side) = viewer_channels();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let mut cap =
            SyntheticCapturer::new(script.width, script.height, script.fps, PixelFormat::I420);
        let dead = |side: &rc_core::ViewerSide| side.events.is_closed();
        let reason = 'run: {
            let send = |side: &rc_core::ViewerSide, e| side.events.blocking_send(e).is_ok();
            for (delay, phase) in &script.phases {
                std::thread::sleep(*delay);
                if !send(&side, ViewerEvent::Phase(*phase)) {
                    return;
                }
            }
            let displays = cap.displays().unwrap_or_default();
            let granted = ViewerEvent::Granted {
                host_keyboard: None,
                preferences: None,
                capture_preferences: false,
                sound_supported: false,
                screen_drop: false,
                session: SessionId([7; 16]),
                permissions: Permissions::VIEW | Permissions::INPUT,
                host_label: "Fake host".into(),
                host_fingerprint: "0000 0000 0000 0000".into(),
                displays,
                active: 0,
                service_host: None,
                credential_verified: false,
            };
            if !send(&side, granted)
                || cap
                    .start(
                        0,
                        CaptureOpts {
                            max_fps: script.fps,
                            with_cursor: true,
                        },
                    )
                    .is_err()
            {
                return;
            }
            loop {
                if let Some((after, why)) = script.close_after
                    && t0.elapsed() >= after
                {
                    break 'run why;
                }
                match side.commands.try_recv() {
                    Ok(ViewerCommand::Close) => break 'run CloseReason::LocalClose,
                    Err(mpsc::error::TryRecvError::Disconnected) => return,
                    _ => {}
                }
                while side.input.try_recv().is_ok() {}
                if dead(&side) {
                    return;
                }
                if let Ok(CaptureEvent::Frame(f)) = cap.next(Duration::from_millis(20)) {
                    side.frames.send_replace(Some(Arc::new(f)));
                    side.stats.send_replace(ViewerStats {
                        fps: script.fps as f32,
                        ..Default::default()
                    });
                }
            }
        };
        let _ = side.events.blocking_send(ViewerEvent::Closed(reason));
    });
    handle
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device;
    use rc_core::{DeviceId, MouseButton};

    #[test]
    fn injector_tracks_pressed() {
        let mut i = RecordingInjector::default();
        i.inject(&InputEvent::Key {
            usage: 4,
            down: true,
        })
        .unwrap();
        i.inject(&InputEvent::Button {
            button: MouseButton::Left,
            down: true,
        })
        .unwrap();
        assert_eq!(lock(&i.pressed).len(), 2);
        i.release_all().unwrap();
        assert!(lock(&i.pressed).is_empty());
        assert_eq!(lock(&i.events).last(), Some(&InputEvent::ReleaseAll));
    }

    #[test]
    fn clock_and_audit() {
        let c = FakeClock::new();
        let (t, ms) = (c.now(), c.unix_ms());
        c.advance(Duration::from_secs(3));
        assert_eq!(c.now() - t, Duration::from_secs(3));
        assert_eq!(c.unix_ms() - ms, 3000);
        let a = MemAudit::default();
        a.append(AuditEvent::OtpRotated { generation: 1 }).unwrap();
        a.fail.store(true, Ordering::SeqCst);
        assert!(a.append(AuditEvent::OtpRotated { generation: 2 }).is_err());
        assert_eq!(lock(&a.events).len(), 1);
    }

    #[tokio::test]
    async fn host_handle_and_consent() {
        let st = HostStatus {
            device_id: device(1),
            short_id: None,
            listen_addrs: vec![],
            incoming_enabled: true,
            otp: None,
            sessions: vec![],
            last_error: None,
            clip_over_limit: 0,
        };
        let (h, mut ctl) = fake_host_handle(st);
        h.commands.send(HostCommand::RotateOtp).await.unwrap();
        assert!(matches!(
            ctl.commands.recv().await,
            Some(HostCommand::RotateOtp)
        ));
        ctl.status.send_modify(|s| s.incoming_enabled = false);
        assert!(!h.status.borrow().incoming_enabled);
        let _: DeviceId = h.status.borrow().device_id;
        let c = AutoConsent(ConsentDecision::Deny);
        let req = ConsentRequest {
            request_id: [0; 16],
            peer: device(2),
            fingerprint: String::new(),
            claimed_label: String::new(),
            rebind: false,
            first_seen: true,
            path: rc_core::PathKind::Memory,
            tailnet: None,
            requested: Permissions::VIEW,
            suggested: Permissions::VIEW,
            expires_in: Duration::from_secs(60),
            current: Permissions::empty(),
        };
        assert_eq!(c.ask(req).await, ConsentDecision::Deny);
    }

    #[test]
    fn fake_viewer_plays_script() {
        let mut h = fake_viewer(FakeViewerScript {
            phases: vec![(Duration::from_millis(5), ConnectPhase::Dialing)],
            width: 1280,
            height: 32,
            fps: 50,
            close_after: Some((Duration::from_millis(300), CloseReason::Network)),
        });
        let mut seen = vec![];
        while let Some(e) = h.events.blocking_recv() {
            seen.push(e);
        }
        assert!(matches!(seen[0], ViewerEvent::Phase(ConnectPhase::Dialing)));
        assert!(matches!(seen[1], ViewerEvent::Granted { .. }));
        assert!(matches!(
            seen.last(),
            Some(ViewerEvent::Closed(CloseReason::Network))
        ));
        let f = h.frames.borrow().clone().expect("a frame was published");
        assert!(crate::read_barcode(&f).is_some());
    }
}
