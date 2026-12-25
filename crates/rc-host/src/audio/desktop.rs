//! Desktop checks that can block run separately from the audio encoder.

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod monitor {
    use super::Probe;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::{Duration, Instant};

    const INTERVAL: Duration = Duration::from_millis(250);
    const LOCKED_INTERVAL: Duration = Duration::from_secs(1);
    const RECONNECT: Duration = Duration::from_secs(5);
    const STALE: Duration = Duration::from_secs(1);
    // Allow one missed locked poll and leave room for the next probe to complete.
    const LOCKED_STALE: Duration = Duration::from_millis(2500);

    #[derive(Default)]
    struct State {
        lock_state: AtomicU64,
    }

    impl State {
        #[cfg(target_os = "linux")]
        fn unknown(&self, now: Duration) -> bool {
            self.lock_state.load(Ordering::Acquire) != 0 && self.unlocked_state(now).is_none()
        }

        fn update(&self, answer: Option<bool>, now: Duration) {
            let stamp = match answer {
                Some(unlocked) => ((now.as_nanos() as u64 + 1) << 1) | u64::from(unlocked),
                None => {
                    // Zero means the first probe has not completed.
                    let _ = self.lock_state.compare_exchange(
                        0,
                        1,
                        Ordering::Release,
                        Ordering::Relaxed,
                    );
                    return;
                }
            };
            self.lock_state.store(stamp, Ordering::Release);
        }

        fn unlocked_state(&self, now: Duration) -> Option<bool> {
            let stamp = self.lock_state.load(Ordering::Acquire);
            if stamp < 2 {
                return None;
            }
            let unlocked = stamp & 1 != 0;
            let max_age = if unlocked { STALE } else { LOCKED_STALE };
            let age = now.saturating_sub(Duration::from_nanos((stamp >> 1) - 1));
            (age < max_age).then_some(unlocked)
        }
    }

    pub(crate) struct Desktop {
        state: Arc<State>,
        since: Instant,
        _stop: mpsc::Sender<()>,
    }

    impl Desktop {
        pub fn open() -> Option<Self> {
            let since = Instant::now();
            let state = Arc::new(State::default());
            let shared = state.clone();
            let (stop, stopped) = mpsc::channel();
            std::thread::Builder::new()
                .name("audio-desktop".into())
                .spawn(move || {
                    let mut probe = None;
                    let mut last_answer = Instant::now();
                    loop {
                        let start = Instant::now();
                        if probe.is_none() {
                            last_answer = start;
                            probe = Probe::open();
                        }
                        let answer = probe.as_ref().and_then(Probe::unlocked);
                        if answer.is_some() {
                            last_answer = start;
                        } else if start.duration_since(last_answer) >= RECONNECT {
                            probe = None;
                        }
                        shared.update(answer, since.elapsed());
                        let interval = if shared.unlocked_state(since.elapsed()) == Some(true) {
                            INTERVAL
                        } else {
                            LOCKED_INTERVAL
                        };
                        if stopped.recv_timeout(interval.saturating_sub(start.elapsed()))
                            != Err(RecvTimeoutError::Timeout)
                        {
                            break;
                        }
                    }
                })
                .ok()?;
            Some(Self {
                state,
                since,
                _stop: stop,
            })
        }

        pub fn unlocked(&self) -> bool {
            self.unlocked_state() == Some(true)
        }

        fn unlocked_state(&self) -> Option<bool> {
            self.state.unlocked_state(self.since.elapsed())
        }

        #[cfg(target_os = "linux")]
        pub fn lock_state_unknown(&self) -> bool {
            self.state.unknown(self.since.elapsed())
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    #[test]
    fn unknown_is_reported_only_after_the_first_probe_completes() {
        let state = State::default();
        let now = Duration::ZERO;
        assert_eq!(state.unlocked_state(now), None);
        assert!(!state.unknown(now));
        state.update(None, now);
        assert!(state.unknown(now));
        state.update(Some(true), now);
        assert!(!state.unknown(now));
        assert!(state.unknown(STALE));
    }

    #[cfg(all(test, target_os = "linux"))]
    #[test]
    fn locked_probe_has_headroom_after_one_missed_poll() {
        let state = State::default();
        state.update(Some(false), Duration::ZERO);
        state.update(None, LOCKED_INTERVAL);
        let late_reply = 2 * LOCKED_INTERVAL + Duration::from_millis(225);
        assert_eq!(state.unlocked_state(late_reply), Some(false));
        assert!(!state.unknown(late_reply));
        assert!(state.unknown(LOCKED_STALE));
        state.update(Some(true), late_reply);
        assert!(state.unknown(late_reply + Duration::from_secs(1)));
    }

    #[cfg(test)]
    #[test]
    fn lock_state_survives_a_missed_reply_until_stale() {
        let state = State::default();
        let at = Duration::from_millis;
        assert_eq!(state.unlocked_state(at(0)), None);
        state.update(Some(true), at(10));
        assert_eq!(state.unlocked_state(at(1009)), Some(true));
        assert_eq!(state.unlocked_state(at(1010)), None);
        state.update(Some(true), at(1100));
        state.update(None, at(1350));
        assert_eq!(state.unlocked_state(at(1350)), Some(true));
        assert_eq!(state.unlocked_state(at(2100)), None);
        state.update(Some(false), at(1400));
        assert_eq!(state.unlocked_state(at(1400)), Some(false));
        state.update(None, at(1450));
        assert_eq!(state.unlocked_state(at(1450)), Some(false));
        assert_eq!(state.unlocked_state(at(3899)), Some(false));
        assert_eq!(state.unlocked_state(at(3900)), None);
        state.update(Some(true), at(1500));
        assert_eq!(state.unlocked_state(at(1500)), Some(true));
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use monitor::Desktop;

#[cfg(target_os = "linux")]
pub(super) struct Probe {
    session: zbus::blocking::Proxy<'static>,
    manager: zbus::blocking::Proxy<'static>,
    saver: Option<zbus::blocking::Proxy<'static>>,
}

#[cfg(target_os = "linux")]
impl Probe {
    pub fn open() -> Option<Self> {
        use std::time::Duration;
        use zbus::blocking::{Proxy, connection};
        use zbus::proxy::CacheProperties;

        let timeout = Duration::from_millis(200);
        let system = connection::Builder::system()
            .ok()?
            .method_timeout(timeout)
            .build()
            .ok()?;
        let proxy = |path, interface| {
            zbus::blocking::proxy::Builder::<Proxy>::new(&system)
                .destination("org.freedesktop.login1")
                .ok()?
                .path(path)
                .ok()?
                .interface(interface)
                .ok()?
                .cache_properties(CacheProperties::No)
                .build()
                .ok()
        };
        let session = proxy(
            "/org/freedesktop/login1/session/auto",
            "org.freedesktop.login1.Session",
        )?;
        let manager = proxy("/org/freedesktop/login1", "org.freedesktop.login1.Manager")?;
        let saver = connection::Builder::session()
            .ok()
            .and_then(|b| b.method_timeout(timeout).build().ok())
            .and_then(|bus| {
                [
                    ("org.gnome.ScreenSaver", "/org/gnome/ScreenSaver"),
                    ("org.cinnamon.ScreenSaver", "/org/cinnamon/ScreenSaver"),
                    ("org.mate.ScreenSaver", "/org/mate/ScreenSaver"),
                    ("org.xfce.ScreenSaver", "/org/xfce/ScreenSaver"),
                    ("org.freedesktop.ScreenSaver", "/ScreenSaver"),
                    (
                        "org.freedesktop.ScreenSaver",
                        "/org/freedesktop/ScreenSaver",
                    ),
                ]
                .into_iter()
                .find_map(|(name, path)| {
                    let proxy = Proxy::new_owned(bus.clone(), name, path, name).ok()?;
                    proxy.call::<_, _, bool>("GetActive", &()).ok()?;
                    Some(proxy)
                })
            });
        Some(Self {
            session,
            manager,
            saver,
        })
    }

    pub fn unlocked(&self) -> Option<bool> {
        let saver = self.saver.as_ref()?;
        if !self.session.get_property::<bool>("Active").ok()?
            || self.session.get_property::<bool>("LockedHint").ok()?
            || self
                .manager
                .get_property::<bool>("PreparingForSleep")
                .ok()?
        {
            return Some(false);
        }
        saver.call::<_, _, bool>("GetActive", &()).ok().map(|v| !v)
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos {
    use objc2_core_foundation::{CFBoolean, CFRetained, CFString, CFType};
    use objc2_core_graphics::CGSessionCopyCurrentDictionary;

    pub(in crate::audio) struct Probe {
        console: CFRetained<CFString>,
        lock: CFRetained<CFString>,
    }

    impl Probe {
        pub fn open() -> Option<Self> {
            Some(Self {
                console: CFString::from_str("kCGSSessionOnConsoleKey"),
                lock: CFString::from_str("CGSSessionScreenIsLocked"),
            })
        }

        pub fn unlocked(&self) -> Option<bool> {
            let session = CGSessionCopyCurrentDictionary()?;
            let value = |key: &CFString| {
                // SAFETY: Both keys are CFStrings. Quartz's dictionary retains its CF values for
                // the lifetime of this borrow. Downcast before reading each value.
                let ptr = unsafe { session.value((key as *const CFString).cast()) };
                // SAFETY: Quartz stores CFTypes in this session dictionary.
                unsafe { ptr.cast::<CFType>().as_ref() }
                    .map(|raw| raw.downcast_ref::<CFBoolean>().map(CFBoolean::value))
            };
            // shortcut: Quartz omits the lock key on an unlocked desktop. Recheck on each macOS
            // release until the host has a public API for the lock state.
            let console = value(&self.console).flatten()?;
            let locked = value(&self.lock).unwrap_or(Some(false))?;
            Some(console && !locked)
        }
    }
}

#[cfg(target_os = "macos")]
pub(super) use macos::Probe;

#[cfg(windows)]
pub(crate) struct Desktop;

#[cfg(windows)]
impl Desktop {
    pub fn open() -> Option<Self> {
        Some(Self)
    }

    pub fn unlocked(&self) -> bool {
        rc_capture::on_user_input_desktop()
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) struct Desktop;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
impl Desktop {
    pub fn open() -> Option<Self> {
        None
    }

    pub fn unlocked(&self) -> bool {
        false
    }
}
