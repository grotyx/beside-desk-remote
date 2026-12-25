//! ScreenCapturer over the shared portal session, and the EIS hand-off to rc-input.
use super::portal::Portal;
use super::stream::{Shared, Stream};
use super::token_file;
use rc_core::{
    CaptureEvent, CaptureOpts, CursorState, DisplayId, DisplayInfo, Frame, MediaError, PixelFormat,
    ScreenCapturer,
};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

/// Capturers and the injector of one host share one portal session (one dialog). It closes when
/// the last user drops it, after LINGER, so a display probe followed by capture start reuses it.
static CURRENT: Mutex<Weak<Portal>> = Mutex::new(Weak::new());
const LINGER: Duration = Duration::from_secs(10);

fn shared() -> Result<Arc<Portal>, MediaError> {
    // held across the dialog: a second caller waits for this session instead of opening another
    let mut g = CURRENT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = g.upgrade().filter(|p| !p.dead()) {
        return Ok(p);
    }
    let p = Arc::new(Portal::open(token_file())?);
    *g = Arc::downgrade(&p);
    Ok(p)
}

fn linger(p: Arc<Portal>) {
    if !p.dead() {
        let _ = std::thread::Builder::new()
            .name("rc-portal-linger".into())
            .spawn(move || {
                std::thread::sleep(LINGER);
                drop(p);
            });
    }
}

pub fn capturer() -> Result<Box<dyn ScreenCapturer>, MediaError> {
    Ok(Box::new(WaylandCapturer {
        source: Source::Portal(shared()?),
        active: None,
        t0: Instant::now(),
    }))
}

/// The portal's EIS socket; keeps the portal session open while rc-input holds it.
pub struct EisSocket {
    fd: OwnedFd,
    _portal: Arc<Portal>,
}

impl AsFd for EisSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Unavailable when the session is view only (no RemoteDesktop, or control not granted).
pub fn eis() -> Result<EisSocket, MediaError> {
    let p = shared()?;
    Ok(EisSocket {
        fd: p.eis()?,
        _portal: p,
    })
}

struct Active {
    id: DisplayId,
    frames: Arc<Shared>,
    _portal_stream: Option<Stream>,
    interval: Duration,
    last: Option<Instant>,
    frame_serial: Option<u64>,
}

enum Source {
    Portal(Arc<Portal>),
    Virtual(Arc<super::mutter::VirtualOutput>),
}

pub(super) fn virtual_capturer(
    output: Arc<super::mutter::VirtualOutput>,
) -> Box<dyn ScreenCapturer> {
    Box::new(WaylandCapturer {
        source: Source::Virtual(output),
        active: None,
        t0: Instant::now(),
    })
}

struct WaylandCapturer {
    source: Source,
    active: Option<Active>,
    t0: Instant,
}

impl ScreenCapturer for WaylandCapturer {
    fn displays(&mut self) -> Result<Vec<DisplayInfo>, MediaError> {
        match &self.source {
            Source::Portal(p) => Ok(p.streams.iter().map(|s| s.1.clone()).collect()),
            Source::Virtual(v) => {
                if let Some(reason) = &v.frames.lock().lost {
                    return Err(MediaError::PermissionDenied(reason.clone()));
                }
                Ok(vec![v.display.clone()])
            }
        }
    }

    fn start(&mut self, display: DisplayId, opts: CaptureOpts) -> Result<(), MediaError> {
        // shortcut: CaptureOpts::with_cursor is ignored; the portal session fixed the cursor mode
        // (metadata -> `cursor()`, else embedded). The host asks for exactly `reports_cursor()`.
        self.active = None;
        let (frames, portal_stream) = match &self.source {
            Source::Portal(p) => {
                let node = p
                    .streams
                    .iter()
                    .find(|s| s.1.id == display)
                    .ok_or(MediaError::NoSuchDisplay(display))?
                    .0;
                let stream = Stream::start(p.pipewire()?, node, opts.max_fps)?;
                (stream.shared.clone(), Some(stream))
            }
            Source::Virtual(v) if display == v.display.id => (v.frames.clone(), None),
            Source::Virtual(_) => return Err(MediaError::NoSuchDisplay(display)),
        };
        self.active = Some(Active {
            id: display,
            frames,
            _portal_stream: portal_stream,
            interval: Duration::from_secs(1) / opts.max_fps.max(1),
            last: None,
            frame_serial: None,
        });
        Ok(())
    }

    fn next(&mut self, timeout: Duration) -> Result<CaptureEvent, MediaError> {
        let a = self.active.as_mut();
        let a = a.ok_or_else(|| MediaError::Unavailable("capture not started".into()))?;
        let deadline = Instant::now() + timeout;
        // max_fps: frames arriving faster replace each other in the slot
        if let Some(ready) = a.last.map(|t| t + a.interval) {
            std::thread::sleep(
                ready
                    .min(deadline)
                    .saturating_duration_since(Instant::now()),
            );
            if ready > deadline {
                return Ok(CaptureEvent::Idle);
            }
        }
        let shared = a.frames.clone();
        let mut g = shared.lock();
        loop {
            if let Some(why) = g.lost.clone() {
                // The host user stopped sharing (or the compositor ended the stream). Not Lost: the
                // host must not reopen the portal behind the user's back (a restore token would do
                // it without a dialog); PermissionDenied ends sharing until a new session.
                if let Source::Portal(p) = &self.source {
                    p.kill();
                }
                return Err(MediaError::PermissionDenied(format!(
                    "screen sharing ended on this computer ({why})"
                )));
            }
            if let Some((width, height, px)) = g.frame_since(&mut a.frame_serial) {
                a.last = Some(Instant::now());
                return Ok(CaptureEvent::Frame(Frame {
                    display: a.id,
                    width,
                    height,
                    format: PixelFormat::Bgra8,
                    data: px,
                    offsets: [0; 3],
                    strides: [width * 4, 0, 0],
                    capture_ts_us: self.t0.elapsed().as_micros() as u64,
                }));
            }
            if g.cursor.is_some() {
                return Ok(CaptureEvent::Idle); // the caller picks it up with `cursor()`
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(CaptureEvent::Idle);
            }
            g = shared.wait(g, left);
        }
    }

    fn stop(&mut self) {
        self.active = None;
    }

    fn reports_cursor(&self) -> bool {
        match &self.source {
            Source::Portal(p) => p.cursor_meta,
            Source::Virtual(_) => true,
        }
    }

    fn cursor(&mut self) -> Option<CursorState> {
        let a = self.active.as_ref()?;
        let c = a.frames.lock().cursor.take()?; // taken even when unused: `next` waits on it
        self.reports_cursor()
            .then_some(CursorState { display: a.id, ..c })
    }
}

impl Drop for WaylandCapturer {
    fn drop(&mut self) {
        self.active = None;
        if let Source::Portal(p) = &self.source {
            linger(p.clone());
        }
    }
}
