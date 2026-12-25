//! macOS capture (B9-MAC): ScreenCaptureKit stream of one display, BGRA frames; displays from
//! CoreGraphics (no Screen Recording permission needed to list them). Needs macOS 12.3 (SCK).
//!
//! The cursor is drawn into the video by SCK (`showsCursor`), so `reports_cursor` stays false.
// shortcut: no separate cursor stream on macOS; add one (NSCursor image + CGEvent location) if the
// cursor in the video lags on slow links.
#![allow(unsafe_code)] // ObjC / CoreFoundation FFI

use bytes::Bytes;
use dispatch2::{DispatchQueue, DispatchRetained};
use objc2::rc::Retained;
use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{AnyThread, DefinedClass, define_class, msg_send};
use objc2_core_foundation::CFArray;
use objc2_core_graphics::{
    CGDirectDisplayID, CGDisplayBounds, CGDisplayCopyDisplayMode, CGDisplayMirrorsDisplay,
    CGDisplayMode, CGError, CGGetOnlineDisplayList, CGMainDisplayID,
    CGPreflightScreenCaptureAccess, CGRequestScreenCaptureAccess, kCGNullDirectDisplay,
};
use objc2_core_media::{CMSampleBuffer, CMTime};
use objc2_core_video::{
    CVPixelBufferGetBaseAddress, CVPixelBufferGetBytesPerRow, CVPixelBufferGetHeight,
    CVPixelBufferGetPixelFormatType, CVPixelBufferGetWidth, CVPixelBufferLockBaseAddress,
    CVPixelBufferLockFlags, CVPixelBufferUnlockBaseAddress, kCVPixelFormatType_32BGRA,
    kCVReturnSuccess,
};
use objc2_foundation::{NSArray, NSDictionary, NSError, NSNumber, NSString};
use objc2_screen_capture_kit::{
    SCContentFilter, SCDisplay, SCFrameStatus, SCShareableContent, SCStream, SCStreamConfiguration,
    SCStreamDelegate, SCStreamFrameInfoStatus, SCStreamOutput, SCStreamOutputType,
};
use rc_core::{
    CaptureEvent, CaptureOpts, DisplayId, DisplayInfo, Frame, MediaError, PixelFormat,
    ScreenCapturer,
};
use std::ffi::c_void;
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Once};
use std::time::{Duration, Instant};

/// Re-enumerate this often while capturing (as the other backends): a display added, removed or
/// switched to another resolution restarts the stream on the new layout.
mod virtual_display;
pub use virtual_display::MacView;
use virtual_display::ViewLayout;

const LAYOUT_EVERY: Duration = Duration::from_secs(2);
/// SCK replies (shareable content, start, stop) come on its own queue; this long at most.
const SCK_REPLY: Duration = Duration::from_secs(5);
/// SCStreamErrorDomain codes (SCError.h).
const SC_USER_DECLINED: isize = -3801;
const SC_USER_STOPPED: isize = -3817;

const NOT_ALLOWED: &str = "Screen Recording is not allowed for BesideDesk: allow it in System \
     Settings > Privacy & Security > Screen Recording, then reopen BesideDesk";

/// Screen Recording preflight (never prompts). Updates `rc_core::missing_permissions()`.
pub fn screen_recording_allowed() -> bool {
    let ok = CGPreflightScreenCaptureAccess();
    rc_core::missing_permissions()
        .send_if_modified(|m| std::mem::replace(&mut m.screen_recording, !ok) == ok);
    ok
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Written on SCK's sample queue, read by `next`.
#[derive(Default)]
struct Slot {
    frame: Option<Frame>, // latest complete frame only
    ended: Option<MediaError>,
}

struct Ivars {
    shared: Arc<(Mutex<Slot>, Condvar)>,
    t0: Instant,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements; Output does not implement Drop.
    #[unsafe(super(NSObject))]
    #[name = "BesideDeskStreamOutput"]
    #[ivars = Ivars]
    struct Output;

    unsafe impl NSObjectProtocol for Output {}

    unsafe impl SCStreamOutput for Output {
        #[unsafe(method(stream:didOutputSampleBuffer:ofType:))]
        fn did_output(&self, _stream: &SCStream, sb: &CMSampleBuffer, ty: SCStreamOutputType) {
            if ty != SCStreamOutputType::Screen {
                return;
            }
            let iv = self.ivars();
            if let Some(f) = to_frame(sb, iv.t0) {
                let (m, cv) = &*iv.shared;
                lock(m).frame = Some(f);
                cv.notify_all();
            }
        }
    }

    unsafe impl SCStreamDelegate for Output {
        #[unsafe(method(stream:didStopWithError:))]
        fn did_stop(&self, _stream: &SCStream, error: &NSError) {
            let why = error.localizedDescription().to_string();
            // the user ended sharing (menu bar indicator / revoked access): as Wayland's portal stop
            let e = match error.code() {
                SC_USER_STOPPED | SC_USER_DECLINED => MediaError::PermissionDenied(why),
                _ => MediaError::Os(format!("ScreenCaptureKit stopped: {why}")),
            };
            let (m, cv) = &*self.ivars().shared;
            lock(m).ended = Some(e);
            cv.notify_all();
        }
    }
);

impl Output {
    fn new(shared: Arc<(Mutex<Slot>, Condvar)>, t0: Instant) -> Retained<Self> {
        let this = Self::alloc().set_ivars(Ivars { shared, t0 });
        // SAFETY: NSObject's designated initializer.
        unsafe { msg_send![super(this), init] }
    }
}

/// SCFrameStatusComplete frames only (idle / blank ones carry no new image).
fn to_frame(sb: &CMSampleBuffer, t0: Instant) -> Option<Frame> {
    // SAFETY: a valid sample buffer from SCK. The attachments array is a CFArray of
    // CFDictionary, toll-free bridged to NSArray<NSDictionary>.
    let complete = unsafe {
        let arr = sb.sample_attachments_array(false)?;
        let arr: &NSArray<NSDictionary<NSString, NSNumber>> =
            &*(&*arr as *const CFArray).cast::<NSArray<NSDictionary<NSString, NSNumber>>>();
        let status = arr.firstObject()?.objectForKey(SCStreamFrameInfoStatus)?;
        status.integerValue() == SCFrameStatus::Complete.0
    };
    if !complete {
        return None;
    }
    // SAFETY: as above; the base address is read only between lock and unlock.
    unsafe {
        let px = sb.image_buffer()?;
        if CVPixelBufferGetPixelFormatType(&px) != kCVPixelFormatType_32BGRA
            || CVPixelBufferLockBaseAddress(&px, CVPixelBufferLockFlags::ReadOnly)
                != kCVReturnSuccess
        {
            return None;
        }
        let (w, h) = (CVPixelBufferGetWidth(&px), CVPixelBufferGetHeight(&px));
        let stride = CVPixelBufferGetBytesPerRow(&px);
        let base = CVPixelBufferGetBaseAddress(&px).cast::<u8>();
        let data = (!base.is_null()).then(|| std::slice::from_raw_parts(base, stride * h).to_vec());
        CVPixelBufferUnlockBaseAddress(&px, CVPixelBufferLockFlags::ReadOnly);
        let f = Frame {
            display: 0, // set by `next` (the stream does not know the id)
            width: u32::try_from(w).ok()?,
            height: u32::try_from(h).ok()?,
            format: PixelFormat::Bgra8,
            data: Bytes::from(data?),
            offsets: [0; 3],
            strides: [u32::try_from(stride).ok()?, 0, 0],
            capture_ts_us: t0.elapsed().as_micros() as u64,
        };
        f.validate().is_ok().then_some(f)
    }
}

/// ObjC objects handed across SCK's reply queue.
struct Sendable<T>(T);
// SAFETY: only immutable SCK objects pass through (retain/release are thread-safe), each read by
// one thread at a time.
unsafe impl<T> Send for Sendable<T> {}

fn ns_err(e: *mut NSError) -> Option<(isize, String)> {
    // SAFETY: SCK passes nil or a valid NSError for the duration of the callback.
    let e = unsafe { e.as_ref() }?;
    Some((e.code(), e.localizedDescription().to_string()))
}

fn sck_err(what: &str, (code, why): (isize, String)) -> MediaError {
    if code == SC_USER_DECLINED {
        return MediaError::PermissionDenied(NOT_ALLOWED.into());
    }
    MediaError::Os(format!("ScreenCaptureKit {what}: {why} ({code})"))
}

/// Calls an SCK method that replies with `(NSError?)` on its queue and waits for the reply.
fn wait_done(
    what: &str,
    call: impl FnOnce(&block2::DynBlock<dyn Fn(*mut NSError)>),
) -> Result<(), MediaError> {
    let (tx, rx) = mpsc::channel();
    let block = block2::RcBlock::new(move |e: *mut NSError| {
        let _ = tx.send(ns_err(e));
    });
    call(&block);
    match rx.recv_timeout(SCK_REPLY) {
        Ok(None) => Ok(()),
        Ok(Some(e)) => Err(sck_err(what, e)),
        Err(_) => Err(MediaError::Os(format!("ScreenCaptureKit {what}: no reply"))),
    }
}

fn shareable_display(
    cg: CGDirectDisplayID,
    timeout: Duration,
) -> Result<Retained<SCDisplay>, MediaError> {
    let (tx, rx) = mpsc::channel();
    let block = block2::RcBlock::new(move |c: *mut SCShareableContent, e: *mut NSError| {
        // SAFETY: nil or a valid object for the duration of the callback; retained to keep it.
        let c = unsafe { Retained::retain(c) };
        let _ = tx.send(Sendable(
            c.ok_or_else(|| ns_err(e).unwrap_or((0, "no content".into()))),
        ));
    });
    // SAFETY: the block lives until SCK has copied it (it copies before returning).
    unsafe { SCShareableContent::getShareableContentWithCompletionHandler(&block) };
    let content = rx
        .recv_timeout(timeout)
        .map_err(|_| MediaError::Os("ScreenCaptureKit shareable content: no reply".into()))?
        .0
        .map_err(|e| sck_err("shareable content", e))?;
    // SAFETY: plain getters on immutable SCK objects.
    let found = unsafe { content.displays() }
        .iter()
        // SAFETY: as above.
        .find(|d| unsafe { d.displayID() } == cg);
    found.ok_or_else(|| MediaError::Unavailable(format!("display {cg} not shareable")))
}

fn online_ids() -> Result<Vec<CGDirectDisplayID>, MediaError> {
    let mut ids = vec![0; 256];
    let mut n = 0;
    // SAFETY: ids has room for the requested count.
    let r = unsafe { CGGetOnlineDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut n) };
    if r != CGError::Success || n as usize >= ids.len() {
        return Err(MediaError::Unavailable(format!(
            "CGGetOnlineDisplayList: status {}, count {n}",
            r.0
        )));
    }
    ids.truncate(n as usize);
    Ok(ids)
}

/// Online displays (main first, as CoreGraphics lists them; mirror copies left out) in pixels:
/// size = the point frame times its own backing scale, position = the point origin times the
/// largest scale of all (B10: one scale for all positions, so mixed-DPI displays do not overlap;
/// rc-input's `to_points` undoes exactly this). Index = DisplayId.
/// Online, not "active": a display that sleeps (a remote Mac's usual state) is not active, and
/// sharing wakes it.
fn enumerate(
    view: Option<&ViewLayout>,
) -> Result<(Vec<DisplayInfo>, Vec<CGDirectDisplayID>), MediaError> {
    let mut ids = online_ids().map_err(|error| {
        if view.is_some() {
            MediaError::NoDisplay(error.to_string())
        } else {
            error
        }
    })?;
    let preferred = view.and_then(|view| view.filter(&mut ids));
    let main = CGMainDisplayID();
    let (mut v, mut kept, mut origins) = (Vec::new(), Vec::new(), Vec::new());
    for cg in ids {
        let b = CGDisplayBounds(cg);
        let Some(mode) = CGDisplayCopyDisplayMode(cg) else {
            continue;
        };
        let pw = CGDisplayMode::pixel_width(Some(&mode)) as f64;
        let ph = CGDisplayMode::pixel_height(Some(&mode)) as f64;
        let mirror = CGDisplayMirrorsDisplay(cg) != kCGNullDirectDisplay;
        if mirror
            || pw < 1.0
            || ph < 1.0
            || b.size.width <= 0.0
            || b.size.height <= 0.0
            || v.len() > usize::from(DisplayId::MAX)
        {
            continue;
        }
        let scale = pw / b.size.width;
        kept.push(cg);
        origins.push(b.origin);
        v.push(DisplayInfo {
            id: v.len() as DisplayId,
            width: pw as u32,
            height: ph as u32,
            x: 0,
            y: 0,
            scale_milli: (scale * 1000.0).round() as u32,
            primary: cg == preferred.unwrap_or(main),
        });
    }
    let max = v.iter().map(|d| d.scale_milli).max().unwrap_or(1000).max(1);
    for (d, o) in v.iter_mut().zip(&origins) {
        d.x = (o.x * f64::from(max) / 1000.0).round() as i32;
        d.y = (o.y * f64::from(max) / 1000.0).round() as i32;
    }
    if v.is_empty() {
        return Err(MediaError::NoDisplay("no online display".into()));
    }
    if !v.iter().any(|d| d.primary) {
        v[0].primary = true;
    }
    Ok((v, kept))
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOPMAssertionDeclareUserActivity(name: *const c_void, user_type: u32, id: *mut u32) -> i32;
    fn IOPMAssertionRelease(id: u32) -> i32;
}

/// Counts as local user activity: wakes a sleeping display and keeps it on while sharing
/// (re-declared at every layout check). `id` is reused; 0 = none yet.
fn declare_activity(id: &mut u32) {
    let name = NSString::from_str("BesideDesk screen sharing");
    // SAFETY: an NSString is a CFString (toll-free bridged) and outlives the call;
    // kIOPMUserActiveLocal = 0; `id` is a valid out pointer.
    unsafe {
        IOPMAssertionDeclareUserActivity((&*name as *const NSString).cast(), 0, id);
    }
}

pub struct MacCapturer {
    view: Option<Arc<ViewLayout>>,
    t0: Instant,
    displays: Vec<DisplayInfo>,
    ids: Vec<CGDirectDisplayID>, // index = DisplayId
    active: Option<Active>,
    awake: u32, // IOPM user-activity assertion while sharing, 0 = none
}

struct Active {
    id: DisplayId,
    cg: CGDirectDisplayID,
    opts: CaptureOpts,
    shared: Arc<(Mutex<Slot>, Condvar)>,
    stream: Retained<SCStream>,
    _output: Retained<Output>,
    _queue: DispatchRetained<DispatchQueue>,
    layout_at: Instant,
}

// SAFETY: the SCK objects are only used from the thread that owns the capturer (the trait's
// contract); SCK itself calls the output on its own queue, which is what it is made for.
unsafe impl Send for MacCapturer {}

impl MacCapturer {
    pub fn new() -> Result<Self, MediaError> {
        Self::for_view(None)
    }

    fn for_view(view: Option<Arc<ViewLayout>>) -> Result<Self, MediaError> {
        screen_recording_allowed();
        let (displays, ids) = enumerate(view.as_deref())?;
        Ok(Self {
            view,
            t0: Instant::now(),
            displays,
            ids,
            active: None,
            awake: 0,
        })
    }

    /// Opens the SCK stream of display `id` (index into the current layout).
    fn open(&self, id: DisplayId, opts: CaptureOpts) -> Result<Active, MediaError> {
        let d = self
            .displays
            .get(usize::from(id))
            .ok_or(MediaError::NoSuchDisplay(id))?;
        if d.width > 7680 || d.height > 4320 {
            return Err(MediaError::Unavailable(
                "display larger than 7680x4320".into(),
            ));
        }
        let cg = self.ids[usize::from(id)];
        let display = shareable_display(cg, SCK_REPLY)?;
        let shared = Arc::new((Mutex::new(Slot::default()), Condvar::new()));
        let output = Output::new(shared.clone(), self.t0);
        let queue = DispatchQueue::new("io.github.grotyx.besidedesk.capture", None);
        // SAFETY: plain SCK setters/initializers on objects created here.
        let stream = unsafe {
            let filter = SCContentFilter::initWithDisplay_excludingWindows(
                SCContentFilter::alloc(),
                &display,
                &NSArray::new(),
            );
            let cfg = SCStreamConfiguration::new();
            cfg.setWidth(d.width as usize);
            cfg.setHeight(d.height as usize);
            cfg.setPixelFormat(kCVPixelFormatType_32BGRA);
            cfg.setMinimumFrameInterval(CMTime::new(1, opts.max_fps.clamp(1, 240) as i32));
            cfg.setShowsCursor(opts.with_cursor);
            let stream = SCStream::initWithFilter_configuration_delegate(
                SCStream::alloc(),
                &filter,
                &cfg,
                Some(ProtocolObject::from_ref(&*output)),
            );
            stream
                .addStreamOutput_type_sampleHandlerQueue_error(
                    ProtocolObject::from_ref(&*output),
                    SCStreamOutputType::Screen,
                    Some(&queue),
                )
                .map_err(|e| MediaError::Os(format!("SCStream addStreamOutput: {e}")))?;
            stream
        };
        // SAFETY: SCK copies the block before returning.
        wait_done("start", |b| unsafe {
            stream.startCaptureWithCompletionHandler(Some(b))
        })?;
        Ok(Active {
            id,
            cg,
            opts,
            shared,
            stream,
            _output: output,
            _queue: queue,
            layout_at: Instant::now() + LAYOUT_EVERY,
        })
    }

    /// Keep in-place restarts on the selected native display at its current wire ID.
    fn refresh_layout(&mut self) -> Result<Option<CaptureEvent>, MediaError> {
        let (displays, ids) = enumerate(self.view.as_deref())?;
        if displays == self.displays && ids == self.ids {
            return Ok(None);
        }
        if self
            .active
            .as_ref()
            .is_some_and(|a| !same_wire_display(&ids, a.id, a.cg))
        {
            (self.displays, self.ids) = (displays, ids);
            self.stop();
            return Ok(Some(CaptureEvent::Lost(
                "selected macOS display changed".into(),
            )));
        }
        let keep_stream = self.active.as_ref().is_some_and(|active| {
            let index = usize::from(active.id);
            let same_size = self
                .displays
                .get(index)
                .zip(displays.get(index))
                .is_some_and(|(previous, next)| {
                    (previous.width, previous.height) == (next.width, next.height)
                });
            self.view.as_deref().and_then(ViewLayout::visible_id) == Some(active.cg) && same_size
        });
        (self.displays, self.ids) = (displays, ids);
        if !keep_stream && let Some(a) = self.active.take() {
            let (id, opts) = (a.id, a.opts);
            stop_stream(a);
            self.active = Some(self.open(id, opts)?);
        }
        Ok(Some(CaptureEvent::DisplaysChanged(self.displays.clone())))
    }
}

fn same_wire_display(ids: &[CGDirectDisplayID], id: DisplayId, native: CGDirectDisplayID) -> bool {
    ids.get(usize::from(id)) == Some(&native)
}

#[cfg(test)]
#[test]
fn selected_native_display_must_keep_its_wire_id() {
    assert!(same_wire_display(&[10, 20, 30], 1, 20));
    assert!(!same_wire_display(&[10, 21, 30], 1, 20));
    assert!(!same_wire_display(&[10, 30, 20], 1, 20));
    assert!(!same_wire_display(&[10], 1, 20));
}

fn stop_stream(a: Active) {
    // SAFETY: SCK copies the block before returning. A stream that already stopped replies with
    // an error, which changes nothing here.
    let _ = wait_done("stop", |b| unsafe {
        a.stream.stopCaptureWithCompletionHandler(Some(b))
    });
}

impl ScreenCapturer for MacCapturer {
    fn displays(&mut self) -> Result<Vec<DisplayInfo>, MediaError> {
        (self.displays, self.ids) = enumerate(self.view.as_deref())?;
        Ok(self.displays.clone())
    }

    fn start(&mut self, display: DisplayId, opts: CaptureOpts) -> Result<(), MediaError> {
        self.stop();
        if !screen_recording_allowed() {
            // once per process: macOS shows its prompt (first time) or nothing; never blocks
            static ASK: Once = Once::new();
            ASK.call_once(|| {
                CGRequestScreenCaptureAccess();
            });
            return Err(MediaError::PermissionDenied(NOT_ALLOWED.into()));
        }
        declare_activity(&mut self.awake);
        self.displays()?;
        self.active = Some(self.open(display, opts)?);
        Ok(())
    }

    fn next(&mut self, timeout: Duration) -> Result<CaptureEvent, MediaError> {
        let deadline = Instant::now() + timeout;
        let Some(a) = self.active.as_mut() else {
            return Err(MediaError::Unavailable("capture not started".into()));
        };
        if Instant::now() >= a.layout_at {
            a.layout_at = Instant::now() + LAYOUT_EVERY;
            declare_activity(&mut self.awake);
            if let Some(ev) = self.refresh_layout()? {
                return Ok(ev);
            }
        }
        let a = self.active.as_mut().expect("checked above");
        let wake = deadline.min(a.layout_at);
        let (m, cv) = &*a.shared;
        let mut g = lock(m);
        loop {
            if let Some(e) = g.ended.take() {
                return match e {
                    MediaError::Os(why) => Ok(CaptureEvent::Lost(why)),
                    e => Err(e),
                };
            }
            if let Some(mut f) = g.frame.take() {
                f.display = a.id;
                return Ok(CaptureEvent::Frame(f));
            }
            let now = Instant::now();
            if now >= wake {
                return Ok(CaptureEvent::Idle);
            }
            g = cv
                .wait_timeout(g, wake - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn stop(&mut self) {
        if let Some(a) = self.active.take() {
            stop_stream(a);
        }
        if self.awake != 0 {
            // SAFETY: an assertion id this capturer got from IOKit.
            unsafe { IOPMAssertionRelease(std::mem::take(&mut self.awake)) };
        }
    }
}

impl Drop for MacCapturer {
    fn drop(&mut self) {
        self.stop();
    }
}
