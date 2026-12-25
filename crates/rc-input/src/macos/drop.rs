//! Quartz reports windows front-to-back in global display points. Pin the window and its
//! accessibility identity before the upload. Post the click to that window and the chord to
//! its PID, after checking that the same window has keyboard focus.
use super::{CGEvent, CGEventFlags, CGEventSource, CGEventSourceStateID, accessibility_allowed};
use crate::mac_math::{ALTERNATE, COMMAND, CONTROL, SHIFT};
use objc2_app_kit::{
    NSApplicationActivationOptions, NSEvent, NSEventModifierFlags, NSEventType,
    NSRunningApplication, NSWorkspace,
};
use objc2_core_foundation::{
    CFDictionary, CFNumber, CFRetained, CFString, CFType, CGPoint, CGRect,
};
use objc2_core_graphics::{
    CGError, CGEventField, CGEventType, CGMouseButton, CGRectMakeWithDictionaryRepresentation,
    CGWarpMouseCursorPosition, CGWindowLevelForKey, CGWindowLevelKey, CGWindowListCopyWindowInfo,
    CGWindowListOption, kCGWindowAlpha, kCGWindowBounds, kCGWindowLayer, kCGWindowNumber,
    kCGWindowOwnerPID,
};
use objc2_foundation::{NSProcessInfo, NSString};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};

const HARDWARE: CGEventSourceStateID = CGEventSourceStateID::HIDSystemState;

fn observed_types() -> [CGEventType; 16] {
    use CGEventType as E;
    [
        E::MouseMoved,
        E::LeftMouseDragged,
        E::RightMouseDragged,
        E::OtherMouseDragged,
        E::LeftMouseDown,
        E::LeftMouseUp,
        E::RightMouseDown,
        E::RightMouseUp,
        E::OtherMouseDown,
        E::OtherMouseUp,
        E::ScrollWheel,
        E::TabletPointer,
        E::TabletProximity,
        E::KeyDown,
        E::KeyUp,
        E::FlagsChanged,
    ]
}

fn activity() -> u64 {
    observed_types()
        .into_iter()
        .map(|kind| u64::from(CGEventSource::counter_for_event_type(HARDWARE, kind)))
        .sum()
}

/// Listens only for the lifetime of a pin. The callback retains no keys or coordinates.
struct ActivityWatch(std::sync::mpsc::Sender<std::sync::mpsc::SyncSender<bool>>);

struct Listener {
    tag: i64,
    active: std::cell::Cell<bool>,
}

unsafe extern "C-unwind" fn observe(
    _: objc2_core_graphics::CGEventTapProxy,
    kind: CGEventType,
    event: NonNull<CGEvent>,
    context: *mut std::ffi::c_void,
) -> *mut CGEvent {
    // SAFETY: the tap runs on one thread and is invalidated before its Listener is dropped.
    let listener = unsafe { &*context.cast::<Listener>() };
    if matches!(kind, CGEventType::TapDisabledByTimeout | CGEventType::TapDisabledByUserInput)
        // SAFETY: Quartz lends this event during its callback.
        || CGEvent::integer_value_field(Some(unsafe { event.as_ref() }), CGEventField::EventSourceUserData) != listener.tag
    {
        listener.active.set(false);
    }
    event.as_ptr()
}

impl ActivityWatch {
    fn start(tag: i64) -> Option<Self> {
        use objc2_core_foundation::{CFMachPort, CFRunLoop, CFRunLoopRunResult, CFString};
        use objc2_core_graphics::{CGEventTapLocation, CGEventTapOptions, CGEventTapPlacement};
        use std::sync::mpsc;
        use std::time::Duration;
        if !objc2_core_graphics::CGPreflightListenEventAccess() {
            return None;
        }
        let (tx, rx) = mpsc::channel::<mpsc::SyncSender<bool>>();
        let (ready, started) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("rc-drop-quartz".into())
            .spawn(move || {
                let listener = Listener {
                    tag,
                    active: true.into(),
                };
                let mask = observed_types()
                    .iter()
                    .fold(0, |bits, kind| bits | (1u64 << kind.0));
                // SAFETY: callback and listener live on this thread. Port drops before listener.
                let Some(port) = (unsafe {
                    CGEvent::tap_create(
                        CGEventTapLocation::SessionEventTap,
                        CGEventTapPlacement::HeadInsertEventTap,
                        CGEventTapOptions::ListenOnly,
                        mask,
                        Some(observe),
                        std::ptr::from_ref(&listener).cast_mut().cast(),
                    )
                }) else {
                    return;
                };
                let Some(source) = CFMachPort::new_run_loop_source(None, Some(&port), 0) else {
                    return;
                };
                let Some(run) = CFRunLoop::current() else {
                    return;
                };
                let mode = CFString::from_str("BesideDeskDrop");
                run.add_source(Some(&source), Some(&mode));
                if ready.send(()).is_ok() {
                    while listener.active.get() && CGEvent::tap_is_enabled(&port) {
                        CFRunLoop::run_in_mode(Some(&mode), 0.005, true);
                        match rx.try_recv() {
                            Ok(reply) => {
                                // Drain queued input before authorizing either edge. Fail closed if
                                // input keeps arriving or the OS disables the tap.
                                let drained = (0..64).any(|_| {
                                    CFRunLoop::run_in_mode(Some(&mode), 0.0, true)
                                        == CFRunLoopRunResult::TimedOut
                                });
                                let _ = reply.send(
                                    drained
                                        && listener.active.get()
                                        && CGEvent::tap_is_enabled(&port),
                                );
                            }
                            Err(mpsc::TryRecvError::Empty) => {}
                            Err(mpsc::TryRecvError::Disconnected) => break,
                        }
                    }
                }
                run.remove_source(Some(&source), Some(&mode));
                port.invalidate();
            })
            .ok()?;
        started.recv_timeout(Duration::from_millis(500)).ok()?;
        Some(Self(tx))
    }

    fn quiet(&self) -> bool {
        // A just-posted viewer event may still be in transit. Let the tap classify it,
        // then require a stable HID sample across the final drain.
        for _ in 0..2 {
            let before = activity();
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            if self.0.send(tx).is_err()
                || rx.recv_timeout(std::time::Duration::from_millis(100)) != Ok(true)
            {
                return false;
            }
            if before == activity() {
                return true;
            }
        }
        false
    }
}

fn controls_clear() -> bool {
    CGEventSource::flags_state(HARDWARE).0 & (COMMAND | SHIFT | CONTROL | ALTERNATE) == 0
        && !(0..5).any(|n| CGEventSource::button_state(HARDWARE, CGMouseButton(n)))
}

/// Locate the captured surface from its interior, then invert rc-capture's layout transform
/// using the live desktop bounds. A moved, mirrored or reconfigured monitor invalidates the pin.
pub(super) fn point_on_display(
    layout: &[rc_core::DisplayInfo],
    at: rc_core::DropPoint,
) -> Option<CGPoint> {
    use objc2_core_graphics::{
        CGDisplayBounds, CGDisplayCopyDisplayMode, CGDisplayMirrorsDisplay, CGDisplayMode,
        CGGetDisplaysWithPoint, kCGNullDirectDisplay,
    };
    let d = layout.iter().find(|d| d.id == at.display)?;
    let (cx, cy) = crate::mac_math::to_points(layout, at.display, 32768, 32768).ok()?;
    let mut displays = [0; 16];
    let mut count = 0;
    // SAFETY: the output array holds 16 display IDs; count is writable.
    let result = unsafe {
        CGGetDisplaysWithPoint(
            CGPoint::new(cx, cy),
            displays.len() as u32,
            displays.as_mut_ptr(),
            &mut count,
        )
    };
    if result != CGError::Success {
        return None;
    }
    let max = f64::from(layout.iter().map(|d| d.scale_milli).max()?);
    let (px, py) = crate::to_pixel(layout, at.display, at.x, at.y).ok()?;
    for &display in displays.get(..count as usize)? {
        if CGDisplayMirrorsDisplay(display) != kCGNullDirectDisplay {
            continue;
        }
        let b = CGDisplayBounds(display);
        let mode = CGDisplayCopyDisplayMode(display)?;
        if CGDisplayMode::pixel_width(Some(&mode)) != d.width as usize
            || CGDisplayMode::pixel_height(Some(&mode)) != d.height as usize
            || b.size.width <= 0.0
            || b.size.height <= 0.0
            || (f64::from(d.width) / b.size.width * 1000.0).round() != f64::from(d.scale_milli)
            || (b.origin.x * max / 1000.0).round() != f64::from(d.x)
            || (b.origin.y * max / 1000.0).round() != f64::from(d.y)
        {
            continue;
        }
        return Some(CGPoint::new(
            crate::mac_math::drop_axis(b.origin.x, b.size.width, px - d.x, d.width),
            crate::mac_math::drop_axis(b.origin.y, b.size.height, py - d.y, d.height),
        ));
    }
    None
}

struct Window {
    pid: i32,
    number: u32,
    bounds: CGRect,
    desktop: bool,
}

fn window_at(p: CGPoint) -> Option<Window> {
    let list = CGWindowListCopyWindowInfo(CGWindowListOption::OptionOnScreenOnly, 0)?;
    // SAFETY: Quartz supplies an array of CF dictionaries keyed by strings with CF values.
    let rows = unsafe { list.cast_unchecked::<CFDictionary<CFString, CFType>>() };
    for row in rows.iter() {
        let number = |key: &CFString| row.get(key)?.downcast::<CFNumber>().ok();
        // SAFETY: the constants are provided by CoreGraphics. The bounds object is type checked.
        let (pid, id, bounds, layer) = unsafe {
            if number(kCGWindowAlpha)?.as_f64()? <= 0.0 {
                continue;
            }
            let dict = row.get(kCGWindowBounds)?.downcast::<CFDictionary>().ok()?;
            let mut bounds = CGRect::default();
            if !CGRectMakeWithDictionaryRepresentation(Some(&dict), &mut bounds) {
                return None;
            }
            if p.x < bounds.origin.x
                || p.y < bounds.origin.y
                || p.x >= bounds.origin.x + bounds.size.width
                || p.y >= bounds.origin.y + bounds.size.height
            {
                continue;
            }
            (
                number(kCGWindowOwnerPID)?.as_i32()?,
                number(kCGWindowNumber)?.as_i64()?,
                bounds,
                number(kCGWindowLayer)?.as_i32()?,
            )
        };
        let desktop = layer == CGWindowLevelForKey(CGWindowLevelKey::DesktopIconWindowLevelKey);
        // A panel, menu, wallpaper or desktop widget obscuring the point is not a folder target.
        if layer != 0 && !desktop {
            return None;
        }
        if desktop
            && NSRunningApplication::runningApplicationWithProcessIdentifier(pid)?
                .bundleIdentifier()?
                != NSString::from_str("com.apple.finder")
        {
            return None;
        }
        return Some(Window {
            pid,
            number: id.try_into().ok()?,
            bounds,
            desktop,
        });
    }
    None
}

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    fn AXUIElementCreateSystemWide() -> Option<NonNull<CFType>>;
    fn AXUIElementCreateApplication(pid: i32) -> Option<NonNull<CFType>>;
    fn AXUIElementSetMessagingTimeout(el: &CFType, timeout: f32) -> i32;
    fn AXUIElementCopyElementAtPosition(
        el: &CFType,
        x: f32,
        y: f32,
        hit: &mut Option<NonNull<CFType>>,
    ) -> i32;
    fn AXUIElementGetPid(el: &CFType, pid: &mut i32) -> i32;
    fn AXUIElementCopyAttributeValue(
        el: &CFType,
        name: &CFString,
        value: &mut Option<NonNull<CFType>>,
    ) -> i32;
}

fn attribute(el: &CFType, key: &str) -> Result<Option<CFRetained<CFType>>, ()> {
    let mut out = None;
    // SAFETY: every caller passes a live accessibility element; Copy returns an owned value.
    unsafe {
        AXUIElementSetMessagingTimeout(el, 0.2);
        match AXUIElementCopyAttributeValue(el, &CFString::from_str(key), &mut out) {
            0 => Ok(Some(CFRetained::from_raw(out.ok_or(())?))),
            -25212 => Ok(None), // no value, e.g. Finder desktop has no focused folder
            -25205 if key == "AXWindow" => Ok(None), // a desktop element can lack this attribute
            _ => Err(()),
        }
    }
}

fn ax_window_at(window: &Window, p: CGPoint) -> Option<Option<CFRetained<CFType>>> {
    // SAFETY: all Create/Copy results are adopted once; pid and hit are writable.
    let hit = unsafe {
        let system = CFRetained::from_raw(AXUIElementCreateSystemWide()?);
        AXUIElementSetMessagingTimeout(&system, 0.2);
        let mut raw = None;
        if AXUIElementCopyElementAtPosition(&system, p.x as f32, p.y as f32, &mut raw) != 0 {
            return None;
        }
        let hit = CFRetained::from_raw(raw?);
        let mut pid = 0;
        if AXUIElementGetPid(&hit, &mut pid) != 0 || pid != window.pid {
            return None;
        }
        hit
    };
    if let Some(role) = attribute(&hit, "AXRole").ok()??.downcast_ref::<CFString>()
        && role == &*CFString::from_str("AXWindow")
    {
        return Some(Some(hit));
    }
    let ax = attribute(&hit, "AXWindow").ok()?;
    (ax.is_some() || window.desktop).then_some(ax)
}

pub(super) struct Pin {
    pub(super) token: u64,
    window: Window,
    point: CGPoint,
    ax: Option<CFRetained<CFType>>,
    watch: ActivityWatch,
}

impl Pin {
    pub(super) fn new(point: CGPoint, tag: i64) -> Option<Self> {
        objc2::rc::autoreleasepool(|_| {
            let watch = ActivityWatch::start(tag)?;
            let window = window_at(point)?;
            let ax = match ax_window_at(&window, point) {
                Some(ax) => ax,
                // Blank desktop space may have no hit-testable accessibility element. The Quartz
                // surface must belong to Finder, and paste still requires no focused folder window.
                None if window.desktop => None,
                None => return None,
            };
            static NEXT: AtomicU64 = AtomicU64::new(1);
            (controls_clear() && watch.quiet()).then(|| Self {
                token: NEXT.fetch_add(1, Ordering::Relaxed),
                window,
                point,
                ax,
                watch,
            })
        })
    }

    pub(super) fn stamp(&self) -> Option<u64> {
        self.watch.quiet().then_some(self.token)
    }

    fn current(&self, token: u64, serial: u64) -> bool {
        token == self.token
            && serial == self.token
            && accessibility_allowed()
            && window_at(self.point).is_some_and(|w| {
                w.number == self.window.number
                    && w.pid == self.window.pid
                    && w.bounds == self.window.bounds
            })
            && controls_clear()
            && self.stamp().is_some()
    }

    pub(super) fn click(
        &self,
        token: u64,
        serial: u64,
        point: CGPoint,
        src: &CGEventSource,
    ) -> bool {
        objc2::rc::autoreleasepool(|_| {
            if point != self.point {
                return false;
            }
            let Some(app) =
                NSRunningApplication::runningApplicationWithProcessIdentifier(self.window.pid)
            else {
                return false;
            };
            // AppKit mouse events carry an explicit window number and a bottom-left window-local
            // location. Quartz's position is global and top-left; retain both forms when bridging.
            let b = self.window.bounds;
            let local = CGPoint::new(point.x - b.origin.x, b.origin.y + b.size.height - point.y);
            let event = |kind, pressure| {
                let ns = NSEvent::mouseEventWithType_location_modifierFlags_timestamp_windowNumber_context_eventNumber_clickCount_pressure(
                kind, local, NSEventModifierFlags::empty(), NSProcessInfo::processInfo().systemUptime(),
                self.window.number as isize, None, 0, 1, pressure)?;
                let ev = ns.CGEvent()?;
                CGEvent::set_source(Some(&ev), Some(src));
                CGEvent::set_integer_value_field(
                    Some(&ev),
                    CGEventField::EventSourceUserData,
                    CGEventSource::user_data(Some(src)),
                );
                CGEvent::set_flags(Some(&ev), CGEventFlags::empty());
                CGEvent::set_location(Some(&ev), point);
                for field in [
                    CGEventField::MouseEventWindowUnderMousePointer,
                    CGEventField::MouseEventWindowUnderMousePointerThatCanHandleThisEvent,
                ] {
                    CGEvent::set_integer_value_field(Some(&ev), field, self.window.number.into());
                }
                Some(ev)
            };
            let (Some(down), Some(up)) = (
                event(NSEventType::LeftMouseDown, 1.0),
                event(NSEventType::LeftMouseUp, 0.0),
            ) else {
                return false;
            };
            if !self.current(token, serial)
                || CGWarpMouseCursorPosition(point) != CGError::Success
                || self.stamp().is_none()
            {
                return false;
            }
            CGEvent::post_to_pid(self.window.pid, Some(&down));
            CGEvent::post_to_pid(self.window.pid, Some(&up));
            // Unlike a global click, an addressed event need not activate a background application.
            app.isActive()
                || (self.stamp().is_some()
                    && app.activateWithOptions(NSApplicationActivationOptions::empty()))
        })
    }

    fn focused(&self) -> bool {
        // SAFETY: Create returns an owned accessibility application for the specified PID.
        let Some(app) = (unsafe {
            AXUIElementCreateApplication(self.window.pid).map(|p| CFRetained::from_raw(p))
        }) else {
            return false;
        };
        let Ok(focus) = attribute(&app, "AXFocusedWindow") else {
            return false;
        };
        // Finder's desktop can have no AXWindow. Lack of a focused folder window is meaningful
        // only for a point pinned to Finder's own desktop-icon surface.
        crate::mac_math::drop_focus_matches(
            self.window.pid,
            NSWorkspace::sharedWorkspace()
                .frontmostApplication()
                .map(|a| a.processIdentifier()),
            self.window.desktop,
            self.ax.as_deref(),
            focus.as_deref(),
        )
    }

    pub(super) fn paste(&self, token: u64, serial: u64, src: &CGEventSource) -> bool {
        objc2::rc::autoreleasepool(|_| {
            let mut events = Vec::with_capacity(4);
            for (vk, down, flags) in [
                (0x37, true, COMMAND),
                (0x09, true, COMMAND),
                (0x09, false, COMMAND),
                (0x37, false, 0),
            ] {
                let Some(event) = CGEvent::new_keyboard_event(Some(src), vk, down) else {
                    return false;
                };
                CGEvent::set_flags(Some(&event), CGEventFlags(flags));
                events.push(event);
            }
            if !self.current(token, serial) || !self.focused() || self.stamp().is_none() {
                return false;
            }
            for event in events {
                CGEvent::post_to_pid(self.window.pid, Some(&event));
            }
            true
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_ignores_tagged_hid_input_until_owner_input_or_tap_loss() {
        let src = CGEventSource::new(HARDWARE).unwrap();
        let tag = 12345;
        CGEventSource::set_user_data(Some(&src), tag);
        let event = CGEvent::new_keyboard_event(Some(&src), 0x38, true).unwrap();
        let listener = Listener {
            tag,
            active: true.into(),
        };
        let notify = |kind| {
            // SAFETY: the event and listener remain live for the synchronous callback.
            unsafe {
                observe(
                    std::ptr::null_mut(),
                    kind,
                    CFRetained::as_ptr(&event),
                    std::ptr::from_ref(&listener).cast_mut().cast(),
                );
            }
        };
        notify(CGEventType::FlagsChanged);
        assert!(listener.active.get());
        CGEvent::set_integer_value_field(Some(&event), CGEventField::EventSourceUserData, 0);
        notify(CGEventType::FlagsChanged);
        assert!(!listener.active.get());
        CGEvent::set_integer_value_field(Some(&event), CGEventField::EventSourceUserData, tag);
        notify(CGEventType::MouseMoved);
        assert!(!listener.active.get());
        listener.active.set(true);
        notify(CGEventType::TapDisabledByTimeout);
        assert!(!listener.active.get());
    }
}
