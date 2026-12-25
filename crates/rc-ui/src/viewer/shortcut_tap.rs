//! Replace captured shortcuts in the Quartz stream with tagged, unmodified F20 edges.
//! AppKit's local monitor consumes the replacement before menus and IME dispatch.
//! Keeping the replacement in the original stream preserves order with flagsChanged.
#![allow(unsafe_code)]

use super::shortcuts::{CapturedModifiers, Decision, Modifiers, Pairing};
use egui_winit::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use egui_winit::winit::window::Window;
use objc2::MainThreadMarker;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2_app_kit::{NSApplication, NSEvent, NSEventMask, NSEventType, NSView, NSWindow};
use objc2_core_foundation::{
    CFMachPort, CFRetained, CFRunLoop, CFRunLoopSource, kCFRunLoopCommonModes,
    kCFRunLoopDefaultMode,
};
use objc2_core_graphics::{
    CGEvent, CGEventField as Field, CGEventFlags, CGEventSource, CGEventSourceStateID,
    CGEventTapLocation, CGEventTapOptions, CGEventTapPlacement, CGEventTapProxy, CGEventType,
};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ffi::c_void;
use std::ptr::{self, NonNull};
use std::rc::Rc;
use std::time::{Duration, Instant};

const F20: i64 = 0x5a;
const TAG: i64 = 0x4244_4b00_0000_0000;
const TAG_MASK: i64 = !0x00ff_ffff_ffff;
const QUEUE_CAPACITY: usize = 32;

#[link(name = "Carbon", kind = "framework")]
unsafe extern "C" {
    fn IsSecureEventInputEnabled() -> u8;
}

pub(super) fn secure_input() -> bool {
    // SAFETY: this public Carbon status query takes no arguments.
    unsafe { IsSecureEventInputEnabled() != 0 }
}

pub(super) fn modifier_held(usage: u16) -> bool {
    rc_input::keymap::hid_to_mac(usage)
        .is_some_and(|code| CGEventSource::key_state(CGEventSourceStateID::HIDSystemState, code))
}

// rc-input tags its CGEvents, including events posted from a separate host process.
// Also exclude untagged events posted by a user-space process.
fn injected(event: &CGEvent) -> bool {
    CGEvent::integer_value_field(Some(event), Field::EventSourceUserData) != 0
        || CGEvent::integer_value_field(Some(event), Field::EventSourceUnixProcessID) != 0
}

fn native_window(window: &Window) -> Option<Retained<NSWindow>> {
    let RawWindowHandle::AppKit(handle) = window.window_handle().ok()?.as_raw() else {
        return None;
    };
    // SAFETY: winit owns this view for the lifetime of the borrowed window on the UI thread.
    unsafe { handle.ns_view.cast::<NSView>().as_ref() }.window()
}

pub(super) fn local_escape(window: &Window) -> bool {
    native_window(window)
        .and_then(|window| window.currentEvent())
        .is_some_and(|event| {
            event.r#type() == NSEventType::KeyDown
                && Modifiers::from_flags(event.modifierFlags().bits() as u64).escape()
        })
}

pub(super) struct CapturedEdge {
    pub code: u16,
    pub down: bool,
    pub modifiers: CapturedModifiers,
}

struct Listener {
    window: Retained<NSWindow>,
    app: Retained<NSApplication>,
    run_loop: CFRetained<CFRunLoop>,
    port: Cell<Option<NonNull<CFMachPort>>>,
    active: Cell<bool>,
    paused: Cell<bool>,
    release: Cell<bool>,
    generation: Cell<u16>,
    pairs: Cell<Pairing>,
    in_flight: Cell<Option<(usize, Instant)>>,
    // Delivery only. Drained before the next winit event, with no retained NSEvent or CGEvent.
    edges: RefCell<VecDeque<CapturedEdge>>,
}

impl Listener {
    fn deactivate(&self) -> bool {
        if !self.active.replace(false) {
            return false;
        }
        self.generation.set(self.generation.get().wrapping_add(1));
        self.in_flight.set(None);
        let mut pairs = self.pairs.take();
        pairs.deactivate();
        self.pairs.set(pairs);
        true
    }

    fn interrupt(&self) {
        self.deactivate();
        self.release.set(true);
    }

    fn accepts_shortcuts(&self) -> bool {
        // SAFETY: Core Foundation owns the default mode constant.
        let default_mode = unsafe { kCFRunLoopDefaultMode };
        self.window.isKeyWindow()
            && self.app.isActive()
            && !self.app.isHidden()
            && self.window.attachedSheet().is_none()
            && self.app.modalWindow().is_none()
            // Native menus and modal tracking run in nested, non-default modes. AppKit dispatches
            // events (the local monitor, winit's window events) between run loop passes: no mode.
            && self
                .run_loop
                .current_mode()
                .as_deref()
                .is_none_or(|mode| Some(mode) == default_mode)
    }

    fn update_port(&self) -> bool {
        let Some(port) = self.port.get() else {
            return false;
        };
        let pairs = self.pairs.take();
        let enabled = self.active.get() || pairs.pending();
        self.pairs.set(pairs);
        // SAFETY: Tap owns the port for the lifetime of the registered callback.
        let port = unsafe { port.as_ref() };
        if !port.is_valid() {
            return false;
        }
        if enabled == CGEvent::tap_is_enabled(port) {
            return true;
        }
        CGEvent::tap_enable(port, enabled);
        enabled == CGEvent::tap_is_enabled(port)
    }

    fn receive(&self, event: &NSEvent) -> bool {
        if i64::from(event.keyCode()) != F20 {
            return false;
        }
        let Some(cg) = event.CGEvent() else {
            return false;
        };
        let tag = CGEvent::integer_value_field(Some(&cg), Field::EventSourceUserData);
        if tag & TAG_MASK != TAG {
            return false;
        }
        if self.active.get()
            && (tag >> 24) as u16 == self.generation.get()
            && let Some((count, since)) = self.in_flight.get()
        {
            self.in_flight
                .set((count > 1).then_some((count - 1, since)));
            let window = event.windowNumber();
            if !self.accepts_shortcuts() || (window != 0 && window != self.window.windowNumber()) {
                self.interrupt();
                self.update_port();
                return true;
            }
            if let Ok(mut edges) = self.edges.try_borrow_mut() {
                if edges.len() < QUEUE_CAPACITY {
                    edges.push_back(CapturedEdge {
                        code: u16::from(tag as u8),
                        down: event.r#type() == NSEventType::KeyDown,
                        modifiers: CapturedModifiers((tag >> 8) as u16),
                    });
                    return true;
                }
                edges.clear();
            }
            self.interrupt();
            self.update_port();
        }
        true
    }
}

unsafe extern "C-unwind" fn filter(
    _: CGEventTapProxy,
    kind: CGEventType,
    event: NonNull<CGEvent>,
    context: *mut c_void,
) -> *mut CGEvent {
    // SAFETY: the main run loop owns delivery, and Tap invalidates the port before dropping Listener.
    let listener = unsafe { &*context.cast::<Listener>() };
    if matches!(
        kind,
        CGEventType::TapDisabledByTimeout | CGEventType::TapDisabledByUserInput
    ) {
        listener.interrupt();
        if kind == CGEventType::TapDisabledByUserInput {
            // Quartz stopped delivering key edges. Honor the pause until explicit resume.
            listener.paused.set(true);
            listener.pairs.set(Pairing::default());
        }
        // Recover from a timeout only to finish pairing outstanding keys.
        listener.update_port();
        return event.as_ptr();
    }
    // SAFETY: Quartz lends the event for this call.
    let cg = unsafe { event.as_ref() };
    if !matches!(kind, CGEventType::KeyDown | CGEventType::KeyUp) || injected(cg) {
        return event.as_ptr();
    }
    let Ok(code) = u16::try_from(CGEvent::integer_value_field(
        Some(cg),
        Field::KeyboardEventKeycode,
    )) else {
        return event.as_ptr();
    };
    if listener.active.get() && !listener.accepts_shortcuts() {
        listener.interrupt();
    }
    let flags = CGEvent::flags(Some(cg)).0;
    let mut pairs = listener.pairs.take();
    let decision = pairs.decide(
        listener.active.get(),
        code,
        Modifiers::from_flags(flags),
        kind == CGEventType::KeyDown,
        CGEvent::integer_value_field(Some(cg), Field::KeyboardEventAutorepeat) != 0,
    );
    listener.pairs.set(pairs);
    if !listener.active.get() {
        listener.update_port();
    }
    match decision {
        Decision::Pass => event.as_ptr(),
        Decision::Drop => ptr::null_mut(),
        Decision::Pause => {
            listener.paused.set(true);
            listener.interrupt();
            listener.update_port();
            ptr::null_mut()
        }
        Decision::Forward => {
            let (count, since) = listener
                .in_flight
                .get()
                .unwrap_or_else(|| (0, Instant::now()));
            if count == QUEUE_CAPACITY {
                listener.interrupt();
                listener.update_port();
                return ptr::null_mut();
            }
            listener.in_flight.set(Some((count + 1, since)));
            let modifiers = CapturedModifiers::from_flags(flags);
            let tag = TAG
                | (i64::from(listener.generation.get()) << 24)
                | (i64::from(modifiers.0) << 8)
                | i64::from(code);
            CGEvent::set_integer_value_field(Some(cg), Field::EventSourceUserData, tag);
            CGEvent::set_integer_value_field(Some(cg), Field::KeyboardEventKeycode, F20);
            CGEvent::set_flags(Some(cg), CGEventFlags(0));
            let empty = [0u16];
            // SAFETY: Core Graphics receives a valid buffer with an empty payload.
            unsafe { CGEvent::keyboard_set_unicode_string(Some(cg), 0, empty.as_ptr()) };
            event.as_ptr()
        }
    }
}

pub(super) struct Tap {
    listener: Rc<Listener>,
    port: CFRetained<CFMachPort>,
    source: CFRetained<CFRunLoopSource>,
    monitor: Retained<AnyObject>,
}

impl Tap {
    pub(super) fn new(window: &Window) -> Option<Self> {
        let mtm = MainThreadMarker::new()?;
        let listener = Rc::new(Listener {
            window: native_window(window)?,
            app: NSApplication::sharedApplication(mtm),
            run_loop: CFRunLoop::main()?,
            port: Cell::new(None),
            active: Cell::new(false),
            paused: Cell::new(false),
            release: Cell::new(false),
            generation: Cell::new(0),
            pairs: Cell::default(),
            in_flight: Cell::new(None),
            edges: RefCell::new(VecDeque::with_capacity(QUEUE_CAPACITY)),
        });
        let mask = (1 << CGEventType::KeyDown.0) | (1 << CGEventType::KeyUp.0);
        // SAFETY: listener outlives the tap. The source is registered only on the main run loop.
        let port = unsafe {
            CGEvent::tap_create(
                CGEventTapLocation::SessionEventTap,
                CGEventTapPlacement::HeadInsertEventTap,
                CGEventTapOptions::Default,
                mask,
                Some(filter),
                Rc::as_ptr(&listener).cast_mut().cast(),
            )
        }?;
        CGEvent::tap_enable(&port, false);
        let source = CFMachPort::new_run_loop_source(None, Some(&port), 0)?;
        let block = {
            let listener = listener.clone();
            block2::RcBlock::new(move |event: NonNull<NSEvent>| {
                // SAFETY: AppKit lends the event to this main-thread monitor.
                if listener.receive(unsafe { event.as_ref() }) {
                    ptr::null_mut()
                } else {
                    event.as_ptr()
                }
            })
        };
        // SAFETY: the block returns its borrowed event unchanged or null. AppKit copies the block.
        let monitor = unsafe {
            NSEvent::addLocalMonitorForEventsMatchingMask_handler(
                NSEventMask::KeyDown | NSEventMask::KeyUp,
                &block,
            )
        }?;
        listener.port.set(Some(NonNull::from(&*port)));
        // SAFETY: Core Foundation owns the common modes constant.
        listener
            .run_loop
            .add_source(Some(&source), unsafe { kCFRunLoopCommonModes });
        Some(Self {
            listener,
            port,
            source,
            monitor,
        })
    }

    /// None means the port is invalid or would not enter its expected enabled state.
    pub(super) fn sync(&self, eligible: bool) -> Option<bool> {
        // AppKit can consume an event in a nested tracking loop before the monitor sees it.
        if self
            .listener
            .in_flight
            .get()
            .is_some_and(|(_, since)| since.elapsed() >= Duration::from_secs(1))
        {
            self.listener.deactivate();
            self.listener.edges.borrow_mut().clear();
            return self.listener.update_port().then_some(true);
        }
        let active = eligible && !self.listener.paused.get() && self.listener.accepts_shortcuts();
        let released = if active {
            self.listener.active.set(true);
            false
        } else {
            self.listener.deactivate()
        };
        self.listener.update_port().then_some(released)
    }

    pub(super) fn paused(&self) -> bool {
        self.listener.paused.get()
    }

    pub(super) fn resume(&self) {
        self.listener.paused.set(false);
    }

    pub(super) fn cancel(&self) {
        self.listener.deactivate();
        self.listener.edges.borrow_mut().clear();
        self.listener.update_port();
    }

    pub(super) fn take_release(&self) -> bool {
        if self.listener.release.replace(false) {
            self.listener.edges.borrow_mut().clear();
            true
        } else {
            false
        }
    }

    pub(super) fn next_edge(&self) -> Option<CapturedEdge> {
        self.listener.edges.borrow_mut().pop_front()
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        self.port.invalidate();
        self.source.invalidate();
        // SAFETY: this is the token returned by AppKit, removed once on the main thread.
        unsafe { NSEvent::removeMonitor(&self.monitor) };
    }
}
