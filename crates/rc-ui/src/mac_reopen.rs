//! Only the main GUI installs an Apple event handler. Winit keeps its app delegate.

#![allow(unsafe_code)]

use std::cell::Cell;

use eframe::egui;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_foundation::{NSAppleEventDescriptor, NSAppleEventManager, NSObject};

const CORE_EVENT: u32 = u32::from_be_bytes(*b"aevt");
const REOPEN_EVENT: u32 = u32::from_be_bytes(*b"rapp");

struct State {
    pending: Cell<bool>,
    ctx: egui::Context,
}

define_class!(
    // SAFETY: NSObject has no subclass requirements. AppKit delivers the handler on the main thread.
    #[unsafe(super = NSObject)]
    #[name = "BesideDeskReopenTarget"]
    #[thread_kind = MainThreadOnly]
    #[ivars = State]
    struct Target;

    impl Target {
        #[unsafe(method(handleReopen:withReplyEvent:))]
        fn handle_reopen(&self, _event: &NSAppleEventDescriptor, _reply: *mut NSAppleEventDescriptor) {
            self.ivars().pending.set(true);
            self.ivars().ctx.request_repaint();
        }
    }
);

pub(crate) struct Reopen(Retained<Target>);

impl Reopen {
    pub(crate) fn install(ctx: &egui::Context) -> Self {
        let mtm = MainThreadMarker::new().expect("the macOS main GUI runs on the main thread");
        let target = Target::alloc(mtm).set_ivars(State {
            pending: Cell::new(false),
            ctx: ctx.clone(),
        });
        // SAFETY: init is NSObject's initializer and the receiver was just allocated.
        let target: Retained<Target> = unsafe { msg_send![super(target), init] };
        let manager = NSAppleEventManager::sharedAppleEventManager();
        // SAFETY: Target implements the documented two-descriptor selector and stays retained
        // until Drop deregisters it. Event class and ID are four-byte Apple event codes.
        unsafe {
            let _: () = msg_send![&*manager, setEventHandler: &*target as &AnyObject,
                andSelector: sel!(handleReopen:withReplyEvent:),
                forEventClass: CORE_EVENT, andEventID: REOPEN_EVENT];
        }
        Self(target)
    }

    pub(crate) fn take(&self) -> bool {
        self.0.ivars().pending.take()
    }
}

impl Drop for Reopen {
    fn drop(&mut self) {
        let manager = NSAppleEventManager::sharedAppleEventManager();
        // SAFETY: This removes the same event pair registered on this thread in install.
        unsafe {
            let _: () = msg_send![&*manager, removeEventHandlerForEventClass: CORE_EVENT,
                andEventID: REOPEN_EVENT];
        }
    }
}
