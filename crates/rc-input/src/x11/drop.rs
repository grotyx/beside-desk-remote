//! A scoped XInput2 subscription sees physical input across all outputs. Bind both edges and
//! keyboard events to a pinned XID, never to the current pointer or "whichever window has focus".
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{Connection, RequestConnection, RustConnection, Window, xproto};
use x11rb::protocol::Event;
use x11rb::protocol::xinput::{self, ConnectionExt as _, Device, XIEventMask as XI};
use x11rb::protocol::xproto::{
    AtomEnum, ChangeWindowAttributesAux, ConnectionExt as _, EventMask, KeyButMask,
};

pub(super) fn supported(c: &RustConnection) -> bool {
    // Xwayland's XI events only cover Xwayland surfaces, not the surrounding native desktop.
    std::env::var_os("WAYLAND_DISPLAY").is_none()
        && !std::env::var("XDG_SESSION_TYPE").is_ok_and(|v| v.eq_ignore_ascii_case("wayland"))
        && matches!(c.extension_information("XWAYLAND"), Ok(None))
        && c.xinput_xi_query_version(2, 2)
            .ok()
            .and_then(|v| v.reply().ok())
            .is_some_and(|v| (v.major_version, v.minor_version) >= (2, 2))
}

pub(super) struct DropWatch(Arc<Mutex<Option<Watch>>>);

struct Watch {
    c: RustConnection,
    root: Window,
    target: Window,
    x: i16,
    y: i16,
    serial: u64,
    xtest: Vec<u16>,
}

impl DropWatch {
    pub(super) fn begin(root: Window, x: i16, y: i16) -> Option<(Self, Window)> {
        let (c, _) = x11rb::connect(None).ok()?;
        if !supported(&c) {
            return None;
        }
        let raw = XI::RAW_MOTION
            | XI::RAW_KEY_PRESS
            | XI::RAW_KEY_RELEASE
            | XI::RAW_BUTTON_PRESS
            | XI::RAW_BUTTON_RELEASE
            | XI::RAW_TOUCH_BEGIN
            | XI::RAW_TOUCH_UPDATE
            | XI::RAW_TOUCH_END;
        let mask = [
            xinput::EventMask {
                deviceid: Device::ALL_MASTER.into(),
                mask: vec![raw],
            },
            xinput::EventMask {
                deviceid: Device::ALL.into(),
                mask: vec![XI::HIERARCHY],
            },
        ];
        c.xinput_xi_select_events(root, &mask).ok()?.check().ok()?;
        let marker = c
            .intern_atom(true, b"XTEST Device")
            .ok()?
            .reply()
            .ok()?
            .atom;
        let mut xtest = Vec::new();
        if marker != 0 {
            for d in c
                .xinput_xi_query_device(Device::ALL)
                .ok()?
                .reply()
                .ok()?
                .infos
            {
                let prop = c
                    .xinput_xi_get_property(d.deviceid, false, marker, AtomEnum::ANY.into(), 0, 1)
                    .ok()?
                    .reply()
                    .ok()?;
                if matches!(prop.items, xinput::XIGetPropertyItems::Data8(ref b) if b == &[1]) {
                    xtest.push(d.deviceid);
                }
            }
        }
        let target = with_server_grab(&c, || {
            let (target, _, _) = target_at(&c, root, x, y)?;
            // XI2-only clients (including GTK4) ignore addressed core events. Leave the
            // staged files on the clipboard and report that instead of silently losing a drop.
            let events = c
                .get_window_attributes(target)
                .ok()?
                .reply()
                .ok()?
                .all_event_masks;
            if !events.contains(drop_events()) {
                return None;
            }
            c.change_window_attributes(
                target,
                &ChangeWindowAttributesAux::new().event_mask(EventMask::STRUCTURE_NOTIFY),
            )
            .ok()?
            .check()
            .ok()?;
            Some(target)
        })?;
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let watch = Arc::new(Mutex::new(Some(Watch {
            c,
            root,
            x,
            y,
            target,
            xtest,
            serial: NEXT.fetch_add(1, Ordering::Relaxed),
        })));
        let weak = Arc::downgrade(&watch);
        // Drain promptly during a long upload. The first real input, unmap or device change
        // closes the subscription, including the X server's pending event queue.
        std::thread::Builder::new()
            .name("rc-drop-xinput".into())
            .spawn(move || {
                let expires = Instant::now() + Duration::from_secs(3600);
                while let Some(state) = weak.upgrade() {
                    {
                        let Ok(mut slot) = state.lock() else { return };
                        if Instant::now() >= expires || !slot.as_ref().is_some_and(Watch::quiet) {
                            *slot = None;
                            return;
                        }
                    }
                    drop(state);
                    std::thread::sleep(Duration::from_millis(20));
                }
            })
            .ok()?;
        Some((Self(watch), target))
    }

    pub(super) fn stamp(&self) -> Option<u64> {
        let guard = self.0.lock().ok()?;
        let w = guard.as_ref()?;
        Some(w.serial)
    }

    pub(super) fn click(&self, x: i32, y: i32, target: u64, serial: u64) -> bool {
        self.dispatch(target, serial, |w, ex, ey| {
            if (x, y) != (w.x.into(), w.y.into()) {
                return None;
            }
            w.c.warp_pointer(x11rb::NONE, w.root, 0, 0, 0, 0, w.x, w.y)
                .ok()?
                .check()
                .ok()?;
            if w.c.get_input_focus().ok()?.reply().ok()?.focus != w.target {
                w.request_activation()?;
            }
            if !w.quiet() {
                return None;
            }
            for (response_type, state) in [
                (xproto::BUTTON_PRESS_EVENT, KeyButMask::default()),
                (xproto::BUTTON_RELEASE_EVENT, KeyButMask::BUTTON1),
            ] {
                let event = xproto::ButtonPressEvent {
                    response_type,
                    detail: 1,
                    sequence: 0,
                    time: x11rb::CURRENT_TIME,
                    root: w.root,
                    event: w.target,
                    child: 0,
                    root_x: w.x,
                    root_y: w.y,
                    event_x: ex,
                    event_y: ey,
                    state,
                    same_screen: true,
                };
                w.c.send_event(false, w.target, EventMask::NO_EVENT, event)
                    .ok()?
                    .check()
                    .ok()?;
            }
            Some(())
        })
    }

    pub(super) fn paste(&self, target: u64, serial: u64, ctrl: u8, v: u8) -> bool {
        self.dispatch(target, serial, |w, ex, ey| {
            let focus = w.c.get_input_focus().ok()?.reply().ok()?.focus;
            // Only the focused input window itself may receive the paste chord.
            if focus != w.target || !w.quiet() {
                return None;
            }
            for (response_type, detail, state) in [
                (xproto::KEY_PRESS_EVENT, ctrl, KeyButMask::default()),
                (xproto::KEY_PRESS_EVENT, v, KeyButMask::CONTROL),
                (xproto::KEY_RELEASE_EVENT, v, KeyButMask::CONTROL),
                (xproto::KEY_RELEASE_EVENT, ctrl, KeyButMask::CONTROL),
            ] {
                let event = xproto::KeyPressEvent {
                    response_type,
                    detail,
                    sequence: 0,
                    time: x11rb::CURRENT_TIME,
                    root: w.root,
                    event: w.target,
                    child: 0,
                    root_x: w.x,
                    root_y: w.y,
                    event_x: ex,
                    event_y: ey,
                    state,
                    same_screen: true,
                };
                w.c.send_event(false, w.target, EventMask::NO_EVENT, event)
                    .ok()?
                    .check()
                    .ok()?;
            }
            Some(())
        })
    }

    fn dispatch(
        &self,
        target: u64,
        serial: u64,
        f: impl FnOnce(&Watch, i16, i16) -> Option<()>,
    ) -> bool {
        let Ok(mut slot) = self.0.lock() else {
            return false;
        };
        let Some(w) = slot.as_ref() else { return false };
        if u64::from(w.target) != target || w.serial != serial {
            return false;
        }
        // No other client can remap or recycle the target XID or reassign the focus between
        // these checks and the addressed delivery. Always release the grab on the error path.
        let c = &w.c;
        let sent = with_server_grab(c, || {
            let (now, ex, ey) = target_at(c, w.root, w.x, w.y)?;
            let buttons = c.query_pointer(w.root).ok()?.reply().ok()?.mask;
            let held = c
                .query_keymap()
                .ok()?
                .reply()
                .ok()?
                .keys
                .iter()
                .any(|b| *b != 0);
            // Permit lock toggles (Caps Lock, usually Num Lock). All other modifiers and
            // mouse buttons suppress the click/chord, including a latched accessibility modifier.
            let allowed = KeyButMask::LOCK | KeyButMask::MOD2;
            if now != w.target
                || held
                || u16::from(buttons) & !u16::from(allowed) != 0
                || !w.quiet()
            {
                return None;
            }
            f(w, ex, ey)
        });
        if sent.is_none() {
            *slot = None;
            return false;
        }
        true
    }
}

impl Watch {
    /// Ask the WM to activate the application window containing this leaf. The WM can decline.
    /// The delayed chord still requires the exact clicked leaf to own keyboard focus.
    fn request_activation(&self) -> Option<()> {
        let atom = |name: &[u8]| {
            let atom = self.c.intern_atom(true, name).ok()?.reply().ok()?.atom;
            (atom != 0).then_some(atom)
        };
        let active = atom(b"_NET_ACTIVE_WINDOW")?;
        let state = atom(b"WM_STATE")?;
        let mut client = self.target;
        for _ in 0..32 {
            if client == self.root || client == 0 {
                return None;
            }
            if self
                .c
                .get_property(false, client, state, state, 0, 0)
                .ok()?
                .reply()
                .ok()?
                .type_
                == state
            {
                let msg = xproto::ClientMessageEvent::new(32, client, active, [1, 0, 0, 0, 0]);
                return self
                    .c
                    .send_event(
                        false,
                        self.root,
                        EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                        msg,
                    )
                    .ok()?
                    .check()
                    .ok();
            }
            client = self.c.query_tree(client).ok()?.reply().ok()?.parent;
        }
        None
    }

    fn quiet(&self) -> bool {
        // Bound work even if another X client floods synthetic input.
        for _ in 0..512 {
            let source = match self.c.poll_for_event() {
                Ok(None) => return true,
                Ok(Some(
                    Event::XinputRawMotion(e)
                    | Event::XinputRawButtonPress(e)
                    | Event::XinputRawButtonRelease(e),
                )) => e.sourceid,
                Ok(Some(Event::XinputRawKeyPress(e) | Event::XinputRawKeyRelease(e))) => e.sourceid,
                _ => return false, // touch, hierarchy, target geometry, destruction or connection loss
            };
            if !self.xtest.contains(&source) {
                return false;
            }
        }
        false
    }
}

fn with_server_grab<T>(c: &RustConnection, op: impl FnOnce() -> Option<T>) -> Option<T> {
    struct Grab<'a>(&'a RustConnection);
    impl Drop for Grab<'_> {
        fn drop(&mut self) {
            // Also release on unwinding; a failed connection releases X grabs server-side.
            let _ = self.0.ungrab_server().ok().and_then(|r| r.check().ok());
        }
    }
    c.grab_server().ok()?.check().ok()?;
    let _grab = Grab(c);
    op()
}

fn drop_events() -> EventMask {
    EventMask::BUTTON_PRESS
        | EventMask::BUTTON_RELEASE
        | EventMask::KEY_PRESS
        | EventMask::KEY_RELEASE
}

fn target_at(c: &RustConnection, root: Window, x: i16, y: i16) -> Option<(Window, i16, i16)> {
    let mut window = root;
    for _ in 0..32 {
        let p = c
            .translate_coordinates(root, window, x, y)
            .ok()?
            .reply()
            .ok()?;
        if !p.same_screen {
            return None;
        }
        if p.child == 0 {
            return (window != root).then_some((window, p.dst_x, p.dst_y));
        }
        window = p.child;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use xproto::{CreateWindowAux, InputFocus, WindowClass};

    #[test]
    fn guarded_window_dispatch_and_intervening_focus_change() {
        if !std::env::var("XAUTHORITY").is_ok_and(|a| a.contains("xvfb-run")) {
            return;
        }
        let (c, screen) = x11rb::connect(None).unwrap();
        let root = c.setup().roots[screen].root;
        let window = |x| {
            let w = c.generate_id().unwrap();
            c.create_window(
                0,
                w,
                root,
                x,
                20,
                120,
                90,
                0,
                WindowClass::INPUT_OUTPUT,
                0,
                &CreateWindowAux::new()
                    .override_redirect(1)
                    .event_mask(drop_events()),
            )
            .unwrap()
            .check()
            .unwrap();
            c.map_window(w).unwrap().check().unwrap();
            w
        };
        let first = window(20);
        let second = window(250);
        let focus = |w| {
            c.set_input_focus(InputFocus::PARENT, w, 0u32)
                .unwrap()
                .check()
                .unwrap()
        };
        focus(first);
        let (watch, target) = DropWatch::begin(root, 40, 40).unwrap();
        assert_eq!(target, first);
        // Viewer movement from XTEST (including on another part of the desktop) is not
        // physical owner activity and cannot change the original pinned target.
        use x11rb::protocol::xtest::ConnectionExt as _;
        c.xtest_fake_input(xproto::MOTION_NOTIFY_EVENT, 0, 0, root, 260, 30, 0)
            .unwrap()
            .check()
            .unwrap();
        let stamp = watch.stamp().unwrap();
        assert!(watch.click(40, 40, first.into(), stamp));
        assert!(watch.paste(first.into(), stamp, 37, 55));
        let buttons_and_keys = || {
            let mut got = Vec::new();
            while let Some(e) = c.poll_for_event().unwrap() {
                match e {
                    Event::ButtonPress(e) | Event::ButtonRelease(e) => {
                        got.push((e.event, e.response_type & 0x7f))
                    }
                    Event::KeyPress(e) | Event::KeyRelease(e) => {
                        got.push((e.event, e.response_type & 0x7f))
                    }
                    _ => (),
                }
            }
            got
        };
        assert_eq!(
            buttons_and_keys(),
            [4, 5, 2, 2, 3, 3].map(|edge| (first, edge))
        );
        focus(second);
        assert!(!watch.paste(first.into(), stamp, 37, 55));
        assert!(buttons_and_keys().is_empty());

        // An already-held modifier makes even a correctly targeted click ambiguous.
        focus(first);
        c.xtest_fake_input(xproto::KEY_PRESS_EVENT, 37, 0, root, 0, 0, 0)
            .unwrap()
            .check()
            .unwrap();
        let (watch, _) = DropWatch::begin(root, 40, 40).unwrap();
        assert!(!watch.click(40, 40, first.into(), watch.stamp().unwrap()));
        c.xtest_fake_input(xproto::KEY_RELEASE_EVENT, 37, 0, root, 0, 0, 0)
            .unwrap()
            .check()
            .unwrap();
        assert_eq!(buttons_and_keys(), [(first, 2), (first, 3)]);

        let (watch, _) = DropWatch::begin(root, 40, 40).unwrap();
        let original = watch.stamp().unwrap();
        let cover = window(20);
        assert!(
            !watch.click(40, 40, first.into(), original),
            "drop location now covered"
        );
        assert!(buttons_and_keys().is_empty());
        c.change_window_attributes(
            cover,
            &ChangeWindowAttributesAux::new().event_mask(EventMask::EXPOSURE),
        )
        .unwrap()
        .check()
        .unwrap();
        assert!(
            DropWatch::begin(root, 40, 40).is_none(),
            "client only consumes XI2 input"
        );
    }
}
