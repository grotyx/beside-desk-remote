//! macOS CGEvent injector (B9-MAC): HID-level events in global display points, virtual keycodes
//! from the HID table, IME / Korean text through CGEventKeyboardSetUnicodeString. Needs the
//! Accessibility permission; without it macOS drops the events silently.
#![allow(unsafe_code)] // ApplicationServices FFI

mod drop;
mod ime;
pub use ime::run_with_main_loop;

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::sync::Once;
use std::time::{Duration, Instant};

use objc2_core_foundation::{CFRetained, CGPoint};
use objc2_core_graphics::{
    CGEvent, CGEventField, CGEventFlags, CGEventSource, CGEventSourceStateID, CGEventTapLocation,
    CGEventType, CGMouseButton, CGScrollEventUnit,
};
use objc2_foundation::{NSDictionary, NSNumber, NSString};
use rc_core::{DisplayInfo, InputError, InputEvent, InputInjector, MouseButton};

use crate::keymap;
use crate::mac_math::{
    ALPHA_SHIFT, Clicks, flags, key_flags, scroll_lines, to_points, with_modifiers,
};

pub(crate) const NOT_ALLOWED: &str = "Accessibility is not allowed for BesideDesk: allow it in System \
     Settings > Privacy & Security > Accessibility";
/// Re-check Accessibility this often: macOS drops events without an error once it is revoked.
const RECHECK: Duration = Duration::from_secs(1);
/// CGEventKeyboardSetUnicodeString takes at most 20 UTF-16 units per event.
const TEXT_CHUNK: usize = 20;
const KVK_RETURN: u16 = 0x24;
const KVK_TAB: u16 = 0x30;

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    fn AXIsProcessTrusted() -> u8;
    fn AXIsProcessTrustedWithOptions(options: *const c_void) -> u8;
}

/// Accessibility preflight (never prompts). Updates `rc_core::missing_permissions()`.
pub fn accessibility_allowed() -> bool {
    // SAFETY: no arguments.
    let ok = unsafe { AXIsProcessTrusted() } != 0;
    rc_core::missing_permissions()
        .send_if_modified(|m| std::mem::replace(&mut m.accessibility, !ok) == ok);
    ok
}

/// Ask macOS to show its Accessibility prompt once per process.
pub fn ask_accessibility_once() {
    static ASK: Once = Once::new();
    ASK.call_once(|| {
        // kAXTrustedCheckOptionPrompt's value (AXUIElement.h)
        let key = NSString::from_str("AXTrustedCheckOptionPrompt");
        let yes = NSNumber::new_bool(true);
        let opts = NSDictionary::from_slices(&[&*key], &[&*yes]);
        // SAFETY: an NSDictionary is a CFDictionary (toll-free bridged); it outlives the call.
        unsafe {
            AXIsProcessTrustedWithOptions(
                (&*opts as *const NSDictionary<NSString, NSNumber>).cast(),
            )
        };
    });
}

fn os(what: &str) -> InputError {
    InputError::Os(format!("CGEvent {what} failed"))
}

pub(crate) struct MacInjector {
    src: CFRetained<CGEventSource>,
    // Never post with this source, so no previous event can seed its modifier state.
    clean_src: CFRetained<CGEventSource>,
    layout: Vec<DisplayInfo>,
    keys: BTreeSet<u16>, // HID usages held
    buttons: Vec<MouseButton>,
    pos: CGPoint,
    clicks: Clicks,
    scroll: (i32, i32),
    checked: Instant,
    drop: Option<drop::Pin>,
    ime: ime::Ime,
}

// SAFETY: CGEventSource is a CF object (thread-safe retain/release); the injector is used by one
// thread at a time (rc-host keeps it behind a mutex).
unsafe impl Send for MacInjector {}

impl MacInjector {
    pub(crate) fn new() -> Result<Self, InputError> {
        let src =
            CGEventSource::new(CGEventSourceStateID::HIDSystemState).ok_or_else(|| os("source"))?;
        let clean_src =
            CGEventSource::new(CGEventSourceStateID::Private).ok_or_else(|| os("source"))?;
        use std::hash::{BuildHasher, RandomState};
        let tag = RandomState::new().hash_one(std::process::id()) as i64 | 1;
        CGEventSource::set_user_data(Some(&src), tag);
        // the local user's mouse and keyboard keep working while remote events arrive
        CGEventSource::set_local_events_suppression_interval(Some(&src), 0.0);
        let here =
            CGEvent::new(None).map_or(CGPoint::new(0.0, 0.0), |e| CGEvent::location(Some(&e)));
        Ok(Self {
            src,
            clean_src,
            layout: Vec::new(),
            keys: BTreeSet::new(),
            buttons: Vec::new(),
            pos: here,
            clicks: Clicks::default(),
            scroll: (0, 0),
            checked: Instant::now(),
            drop: None,
            ime: ime::Ime::default(),
        })
    }

    fn post(&self, e: &CGEvent, held: u64) {
        self.prepare_event(e, held);
        CGEvent::post(CGEventTapLocation::HIDEventTap, Some(e));
    }

    fn prepare_event(&self, e: &CGEvent, held: u64) {
        let f = with_modifiers(CGEvent::flags(Some(e)).0, held);
        // Attach the tagged HID source only after reading the clean event's flags.
        CGEvent::set_source(Some(e), Some(&self.src));
        CGEvent::set_integer_value_field(
            Some(e),
            CGEventField::EventSourceUserData,
            CGEventSource::user_data(Some(&self.src)),
        );
        CGEvent::set_flags(Some(e), CGEventFlags(f));
    }

    fn mouse(&self, ty: CGEventType, b: MouseButton, clicks: i64) -> Result<(), InputError> {
        let n = match b {
            MouseButton::Left => 0,
            MouseButton::Right => 1,
            MouseButton::Middle => 2,
            MouseButton::Back => 3,
            MouseButton::Forward => 4,
        };
        let e = CGEvent::new_mouse_event(Some(&self.clean_src), ty, self.pos, CGMouseButton(n))
            .ok_or_else(|| os("mouse"))?;
        CGEvent::set_integer_value_field(Some(&e), CGEventField::MouseEventButtonNumber, n.into());
        CGEvent::set_integer_value_field(Some(&e), CGEventField::MouseEventClickState, clicks);
        self.post(&e, flags(&self.keys));
        Ok(())
    }

    fn button(&mut self, b: MouseButton, down: bool) -> Result<(), InputError> {
        use CGEventType as T;
        let ty = match (b, down) {
            (MouseButton::Left, true) => T::LeftMouseDown,
            (MouseButton::Left, false) => T::LeftMouseUp,
            (MouseButton::Right, true) => T::RightMouseDown,
            (MouseButton::Right, false) => T::RightMouseUp,
            (_, true) => T::OtherMouseDown,
            (_, false) => T::OtherMouseUp,
        };
        let clicks = if down {
            self.clicks
                .down(b, Instant::now(), (self.pos.x, self.pos.y))
        } else {
            self.clicks.current()
        };
        self.mouse(ty, b, clicks)?;
        self.buttons.retain(|x| *x != b);
        if down {
            self.buttons.push(b);
        }
        Ok(())
    }

    fn keyboard_event(&self, vk: u16, down: bool) -> Option<CFRetained<CGEvent>> {
        let e = CGEvent::new_keyboard_event(Some(&self.clean_src), vk, down)?;
        let flags = key_flags(CGEvent::flags(Some(&e)).0, down);
        CGEvent::set_flags(Some(&e), CGEventFlags(flags));
        Some(e)
    }

    fn post_physical_key(&self, e: &CGEvent, held: u64) {
        let caps_lock =
            CGEventSource::flags_state(CGEventSourceStateID::HIDSystemState).0 & ALPHA_SHIFT;
        self.post(e, held | caps_lock);
    }

    fn key(&mut self, usage: u16, down: bool) -> Result<(), InputError> {
        let vk = keymap::hid_to_mac(usage).ok_or(InputError::Unmapped(usage))?;
        let e = self.keyboard_event(vk, down).ok_or_else(|| os("key"))?;
        if down {
            self.keys.insert(usage);
        } else {
            self.keys.remove(&usage);
        }
        self.post_physical_key(&e, flags(&self.keys)); // a modifier's own event carries the new state
        Ok(())
    }

    fn tap(&self, vk: u16) -> Result<(), InputError> {
        for down in [true, false] {
            let e = self.keyboard_event(vk, down).ok_or_else(|| os("key"))?;
            self.post(&e, 0);
        }
        Ok(())
    }

    /// Typed as Unicode strings (no keycode), so any script works whatever the host's layout or
    /// input method. Held modifiers are left out (text must not turn into shortcuts).
    fn text(&self, s: &str) -> Result<(), InputError> {
        let mut run: Vec<u16> = Vec::new();
        let flush = |run: &mut Vec<u16>| -> Result<(), InputError> {
            for chunk in run.chunks(TEXT_CHUNK) {
                for down in [true, false] {
                    let e = self.keyboard_event(0, down).ok_or_else(|| os("text"))?;
                    // SAFETY: `chunk` is valid for `chunk.len()` UTF-16 units during the call.
                    unsafe {
                        CGEvent::keyboard_set_unicode_string(
                            Some(&e),
                            chunk.len() as _,
                            chunk.as_ptr(),
                        );
                    }
                    self.post(&e, 0);
                }
            }
            run.clear();
            Ok(())
        };
        for c in s.chars() {
            match c {
                '\n' | '\r' => {
                    flush(&mut run)?;
                    self.tap(KVK_RETURN)?;
                }
                '\t' => {
                    flush(&mut run)?;
                    self.tap(KVK_TAB)?;
                }
                c if c.is_control() => {}
                c => run.extend(c.encode_utf16(&mut [0; 2]).iter()),
            }
        }
        flush(&mut run)
    }

    fn scroll(&mut self, dx: i32, dy: i32) -> Result<(), InputError> {
        let (v, ry) = scroll_lines(self.scroll.1.saturating_add(dy));
        let (h, rx) = scroll_lines(self.scroll.0.saturating_add(dx));
        self.scroll = (rx, ry);
        if v == 0 && h == 0 {
            return Ok(());
        }
        // wheel1 > 0 = up (as dy); wheel2 > 0 = left, so the viewer's dx (> 0 = right) is negated
        let e = CGEvent::new_scroll_wheel_event2(
            Some(&self.clean_src),
            CGScrollEventUnit::Line,
            2,
            v,
            -h,
            0,
        )
        .ok_or_else(|| os("scroll"))?;
        self.post(&e, flags(&self.keys));
        Ok(())
    }
}

impl InputInjector for MacInjector {
    fn supports_guarded_drop(&self) -> bool {
        true
    }

    fn cancel_drop(&mut self, target: u64, _activity: rc_core::PointerActivity) {
        if self.drop.as_ref().is_some_and(|p| p.token == target) {
            self.drop = None;
        }
    }

    fn drop_target(&mut self, at: rc_core::DropPoint) -> Option<u64> {
        self.drop = None;
        let pin = drop::Pin::new(
            drop::point_on_display(&self.layout, at)?,
            CGEventSource::user_data(Some(&self.src)),
        )?;
        let token = pin.token;
        self.drop = Some(pin);
        Some(token)
    }

    fn activity_stamp(&self) -> Option<u64> {
        self.drop.as_ref()?.stamp()
    }

    fn click_drop(
        &mut self,
        at: rc_core::DropPoint,
        token: u64,
        activity: rc_core::PointerActivity,
    ) -> bool {
        let Some(pin) = self.drop.as_ref() else {
            return false;
        };
        let Some(point) = drop::point_on_display(&self.layout, at) else {
            return false;
        };
        if !self.keys.is_empty()
            || !self.buttons.is_empty()
            || !pin.click(token, activity.serial, point, &self.src)
        {
            return false;
        }
        self.pos = point;
        true
    }

    fn paste_drop(&mut self, token: u64, activity: rc_core::PointerActivity) -> bool {
        self.keys.is_empty()
            && self.buttons.is_empty()
            && self
                .drop
                .take()
                .is_some_and(|p| p.paste(token, activity.serial, &self.src))
    }

    fn set_layout(&mut self, displays: &[DisplayInfo]) -> Result<(), InputError> {
        if self.layout != displays {
            self.drop = None;
        }
        self.layout = displays.to_vec();
        Ok(())
    }

    fn inject(&mut self, ev: &InputEvent) -> Result<(), InputError> {
        if self.checked.elapsed() >= RECHECK {
            self.checked = Instant::now();
            if !accessibility_allowed() {
                // Os: rc-host drops this injector; the next one reports the missing permission
                return Err(InputError::Os(NOT_ALLOWED.into()));
            }
        }
        match ev {
            InputEvent::PointerAbs { display, x, y } => {
                let (px, py) = to_points(&self.layout, *display, *x, *y)?;
                self.pos = CGPoint::new(px, py);
                use CGEventType as T;
                let (ty, b) = match self.buttons.last() {
                    Some(MouseButton::Left) => (T::LeftMouseDragged, MouseButton::Left),
                    Some(MouseButton::Right) => (T::RightMouseDragged, MouseButton::Right),
                    Some(b) => (T::OtherMouseDragged, *b),
                    None => (T::MouseMoved, MouseButton::Left),
                };
                self.mouse(ty, b, 0)
            }
            InputEvent::Button { button, down } => self.button(*button, *down),
            InputEvent::Scroll { dx, dy } => self.scroll(*dx, *dy),
            InputEvent::Key { usage, down } => {
                if *down && crate::types_text(*usage) {
                    self.ime.begin();
                }
                self.key(*usage, *down)
            }
            InputEvent::Text(s) => self.text(s),
            InputEvent::ReleaseAll => self.release_all(),
        }
    }

    fn release_all(&mut self) -> Result<(), InputError> {
        self.drop = None;
        // plain keys first, modifiers (0xE0..) last
        for u in std::mem::take(&mut self.keys) {
            if let Some(vk) = keymap::hid_to_mac(u)
                && let Some(e) = self.keyboard_event(vk, false)
            {
                self.post_physical_key(&e, 0);
            }
        }
        let buttons = std::mem::take(&mut self.buttons)
            .into_iter()
            .try_for_each(|b| self.button(b, false));
        self.scroll = (0, 0);
        self.ime.end();
        buttons
    }
}

impl Drop for MacInjector {
    fn drop(&mut self) {
        let _ = self.release_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac_math::{COMMAND, DEVICE_MODIFIERS, SHIFT, SPECIAL_KEY_FLAGS};

    #[test]
    fn prepared_keys_keep_intrinsic_flags_and_the_injector_tag() {
        let injector = MacInjector::new().unwrap();
        let cases = [
            (0x7B, true, SHIFT, SHIFT | SPECIAL_KEY_FLAGS), // Shift+Left
            (0x7B, true, COMMAND, COMMAND | SPECIAL_KEY_FLAGS), // Cmd+Left
            (0x7B, false, SHIFT, SHIFT),                    // Left up with Shift held
            (0x08, true, COMMAND, COMMAND),                 // Cmd+C
        ];
        let mask = SHIFT | COMMAND | SPECIAL_KEY_FLAGS | DEVICE_MODIFIERS;
        let private_id = CGEventSource::source_state_id(Some(&injector.clean_src));
        assert_ne!(private_id, CGEventSourceStateID::HIDSystemState);
        assert_ne!(private_id, CGEventSourceStateID::CombinedSessionState);
        let tag = CGEventSource::user_data(Some(&injector.src));
        for (vk, down, held, expected) in cases {
            let event = injector.keyboard_event(vk, down).unwrap();
            let source = CGEvent::new_source_from_event(Some(&event)).unwrap();
            assert_eq!(CGEventSource::source_state_id(Some(&source)), private_id);
            let dirty = CGEvent::flags(Some(&event)).0 | DEVICE_MODIFIERS;
            CGEvent::set_flags(Some(&event), CGEventFlags(dirty));
            injector.prepare_event(&event, held);
            assert_eq!(CGEvent::flags(Some(&event)).0 & mask, expected);
            assert_eq!(
                CGEvent::integer_value_field(Some(&event), CGEventField::EventSourceUserData),
                tag,
            );
        }
    }

    #[test]
    fn prepared_mouse_event_keeps_click_state() {
        let injector = MacInjector::new().unwrap();
        let event = CGEvent::new_mouse_event(
            Some(&injector.clean_src),
            CGEventType::LeftMouseDown,
            injector.pos,
            CGMouseButton::Left,
        )
        .unwrap();
        CGEvent::set_integer_value_field(Some(&event), CGEventField::MouseEventClickState, 2);
        injector.prepare_event(&event, SHIFT);
        assert_eq!(
            CGEvent::integer_value_field(Some(&event), CGEventField::MouseEventClickState),
            2,
        );
    }
}
