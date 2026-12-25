//! X11 XTEST injector (pure-Rust x11rb). Owner: I1.
mod drop;

use std::collections::BTreeSet;

use rc_core::{DisplayInfo, InputError, InputEvent, InputInjector, MouseButton};
use x11rb::connection::{Connection, RequestConnection};
use x11rb::protocol::xproto::{self, ConnectionExt as _, Keycode, Keysym, Window};
use x11rb::protocol::xtest::{self, ConnectionExt as _};
use x11rb::rust_connection::RustConnection;

use crate::{keymap, to_pixel};

const SHIFT_L: Keysym = 0xFFE1;
/// Max scroll carried per axis (10 notches): a hostile `dy = i32::MAX` must not loop for minutes.
const SCROLL_CAP: i32 = 1200;
/// After typing through a borrowed keycode: time for clients to look the keycode up (they refetch
/// the keymap when they handle MappingNotify) before the keycode is unmapped again.
// shortcut: a client busier than this sees the restored (empty) key; move the restore to a timer
// if remote IME text drops characters on a loaded host.
const REMAP_GRACE: std::time::Duration = std::time::Duration::from_millis(40);

pub(crate) struct X11Injector {
    conn: RustConnection,
    root: Window,
    min_kc: Keycode,
    max_kc: Keycode,
    per: u8,
    /// core keyboard mapping: keysym of (keycode, level) at `(kc - min_kc) * per + level`
    map: Vec<Keysym>,
    evdev: bool,
    /// keycodes with no keysym, borrowed to type characters the keymap does not have
    scratch: Vec<Keycode>,
    next_scratch: usize,
    used_scratch: BTreeSet<Keycode>,
    layout: Vec<DisplayInfo>,
    keys: BTreeSet<Keycode>,
    buttons: BTreeSet<u8>,
    scroll: (i32, i32),
    drop_capable: bool,
    drop_watch: Option<drop::DropWatch>,
    ime: Option<crate::ime::Override<ibus::Ibus>>,
    ime_warned: bool,
}

fn os(e: impl std::fmt::Display) -> InputError {
    InputError::Os(e.to_string())
}

impl X11Injector {
    pub(crate) fn new() -> Result<Self, InputError> {
        let (conn, screen) =
            x11rb::connect(None).map_err(|e| InputError::Unavailable(format!("X11: {e}")))?;
        if conn
            .extension_information(xtest::X11_EXTENSION_NAME)
            .map_err(os)?
            .is_none()
        {
            return Err(InputError::Unavailable("X server has no XTEST".into()));
        }
        let setup = conn.setup();
        let (root, min_kc, max_kc) = (
            setup.roots[screen].root,
            setup.min_keycode,
            setup.max_keycode,
        );
        let drop_capable = drop::supported(&conn);
        let mut s = Self {
            conn,
            root,
            min_kc,
            max_kc,
            per: 0,
            map: Vec::new(),
            evdev: false,
            scratch: Vec::new(),
            next_scratch: 0,
            used_scratch: BTreeSet::new(),
            layout: Vec::new(),
            keys: BTreeSet::new(),
            buttons: BTreeSet::new(),
            scroll: (0, 0),
            drop_capable,
            drop_watch: None,
            ime: ibus::Ibus::configured().then(|| crate::ime::Override::new(ibus::Ibus::default())),
            ime_warned: false,
        };
        s.load_keymap()?;
        // Xorg evdev/libinput, Xvfb and Xwayland use keycode = evdev + 8 (physical, layout independent).
        // Esc and Up sit at different keycodes in the legacy xfree86 set, so both are checked.
        s.evdev = s.sym(9, 0) == 0xFF1B && s.sym(111, 0) == 0xFF52;
        Ok(s)
    }

    /// Core keymap and the keycodes free for text. Read again before each text: a layout switch
    /// (setxkbmap) may have given a "free" keycode a real key, which `restore_scratch` would unmap.
    fn load_keymap(&mut self) -> Result<(), InputError> {
        let reply = self
            .conn
            .get_keyboard_mapping(self.min_kc, self.max_kc - self.min_kc + 1)
            .map_err(os)?
            .reply()
            .map_err(os)?;
        (self.per, self.map) = (reply.keysyms_per_keycode, reply.keysyms);
        self.scratch = (self.min_kc..=self.max_kc)
            .filter(|&kc| (0..self.per).all(|l| self.sym(kc, l) == 0))
            .collect();
        Ok(())
    }

    fn ime_error(&mut self, result: Result<(), String>) {
        if let Err(e) = result
            && !std::mem::replace(&mut self.ime_warned, true)
        {
            eprintln!("IBus input source: {e}");
        }
    }

    /// Caps Lock is on (core Lock modifier of the pointer's state).
    fn caps_lock(&self) -> Result<bool, InputError> {
        let r = self.conn.query_pointer(self.root).map_err(os)?.reply();
        Ok(r.map_err(os)?.mask.contains(xproto::KeyButMask::LOCK))
    }

    fn idx(&self, kc: Keycode, level: u8) -> Option<usize> {
        let i =
            usize::from(kc.checked_sub(self.min_kc)?) * usize::from(self.per) + usize::from(level);
        (level < self.per && i < self.map.len()).then_some(i)
    }

    fn sym(&self, kc: Keycode, level: u8) -> Keysym {
        self.idx(kc, level).map_or(0, |i| self.map[i])
    }

    /// First keycode producing `ks`: plain (level 0) before shifted (level 1).
    fn find(&self, ks: Keysym) -> Option<(Keycode, u8)> {
        (0..self.per.min(2)).find_map(|l| {
            (self.min_kc..=self.max_kc)
                .find(|&kc| self.sym(kc, l) == ks)
                .map(|kc| (kc, l))
        })
    }

    fn keycode(&self, usage: u16) -> Result<Keycode, InputError> {
        let kc = if self.evdev {
            keymap::hid_to_evdev(usage).and_then(|e| Keycode::try_from(e + 8).ok())
        } else {
            keymap::hid_to_x11_keysym(usage)
                .and_then(|ks| self.find(ks))
                .map(|f| f.0)
        };
        kc.ok_or(InputError::Unmapped(usage))
    }

    fn fake(&self, type_: u8, detail: u8, x: i16, y: i16) -> Result<(), InputError> {
        self.conn
            .xtest_fake_input(type_, detail, 0, self.root, x, y, 0)
            .map_err(os)?;
        Ok(())
    }

    fn key(&mut self, kc: Keycode, down: bool) -> Result<(), InputError> {
        if down {
            self.fake(xproto::KEY_PRESS_EVENT, kc, 0, 0)?;
            self.keys.insert(kc);
        } else {
            self.fake(xproto::KEY_RELEASE_EVENT, kc, 0, 0)?;
            self.keys.remove(&kc);
        }
        Ok(())
    }

    fn button(&mut self, b: u8, down: bool) -> Result<(), InputError> {
        if down {
            self.fake(xproto::BUTTON_PRESS_EVENT, b, 0, 0)?;
            self.buttons.insert(b);
        } else {
            self.fake(xproto::BUTTON_RELEASE_EVENT, b, 0, 0)?;
            self.buttons.remove(&b);
        }
        Ok(())
    }

    /// Wheel: X buttons 4/5 (up/down) and 6/7 (left/right), one click per 120 units.
    fn scroll_axis(&mut self, acc: i32, pos: u8, neg: u8) -> Result<i32, InputError> {
        let mut acc = acc.clamp(-SCROLL_CAP, SCROLL_CAP);
        while acc.abs() >= 120 {
            let b = if acc > 0 { pos } else { neg };
            self.button(b, true)?;
            self.button(b, false)?;
            acc -= 120 * acc.signum();
        }
        Ok(acc)
    }

    fn start_ime_override(&mut self) {
        if let Some(ime) = &mut self.ime {
            let result = ime.begin();
            self.ime_error(result);
        }
    }

    /// Types `s`; keysyms the keymap lacks borrow a free keycode, which is unmapped again afterwards.
    fn text(&mut self, s: &str) -> Result<(), InputError> {
        if !self.used_scratch.is_empty() {
            self.restore_scratch()?; // left mapped by an error in the last text
        }
        self.load_keymap()?;
        let caps = self.caps_lock()?;
        let typed = self.type_text(s, caps);
        if self.used_scratch.is_empty() {
            return typed;
        }
        self.conn
            .get_input_focus()
            .map_err(os)?
            .reply()
            .map_err(os)?; // events delivered
        std::thread::sleep(REMAP_GRACE);
        self.restore_scratch()?;
        typed
    }

    fn restore_scratch(&mut self) -> Result<(), InputError> {
        for kc in std::mem::take(&mut self.used_scratch) {
            self.set_mapping(kc, 0)?;
        }
        // round trip, not just flush: the keymap is restored for every client once this returns
        self.conn
            .get_input_focus()
            .map_err(os)?
            .reply()
            .map(drop)
            .map_err(os)
    }

    /// `caps`: Caps Lock is on, so a letter's other case level is the one to press.
    fn type_text(&mut self, s: &str, caps: bool) -> Result<(), InputError> {
        for c in s.chars() {
            let ks = match c {
                '\n' => 0xFF0D,
                '\t' => 0xFF09,
                c if c.is_control() => continue,
                ' '..='~' | '\u{A0}'..='\u{FF}' => c as u32, // Latin-1 keysym = code point
                c => 0x0100_0000 | c as u32,                 // Unicode keysym
            };
            let (kc, mut level) = match self.find(ks) {
                Some(f) => f,
                None => (self.borrow_scratch(ks)?, 0),
            };
            // a letter with its other case on the other level: Lock swaps the two (Lock+Shift = lower)
            let other = self.sym(kc, level ^ 1);
            if caps && level < 2 && c.is_alphabetic() && other != 0 && other != ks {
                level ^= 1;
            }
            let shift = if level == 1 {
                Some(
                    self.find(SHIFT_L)
                        .ok_or_else(|| InputError::Unavailable("no Shift_L".into()))?
                        .0,
                )
            } else {
                None
            };
            if let Some(sk) = shift {
                self.key(sk, true)?;
            }
            self.key(kc, true)?;
            self.key(kc, false)?;
            if let Some(sk) = shift {
                self.key(sk, false)?;
            }
        }
        Ok(())
    }

    /// Map `ks` on every level of a free keycode.
    // shortcut: keycodes are reused round-robin, so a client that lags more than `scratch.len()` remaps
    // behind can read a later character; upgrade to per-keycode release tracking if IME text garbles.
    fn borrow_scratch(&mut self, ks: Keysym) -> Result<Keycode, InputError> {
        if self.scratch.is_empty() {
            return Err(InputError::Unavailable("no free X keycode for text".into()));
        }
        let kc = self.scratch[self.next_scratch % self.scratch.len()];
        self.next_scratch += 1;
        self.set_mapping(kc, ks)?;
        self.used_scratch.insert(kc);
        Ok(kc)
    }

    fn set_mapping(&mut self, kc: Keycode, ks: Keysym) -> Result<(), InputError> {
        let syms = vec![ks; usize::from(self.per)];
        self.conn
            .change_keyboard_mapping(1, kc, self.per, &syms)
            .map_err(os)?;
        for l in 0..self.per {
            if let Some(i) = self.idx(kc, l) {
                self.map[i] = ks;
            }
        }
        Ok(())
    }
}

impl InputInjector for X11Injector {
    fn supports_guarded_drop(&self) -> bool {
        self.drop_capable
    }

    fn cancel_drop(&mut self, _target: u64, activity: rc_core::PointerActivity) {
        if self.activity_stamp().is_none_or(|s| s == activity.serial) {
            self.drop_watch = None;
        }
    }

    fn drop_target(&mut self, at: rc_core::DropPoint) -> Option<u64> {
        self.drop_watch = None;
        if !self.drop_capable {
            return None;
        }
        let (x, y) = to_pixel(&self.layout, at.display, at.x, at.y).ok()?;
        let (watch, target) =
            drop::DropWatch::begin(self.root, x.try_into().ok()?, y.try_into().ok()?)?;
        self.drop_watch = Some(watch);
        Some(target.into())
    }

    fn activity_stamp(&self) -> Option<u64> {
        self.drop_watch.as_ref()?.stamp()
    }

    fn click_drop(
        &mut self,
        at: rc_core::DropPoint,
        target: u64,
        activity: rc_core::PointerActivity,
    ) -> bool {
        let Ok((x, y)) = to_pixel(&self.layout, at.display, at.x, at.y) else {
            return false;
        };
        self.keys.is_empty()
            && self.buttons.is_empty()
            && self
                .drop_watch
                .as_ref()
                .is_some_and(|w| w.click(x, y, target, activity.serial))
    }

    fn paste_drop(&mut self, target: u64, activity: rc_core::PointerActivity) -> bool {
        let Some(watch) = self.drop_watch.take() else {
            return false;
        };
        let (Some((v, 0)), Some((ctrl, 0))) = (self.find(b'v'.into()), self.find(0xffe3)) else {
            return false;
        };
        self.keys.is_empty()
            && self.buttons.is_empty()
            && watch.paste(target, activity.serial, ctrl, v)
    }

    fn set_layout(&mut self, displays: &[DisplayInfo]) -> Result<(), InputError> {
        if self.layout != displays {
            self.drop_watch = None;
            self.layout = displays.to_vec();
        }
        Ok(())
    }

    fn inject(&mut self, ev: &InputEvent) -> Result<(), InputError> {
        match ev {
            InputEvent::PointerAbs { display, x, y } => {
                let (px, py) = to_pixel(&self.layout, *display, *x, *y)?;
                let c = |v: i32| v.clamp(i16::MIN.into(), i16::MAX.into()) as i16;
                self.fake(xproto::MOTION_NOTIFY_EVENT, 0, c(px), c(py))?; // detail 0 = absolute
            }
            InputEvent::Button { button, down } => {
                let b = match button {
                    MouseButton::Left => 1,
                    MouseButton::Middle => 2,
                    MouseButton::Right => 3,
                    MouseButton::Back => 8,
                    MouseButton::Forward => 9,
                };
                self.button(b, *down)?;
            }
            InputEvent::Scroll { dx, dy } => {
                // 120 = 1 notch, Windows sign: dy > 0 = up, dx > 0 = right
                self.scroll.1 = self.scroll_axis(self.scroll.1.saturating_add(*dy), 4, 5)?;
                self.scroll.0 = self.scroll_axis(self.scroll.0.saturating_add(*dx), 7, 6)?;
            }
            InputEvent::Key { usage, down } => {
                if *down && crate::types_text(*usage) {
                    self.start_ime_override();
                }
                let kc = self.keycode(*usage)?;
                self.key(kc, *down)?;
            }
            InputEvent::Text(s) => {
                if s.chars().any(|c| matches!(c, ' '..='~' | '\n' | '\t')) {
                    self.start_ime_override();
                }
                self.text(s)?;
            }
            InputEvent::ReleaseAll => return self.release_all(),
        }
        self.conn.flush().map_err(os)
    }

    fn release_all(&mut self) -> Result<(), InputError> {
        self.drop_watch = None;
        self.scroll = (0, 0);
        let keys = (|| {
            for kc in std::mem::take(&mut self.keys) {
                self.fake(xproto::KEY_RELEASE_EVENT, kc, 0, 0)?;
            }
            for b in std::mem::take(&mut self.buttons) {
                self.fake(xproto::BUTTON_RELEASE_EVENT, b, 0, 0)?;
            }
            self.conn.flush().map_err(os)
        })();
        if let Some(ime) = &mut self.ime {
            let result = ime.end();
            self.ime_error(result);
        }
        keys
    }
}

mod ibus;

impl Drop for X11Injector {
    fn drop(&mut self) {
        let _ = self.release_all();
        let _ = self.restore_scratch(); // only after an error inside `text`
    }
}
