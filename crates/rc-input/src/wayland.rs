//! Wayland input: libei (reis) on the socket from the portal's `ConnectToEIS`. Owner: M3-WAY.
//! Absolute pointer, buttons, discrete scroll and evdev keycodes. The compositor's device regions
//! (logical pixels) bound where the pointer may go. IME text: keys looked up in the keyboard's
//! XKB keymap ([`crate::xkb`]); characters the layout cannot type are skipped.
use std::collections::HashMap;
use std::os::fd::AsFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

use rc_core::{DisplayInfo, InputError, InputEvent, InputInjector, MouseButton};
use reis::ei::{self, button::ButtonState, keyboard::KeyState};
use reis::handshake::EiHandshaker;
use reis::{Interface, PendingRequestResult};

use crate::{keymap, to_pixel, xkb};

/// Handshake + first resumed device; the portal's EIS answers in milliseconds.
const SETUP: Duration = Duration::from_secs(3);
/// Max scroll per event (10 notches): a hostile `dy = i32::MAX` must not reach the compositor.
const SCROLL_CAP: i32 = 1200;
/// linux/input-event-codes.h
const BTN_LEFT: u32 = 0x110;
const BTN_RIGHT: u32 = 0x111;
const BTN_MIDDLE: u32 = 0x112;
const BTN_SIDE: u32 = 0x113;
const BTN_EXTRA: u32 = 0x114;
/// Compiled XKB keymaps are ~100 KiB; a bigger one is ignored (text input then reports Unavailable).
const KEYMAP_MAX: u32 = 4 << 20;
/// Seat capabilities bound: everything `inject` uses, nothing else (no relative pointer, touch, text).
const WANT: [&str; 4] = [
    ei::PointerAbsolute::NAME,
    ei::Button::NAME,
    ei::Scroll::NAME,
    ei::Keyboard::NAME,
];

#[derive(Default)]
struct Dev {
    ifaces: HashMap<String, reis::Object>,
    next_mapping: Option<String>,
    mapped_regions: HashMap<String, (u32, u32, u32, u32)>,
    regions: Vec<(u32, u32, u32, u32)>, // x, y, w, h (logical px)
    done: bool,
    emulating: bool,
}

impl Dev {
    fn mapped_region(&self, id: &str) -> Option<(u32, u32, u32, u32)> {
        self.mapped_regions
            .get(id)
            .copied()
            .filter(|&(_, _, w, h)| {
                w > 0
                    && h > 0
                    && self.emulating
                    && self.ifaces.contains_key(ei::PointerAbsolute::NAME)
            })
    }

    fn interface<T: Interface>(&self) -> Option<T> {
        self.ifaces.get(T::NAME)?.clone().downcast::<T>()
    }
}

pub(super) struct Mapping {
    id: String,
    input_allowed: Arc<AtomicBool>,
}

/// What `ei_keyboard` told us: the XKB keymap text and the current layout + locked modifiers.
#[derive(Default)]
struct Kbd {
    keymap: Option<Vec<u8>>,
    group: u32,
    locked: u32,
}

pub(crate) struct EiInjector {
    ctx: ei::Context,
    serial: u32,
    sequence: u32,
    seats: HashMap<ei::Seat, u64>, // advertised mask of the WANT interfaces
    devices: HashMap<ei::Device, Dev>,
    kbds: HashMap<ei::Keyboard, Kbd>,
    /// the first text with characters the layout lacks was reported
    text_warned: bool,
    gone: Option<String>,
    layout: Vec<DisplayInfo>,
    mapping: Option<Mapping>,
    keys: HashMap<u32, ei::Device>,
    buttons: HashMap<u32, ei::Device>,
    _keep: Box<dyn Send>,
}

fn os(e: impl std::fmt::Display) -> InputError {
    InputError::Os(e.to_string())
}

/// The EIS connection is gone (compositor or user ended the portal session): terminal, so
/// LocalMedia never makes a new injector (which could reopen the portal) for this session.
fn lost(e: impl std::fmt::Display) -> InputError {
    InputError::PermissionDenied(format!("EIS: {e}"))
}

/// Waits until `fd` is readable or `until` passes. false = timed out.
fn readable(fd: &impl AsFd, until: Instant) -> Result<bool, InputError> {
    let left = until.saturating_duration_since(Instant::now());
    let ts = rustix::time::Timespec::try_from(left).map_err(os)?;
    let mut p = [rustix::event::PollFd::new(fd, rustix::event::PollFlags::IN)];
    match rustix::event::poll(&mut p, Some(&ts)) {
        Ok(n) => Ok(n > 0),
        Err(rustix::io::Errno::INTR) => Ok(false),
        Err(e) => Err(os(e)),
    }
}

impl EiInjector {
    /// `eis` = the portal's EIS socket; it (and whatever it owns, e.g. the portal session) is kept
    /// alive as long as the injector.
    pub(crate) fn new(
        eis: impl AsFd + Send + 'static,
        mapping: Option<Mapping>,
    ) -> Result<Self, InputError> {
        let sock = UnixStream::from(eis.as_fd().try_clone_to_owned().map_err(os)?);
        let ctx = ei::Context::new(sock).map_err(os)?;
        let until = Instant::now() + SETUP;
        let mut hs = EiHandshaker::new("rc", ei::handshake::ContextType::Sender);
        let resp = 'hs: loop {
            if !readable(&ctx, until)? {
                return Err(InputError::Unavailable("EIS handshake timed out".into()));
            }
            ctx.read().map_err(os)?;
            while let Some(r) = ctx.pending_event() {
                let PendingRequestResult::Request(ev) = r else {
                    return Err(InputError::Os("bad EIS handshake message".into()));
                };
                if let Some(resp) = hs.handle_event(ev).map_err(os)? {
                    break 'hs resp;
                }
            }
        };
        let mut me = Self {
            ctx,
            serial: resp.serial,
            sequence: 0,
            seats: HashMap::new(),
            devices: HashMap::new(),
            kbds: HashMap::new(),
            text_warned: false,
            gone: None,
            layout: Vec::new(),
            mapping,
            keys: HashMap::new(),
            buttons: HashMap::new(),
            _keep: Box::new(eis),
        };
        // Seats and devices follow the handshake, maybe already in the buffer the handshake read.
        loop {
            me.pump()?;
            let (p, k) = (
                me.has(ei::PointerAbsolute::NAME),
                me.has(ei::Keyboard::NAME),
            );
            if p && k {
                return Ok(me);
            }
            if !readable(&me.ctx, until)? {
                if p || (k && me.mapping.is_none()) {
                    return Ok(me); // partial input beats none; the missing kind reports Unavailable
                }
                return Err(InputError::Unavailable(
                    if me.mapping.is_some() {
                        "EIS offered no resumed pointer region for the virtual output"
                    } else {
                        "EIS offered no pointer or keyboard"
                    }
                    .into(),
                ));
            }
        }
    }

    fn has(&self, iface: &str) -> bool {
        self.devices.values().any(|d| {
            d.emulating
                && d.ifaces.contains_key(iface)
                && (iface != ei::PointerAbsolute::NAME
                    || self
                        .mapping
                        .as_ref()
                        .is_none_or(|m| d.mapped_region(&m.id).is_some()))
        })
    }

    /// Reads and handles whatever the server sent, without blocking.
    fn pump(&mut self) -> Result<(), InputError> {
        // Ok(0) = nothing new; EOF is an error
        if let Err(e) = self.ctx.read() {
            self.gone = Some(format!("EIS read: {e}"));
        }
        while let Some(r) = self.ctx.pending_event() {
            if let PendingRequestResult::Request(ev) = r {
                self.on_event(ev);
            }
        }
        self.ctx.flush().map_err(lost)?;
        match &self.gone {
            Some(why) => Err(lost(why)),
            None => Ok(()),
        }
    }

    fn on_event(&mut self, ev: ei::Event) {
        match ev {
            ei::Event::Connection(_, e) => match e {
                ei::connection::Event::Seat { seat } => {
                    self.seats.insert(seat, 0);
                }
                ei::connection::Event::Ping { ping } => ping.done(0),
                ei::connection::Event::Disconnected { explanation, .. } => {
                    self.gone = Some(format!(
                        "EIS disconnected: {}",
                        explanation.unwrap_or_default()
                    ));
                }
                _ => {}
            },
            ei::Event::Seat(seat, e) => match e {
                ei::seat::Event::Capability { mask, interface } => {
                    if WANT.contains(&interface.as_str())
                        && let Some(m) = self.seats.get_mut(&seat)
                    {
                        *m |= mask;
                    }
                }
                ei::seat::Event::Done => seat.bind(self.seats.get(&seat).copied().unwrap_or(0)),
                ei::seat::Event::Device { device } => {
                    self.devices.insert(device, Dev::default());
                }
                ei::seat::Event::Destroyed { .. } => {
                    self.seats.remove(&seat);
                }
                _ => {}
            },
            ei::Event::Device(device, e) => {
                let Some(d) = self.devices.get_mut(&device) else {
                    return;
                };
                // One pump can contain both destruction and replacement of the mapped pointer.
                // Release held state on the transition even if the replacement is already usable.
                let loses_mapping = matches!(
                    e,
                    ei::device::Event::Paused { .. } | ei::device::Event::Destroyed { .. }
                ) && self
                    .mapping
                    .as_ref()
                    .is_some_and(|m| d.mapped_region(&m.id).is_some());
                match e {
                    ei::device::Event::Interface { object } => {
                        d.ifaces.insert(object.interface().to_owned(), object);
                    }
                    ei::device::Event::RegionMappingId { mapping_id } => {
                        d.next_mapping = Some(mapping_id)
                    }
                    ei::device::Event::Region {
                        offset_x,
                        offset_y,
                        width,
                        hight,
                        ..
                    } => {
                        let region = (offset_x, offset_y, width, hight);
                        if let Some(id) = d.next_mapping.take() {
                            d.mapped_regions.insert(id, region);
                        }
                        d.regions.push(region);
                    }
                    ei::device::Event::Done => d.done = true,
                    ei::device::Event::Resumed { serial } => {
                        self.serial = serial;
                        if d.done && !d.emulating {
                            device.start_emulating(serial, self.sequence);
                            self.sequence = self.sequence.wrapping_add(1);
                            d.emulating = true;
                        }
                    }
                    ei::device::Event::Paused { serial } => {
                        self.serial = serial;
                        d.emulating = false; // the server already stopped it; keys it held are released
                    }
                    ei::device::Event::Destroyed { serial } => {
                        self.serial = serial;
                        if let Some(k) = self.devices.remove(&device).and_then(|d| {
                            d.ifaces
                                .get(ei::Keyboard::NAME)?
                                .clone()
                                .downcast::<ei::Keyboard>()
                        }) {
                            self.kbds.remove(&k);
                        }
                    }
                    _ => {}
                }
                if loses_mapping {
                    self.release_held();
                }
            }
            ei::Event::Keyboard(kb, e) => match e {
                ei::keyboard::Event::Keymap {
                    keymap_type: ei::keyboard::KeymapType::Xkb,
                    size,
                    keymap,
                } if size <= KEYMAP_MAX => {
                    let mut buf = vec![0; size as usize];
                    let ok = std::fs::File::from(keymap)
                        .read_exact_at(&mut buf, 0)
                        .is_ok();
                    self.kbds.entry(kb).or_default().keymap = ok.then_some(buf);
                }
                ei::keyboard::Event::Modifiers {
                    serial,
                    locked,
                    group,
                    ..
                } => {
                    self.serial = serial;
                    let k = self.kbds.entry(kb).or_default();
                    (k.locked, k.group) = (locked, group);
                }
                _ => {}
            },
            _ => {}
        }
    }

    /// First emulating device with `T`.
    fn dev<T: Interface>(&self) -> Result<(ei::Device, T), InputError> {
        self.devices
            .iter()
            .filter(|(_, d)| {
                d.emulating
                    && (T::NAME == ei::Keyboard::NAME
                        || self
                            .mapping
                            .as_ref()
                            .is_none_or(|m| d.mapped_region(&m.id).is_some()))
            })
            .find_map(|(dev, d)| Some((dev.clone(), d.interface::<T>()?)))
            .ok_or_else(|| {
                InputError::Unavailable(format!("no resumed EIS device with {}", T::NAME))
            })
    }

    fn frame(&self, dev: &ei::Device) {
        let us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_micros() as u64);
        dev.frame(self.serial, us);
    }

    fn mapped_pointer(&self, mapping: &str, x: u16, y: u16) -> Result<(), InputError> {
        for (dev, d) in self.devices.iter().filter(|(_, d)| d.emulating) {
            if let Some((rx, ry, w, h)) = d.mapped_region(mapping)
                && let Some(p) = d.interface::<ei::PointerAbsolute>()
            {
                let pixel = |offset: u32, len: u32, n: u16| {
                    offset as f32 + (f32::from(n) / 65535.) * len.saturating_sub(1) as f32
                };
                p.motion_absolute(pixel(rx, w, x), pixel(ry, h, y));
                self.frame(dev);
                return Ok(());
            }
        }
        Err(InputError::Unavailable(
            "virtual monitor EIS region unavailable".into(),
        ))
    }

    fn pointer(&mut self, x: i32, y: i32) -> Result<(), InputError> {
        let (dev, p) = self.dev::<ei::PointerAbsolute>()?;
        let regions = &self.devices[&dev].regions;
        let inside = |&(rx, ry, w, h): &(u32, u32, u32, u32)| {
            let (rx, ry) = (i64::from(rx), i64::from(ry));
            let (x, y) = (i64::from(x), i64::from(y));
            x >= rx && y >= ry && x < rx + i64::from(w) && y < ry + i64::from(h)
        };
        // a device without regions accepts the whole desktop
        if !regions.is_empty() && !regions.iter().any(inside) {
            return Err(InputError::Unavailable(format!(
                "({x}, {y}) is outside every EIS region"
            )));
        }
        p.motion_absolute(x as f32, y as f32);
        self.frame(&dev);
        Ok(())
    }

    fn has_held_input(&self) -> bool {
        !(self.keys.is_empty() && self.buttons.is_empty())
    }

    fn check_target(&mut self) -> Result<(), InputError> {
        self.pump()?;
        if self.mapping.as_ref().is_some_and(|m| {
            !m.input_allowed.load(Ordering::Acquire) || !self.has(ei::PointerAbsolute::NAME)
        }) {
            self.release_held();
            self.ctx.flush().map_err(lost)?;
            return Err(InputError::Unavailable("virtual control suspended".into()));
        }
        Ok(())
    }

    fn release_held(&mut self) {
        for (code, dev) in std::mem::take(&mut self.keys) {
            if let Some(k) = self
                .devices
                .get(&dev)
                .filter(|d| d.emulating)
                .and_then(Dev::interface::<ei::Keyboard>)
            {
                k.key(code, KeyState::Released);
                self.frame(&dev);
            }
        }
        for (code, dev) in std::mem::take(&mut self.buttons) {
            if let Some(b) = self
                .devices
                .get(&dev)
                .filter(|d| d.emulating)
                .and_then(Dev::interface::<ei::Button>)
            {
                b.button(code, ButtonState::Released);
                self.frame(&dev);
            }
        }
    }

    fn button(&mut self, b: u32, down: bool) -> Result<(), InputError> {
        let (dev, i) = self.dev::<ei::Button>()?;
        let s = if down {
            ButtonState::Press
        } else {
            ButtonState::Released
        };
        i.button(b, s);
        self.frame(&dev);
        if down {
            self.buttons.insert(b, dev);
        } else {
            self.buttons.remove(&b);
        }
        Ok(())
    }

    fn key(&mut self, code: u32, down: bool) -> Result<(), InputError> {
        let (dev, k) = self.dev::<ei::Keyboard>()?;
        let s = if down {
            KeyState::Press
        } else {
            KeyState::Released
        };
        k.key(code, s);
        self.frame(&dev);
        if down {
            self.keys.insert(code, dev);
        } else {
            self.keys.remove(&code);
        }
        Ok(())
    }

    /// Types `s` with the keys of the host's active layout. Characters it cannot type are skipped
    /// (never replaced by another key) and reported: an error per text, a log line once.
    fn text(&mut self, s: &str) -> Result<(), InputError> {
        let (dev, k) = self.dev::<ei::Keyboard>()?;
        let kbd = self.kbds.get(&k);
        let keymap = kbd
            .and_then(|i| i.keymap.as_deref())
            .ok_or_else(|| InputError::Unavailable("the EIS keyboard sent no XKB keymap".into()))?;
        let (group, locked) = kbd.map_or((0, 0), |i| (i.group, i.locked));
        // compiled per text (a few ms): IME commits come at typing speed
        let table = xkb::char_table(keymap, group, locked).map_err(InputError::Unavailable)?;
        let (strokes, missing) = xkb::plan(s, &table);
        for st in strokes {
            // IME commits can contain many key strokes. Finish each chord, then
            // recheck its target before writing the next one.
            if self.mapping.is_some() {
                self.check_target()?;
                if !self.devices.get(&dev).is_some_and(|d| d.emulating) {
                    return Err(InputError::Unavailable(
                        "EIS keyboard changed during text input".into(),
                    ));
                }
            }
            let tap = |code: u32, s: KeyState| {
                k.key(code, s);
                self.frame(&dev);
            };
            st.mods.iter().for_each(|&m| tap(m, KeyState::Press));
            tap(st.key, KeyState::Press);
            tap(st.key, KeyState::Released);
            st.mods
                .iter()
                .rev()
                .for_each(|&m| tap(m, KeyState::Released));
        }
        if missing == 0 {
            return Ok(());
        }
        let why = format!("{missing} character(s) are not on the host keyboard layout (skipped)");
        if !std::mem::replace(&mut self.text_warned, true) {
            eprintln!("besidedesk: Wayland text input: {why}; libei cannot add keys to the layout");
        }
        self.ctx.flush().map_err(lost)?;
        Err(InputError::Unavailable(why))
    }
}

fn button_code(b: MouseButton) -> u32 {
    match b {
        MouseButton::Left => BTN_LEFT,
        MouseButton::Middle => BTN_MIDDLE,
        MouseButton::Right => BTN_RIGHT,
        MouseButton::Back => BTN_SIDE,
        MouseButton::Forward => BTN_EXTRA,
    }
}

impl InputInjector for EiInjector {
    fn set_layout(&mut self, displays: &[DisplayInfo]) -> Result<(), InputError> {
        self.layout = displays.to_vec();
        Ok(())
    }

    fn inject(&mut self, ev: &InputEvent) -> Result<(), InputError> {
        if matches!(ev, InputEvent::ReleaseAll) {
            return self.release_all();
        }
        self.check_target()?;
        match ev {
            // layout = the portal streams' logical rects, the same space as the EIS regions
            InputEvent::PointerAbs { display, x, y } => {
                let (px, py) = to_pixel(&self.layout, *display, *x, *y)?;
                if let Some(mapping) = &self.mapping {
                    self.mapped_pointer(&mapping.id, *x, *y)?;
                } else {
                    self.pointer(px, py)?;
                }
            }
            InputEvent::Button { button, down } => self.button(button_code(*button), *down)?,
            InputEvent::Scroll { dx, dy } => {
                // 120 = 1 notch in both; ours: dy > 0 = up, libei: y > 0 = down
                let (dev, s) = self.dev::<ei::Scroll>()?;
                let c = |v: i32| v.clamp(-SCROLL_CAP, SCROLL_CAP);
                s.scroll_discrete(c(*dx), -c(*dy));
                self.frame(&dev);
            }
            InputEvent::Key { usage, down } => {
                let code = keymap::hid_to_evdev(*usage).ok_or(InputError::Unmapped(*usage))?;
                self.key(code.into(), *down)?;
            }
            // shortcut: keymap lookup only; switch to ei_text (libei 1.6) once GNOME/KDE offer it,
            // which can type any character.
            InputEvent::Text(s) => self.text(s)?,
            InputEvent::ReleaseAll => unreachable!("handled above"),
        }
        self.ctx.flush().map_err(lost)
    }

    fn release_all(&mut self) -> Result<(), InputError> {
        let _ = self.pump(); // pick up pauses first; a dead connection holds no keys
        if self.gone.is_some() {
            return Ok(());
        }
        self.release_held();
        self.ctx.flush().map_err(lost)
    }
}

impl Drop for EiInjector {
    fn drop(&mut self) {
        let _ = self.release_all();
    }
}

/// A held key can repeat even while the viewer sends no new events. While anything
/// is held, check the topology gate and EIS device lifecycle on a blocking worker.
pub(crate) struct MappedInjector {
    inner: Arc<Mutex<EiInjector>>,
    held: mpsc::SyncSender<()>,
}

impl MappedInjector {
    pub(super) fn new(
        eis: impl AsFd + Send + 'static,
        id: String,
        input_allowed: Arc<AtomicBool>,
    ) -> Result<Self, InputError> {
        let inner = Arc::new(Mutex::new(EiInjector::new(
            eis,
            Some(Mapping { id, input_allowed }),
        )?));
        let (held, wake) = mpsc::sync_channel(1);
        let watched = inner.clone();
        std::thread::Builder::new()
            .name("rc-eis-held".into())
            .spawn(move || {
                while wake.recv().is_ok() {
                    loop {
                        {
                            let mut injector = watched.lock().unwrap_or_else(|e| e.into_inner());
                            if !injector.has_held_input() || injector.check_target().is_err() {
                                break;
                            }
                        }
                        if matches!(
                            wake.recv_timeout(Duration::from_millis(25)),
                            Err(mpsc::RecvTimeoutError::Disconnected)
                        ) {
                            return;
                        }
                    }
                }
            })
            .map_err(os)?;
        Ok(Self { inner, held })
    }

    fn lock(&self) -> MutexGuard<'_, EiInjector> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl InputInjector for MappedInjector {
    fn set_layout(&mut self, displays: &[DisplayInfo]) -> Result<(), InputError> {
        self.lock().set_layout(displays)
    }

    fn inject(&mut self, ev: &InputEvent) -> Result<(), InputError> {
        let mut injector = self.lock();
        let result = injector.inject(ev);
        if injector.has_held_input() {
            let _ = self.held.try_send(());
        }
        result
    }

    fn release_all(&mut self) -> Result<(), InputError> {
        self.lock().release_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reis::eis;
    use reis::request::{DeviceCapability, EisRequest, EisRequestConverter};
    use std::sync::mpsc;

    fn pointer_device(seat: &reis::request::Seat, mapping: &str) -> reis::request::Device {
        let p = seat.add_device(
            Some("abs"),
            eis::device::DeviceType::Virtual,
            DeviceCapability::PointerAbsolute | DeviceCapability::Button | DeviceCapability::Scroll,
            |d| {
                d.device().region_mapping_id("other");
                d.device().region(100, 0, 1920, 1080, 1.0);
                d.device().region_mapping_id(mapping);
                d.device().region(3000, 400, 640, 480, 1.0);
                d.device().region_mapping_id("empty");
                d.device().region(0, 0, 0, 1080, 1.0);
            },
        );
        p.resumed();
        p
    }

    /// Minimal EIS seat with a multi-region pointer and keyboard. The optional
    /// command channel replaces the pointer as Mutter does on viewport changes.
    fn server(sock: UnixStream, log: mpsc::Sender<String>, replace: Option<mpsc::Receiver<&str>>) {
        let path = std::env::temp_dir().join(format!(
            "rc-keymap-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, xkb::tests::KEYMAP).unwrap();
        let keymap = std::fs::File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let ctx = eis::Context::new(sock).unwrap();
        let mut hs = reis::handshake::EisHandshaker::new(&ctx, 1);
        let mut conv: Option<EisRequestConverter> = None;
        // kept alive: the converter forgets a dropped seat or device
        let (mut seat, mut devices): (Option<reis::request::Seat>, Vec<reis::request::Device>) =
            (None, Vec::new());
        loop {
            let wait = if let Some(commands) = &replace {
                if let (Ok(mapping), Some(seat)) = (commands.try_recv(), &seat) {
                    devices[0].remove();
                    devices[0] = pointer_device(seat, mapping);
                    ctx.flush().unwrap();
                    log.send(format!("mapped {mapping}")).unwrap();
                }
                Duration::from_millis(10)
            } else {
                Duration::from_secs(5)
            };
            if !readable(&ctx, Instant::now() + wait).unwrap() {
                if replace.is_some() {
                    continue;
                }
                return;
            }
            if matches!(ctx.read(), Ok(0) | Err(_)) {
                return;
            }
            while let Some(PendingRequestResult::Request(r)) = ctx.pending_request() {
                match conv.as_mut() {
                    None => {
                        if let Some(resp) = hs.handle_request(r).unwrap() {
                            let c = EisRequestConverter::new(&ctx, resp, 1);
                            seat = Some(c.handle().add_seat(
                                Some("seat"),
                                DeviceCapability::PointerAbsolute
                                    | DeviceCapability::Button
                                    | DeviceCapability::Scroll
                                    | DeviceCapability::Keyboard
                                    | DeviceCapability::Pointer,
                            ));
                            conv = Some(c);
                        }
                    }
                    Some(c) => c.handle_request(r).unwrap(),
                }
            }
            let Some(c) = conv.as_mut() else { continue };
            while let Some(req) = c.next_request() {
                match req {
                    EisRequest::Bind(b) => {
                        let _ = log.send(format!("bind {:?}", b.capabilities));
                        let p = pointer_device(&b.seat, "virtual");
                        let k = b.seat.add_device(
                            Some("kbd"),
                            eis::device::DeviceType::Virtual,
                            DeviceCapability::Keyboard.into(),
                            |d| {
                                let kb = d.interface::<eis::Keyboard>().unwrap();
                                let len = xkb::tests::KEYMAP.len() as u32;
                                kb.keymap(eis::keyboard::KeymapType::Xkb, len, keymap.as_fd());
                            },
                        );
                        k.resumed();
                        devices = vec![p, k];
                    }
                    EisRequest::PointerMotionAbsolute(m) => {
                        let _ = log.send(format!("abs {} {}", m.dx_absolute, m.dy_absolute));
                    }
                    EisRequest::Button(b) => {
                        let _ = log.send(format!("button {:#x} {:?}", b.button, b.state));
                    }
                    EisRequest::ScrollDiscrete(s) => {
                        let _ = log.send(format!("scroll {} {}", s.discrete_dx, s.discrete_dy));
                    }
                    EisRequest::KeyboardKey(k) => {
                        let _ = log.send(format!("key {} {:?}", k.key, k.state));
                    }
                    _ => {}
                }
            }
            let _ = c.handle().flush();
        }
    }

    fn recv(rx: &mpsc::Receiver<String>) -> String {
        rx.recv_timeout(Duration::from_secs(5)).unwrap()
    }

    #[test]
    fn drives_an_eis_server() {
        let (a, b) = UnixStream::pair().unwrap();
        let (tx, rx) = mpsc::channel();
        let srv = std::thread::spawn(move || server(b, tx, None));
        let mut inj = EiInjector::new(a, None).unwrap();
        let bind = recv(&rx);
        assert!(
            bind.contains("PointerAbsolute") && bind.contains("Keyboard"),
            "{bind}"
        );
        assert!(
            !bind.contains("Pointer |") && !bind.contains("| Pointer"),
            "{bind}"
        );
        let disp = DisplayInfo {
            id: 0,
            width: 1920,
            height: 1080,
            x: 100,
            y: 0,
            scale_milli: 1000,
            primary: true,
        };
        inj.set_layout(std::slice::from_ref(&disp)).unwrap();
        let abs = |x, y| InputEvent::PointerAbs { display: 0, x, y };
        inj.inject(&abs(65535, 32768)).unwrap();
        assert_eq!(recv(&rx), "abs 2019 540");
        let btn = |down| InputEvent::Button {
            button: MouseButton::Right,
            down,
        };
        inj.inject(&btn(true)).unwrap();
        assert_eq!(recv(&rx), "button 0x111 Press");
        inj.inject(&InputEvent::Scroll {
            dx: 0,
            dy: i32::MAX,
        })
        .unwrap();
        assert_eq!(recv(&rx), "scroll 0 -1200");
        // HID 0x04 = A = evdev 30
        inj.inject(&InputEvent::Key {
            usage: 0x04,
            down: true,
        })
        .unwrap();
        assert_eq!(recv(&rx), "key 30 Press");
        assert!(matches!(
            inj.inject(&InputEvent::Key {
                usage: 0xFFFF,
                down: true
            }),
            Err(InputError::Unmapped(0xFFFF))
        ));
        // outside the layout's display = error, not a move to some other place
        assert!(inj.inject(&abs(0, 0)).is_ok());
        assert_eq!(recv(&rx), "abs 100 0");
        inj.set_layout(&[DisplayInfo { x: 0, ..disp }]).unwrap();
        assert!(inj.inject(&abs(0, 0)).is_err());
        drop(inj); // release_all: the held key and button go up
        let mut rest = [recv(&rx), recv(&rx)];
        rest.sort();
        assert_eq!(rest, ["button 0x111 Released", "key 30 Released"]);
        srv.join().unwrap();
    }

    #[test]
    fn types_text_from_the_keymap() {
        if xkbcommon_dl::xkbcommon_option().is_none() {
            eprintln!("libxkbcommon not installed: skipped");
            return;
        }
        let (a, b) = UnixStream::pair().unwrap();
        let (tx, rx) = mpsc::channel();
        let srv = std::thread::spawn(move || server(b, tx, None));
        let mut inj = EiInjector::new(a, None).unwrap();
        recv(&rx); // bind
        // 한 is not on the layout: skipped, the rest typed, the text reported once
        let r = inj.inject(&InputEvent::Text("aÆ한\n".into()));
        assert!(
            matches!(r, Err(InputError::Unavailable(ref m)) if m.starts_with("1 ")),
            "{r:?}"
        );
        let got: Vec<String> = (0..10).map(|_| recv(&rx)).collect();
        let want = [
            "key 30 Press",
            "key 30 Released",
            "key 42 Press",  // Shift_L
            "key 100 Press", // AltGr
            "key 30 Press",
            "key 30 Released",
            "key 100 Released",
            "key 42 Released",
            "key 28 Press", // Return
            "key 28 Released",
        ];
        assert_eq!(got, want);
        drop(inj);
        srv.join().unwrap();
        assert!(rx.try_recv().is_err(), "nothing was left held");
    }

    fn mapping_rejected(id: &str) {
        let (a, b) = UnixStream::pair().unwrap();
        let (tx, _rx) = mpsc::channel();
        let srv = std::thread::spawn(move || server(b, tx, None));
        let result = MappedInjector::new(a, id.into(), Arc::new(AtomicBool::new(true)));
        assert!(
            matches!(result, Err(InputError::Unavailable(reason)) if reason.contains("no resumed pointer region"))
        );
        srv.join().unwrap();
    }

    #[test]
    fn missing_mapped_region_rejects_keyboard_capable_seat() {
        mapping_rejected("missing");
    }

    #[test]
    fn zero_sized_mapped_region_rejects_keyboard_capable_seat() {
        mapping_rejected("empty");
    }

    #[test]
    fn mapped_target_loss_releases_idle_input_and_gates_all_events() {
        let (a, b) = UnixStream::pair().unwrap();
        let (tx, rx) = mpsc::channel();
        let (replace, commands) = mpsc::channel();
        let srv = std::thread::spawn(move || server(b, tx, Some(commands)));
        let gate = Arc::new(AtomicBool::new(true));
        let mut input = MappedInjector::new(a, "virtual".into(), gate.clone()).unwrap();
        assert!(recv(&rx).starts_with("bind "));
        input
            .set_layout(&[DisplayInfo {
                id: 255,
                width: 1920,
                height: 1080,
                x: 0,
                y: 0,
                scale_milli: 1000,
                primary: true,
            }])
            .unwrap();
        let motion = InputEvent::PointerAbs {
            display: 255,
            x: u16::MAX,
            y: u16::MAX,
        };
        let key = InputEvent::Key {
            usage: 4,
            down: true,
        };
        let button = InputEvent::Button {
            button: MouseButton::Left,
            down: true,
        };
        input.inject(&motion).unwrap();
        assert_eq!(recv(&rx), "abs 3639 879");
        input.inject(&key).unwrap();
        assert_eq!(recv(&rx), "key 30 Press");
        replace.send("external").unwrap();
        assert_eq!(recv(&rx), "mapped external");
        assert_eq!(recv(&rx), "key 30 Released"); // no input call to trigger cleanup
        assert!(matches!(
            input.inject(&key),
            Err(InputError::Unavailable(_))
        ));
        replace.send("virtual").unwrap();
        assert_eq!(recv(&rx), "mapped virtual");
        input.inject(&motion).unwrap();
        assert_eq!(recv(&rx), "abs 3639 879");
        input.inject(&key).unwrap();
        input.inject(&button).unwrap();
        assert_eq!(recv(&rx), "key 30 Press");
        assert_eq!(recv(&rx), "button 0x110 Press");
        gate.store(false, Ordering::Release);
        let mut releases = [recv(&rx), recv(&rx)];
        releases.sort();
        assert_eq!(releases, ["button 0x110 Released", "key 30 Released"]);
        for event in [
            motion,
            key,
            button,
            InputEvent::Text("abc".into()),
            InputEvent::Scroll { dx: 1, dy: 0 },
        ] {
            assert!(matches!(
                input.inject(&event),
                Err(InputError::Unavailable(_))
            ));
        }
        drop(input);
        srv.join().unwrap();
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn silent_server_times_out() {
        let (a, _b) = UnixStream::pair().unwrap();
        let t = Instant::now();
        assert!(matches!(
            EiInjector::new(a, None),
            Err(InputError::Unavailable(_))
        ));
        assert!(t.elapsed() < SETUP + Duration::from_secs(1));
    }
}
