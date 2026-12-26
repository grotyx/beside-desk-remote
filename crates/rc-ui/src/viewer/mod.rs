//! Viewer window: I420 WGSL renderer, geometry, input capture, toolbar. Owner: G2.
//! Own winit loop (egui-winit + egui-wgpu) instead of eframe, so raw `KeyCode`s reach the HID map
//! (spikes/s3-ui FINDINGS §5.2-6).

mod clipboard_status;
mod drop_position;
pub mod geometry;
mod ime;
mod ime_trace;
pub mod keymap;
mod preferences;
pub mod render;
mod scrollbars;
mod shortcut_map;
#[cfg(target_os = "macos")]
mod shortcut_tap;
#[cfg(any(target_os = "macos", test))]
mod shortcuts;
pub(crate) mod style;
mod ui;

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, ViewportId};
use eframe::egui_wgpu::{self, winit::Painter};
use egui_winit::winit::{
    application::ApplicationHandler,
    dpi::LogicalSize,
    event::{ElementState, MouseScrollDelta, StartCause, WindowEvent},
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy},
    keyboard::{Key, KeyCode, KeyLocation, NamedKey, PhysicalKey},
    window::{Fullscreen, Theme as WinTheme, Window, WindowId},
};
use rc_core::{
    CloseReason, ConnectPhase, CursorShape, CursorState, DataDirection, Frame, InputEvent,
    MouseButton, Permissions, QualityPreset, ViewerCommand, ViewerEvent, ViewerHandle, ViewerStats,
};
use tokio::sync::{mpsc, watch};

use geometry::Zoom;
use ui::{Action, Chrome, Model};

fn local_ime_key(
    usage: Option<u16>,
    logical_key: &Key,
    location: KeyLocation,
    down: bool,
    keys: &shortcut_map::ShortcutMap,
) -> bool {
    if !down && usage.is_some_and(|usage| keys.is_down(usage)) {
        return false;
    }
    // Hangul/Hanja (Kana/Eisu) switch this computer's IME, which composes and sends
    // the text; sent too, they would flip the host's IME out of step with this one
    ime::switches_ime(logical_key)
        || usage.is_some_and(keymap::switches_ime)
        // The Windows Korean 101-key layout has Hangul/Hanja in place of right Alt/Ctrl, and its IME
        // reports their press as Process. Only the real modifiers have the location Right.
        || (matches!(usage, Some(0xe4 | 0xe6))
            && location == KeyLocation::Standard
            && matches!(logical_key, Key::Named(NamedKey::Process)))
}

enum UserEvent {
    Wake,
    PreferenceSaveFailed,
    Viewer(u64, ViewerEvent),
    /// Files chosen in the OS file dialog.
    /// (the session it was picked for, the paths)
    Picked(u64, Vec<std::path::PathBuf>),
    AccessKit(egui_winit::accesskit_winit::Event),
}

impl From<egui_winit::accesskit_winit::Event> for UserEvent {
    fn from(e: egui_winit::accesskit_winit::Event) -> Self {
        Self::AccessKit(e)
    }
}

/// Starts the same session again (same target and choices) and returns its handle. The argument
/// says the last attempt reached the host's password check (a one-time password is spent).
const RECONNECT_WINDOW: f64 = 600.0;

#[derive(Default)]
struct Retry {
    deadline: Option<f64>,
    tries: u32,
}

impl Retry {
    fn schedule(&mut self, reason: CloseReason, granted_at: Option<f64>, now: f64) -> Option<f64> {
        if !matches!(
            reason,
            CloseReason::Network | CloseReason::Timeout | CloseReason::Shutdown
        ) {
            *self = Self::default();
            return None;
        }
        if let Some(at) = granted_at {
            if now - at >= 30.0 {
                *self = Self::default();
            }
            self.deadline.get_or_insert(now + RECONNECT_WINDOW);
        }
        let deadline = self.deadline?;
        if now >= deadline {
            return None;
        }
        let delay = (2_u32 << self.tries.min(5)).min(30);
        self.tries += 1;
        let next = now + f64::from(delay);
        (next < deadline).then_some(next)
    }

    fn before_deadline(&self, now: f64) -> bool {
        self.deadline.is_some_and(|deadline| now < deadline)
    }
}
/// Finished transfers kept in the panel; the oldest go.
const FINISHED_KEPT: usize = 64;

/// (one-time password spent, the window's clipboard (send, receive) switches) -> a new session
pub type Reconnect = Box<dyn FnMut(bool, (bool, bool)) -> ViewerHandle>;

/// `target` is what the user typed (window title, and the address-book key whose last
/// fingerprint is updated once the host grants the session). `reconnect` = the close card offers
/// [Reconnect] after a network error or a timeout.
pub fn run_viewer_window(
    h: ViewerHandle,
    target: String,
    paths: rc_store::Paths,
    unattended: bool,
    reconnect: Option<Reconnect>,
) -> eframe::Result<Option<CloseReason>> {
    let title = format!("BesideDesk - {target}");
    // appearance only; a broken config file must not block the session window
    let cfg = rc_store::load_config(&paths).unwrap_or_default();
    let event_loop = EventLoop::<UserEvent>::with_user_event()
        .build()
        .map_err(eframe::Error::WinitEventLoop)?;
    let lang = crate::i18n::Lang::from_tag(&cfg.language);
    let s = crate::i18n::viewer(lang);
    let mut model = Model::new(title.clone(), unattended.then(|| crate::i18n::s(lang)));
    model.can_reconnect = reconnect.is_some();
    let (input, commands, clipboard_sync, frames, stats, remote_cursor) =
        attach(&event_loop.create_proxy(), h, 0);
    let ime_trace = ime_trace::Trace::open(&paths.data);
    let (preference_writes, writes) = std::sync::mpsc::channel::<PreferenceWrite>();
    let profile = paths.clone();
    let proxy = event_loop.create_proxy();
    let preference_worker = std::thread::spawn(move || {
        preferences::write_pending(
            writes,
            |key, patch| {
                rc_store::view_preferences::update(&profile, key, |prefs| patch.apply(prefs))
            },
            || {
                if proxy.send_event(UserEvent::PreferenceSaveFailed).is_err() {
                    eprintln!("{}", s.preference_save_failed);
                }
            },
        );
    });
    let mut app = App {
        proxy: event_loop.create_proxy(),
        title,
        book: (target.clone(), paths),
        target,
        receive_dir: rc_store::receive_dir(&cfg),
        reconnect,
        spent: false,
        retry: Retry::default(),
        granted_at: None,
        auto_dial_reason: None,
        connection_gen: 0,
        session_gen: 0,
        picking: false,
        theme: cfg.theme,
        chrome: Chrome::new(s, crate::design::DARK, cfg.motion.into()),
        model,
        preferences_key: None,
        shortcut_edits: None,
        preference_writes,
        preferred_display: None,
        capture_preferences: false,
        ctx: egui::Context::default(),
        start: Instant::now(),
        win: None,
        input,
        commands,
        clipboard_sync,
        frames,
        stats,
        frame: None,
        uploaded: None,
        cursor: None,
        remote_cursor,
        cursor_tex: None,
        ime: ime::Ime::default(),
        ime_trace,
        ime_on: false,
        ime_egui: false,
        focused: false,
        #[cfg(target_os = "macos")]
        shortcuts: MacShortcuts::default(),
        pending_move: None,
        pan: geometry::Pan::default(),
        pan_tick: Instant::now(),
        pan_initialized: false,
        pan_grab: None,
        pan_active_at: None,
        dropped: None,
        keys: shortcut_map::ShortcutMap::default(),
        buttons_down: HashSet::new(),
        wake: None,
        result: Ok(()),
    };
    crate::design::install_fonts(&app.ctx, lang);
    let result = event_loop.run_app(&mut app);
    #[cfg(target_os = "macos")]
    drop(app.shortcuts.tap.take());
    drop(app.preference_writes);
    let _ = preference_worker.join();
    result.map_err(eframe::Error::WinitEventLoop)?;
    app.result.map(|()| app.model.closed)
}

type PreferenceWrite = (rc_core::DeviceId, preferences::Change);

type Attached = (
    mpsc::Sender<InputEvent>,
    mpsc::Sender<ViewerCommand>,
    watch::Sender<Option<(bool, bool)>>,
    watch::Receiver<Option<Arc<Frame>>>,
    watch::Receiver<ViewerStats>,
    watch::Receiver<Option<CursorState>>,
);

/// Wakers for a session's channels: tokio channels are runtime-agnostic, so plain threads block
/// on them and poke the loop. They end with the session (its senders dropped).
fn attach(proxy: &EventLoopProxy<UserEvent>, h: ViewerHandle, generation: u64) -> Attached {
    let ViewerHandle {
        frames,
        input,
        commands,
        clipboard_sync,
        mut cancel_rejected,
        mut events,
        stats,
        cursor,
    } = h;
    let (p, mut f) = (proxy.clone(), frames.clone());
    std::thread::spawn(move || {
        while pollster::block_on(f.changed()).is_ok() && p.send_event(UserEvent::Wake).is_ok() {}
    });
    let (p, mut c) = (proxy.clone(), cursor.clone());
    std::thread::spawn(move || {
        while pollster::block_on(c.changed()).is_ok() && p.send_event(UserEvent::Wake).is_ok() {}
    });
    // stats tick at 1 Hz even when a static screen sends no frames
    let (p, mut st) = (proxy.clone(), stats.clone());
    std::thread::spawn(move || {
        while pollster::block_on(st.changed()).is_ok() && p.send_event(UserEvent::Wake).is_ok() {}
    });
    let p = proxy.clone();
    std::thread::spawn(move || {
        while let Some(ev) = pollster::block_on(events.recv()) {
            if p.send_event(UserEvent::Viewer(generation, ev)).is_err() {
                break;
            }
        }
    });
    let p = proxy.clone();
    std::thread::spawn(move || {
        while pollster::block_on(cancel_rejected.changed()).is_ok()
            && p.send_event(UserEvent::Viewer(generation, ViewerEvent::CancelRejected))
                .is_ok()
        {}
    });
    (input, commands, clipboard_sync, frames, stats, cursor)
}

type Geo = (geometry::VideoRect, (u32, u32), (u32, u32));

struct Win {
    window: Arc<Window>,
    state: egui_winit::State,
    painter: Painter,
}

/// winit reports one DroppedFile per path. Keep the first hit test for the whole event batch.
enum DropBatch {
    Panel(Vec<std::path::PathBuf>),
    Screen(rc_core::DropPoint, Vec<std::path::PathBuf>),
}

impl DropBatch {
    fn route(
        previous: Option<Self>,
        hit_test: impl FnOnce() -> Option<rc_core::DropPoint>,
    ) -> Self {
        previous.unwrap_or_else(|| match hit_test() {
            Some(at) => Self::Screen(at, Vec::new()),
            None => Self::Panel(Vec::new()),
        })
    }
}

struct App {
    proxy: EventLoopProxy<UserEvent>,
    title: String,
    /// Address-book key the grant's fingerprint goes to (the sign-in service's own address after
    /// a move there), and the profile.
    book: (String, rc_store::Paths),
    /// What the user typed (a reconnect starts there again).
    target: String,
    receive_dir: Option<std::path::PathBuf>,
    reconnect: Option<Reconnect>,
    /// This attempt reached the host's password check.
    spent: bool,
    retry: Retry,
    granted_at: Option<f64>,
    auto_dial_reason: Option<CloseReason>,
    connection_gen: u64,
    /// bumped per session (reconnect, sign-in handoff): files picked for an older one are dropped
    session_gen: u64,
    /// an OS file dialog is open (one at a time)
    picking: bool,
    theme: rc_store::Theme,
    chrome: Chrome,
    model: Model,
    preferences_key: Option<rc_core::DeviceId>,
    shortcut_edits: Option<(rc_core::DeviceId, ShortcutOptions)>,
    preference_writes: std::sync::mpsc::Sender<PreferenceWrite>,
    preferred_display: Option<rc_core::DisplayGeometry>,
    capture_preferences: bool,
    ctx: egui::Context,
    start: Instant,
    win: Option<Win>,
    input: mpsc::Sender<InputEvent>,
    commands: mpsc::Sender<ViewerCommand>,
    clipboard_sync: watch::Sender<Option<(bool, bool)>>,
    frames: watch::Receiver<Option<Arc<Frame>>>,
    stats: watch::Receiver<ViewerStats>,
    /// Latest frame shown / last one handed to the GPU (pointer identity = "new frame").
    frame: Option<Arc<Frame>>,
    uploaded: Option<Arc<Frame>>,
    cursor: Option<(f64, f64)>,
    /// M3 cursor stream: host pointer, drawn over the video; texture of its current shape.
    remote_cursor: watch::Receiver<Option<CursorState>>,
    cursor_tex: Option<(Arc<CursorShape>, egui::TextureHandle)>,
    /// M3 IME: composition state; window IME switch as set (by us or by egui) and egui's last value.
    ime: ime::Ime,
    ime_trace: Option<ime_trace::Trace>,
    ime_on: bool,
    ime_egui: bool,
    focused: bool,
    #[cfg(target_os = "macos")]
    shortcuts: MacShortcuts,
    pending_move: Option<InputEvent>,
    pan: geometry::Pan,
    pan_tick: Instant,
    pan_initialized: bool,
    pan_grab: Option<(usize, f64)>,
    pan_active_at: Option<f64>,
    dropped: Option<DropBatch>,
    keys: shortcut_map::ShortcutMap,
    buttons_down: HashSet<MouseButton>,
    wake: Option<Instant>,
    result: eframe::Result<()>,
}

#[derive(Clone, Copy)]
struct ShortcutOptions {
    translate: bool,
    #[cfg(target_os = "macos")]
    forward: bool,
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct MacShortcuts {
    tap: Option<shortcut_tap::Tap>,
    next_check: Option<Instant>,
    secure_input: bool,
    paused: bool,
    escape_down: bool,
}

/// The window is the only producer. Keep one slot for ReleaseAll so it stays ordered
/// behind earlier keys. If even that slot is full, a ReleaseAll is already queued.
fn try_input(input: &mpsc::Sender<InputEvent>, event: InputEvent) -> bool {
    (matches!(event, InputEvent::ReleaseAll) || input.capacity() > 1)
        && input.try_send(event).is_ok()
}

impl App {
    fn now(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    /// Input goes to the host only with INPUT granted, a picture on screen and window focus.
    fn control(&self) -> bool {
        self.model.perms.contains(Permissions::INPUT)
            && self.model.closed.is_none()
            && self.model.has_frame
            && self.focused
    }

    fn local_keyboard(&self) -> bool {
        self.picking || self.ctx.egui_wants_keyboard_input() || egui::Popup::is_any_open(&self.ctx)
    }

    #[cfg(target_os = "macos")]
    fn sync_shortcuts(&mut self) {
        let now = Instant::now();
        let check = self.focused && self.shortcuts.next_check.is_none_or(|at| at <= now);
        if check {
            self.shortcuts.next_check = Some(now + Duration::from_secs(1));
            self.shortcuts.secure_input = shortcut_tap::secure_input();
            let allowed = rc_input::accessibility_allowed();
            if self.model.shortcut_accessibility != allowed {
                self.model.shortcut_accessibility = allowed;
                self.request_redraw();
            }
        }
        let eligible = self.control()
            && !self.input.is_closed()
            && !self.local_keyboard()
            && self.model.forward_system_shortcuts
            && self.model.shortcut_accessibility
            && !self.shortcuts.secure_input
            && !self.shortcuts.paused;
        if let Some(tap) = &self.shortcuts.tap {
            let status = if self.model.shortcut_accessibility {
                tap.sync(eligible)
            } else {
                None
            };
            match status {
                Some(true) => self.release_all(),
                Some(false) => {}
                None => {
                    self.shortcuts.paused |= tap.paused();
                    self.shortcuts.tap = None;
                    self.release_all();
                }
            }
        }
        if eligible
            && !self.shortcuts.paused
            && self.shortcuts.tap.is_none()
            && (check || !self.model.shortcut_tap_failed)
            && let Some(w) = &self.win
        {
            self.shortcuts.tap =
                shortcut_tap::Tap::new(&w.window).filter(|tap| tap.sync(true).is_some());
            let failed = self.shortcuts.tap.is_none();
            if self.model.shortcut_tap_failed != failed {
                self.model.shortcut_tap_failed = failed;
                self.request_redraw();
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn drain_shortcuts(&mut self) {
        use egui_winit::winit::keyboard::{Key, NativeKey};
        use egui_winit::winit::platform::scancode::PhysicalKeyExtScancode;

        if self
            .shortcuts
            .tap
            .as_ref()
            .is_some_and(shortcut_tap::Tap::take_release)
        {
            self.release_all();
        }
        while let Some(edge) = self
            .shortcuts
            .tap
            .as_ref()
            .and_then(shortcut_tap::Tap::next_edge)
        {
            if let PhysicalKey::Code(key) = PhysicalKey::from_scancode(edge.code.into())
                && let Some(usage) = keymap::hid_usage(key)
            {
                self.forward_key(
                    usage,
                    edge.down,
                    false,
                    false,
                    &Key::Unidentified(NativeKey::Unidentified),
                    Some(edge.modifiers),
                );
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn release_recovered_modifiers(&mut self) {
        let edges = self.keys.release_recovered(shortcut_tap::modifier_held);
        self.send_edges(edges);
    }

    #[cfg(target_os = "macos")]
    fn resume_shortcuts(&mut self) {
        self.shortcuts.paused = false;
        if let Some(tap) = &self.shortcuts.tap {
            tap.resume();
        }
    }

    /// (video rect, window px, remote display px)
    fn geometry(&self) -> Option<Geo> {
        let (w, f) = (self.win.as_ref()?, self.frame.as_ref()?);
        let size = w.window.inner_size();
        let win = (size.width, size.height);
        let r = geometry::panned_rect(win, (f.width, f.height), self.model.zoom, self.pan.offset);
        // normalization base: the shown display's size; the frame size until it is known
        let d = self.model.displays.iter().find(|d| d.id == f.display);
        Some((
            r,
            win,
            d.map_or((f.width, f.height), |d| (d.width, d.height)),
        ))
    }

    fn pan_geometry(&self) -> Option<((u32, u32), [f64; 2], f64)> {
        if self.model.zoom != Zoom::Actual || !self.model.granted || self.model.closed.is_some() {
            return None;
        }
        let f = self.frame.as_ref()?;
        let window = &self.win.as_ref()?.window;
        let size = window.inner_size();
        let win = (size.width, size.height);
        let scale = egui_winit::pixels_per_point(&self.ctx, window).into();
        Some((win, geometry::pan_limits(win, (f.width, f.height)), scale))
    }

    fn scrollbars(&self) -> [Option<geometry::Scrollbar>; 2] {
        let Some((win, limits, scale)) = self.pan_geometry() else {
            return [None; 2];
        };
        std::array::from_fn(|i| {
            geometry::Scrollbar::new(i, win, limits[i], self.pan.offset[i], scale)
        })
    }

    fn tick_pan(&mut self, display_changed: bool) -> (bool, bool) {
        let now = Instant::now();
        let dt = now
            .duration_since(std::mem::replace(&mut self.pan_tick, now))
            .as_secs_f64()
            .min(0.032);
        let Some((win, limits, scale)) = self.pan_geometry() else {
            self.pan.stop();
            return (false, false);
        };
        let previous = self.pan.offset.map(f64::round);
        if !self.pan_initialized {
            self.pan.offset = limits.map(|limit| (limit / 2.0).ceil());
            self.pan_initialized = limits != [0.0; 2];
        }
        self.pan.fit(limits, display_changed);
        let Some(pointer) = self.cursor.filter(|_| {
            self.focused && self.pan_grab.is_none() && !self.ctx.is_pointer_over_egui()
        }) else {
            self.pan.stop();
            return (false, false);
        };
        let before_pan = self.pan.offset;
        let moving = self
            .pan
            .advance(limits, win, pointer, scale, dt, self.chrome.pan_easing());
        if previous != self.pan.offset.map(f64::round) && self.control() {
            self.pending_move = self.remote_point().map(|(x, y)| InputEvent::PointerAbs {
                display: self.model.display,
                x,
                y,
            });
        }
        (moving, before_pan != self.pan.offset)
    }

    /// Remote cursor texture, normalized hotspot position, image size and hotspot (host px).
    fn cursor_sprite(&mut self) -> Option<(egui::TextureId, (u16, u16), egui::Vec2, egui::Vec2)> {
        let c = self.remote_cursor.borrow().clone()?;
        let (pos, shape) = (c.pos?, c.shape?);
        if c.display != self.model.display {
            return None;
        }
        if !self
            .cursor_tex
            .as_ref()
            .is_some_and(|(s, _)| Arc::ptr_eq(s, &shape))
        {
            let rgba: Vec<u8> = shape
                .bgra
                .as_chunks::<4>()
                .0
                .iter()
                .flat_map(|p| [p[2], p[1], p[0], p[3]])
                .collect();
            let size = [shape.width.into(), shape.height.into()];
            let img = egui::ColorImage::from_rgba_premultiplied(size, &rgba);
            let tex = self
                .ctx
                .load_texture("remote-cursor", img, egui::TextureOptions::LINEAR);
            self.cursor_tex = Some((shape.clone(), tex));
        }
        let tex = self.cursor_tex.as_ref()?.1.id();
        let v = |a: u16, b: u16| egui::vec2(a.into(), b.into());
        Some((
            tex,
            pos,
            v(shape.width, shape.height),
            v(shape.hot_x, shape.hot_y),
        ))
    }

    /// IME on while input goes to the host (committed text is sent) or while egui edits text.
    fn sync_ime(&mut self) {
        let remote = self.control() && !self.local_keyboard();
        let Some(w) = self.win.as_ref() else { return };
        let egui_ime = w.state.allow_ime();
        if egui_ime != self.ime_egui {
            // egui switched the window itself in handle_platform_output
            (self.ime_egui, self.ime_on) = (egui_ime, egui_ime);
        }
        let on = remote || egui_ime;
        if on != self.ime_on {
            w.window.set_ime_allowed(on);
            self.ime_on = on;
        }
        if !remote {
            self.ime = ime::Ime::default();
        }
    }

    fn screen_drop_point(&self) -> Option<rc_core::DropPoint> {
        if !rc_core::DropPoint::supported(
            self.model.screen_drop,
            self.model.perms,
            self.model.clip_send,
        ) {
            return None;
        }
        let window = &self.win.as_ref()?.window;
        let pos = drop_position::position(window)?;
        let scale = egui_winit::pixels_per_point(&self.ctx, window);
        let logical = egui::pos2(pos.0 as f32 / scale, pos.1 as f32 / scale);
        if self
            .ctx
            .layer_id_at(logical)
            .is_some_and(|layer| layer.order != egui::Order::Background)
        {
            return None;
        }
        let (rect, size, remote) = self.geometry()?;
        let (x, y) = geometry::to_remote(pos, rect, size, remote)?;
        Some(rc_core::DropPoint {
            display: self.model.display,
            x,
            y,
        })
    }

    fn remote_point(&self) -> Option<(u16, u16)> {
        let (r, win, remote) = self.geometry()?;
        geometry::to_remote(self.cursor?, r, win, remote)
    }

    /// Key/button edges must not be lost (stuck keys): a full queue ends the session (plan §4.1).
    fn send_edge(&mut self, ev: InputEvent) -> bool {
        if let Some(m) = self.pending_move.take() {
            let _ = try_input(&self.input, m);
        }
        if try_input(&self.input, ev) {
            return true;
        }
        self.release_all();
        let _ = self.commands.try_send(ViewerCommand::Close);
        false
    }

    fn send_edges(&mut self, edges: Vec<InputEvent>) -> bool {
        edges.into_iter().all(|edge| self.send_edge(edge))
    }

    fn translation(&self) -> Option<shortcut_map::Direction> {
        if self.model.translate_shortcuts {
            self.model.shortcut_direction
        } else {
            None
        }
    }

    /// A native IME can finish a commit after the modifier press. Apply replacement text
    /// with shortcut modifiers lifted, then restore them before forwarding the shortcut.
    fn send_ime_changes(&mut self, changes: Vec<InputEvent>) -> bool {
        self.keys
            .ime_edges(changes)
            .all(|edge| self.send_edge(edge))
    }

    /// Focus loss, revoke, close: nothing stays pressed on the host.
    fn release_all(&mut self) {
        #[cfg(target_os = "macos")]
        if let Some(tap) = &self.shortcuts.tap {
            tap.cancel();
        }
        self.pending_move = None;
        self.keys.release_all();
        self.buttons_down.clear();
        if self.model.perms.contains(Permissions::INPUT) {
            let _ = try_input(&self.input, InputEvent::ReleaseAll);
        }
    }

    fn end_session(&mut self, el: &ActiveEventLoop) {
        self.focused = false;
        self.release_all();
        // the command channel closing (App dropped) also ends the session if this send cannot queue
        let _ = self.commands.try_send(ViewerCommand::Close);
        el.exit();
    }

    /// Same target, same choices, same window: a new session through the launch path.
    fn reconnect(&mut self, automatic: bool) {
        let Some(r) = self.reconnect.as_mut() else {
            return;
        };
        let h = r(self.spent, (self.model.clip_send, self.model.clip_recv));
        self.session_gen += 1;
        self.connection_gen += 1;
        self.preferences_key = None;
        self.granted_at = None;
        self.auto_dial_reason = self.model.closed.filter(|_| automatic);
        self.ime = ime::Ime::default();
        (
            self.input,
            self.commands,
            self.clipboard_sync,
            self.frames,
            self.stats,
            self.remote_cursor,
        ) = attach(&self.proxy, h, self.connection_gen);
        // stays set: a one-time password, once spent, is never offered again from this window
        self.book.0.clone_from(&self.target);
        let (zoom, unattended) = (self.model.zoom, self.model.unattended);
        // the user's clipboard switches carry over (the new session starts with them)
        let (clip_send, clip_recv) = (self.model.clip_send, self.model.clip_recv);
        self.model = Model {
            zoom,
            clip_send,
            clip_recv,
            preference_failed_at: self.model.preference_failed_at,
            phase_at: self.now(),
            can_reconnect: true,
            auto_dial: automatic,
            ..Model::new(self.title.clone(), unattended)
        };
        self.dropped = None;
        (self.frame, self.uploaded, self.cursor_tex) = (None, None, None);
    }

    fn cancel_reconnect(&mut self) {
        self.retry = Retry::default();
        self.granted_at = None;
        self.model.auto_reconnect_at = None;
        if let Some(reason) = self.auto_dial_reason.take() {
            // Cancel even if the dial completes at the same moment. Ignore that attempt's
            // late events and leave its previous disconnect card available for a manual retry.
            self.connection_gen += 1;
            let _ = self.commands.try_send(ViewerCommand::Close);
            (self.commands, _) = mpsc::channel(1);
            self.model.auto_dial = false;
            self.model.closed = Some(reason);
        }
    }

    fn toggle_fullscreen(&self) {
        if let Some(w) = &self.win {
            let on = w.window.fullscreen().is_none();
            w.window
                .set_fullscreen(on.then_some(Fullscreen::Borderless(None)));
        }
    }

    /// A whole selection occupies one command slot, even for large drops.
    fn send_files(&mut self, paths: Vec<std::path::PathBuf>) {
        if !paths.is_empty()
            && self
                .commands
                .try_send(ViewerCommand::SendFiles(paths))
                .is_err()
        {
            self.model.notice = Some((self.chrome.s.send_queue_full.to_owned(), self.now()));
        }
    }

    /// OS file (or folder) dialog off the event loop (the picture keeps updating); picks come
    /// back as `UserEvent::Picked`.
    fn pick_files(&mut self, folder: bool) {
        if std::mem::replace(&mut self.picking, true) {
            return;
        }
        #[cfg(target_os = "macos")]
        self.sync_shortcuts();
        let mut dialog = rfd::AsyncFileDialog::new();
        if let Some(w) = &self.win {
            dialog = dialog.set_parent(&*w.window);
        }
        type Pick = std::pin::Pin<Box<dyn Future<Output = Option<Vec<rfd::FileHandle>>> + Send>>;
        let picked: Pick = if folder {
            let f = dialog.pick_folder();
            Box::pin(async move { f.await.map(|f| vec![f]) })
        } else {
            Box::pin(dialog.pick_files())
        };
        let (proxy, session) = (self.proxy.clone(), self.session_gen);
        std::thread::spawn(move || {
            let files = pollster::block_on(picked).unwrap_or_default();
            let paths = files.iter().map(|f| f.path().to_owned()).collect();
            let _ = proxy.send_event(UserEvent::Picked(session, paths));
        });
    }

    fn create_window(&mut self, el: &ActiveEventLoop) -> eframe::Result<()> {
        let attrs = Window::default_attributes()
            .with_title(self.title.clone())
            .with_inner_size(LogicalSize::new(1280.0, 800.0))
            .with_min_inner_size(LogicalSize::new(480.0, 320.0))
            .with_window_icon({
                let i = crate::app_icon();
                egui_winit::winit::window::Icon::from_rgba(i.rgba, i.width, i.height).ok()
            })
            // accesskit wants the adapter before the window is shown
            .with_visible(false);
        let window = Arc::new(el.create_window(attrs).map_err(eframe::Error::Winit)?);
        let build = |setup| -> eframe::Result<Painter> {
            let wgpu_cfg = egui_wgpu::WgpuConfiguration {
                wgpu_setup: setup,
                ..Default::default()
            };
            let mut painter = pollster::block_on(Painter::new(
                self.ctx.clone(),
                wgpu_cfg,
                false,
                egui_wgpu::RendererOptions::default(),
            ));
            pollster::block_on(painter.set_window(ViewportId::ROOT, Some(window.clone())))
                .map_err(eframe::Error::Wgpu)?;
            Ok(painter)
        };
        let fallback = || egui_wgpu::WgpuSetup::from_display_handle(el.owned_display_handle());
        let data = &self.book.1.data;
        #[cfg(windows)]
        let painter = crate::gpu::with_fallback(
            pollster::block_on(crate::gpu::dx12(Some(window.clone()), data)),
            |preferred| {
                if let Some(dx12) = preferred {
                    let painter = build(dx12.setup)?;
                    crate::gpu::check_surface(&dx12.failed)?;
                    Ok(painter)
                } else {
                    build(fallback())
                }
            },
            || {
                crate::gpu::diagnostic(
                    data,
                    format_args!("role=view DX12 surface initialization failed; retrying"),
                )
            },
            &std::cell::Cell::new(false),
        )?;
        #[cfg(not(windows))]
        let painter = build(fallback())?;
        let rs = painter
            .render_state()
            .ok_or_else(|| eframe::Error::AppCreation("wgpu render state missing".into()))?;
        let size = window.inner_size();
        crate::gpu::selected(&rs, data, "view", size.width, size.height);
        let r = render::I420Renderer::new(&rs.device, rs.target_format);
        rs.renderer.write().callback_resources.insert(r);

        let mut state = egui_winit::State::new(
            self.ctx.clone(),
            ViewportId::ROOT,
            el,
            Some(window.scale_factor() as f32),
            el.system_theme(),
            painter.max_texture_side(),
        );
        state.init_accesskit(el, &window, self.proxy.clone());
        let dark = match self.theme {
            rc_store::Theme::Dark => true,
            rc_store::Theme::Light => false,
            rc_store::Theme::System => window.theme() != Some(WinTheme::Light),
        };
        self.chrome.p = if dark {
            crate::design::DARK
        } else {
            crate::design::LIGHT
        };
        // keys go out as physical HID usages; IME is switched on while controlling (sync_ime)
        window.set_ime_allowed(false);
        window.set_visible(true);
        self.win = Some(Win {
            window,
            state,
            painter,
        });
        Ok(())
    }

    fn cancel_transfer(&mut self, command: ViewerCommand) {
        if self.commands.try_send(command).is_err() {
            self.on_viewer_event(ViewerEvent::CancelRejected);
        }
    }

    fn on_viewer_event(&mut self, ev: ViewerEvent) {
        let now = self.now();
        match ev {
            ViewerEvent::Phase(p) => {
                self.spent |= !matches!(p, ConnectPhase::Dialing);
                self.model.phase = p;
                self.model.phase_at = now;
            }
            ViewerEvent::Granted {
                permissions,
                host_label,
                host_fingerprint,
                host_keyboard,
                screen_drop,
                displays,
                active,
                preferences,
                capture_preferences,
                sound_supported,
                ..
            } => {
                // convenience data only; an unreadable book stays untouched
                let (target, paths) = &self.book;
                let _ = rc_store::book::update_book(paths, |b| {
                    b.note_fingerprint(target, &host_fingerprint)
                });
                self.model.granted = true;
                self.model.screen_drop = screen_drop;
                self.granted_at = Some(now);
                self.auto_dial_reason = None;
                self.model.auto_dial = false;
                self.model.perms = permissions;
                self.model.sound_supported = sound_supported;
                self.model.shortcut_direction = shortcut_map::Direction::between(
                    rc_core::KeyboardFamily::local(),
                    host_keyboard,
                );
                self.preferences_key = preferences.map(|(key, _)| key);
                let edits = self
                    .shortcut_edits
                    .filter(|(key, _)| Some(*key) == self.preferences_key)
                    .map(|(_, options)| options);
                self.model.translate_shortcuts = edits.map_or_else(
                    || preferences.is_none_or(|(_, prefs)| prefs.translate_shortcuts),
                    |options| options.translate,
                );
                self.model.sound_requested = false;
                self.model.sound_status = rc_core::SoundStatus::Ready;
                self.model.sound =
                    preferences.map_or_else(Default::default, |(_, prefs)| prefs.sound);
                if !host_label.is_empty() {
                    self.model.peer = host_label;
                }
                self.model.display = active;
                self.model.displays = displays;
                #[cfg(target_os = "macos")]
                {
                    self.model.forward_system_shortcuts = edits.map_or_else(
                        || preferences.is_none_or(|(_, prefs)| prefs.forward_system_shortcuts),
                        |options| options.forward,
                    );
                }
                self.capture_preferences = capture_preferences;
                if let Some((_, prefs)) = preferences {
                    self.preferred_display = prefs.display;
                    self.model.quality = prefs.quality;
                    self.model.zoom = if prefs.actual_size {
                        Zoom::Actual
                    } else {
                        Zoom::Fit
                    };
                    if !capture_preferences && prefs.quality != QualityPreset::Auto {
                        let _ = self
                            .commands
                            .try_send(ViewerCommand::SetQuality(prefs.quality));
                    }
                }
                self.sync_display(Some(active));
            }
            ViewerEvent::PermissionsChanged(p) => {
                self.model.perms = p;
                self.model.control_requested = false;
                self.model.sound_requested = false;
                self.model.clip_requested = false;
                self.model.files_requested = false;
                if !p.contains(Permissions::INPUT) {
                    // rc-viewer closes the input stream with ReleaseAll; drop local state to match
                    self.keys.release_all();
                    self.buttons_down.clear();
                    self.pending_move = None;
                    self.ime = ime::Ime::default();
                }
            }
            ViewerEvent::Sound(status) => self.model.sound_status = status,
            ViewerEvent::DisplaysChanged(ds) => {
                if ds != self.model.displays {
                    self.model.displays = ds;
                    self.sync_display(None);
                }
            }
            ViewerEvent::CancelRejected => {
                self.model.notice = Some((self.chrome.s.cancel_rejected.into(), now));
            }
            ViewerEvent::Notice(n) => self.model.notice = Some((n, now)),
            ViewerEvent::HostNotice { code, text } => {
                self.model.notice = Some((ui::host_notice(self.chrome.s, code, &text), now));
            }
            ViewerEvent::SecureDesktop => self.model.secure_desktop = true,
            ViewerEvent::NoDisplay => {
                self.model.notice = Some((self.chrome.s.no_display.to_owned(), now));
            }
            ViewerEvent::ClipboardFiles(status) => {
                let index = usize::from(status.direction == DataDirection::HostToViewer);
                self.model.clip_transfers[index] = Some((status, now));
            }
            ViewerEvent::ClipFilesSkipped(reason) => {
                self.model.notice =
                    Some(((self.chrome.s.clipboard_skipped)(reason).to_owned(), now));
            }
            ViewerEvent::ClipFilesOverLimit => {
                self.model.notice = Some((self.chrome.s.clip_files_over_limit.to_owned(), now));
            }
            ViewerEvent::SignInService { .. } | ViewerEvent::ReturnedToApp => {
                if let ViewerEvent::SignInService { target, locked } = ev {
                    if locked {
                        self.model.notice = Some((self.chrome.s.signin_handoff.to_owned(), now));
                    }
                    // The service has its own address-book entry.
                    self.model.signin_service = true;
                    self.model.return_to_app = false;
                    self.book.0 = target;
                } else {
                    self.model.signin_service = false;
                    self.model.return_to_app = false;
                    self.book.0.clone_from(&self.target);
                    self.model.notice = None;
                    self.model.return_failure = None;
                }
                self.session_gen += 1;
                self.model.clip_transfers = [None, None];
                self.ime = ime::Ime::default();
                // A new session: control waits for its first frame and its own grant.
                self.release_all();
                self.model.granted = false;
                self.model.has_frame = false;
                self.model.secure_desktop = false;
                self.model.perms = Permissions::empty();
                self.model.sound_supported = false;
                self.model.shortcut_direction = None;
                self.preferences_key = None;
                self.frame = None;
                self.uploaded = None;
            }
            ViewerEvent::ServiceDesktop { .. } => {}
            ViewerEvent::ReturnToAppAvailable(available) => self.model.return_to_app = available,
            ViewerEvent::ReturnToAppFailed { reason, detail } => {
                let reason = ui::close_text(self.chrome.s, None, reason);
                self.model.return_failure = Some(match detail {
                    Some(detail) => format!("{reason}\n{detail}"),
                    None => reason,
                });
            }
            ViewerEvent::Transfer(i) => {
                let incoming = i.direction == DataDirection::HostToViewer;
                if self.model.transfers.update(i, FINISHED_KEPT) && incoming {
                    // Something arriving from the host opens the panel so it is seen.
                    self.model.files_open = true;
                }
            }
            ViewerEvent::ServiceKeyUnknown => {
                if self.model.granted {
                    self.model.notice = Some((self.chrome.s.service_key_unknown.to_owned(), now));
                } else {
                    self.model.service_key_unknown = true;
                }
            }
            ViewerEvent::Closed(r) => {
                self.model.clip_transfers = [None, None];
                self.release_all();
                self.ime = ime::Ime::default();
                self.model.closed = Some(r);
                self.auto_dial_reason = None;
                self.model.auto_dial = false;
                self.model.auto_reconnect_at = self
                    .reconnect
                    .as_ref()
                    .and_then(|_| self.retry.schedule(r, self.granted_at, now));
            }
        }
    }

    fn save_preferences(&self, change: preferences::Change) {
        if let Some(key) = self.preferences_key {
            let _ = self.preference_writes.send((key, change));
        }
    }

    fn save_shortcut_preferences(&mut self, change: preferences::Change) {
        if let Some(key) = self.preferences_key {
            self.shortcut_edits = Some((
                key,
                ShortcutOptions {
                    translate: self.model.translate_shortcuts,
                    #[cfg(target_os = "macos")]
                    forward: self.model.forward_system_shortcuts,
                },
            ));
        }
        self.save_preferences(change);
    }

    fn sync_display(&mut self, active: Option<rc_core::DisplayId>) {
        if !self.model.perms.contains(Permissions::VIEW) {
            return;
        }
        let displays = &self.model.displays;
        self.model.remembered_monitor_missing = self
            .preferred_display
            .is_some_and(|g| g.find(displays).is_none());
        let active_on_new_host = active
            .filter(|_| self.capture_preferences)
            .and_then(|id| displays.iter().find(|d| d.id == id));
        let Some(d) = active_on_new_host
            .or_else(|| rc_core::choose_display(displays, self.preferred_display))
        else {
            return;
        };
        if !self.capture_preferences && active != Some(d.id) {
            let _ = self.commands.try_send(ViewerCommand::SelectDisplay(d.id));
        }
        if self.preferred_display.is_none() {
            let geometry = d.geometry();
            self.preferred_display = Some(geometry);
            self.save_preferences(preferences::Change::Display(geometry, true));
        }
    }

    fn tick_reconnect(&mut self) {
        let now = self.now();
        if self.model.auto_reconnect_at.is_some_and(|at| now >= at) {
            self.model.auto_reconnect_at = None;
            if self.retry.before_deadline(now) {
                self.reconnect(true);
            }
        }
        if self.model.auto_dial && !self.retry.before_deadline(now) {
            self.cancel_reconnect();
        }
    }

    fn paint(&mut self, el: &ActiveEventLoop) {
        self.tick_reconnect();
        #[cfg(target_os = "macos")]
        self.sync_shortcuts();
        self.model.stats = self.stats.borrow().clone();
        // the OS (or its own shortcut) may leave full screen too
        if let Some(w) = &self.win {
            self.model.fullscreen = w.window.fullscreen().is_some();
        }
        let mut display_changed = false;
        if let Some(f) = self.frames.borrow().clone() {
            display_changed = self
                .frame
                .as_ref()
                .is_some_and(|old| old.display != f.display);
            self.model.has_frame = true;
            if let Some(reason) = self.model.return_failure.take() {
                self.model.notice = Some((reason, self.now()));
            }
            // input goes to the display the user sees (host drops pointer events for others)
            self.model.display = f.display;
            self.frame = Some(f);
        }
        let Some(w) = self.win.as_ref() else { return };
        let size = w.window.inner_size();
        if !crate::gpu::drawable(size.width, size.height) {
            return;
        }
        let upload = match (&self.frame, &self.uploaded) {
            (Some(f), Some(u)) if Arc::ptr_eq(f, u) => None,
            (f, _) => f.clone(),
        };
        if upload.is_some() {
            self.uploaded = upload.clone();
        }
        let (moving, panned) = self.tick_pan(display_changed);
        let now = self.now();
        if panned || self.pan_grab.is_some() {
            self.pan_active_at = Some(now);
        }
        let pan_wake = moving.then_some(Duration::from_millis(16));
        let bars = self.scrollbars();
        let (opacity, scrollbar_wake) =
            scrollbars::presentation(self.pan_active_at, now, self.chrome.pan_easing());
        let geo = self.geometry();
        let sprite = self.cursor_sprite();
        let show_video = self.model.granted && self.model.closed.is_none();
        let Some(w) = self.win.as_mut() else { return };
        let ppp = egui_winit::pixels_per_point(&self.ctx, &w.window);
        let logical_rect = |r: geometry::VideoRect| {
            egui::Rect::from_min_size(
                egui::pos2(r.x as f32 / ppp, r.y as f32 / ppp),
                egui::vec2(r.w as f32 / ppp, r.h as f32 / ppp),
            )
        };
        let video = geo.filter(|_| show_video).map(|(r, win, _)| {
            let (visible, crop) = r.viewport(win);
            (logical_rect(visible), crop)
        });
        let raw = w.state.take_egui_input(&w.window);
        let (mut acts, mut chrome_wake) = (Vec::new(), None);
        let (chrome, model) = (&mut self.chrome, &self.model);
        let preedit = (!self.ime.overlay().is_empty())
            .then(|| self.cursor.map(|(x, y)| (x as f32 / ppp, y as f32 / ppp)))
            .flatten()
            .map(|(x, y)| (egui::pos2(x + 16.0, y + 20.0), self.ime.overlay()));
        let mut out = self.ctx.run_pass(raw, |ctx| {
            (acts, chrome_wake) = chrome.show(ctx, model, video, upload.clone(), now);
            if let (Some((r, _, remote)), Some((tex, p, size, hot))) =
                (geo.filter(|_| show_video), sprite)
            {
                let k = egui::vec2(
                    r.w as f32 / remote.0.max(1) as f32,
                    r.h as f32 / remote.1.max(1) as f32,
                ) / ppp;
                let (x, y) = r.cursor(p, remote);
                let at = egui::pos2(x as f32 / ppp, y as f32 / ppp) - hot * k;
                let uv = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
                ctx.layer_painter(egui::LayerId::new(
                    egui::Order::Middle,
                    egui::Id::unique("remote-cursor"),
                ))
                .image(
                    tex,
                    egui::Rect::from_min_size(at, size * k),
                    uv,
                    egui::Color32::WHITE,
                );
            }
            scrollbars::paint(ctx, bars, ppp, opacity, chrome.p.chrome_text_secondary);
            // composition is drawn here (winit asks the app to draw preedit), next to the pointer
            if let Some((at, text)) = preedit {
                egui::Area::new(egui::Id::unique("ime-preedit"))
                    .fixed_pos(at)
                    .order(egui::Order::Foreground)
                    .interactable(false)
                    .show(ctx, |ui| {
                        egui::Frame::popup(ui.style()).show(ui, |ui| ui.label(text));
                    });
            }
        });
        w.state
            .handle_platform_output(&w.window, std::mem::take(&mut out.platform_output));
        let prims = self.ctx.tessellate(out.shapes, out.pixels_per_point);
        w.painter.paint_and_update_textures(
            ViewportId::ROOT,
            out.pixels_per_point,
            [0.0, 0.0, 0.0, 1.0],
            &prims,
            &mut out.textures_delta,
            Vec::new(),
            &w.window,
        );
        let egui_delay = out
            .viewport_output
            .get(&ViewportId::ROOT)
            .map_or(Duration::MAX, |v| v.repaint_delay);
        let delay = [chrome_wake, pan_wake, scrollbar_wake]
            .into_iter()
            .flatten()
            .fold(egui_delay, Duration::min);
        self.wake = Instant::now().checked_add(delay);
        self.sync_ime();
        for a in acts {
            match a {
                Action::End | Action::CloseWindow => self.end_session(el),
                Action::RequestControl => {
                    self.model.control_requested = true;
                    let p = Permissions::VIEW | Permissions::INPUT;
                    let _ = self.commands.try_send(ViewerCommand::RequestPermissions(p));
                }
                Action::RequestSound => {
                    if self
                        .commands
                        .try_send(ViewerCommand::RequestPermissions(Permissions::AUDIO))
                        .is_ok()
                    {
                        self.model.sound_requested = true;
                    }
                }
                Action::SetSound(preferences, retry) => {
                    if self
                        .commands
                        .try_send(ViewerCommand::SetSound { preferences, retry })
                        .is_ok()
                    {
                        self.model.sound = preferences;
                        self.save_preferences(preferences::Change::Sound(preferences));
                    }
                }
                #[cfg(target_os = "macos")]
                Action::SetSystemShortcuts(on) => {
                    self.model.forward_system_shortcuts = on;
                    if on {
                        self.resume_shortcuts();
                    }
                    self.save_shortcut_preferences(preferences::Change::SystemShortcuts(on));
                }
                #[cfg(target_os = "macos")]
                Action::ShortcutSettings => {
                    if !self.model.shortcut_accessibility {
                        rc_input::ask_accessibility_once();
                    }
                    let pane = if self.model.shortcut_accessibility {
                        "Privacy_ListenEvent"
                    } else {
                        "Privacy_Accessibility"
                    };
                    std::thread::spawn(move || {
                        let _ = std::process::Command::new("open")
                            .arg(format!(
                                "x-apple.systempreferences:com.apple.preference.security?{pane}"
                            ))
                            .status();
                    });
                }
                Action::SetShortcutTranslation(on) => {
                    self.model.translate_shortcuts = on;
                    self.save_shortcut_preferences(preferences::Change::ShortcutTranslation(on));
                }
                Action::ToggleZoom => {
                    self.model.zoom = match self.model.zoom {
                        Zoom::Fit => Zoom::Actual,
                        Zoom::Actual => Zoom::Fit,
                    };
                    self.pan_active_at = None;
                    self.pan_grab = None;
                    let actual_size = self.model.zoom == Zoom::Actual;
                    self.save_preferences(preferences::Change::ActualSize(actual_size));
                }
                Action::RequestClipboard | Action::RequestFiles => {
                    let want = if a == Action::RequestClipboard {
                        self.model.clip_requested = true;
                        ui::CLIP
                    } else {
                        self.model.files_requested = true;
                        ui::FILES
                    };
                    let p = self.model.perms | Permissions::VIEW | want;
                    let _ = self.commands.try_send(ViewerCommand::RequestPermissions(p));
                }
                Action::ToggleClipSend | Action::ToggleClipRecv => {
                    let m = &mut self.model;
                    if a == Action::ToggleClipSend {
                        m.clip_send = !m.clip_send;
                    } else {
                        m.clip_recv = !m.clip_recv;
                    }
                    self.clipboard_sync
                        .send_replace(Some((m.clip_send, m.clip_recv)));
                }
                Action::ToggleFiles => self.model.files_open = !self.model.files_open,
                Action::SecureAttention => {
                    let _ = self.commands.try_send(ViewerCommand::SecureAttention);
                }
                Action::SendFile(p) => {
                    let _ = self.commands.try_send(ViewerCommand::SendFile(p));
                }
                Action::CancelClipboardFiles { direction, seq } => {
                    self.cancel_transfer(ViewerCommand::CancelClipboardFiles { direction, seq });
                }
                Action::CancelTransfer(id) => {
                    self.cancel_transfer(ViewerCommand::CancelTransfer(id))
                }
                Action::PickFiles => self.pick_files(false),
                Action::PickFolder => self.pick_files(true),
                Action::OpenReceived => {
                    if let Some(d) = &self.receive_dir {
                        // nothing received yet: an empty folder, not the file manager's error
                        let _ = std::fs::create_dir_all(d);
                        crate::screens::display::open_folder(d);
                    }
                }
                Action::ToggleFullscreen => self.toggle_fullscreen(),
                Action::Reconnect => self.reconnect(false),
                Action::CancelReconnect => self.cancel_reconnect(),
                Action::ReturnToApp => {
                    let _ = self.commands.try_send(ViewerCommand::ReturnToApp);
                }
                Action::SelectDisplay(d) => {
                    // nothing stays pressed on the old display (the host releases too)
                    self.release_all();
                    let _ = self.commands.try_send(ViewerCommand::SelectDisplay(d));
                    if let Some(display) =
                        self.model.displays.iter().find(|display| display.id == d)
                    {
                        let geometry = display.geometry();
                        self.preferred_display = Some(geometry);
                        self.model.remembered_monitor_missing = false;
                        self.save_preferences(preferences::Change::Display(geometry, false));
                    }
                }
                Action::CycleQuality => {
                    use QualityPreset::*;
                    let q = match self.model.quality {
                        Auto => Responsive,
                        Responsive => Balanced,
                        Balanced => Sharp,
                        Sharp => Auto,
                    };
                    self.model.quality = q;
                    let _ = self.commands.try_send(ViewerCommand::SetQuality(q));
                    self.save_preferences(preferences::Change::Quality(q));
                }
            }
            self.request_redraw();
        }
        #[cfg(target_os = "macos")]
        self.sync_shortcuts();
    }

    fn request_redraw(&self) {
        if let Some(w) = &self.win {
            w.window.request_redraw();
        }
    }

    /// Mouse/keyboard -> host. Returns true when the event was taken for the host (egui must not see it).
    fn forward(&mut self, ev: &WindowEvent) -> bool {
        let control = self.control();
        let over_ui = self.ctx.is_pointer_over_egui();
        match ev {
            WindowEvent::CursorMoved { position, .. } => {
                let point = (position.x, position.y);
                self.cursor = Some(point);
                if let Some((axis, grab)) = self.pan_grab {
                    if let Some(bar) = self.scrollbars()[axis] {
                        self.pan.offset[axis] = bar.offset(point, grab);
                    }
                    self.request_redraw();
                    return true;
                }
                if self.ime_on
                    && let Some(w) = &self.win
                {
                    // IME candidate window next to the pointer
                    let size = egui_winit::winit::dpi::PhysicalSize::new(1, 1);
                    w.window.set_ime_cursor_area(*position, size);
                }
                if control && !over_ui {
                    self.pending_move = self.remote_point().map(|(x, y)| InputEvent::PointerAbs {
                        display: self.model.display,
                        x,
                        y,
                    });
                }
                false
            }
            WindowEvent::CursorLeft { .. } => {
                self.cursor = None;
                self.pan.stop();
                false
            }
            WindowEvent::MouseInput { state, button, .. } => {
                use egui_winit::winit::event::MouseButton as B;
                if *button == B::Left {
                    if *state == ElementState::Released && self.pan_grab.take().is_some() {
                        self.pan_active_at = Some(self.now());
                        self.request_redraw();
                        return true;
                    }
                    if *state == ElementState::Pressed
                        && !over_ui
                        && self.buttons_down.is_empty()
                        && let Some(point) = self.cursor
                    {
                        let now = self.now();
                        let (opacity, _) = scrollbars::presentation(
                            self.pan_active_at,
                            now,
                            self.chrome.pan_easing(),
                        );
                        if let Some((bar, grab)) =
                            scrollbars::grab(self.scrollbars(), point, opacity)
                        {
                            self.pan_grab = Some((bar.axis, grab));
                            self.pan_active_at = Some(now);
                            self.pan.stop();
                            self.pending_move = None;
                            self.request_redraw();
                            return true;
                        }
                    }
                }
                let b = match button {
                    B::Left => MouseButton::Left,
                    B::Right => MouseButton::Right,
                    B::Middle => MouseButton::Middle,
                    B::Back => MouseButton::Back,
                    B::Forward => MouseButton::Forward,
                    B::Other(_) => return false,
                };
                if *state == ElementState::Released {
                    // always release what we pressed, even outside the picture
                    if self.buttons_down.remove(&b) {
                        self.send_edge(InputEvent::Button {
                            button: b,
                            down: false,
                        });
                        return true;
                    }
                    return false;
                }
                // letterbox / toolbar clicks are never sent
                let Some((x, y)) = self.remote_point().filter(|_| control && !over_ui) else {
                    return false;
                };
                // a click into the picture takes keyboard focus back from the toolbar
                self.ctx.memory_mut(|m| {
                    if let Some(id) = m.focused() {
                        m.surrender_focus(id);
                    }
                });
                self.pending_move = Some(InputEvent::PointerAbs {
                    display: self.model.display,
                    x,
                    y,
                });
                let modifiers = self.keys.pointer();
                if self.send_edges(modifiers) {
                    self.buttons_down.insert(b);
                    self.send_edge(InputEvent::Button {
                        button: b,
                        down: true,
                    });
                }
                true
            }
            WindowEvent::MouseWheel { delta, .. } => {
                if !control || over_ui || self.remote_point().is_none() {
                    return false;
                }
                // 120 = 1 notch, dy > 0 = up, dx > 0 = right (rc-input convention)
                let (dx, dy) = match delta {
                    MouseScrollDelta::LineDelta(x, y) => ((-x * 120.0) as i32, (y * 120.0) as i32),
                    // shortcut: 50 px per notch guess for touchpads; tune with real devices
                    MouseScrollDelta::PixelDelta(p) => {
                        ((-p.x * 120.0 / 50.0) as i32, (p.y * 120.0 / 50.0) as i32)
                    }
                };
                if dx != 0 || dy != 0 {
                    let modifiers = self.keys.pointer();
                    if self.send_edges(modifiers) {
                        let _ = try_input(&self.input, InputEvent::Scroll { dx, dy });
                    }
                }
                true
            }
            WindowEvent::KeyboardInput {
                event,
                is_synthetic,
                ..
            } => {
                let usage = match event.physical_key {
                    PhysicalKey::Code(code) => keymap::hid_usage(code),
                    PhysicalKey::Unidentified(_) => None,
                };
                let down = event.state == ElementState::Pressed;
                if local_ime_key(usage, &event.logical_key, event.location, down, &self.keys) {
                    return true;
                }
                let Some(usage) = usage else {
                    return false;
                };
                // F11 belongs to the viewer unless it is part of a translated chord.
                if event.physical_key == PhysicalKey::Code(KeyCode::F11)
                    && !self.keys.is_down(usage)
                    && !self.keys.translating_modifier()
                {
                    if down && !event.repeat {
                        self.toggle_fullscreen();
                    }
                    return true;
                }
                self.forward_key(
                    usage,
                    down,
                    event.repeat,
                    *is_synthetic,
                    &event.logical_key,
                    #[cfg(target_os = "macos")]
                    None,
                )
            }
            WindowEvent::Ime(ev) => {
                if !control || self.local_keyboard() {
                    return false; // egui's own text fields
                }
                if self.keys.switching() {
                    return true;
                }
                let changes = self.ime.on_event(ev);
                self.send_ime_changes(changes);
                #[cfg(target_os = "macos")]
                if let egui_winit::winit::event::Ime::Commit(committed) = ev
                    && let Some(w) = &self.win
                    && let Some(usage) = ime::macos_commit_key(&w.window)
                {
                    self.ime.expect_macos_return_release(usage, committed);
                }
                self.request_redraw(); // preedit overlay
                true
            }
            _ => false,
        }
    }

    fn forward_key(
        &mut self,
        usage: u16,
        down: bool,
        repeat: bool,
        synthetic: bool,
        logical_key: &Key,
        #[cfg(target_os = "macos")] captured: Option<shortcuts::CapturedModifiers>,
    ) -> bool {
        let control = self.control();
        if !down {
            let sent_down = self.keys.is_down(usage);
            if control && !synthetic && !self.local_keyboard() {
                let recovered = self.ime.released(usage, sent_down);
                if !recovered.is_empty() {
                    self.send_edges(recovered);
                    return true;
                }
            }
            if sent_down {
                let edges = self.keys.key(usage, down, self.translation());
                self.send_edges(edges);
                return true;
            }
            return false;
        }
        // focused toolbar keeps local keys (Tab/Enter navigation); synthetic = keys held at focus-in
        if !control || synthetic || self.local_keyboard() {
            return false;
        }
        // host OS generates its own auto-repeat
        if repeat {
            return true;
        }
        // composing keys stay with the local IME (only its commit is sent)
        if !matches!(logical_key, Key::Named(NamedKey::Process)) {
            self.ime.observed_press(usage);
        }
        let shortcut = self.keys.shortcut_held();
        #[cfg(target_os = "macos")]
        let shortcut = shortcut || captured.is_some();
        if !shortcut && self.ime.swallow(usage, logical_key) {
            return true;
        }
        if ime::is_modifier(usage) || shortcut {
            let changes = self.ime.before_shortcut();
            if !self.send_ime_changes(changes) {
                return true;
            }
        }
        let was_switching = self.keys.switching();
        let direction = self.translation();
        #[cfg(target_os = "macos")]
        let edges = if let Some(modifiers) = captured {
            self.keys
                .captured_down(usage, modifiers, direction, shortcut_tap::modifier_held)
        } else {
            self.keys.key(usage, down, direction)
        };
        #[cfg(not(target_os = "macos"))]
        let edges = self.keys.key(usage, down, direction);
        self.send_edges(edges);
        if self.keys.switching() && !was_switching {
            self.ime = ime::Ime::default();
            self.request_redraw();
        }
        true
    }
}

impl ApplicationHandler<UserEvent> for App {
    fn resumed(&mut self, el: &ActiveEventLoop) {
        if self.win.is_none()
            && let Err(e) = self.create_window(el)
        {
            self.result = Err(e);
            self.end_session(el);
        }
    }

    fn new_events(&mut self, _el: &ActiveEventLoop, cause: StartCause) {
        if matches!(cause, StartCause::ResumeTimeReached { .. }) {
            self.wake = None;
            self.tick_reconnect();
            self.request_redraw();
        }
    }

    fn user_event(&mut self, el: &ActiveEventLoop, ev: UserEvent) {
        #[cfg(target_os = "macos")]
        self.drain_shortcuts();
        match ev {
            UserEvent::Wake => {}
            UserEvent::PreferenceSaveFailed => {
                self.model.preference_failed_at = Some(self.now());
            }
            // the same way as files dropped on the window (only while granted)
            UserEvent::Picked(session, paths) => {
                self.picking = false;
                // picked for a session that has since ended: never sent to the new one
                if session == self.session_gen
                    && self.model.perms.contains(Permissions::FILE_VIEWER_TO_HOST)
                {
                    self.send_files(paths);
                }
            }
            UserEvent::Viewer(generation, ev) => {
                if generation != self.connection_gen {
                    return;
                }
                self.on_viewer_event(ev);
                // B11-TAILACL: nothing to show here; the app's connect sheet asks for the OTP
                // not from the sign-in service: an OTP typed for the app is never valid there
                if self.model.closed == Some(CloseReason::OtpRequired) && !self.model.signin_service
                {
                    return self.end_session(el);
                }
            }
            UserEvent::AccessKit(e) => {
                use egui_winit::accesskit_winit::WindowEvent as A;
                let Some(w) = self.win.as_mut() else { return };
                match e.window_event {
                    A::InitialTreeRequested => self.ctx.enable_accesskit(),
                    A::ActionRequested(r) => w.state.on_accesskit_action_request(r),
                    A::AccessibilityDeactivated => self.ctx.disable_accesskit(),
                }
            }
        }
        #[cfg(target_os = "macos")]
        self.sync_shortcuts();
        self.request_redraw();
    }

    fn window_event(&mut self, el: &ActiveEventLoop, _id: WindowId, ev: WindowEvent) {
        #[cfg(target_os = "macos")]
        {
            self.drain_shortcuts();
            // before this event: winit does not report the release of a modifier it never saw
            self.release_recovered_modifiers();
            if let WindowEvent::KeyboardInput {
                event,
                is_synthetic: false,
                ..
            } = &ev
                && event.physical_key == PhysicalKey::Code(KeyCode::Escape)
            {
                if event.state == ElementState::Released {
                    if std::mem::take(&mut self.shortcuts.escape_down) {
                        return;
                    }
                } else if event.repeat {
                    if self.shortcuts.escape_down {
                        return;
                    }
                } else {
                    self.shortcuts.escape_down = self.control()
                        && self
                            .win
                            .as_ref()
                            .is_some_and(|w| shortcut_tap::local_escape(&w.window));
                    if self.shortcuts.escape_down {
                        self.shortcuts.paused = true;
                        self.release_all();
                        return;
                    }
                }
            }
        }
        if let Some(trace) = &mut self.ime_trace {
            trace.event(&ev);
        }
        match &ev {
            WindowEvent::CloseRequested | WindowEvent::Destroyed => return self.end_session(el),
            WindowEvent::Focused(f) => {
                #[cfg(target_os = "macos")]
                if *f && !self.focused {
                    self.shortcuts.next_check = None;
                    self.resume_shortcuts();
                }
                self.focused = *f;
                if !f {
                    self.pan_grab = None;
                    self.release_all();
                }
                self.sync_ime();
                #[cfg(target_os = "macos")]
                self.sync_shortcuts();
            }
            WindowEvent::Resized(size) => {
                if let (Some(w), Some(wd), Some(ht)) = (
                    self.win.as_mut(),
                    NonZeroU32::new(size.width),
                    NonZeroU32::new(size.height),
                ) {
                    w.painter.on_window_resized(ViewportId::ROOT, wd, ht);
                }
            }
            WindowEvent::RedrawRequested => return self.paint(el),
            // V3: a file dropped on the window goes to the host (only while granted)
            WindowEvent::DroppedFile(path)
                if self.model.perms.contains(Permissions::FILE_VIEWER_TO_HOST) =>
            {
                let mut batch = DropBatch::route(self.dropped.take(), || self.screen_drop_point());
                match &mut batch {
                    DropBatch::Screen(_, paths) => paths.push(path.clone()),
                    DropBatch::Panel(paths) => {
                        self.model.files_open = true;
                        paths.push(path.clone());
                    }
                }
                self.dropped = Some(batch);
            }
            _ => {}
        }
        if self.forward(&ev) {
            return;
        }
        if let Some(w) = self.win.as_mut()
            && w.state.on_window_event(&w.window, &ev).repaint
        {
            w.window.request_redraw();
        }
    }

    fn about_to_wait(&mut self, el: &ActiveEventLoop) {
        #[cfg(target_os = "macos")]
        {
            self.drain_shortcuts();
            self.release_recovered_modifiers();
            self.sync_shortcuts();
        }
        if let Some(trace) = &mut self.ime_trace {
            trace.end_batch();
        }
        match self.dropped.take() {
            Some(DropBatch::Panel(paths)) => self.send_files(paths),
            Some(DropBatch::Screen(at, paths)) => {
                if self
                    .commands
                    .try_send(ViewerCommand::DropFiles { at, paths })
                    .is_err()
                {
                    self.model.notice = Some((self.chrome.s.send_queue_full.into(), self.now()));
                }
            }
            None => {}
        }
        if self.control() && !self.local_keyboard() {
            let changes = self.ime.end_batch();
            self.send_ime_changes(changes);
        } else {
            self.ime = ime::Ime::default();
        }
        // pointer moves coalesce to one per event batch
        if let Some(m) = self.pending_move.take() {
            let _ = try_input(&self.input, m);
        }
        // Retry timers also run when the OS withholds redraws from a minimized window.
        let retry_wake = self
            .model
            .auto_reconnect_at
            .or_else(|| self.retry.deadline.filter(|_| self.model.auto_dial))
            .map(|at| self.start + Duration::from_secs_f64(at));
        let wakes = self.wake.into_iter().chain(retry_wake);
        #[cfg(target_os = "macos")]
        let wakes = wakes.chain(self.shortcuts.next_check.filter(|_| self.focused));
        el.set_control_flow(match wakes.min() {
            Some(t) => ControlFlow::WaitUntil(t),
            None => ControlFlow::Wait,
        });
    }
}

#[cfg(test)]
mod keyboard_tests {
    use super::*;
    use KeyLocation::{Right, Standard};
    use NamedKey::*;

    fn edges(
        code: KeyCode,
        location: KeyLocation,
        press: NamedKey,
        release: NamedKey,
    ) -> Vec<InputEvent> {
        let usage = keymap::hid_usage(code).unwrap();
        let mut keys = shortcut_map::ShortcutMap::default();
        let mut edges = Vec::new();
        for (down, logical_key) in [(true, press), (false, release)] {
            if !local_ime_key(Some(usage), &Key::Named(logical_key), location, down, &keys) {
                edges.extend(keys.key(usage, down, None));
            }
        }
        edges
    }

    fn tap(usage: u16) -> [InputEvent; 2] {
        [
            InputEvent::Key { usage, down: true },
            InputEvent::Key { usage, down: false },
        ]
    }

    #[test]
    fn windows_hangul_on_right_alt_stays_local() {
        assert!(edges(KeyCode::AltRight, Standard, Process, HangulMode).is_empty());
    }

    #[test]
    fn windows_hanja_on_right_ctrl_stays_local() {
        assert!(edges(KeyCode::ControlRight, Standard, Process, HanjaMode).is_empty());
    }

    #[test]
    fn real_modifiers_are_forwarded() {
        assert_eq!(edges(KeyCode::AltRight, Right, Alt, Alt), tap(0xe6));
        assert_eq!(
            edges(KeyCode::AltRight, Right, AltGraph, AltGraph),
            tap(0xe6)
        );
        assert_eq!(
            edges(KeyCode::ControlRight, Right, Control, Control),
            tap(0xe4)
        );
        assert_eq!(edges(KeyCode::ShiftRight, Right, Process, Shift), tap(0xe5));
        // another IME (Japanese, Chinese) taking the press of a real modifier
        assert_eq!(edges(KeyCode::AltRight, Right, Process, Alt), tap(0xe6));
        assert_eq!(
            edges(KeyCode::ControlRight, Right, Process, Control),
            tap(0xe4)
        );
    }

    #[test]
    fn switching_logical_key_cannot_hide_a_tracked_release() {
        assert_eq!(
            edges(KeyCode::Enter, Standard, Enter, HangulMode),
            tap(0x28)
        );
    }
}

#[cfg(test)]
mod drop_tests {
    use super::DropBatch;

    #[test]
    fn later_files_keep_the_first_hit_even_for_panel_drops() {
        let panel = DropBatch::route(None, || None);
        assert!(matches!(
            DropBatch::route(Some(panel), || panic!("second hit test")),
            DropBatch::Panel(_)
        ));
        let at = rc_core::DropPoint {
            display: 1,
            x: 2,
            y: 3,
        };
        let screen = DropBatch::route(None, || Some(at));
        assert!(
            matches!(DropBatch::route(Some(screen), || panic!("second hit test")), DropBatch::Screen(p, _) if p == at)
        );
    }
}

#[cfg(test)]
mod retry_tests {
    use super::*;

    #[test]
    fn retries_only_after_grant_and_stop_at_window_end_or_kick() {
        use CloseReason::*;
        let mut retry = Retry::default();
        assert_eq!(retry.schedule(Network, None, 0.0), None);
        assert_eq!(retry.schedule(Shutdown, Some(0.0), 0.0), Some(2.0));
        assert_eq!(retry.schedule(Timeout, Some(495.0), 500.0), Some(504.0));
        assert_eq!(retry.schedule(Network, Some(598.0), 599.0), None);
        assert!(!retry.before_deadline(600.0));
        assert_eq!(retry.schedule(Network, Some(601.0), 602.0), None);
        assert_eq!(retry.schedule(Network, Some(601.0), 631.0), Some(633.0));
        assert_eq!(retry.schedule(Kicked, Some(631.0), 632.0), None);
    }
}

#[cfg(test)]
#[test]
fn input_saturation_keeps_release_all_ordered() {
    let (tx, mut rx) = mpsc::channel(2);
    let key = InputEvent::Key {
        usage: 0xe0,
        down: true,
    };
    assert!(try_input(&tx, key.clone()));
    assert!(!try_input(&tx, InputEvent::Scroll { dx: 0, dy: 1 }));
    assert!(try_input(&tx, InputEvent::ReleaseAll));
    assert!(!try_input(&tx, InputEvent::ReleaseAll));
    assert_eq!(rx.try_recv().unwrap(), key);
    assert_eq!(rx.try_recv().unwrap(), InputEvent::ReleaseAll);
}
