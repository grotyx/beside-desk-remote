//! The main eframe app: sidebar + pages (Home, address book, history, settings), connect /
//! address-book / consent sheets and the session banner.

use std::sync::Arc;
#[cfg(any(windows, target_os = "linux"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align2, CornerRadius, Id, Key, Rect, Ui, UserAttentionType, ViewportCommand, ViewportId,
    WindowLevel, pos2, vec2,
};
use rc_core::{Clock, ConnectRequest, ConsentDecision, HostCommand, HostHandle};
use rc_store::book::Book;
use tokio::sync::mpsc::error::TrySendError;

use crate::design::widgets::{self as w, Kit};
use crate::design::{self as t, DARK, LIGHT};
use crate::i18n::{self, Lang};
use crate::motion::{EASE_ENTER, MotionDriver};
use crate::screens::banner;
use crate::screens::connect::{self, ConnectOut, ConnectSheet};
use crate::screens::consent::{self, ConsentSheet};
use crate::screens::devices::{self, DevicesOut, EditOut, EditSheet};
use crate::screens::display::{self, DisplayOut};
use crate::screens::history::{self, History};
use crate::screens::home::{self, HomeOut, HomeState, RecentRow};
use crate::screens::nav::{self, Page};
use crate::screens::settings::{self, Settings, SettingsOut};
use crate::screens::signin_check;
use crate::screens::{clean_label, local_time};
use crate::tray::{Tray, TrayAction, TrayState};
use crate::{ConsentInbox, UiPorts, UpdatePort, UpdateStatus};

/// B7-SECFIX: how often Settings re-reads the Windows service state (the elevated window changes it).
const SERVICE_POLL: Duration = Duration::from_secs(2);
/// [X] during a session: how long the "sessions keep running" toast shows before the window goes.
const PUT_AWAY_AFTER: Duration = Duration::from_secs(2);
/// A session's banner window has not appeared this long: bring this window up (see
/// [`keep_banner_drawn`]); asked again at this interval.
const BANNER_RETRY: Duration = Duration::from_secs(1);

#[cfg(windows)]
#[allow(unsafe_code)]
fn show_windows(window: &egui_winit::winit::window::Window, consent_opened: bool) {
    use egui_winit::winit::window::{UserAttentionType, WindowLevel};
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, SetForegroundWindow};

    window.set_visible(true);
    window.set_minimized(false);
    if consent_opened {
        window.set_window_level(WindowLevel::AlwaysOnTop);
        window.request_user_attention(Some(UserAttentionType::Critical));
    }
    let Ok(handle) = window.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return;
    };
    let hwnd = handle.hwnd.get() as _;
    // SAFETY: hwnd is the live main window borrowed on its event-loop thread.
    let focused = unsafe { GetForegroundWindow() == hwnd || SetForegroundWindow(hwnd) != 0 };
    if !focused && !consent_opened {
        window.request_user_attention(Some(UserAttentionType::Informational));
    }
}

#[cfg(target_os = "linux")]
fn restore_x11(window: &egui_winit::winit::window::Window) {
    use egui_winit::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::ConnectionExt;

    let Ok(handle) = window.window_handle() else {
        return;
    };
    let RawWindowHandle::Xlib(handle) = handle.as_raw() else {
        return;
    };
    // On X11 winit's unminimize only sends _NET_ACTIVE_WINDOW. Mapping an iconic window
    // also requests deiconification when the WM declines to transfer keyboard focus.
    if window.is_minimized() == Some(true)
        && let Ok((conn, _)) = x11rb::connect(None)
    {
        let _ = conn.map_window(handle.window as u32);
        let _ = conn.flush();
    }
}

/// The app behind [`crate::run_main`]. Public so tests can drive it with egui_kittest
/// and a fake [`Clock`]; language, theme and motion come from `rc_store::Config`.
pub struct MainApp {
    host: Option<HostHandle>,
    inbox: Option<ConsentInbox>,
    launch_viewer: Box<dyn Fn(ConnectRequest) -> Result<(), String> + Send>,
    /// B11-TAILACL: viewers that ended needing a one-time password (their targets).
    otp_needed: Option<std::sync::mpsc::Receiver<String>>,
    clock: Arc<dyn Clock>,
    t0: Instant,
    lang: Lang,
    label: String,
    motion: MotionDriver,
    keyboard_focus: bool,
    home: HomeState,
    connect: Option<ConnectSheet>,
    consent: Option<ConsentSheet>,
    toast: Option<(String, f64)>,
    /// B12-UPDATE: the update checker; `update_toast` = say "updated" once the window shows.
    update: Option<UpdatePort>,
    update_toast: bool,
    paths: rc_store::Paths,
    page: Page,
    /// Bumped on every page change: a fresh id restarts the page entrance fade.
    page_epoch: u64,
    /// Err = book.json unreadable; shown, never overwritten.
    book: Result<Book, String>,
    book_sheet: Option<EditSheet>,
    signin_checks: Option<signin_check::Checks>,
    history: Option<History>,
    settings: Option<Settings>,
    autostart: Option<Box<dyn crate::AutostartPort>>,
    /// B7-SECFIX: the Windows service row; (port, when its state was last read).
    service: Option<(Box<dyn crate::ServicePort>, Option<std::time::Instant>)>,
    /// M2.5: connection code + router port mapping state from the host.
    reach: Option<tokio::sync::watch::Receiver<rc_core::HostReach>>,
    /// T1 (Windows/macOS). With a tray, closing the window hides it; without, close = quit.
    tray: Option<Tray>,
    /// Set by the tray's Quit so the next close request is not turned into a hide.
    quitting: bool,
    /// Autostart: hide (tray) or minimize (no tray) after the first frame.
    start_hidden: bool,
    /// We hid this window (tray); X11 does not report it, so the app keeps the record.
    hidden: bool,
    /// B1: what the session banner window draws itself from (None = no host).
    banner: Option<banner::Port>,
    /// A session runs and its banner window does not exist yet: since when.
    banner_missing: Option<std::time::Instant>,
    /// The consent sheet put this window on top; set back to normal once, when it closes.
    on_top: bool,
    /// [X] during a session: the window goes to the tray / taskbar at this time (after the toast).
    put_away_at: Option<std::time::Instant>,
    /// Last look for a `crate::SHOW_REQUEST`.
    show_checked: Option<std::time::Instant>,
    #[cfg(any(windows, target_os = "linux"))]
    show_wake: Arc<AtomicBool>,
    #[cfg(any(windows, target_os = "linux"))]
    show_listener: Option<crate::show_request::wake::Listener>,
    #[cfg(target_os = "macos")]
    reopen: Option<crate::mac_reopen::Reopen>,
    tailnet: Option<tokio::sync::watch::Receiver<rc_core::TailnetStatus>>,
    /// config.toml as the host read it at start (Settings' restart notice), from the app that
    /// started it ([`Self::with_boot`]). None = no host, or not known.
    boot: Option<rc_store::Config>,
    /// `ui` ran since the last `logic`: false = eframe skipped it (window minimized, hidden or
    /// covered), and with it the session banner.
    ui_ran: bool,
    clip_over_limit: u64,
}

impl MainApp {
    pub fn new(ctx: &egui::Context, ports: UiPorts, clock: Arc<dyn Clock>) -> Self {
        // A corrupt config only falls back for display here; nothing is written back.
        let cfg = rc_store::load_config(&ports.paths).unwrap_or_default();
        t::install_fonts(ctx, Lang::from_tag(&cfg.language));
        apply_theme(ctx, cfg.theme);
        if let Some(inbox) = &ports.consent {
            inbox.attach(ctx);
        }
        let banner = ports.host.clone().map(|host| banner::Port {
            host,
            clock: clock.clone(),
            motion: Default::default(),
            t0: clock.now(),
        });
        let clip_over_limit = ports
            .host
            .as_ref()
            .map_or(0, |h| h.status.borrow().clip_over_limit);
        Self {
            host: ports.host,
            inbox: ports.consent,
            launch_viewer: ports.launch_viewer,
            otp_needed: ports.otp_needed,
            t0: clock.now(),
            clock,
            lang: Lang::from_tag(&cfg.language),
            label: cfg.host_label,
            motion: MotionDriver::new(cfg.motion.into()),
            keyboard_focus: false,
            home: {
                let mut h = HomeState::new();
                h.set_id_enabled(cfg.directory_url.is_some());
                h.unattended_on = rc_store::Unattended::is_on(&ports.paths);
                h.tailnet_exceptions = crate::screens::security::load_rules(&ports.paths)
                    .is_ok_and(|rules| {
                        crate::screens::security::allows_tailnet_without_otp(&rules)
                    });
                h.lan = ports.lan_browse.clone().map(home::Lan::new);
                // macOS asks for Screen Recording / Accessibility again after the app changed
                h.mac_update =
                    cfg!(target_os = "macos") && ports.update.as_ref().is_some_and(|u| u.updated);
                h.tailnet = ports
                    .tailnet
                    .as_ref()
                    .map(|r| r.borrow().clone())
                    .unwrap_or_default();
                h
            },
            connect: None,
            consent: None,
            toast: None,
            update_toast: ports.update.as_ref().is_some_and(|u| u.updated),
            update: ports.update,
            book: load_book(&ports.paths),
            paths: ports.paths,
            page: Page::Home,
            page_epoch: 0,
            book_sheet: None,
            signin_checks: None,
            history: None,
            settings: None,
            autostart: ports.autostart,
            service: ports.service.map(|p| (p, None)),
            reach: None,
            tray: None,
            quitting: false,
            start_hidden: ports.start_hidden,
            hidden: false,
            banner,
            banner_missing: None,
            on_top: false,
            put_away_at: None,
            show_checked: None,
            #[cfg(any(windows, target_os = "linux"))]
            show_wake: Default::default(),
            #[cfg(any(windows, target_os = "linux"))]
            show_listener: None,
            #[cfg(target_os = "macos")]
            reopen: None,
            tailnet: ports.tailnet,
            boot: None,
            ui_ran: false,
            clip_over_limit,
        }
    }

    /// Called once the event loop runs (tray-icon needs it). Tests never call this.
    pub(crate) fn attach_tray(&mut self, ctx: &egui::Context) {
        self.tray = Tray::new(ctx, i18n::s(self.lang));
    }

    /// Next consent request, one at a time. Runs in `logic`, so it also reaches a hidden window.
    fn pull_consent(&mut self) -> bool {
        if !self.consent.as_ref().is_some_and(|c| c.modal.open)
            && let Some(p) = self.inbox.as_ref().and_then(ConsentInbox::try_next)
        {
            let unattended = rc_store::Unattended::is_on(&self.paths);
            self.consent = Some(ConsentSheet::new(p, self.clock.now(), unattended));
            return true;
        }
        false
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn watch_show_requests(&mut self, ctx: &egui::Context) {
        let (wake, ctx) = (self.show_wake.clone(), ctx.clone());
        self.show_listener =
            crate::show_request::wake::Listener::start(&self.paths.data, move || {
                wake.store(true, Ordering::Release);
                ctx.request_repaint();
            })
            .ok();
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn attach_reopen(&mut self, ctx: &egui::Context) {
        // Winit dispatches the Resumed event that creates this app in applicationDidFinishLaunching,
        // after AppKit has installed its default reopen handler.
        self.reopen = Some(crate::mac_reopen::Reopen::install(ctx));
    }

    /// Another `besidedesk gui` asked this one to come forward. The timer also catches missed
    /// notifications and works when the profile directory cannot be watched.
    fn show_request(&mut self, ctx: &egui::Context) -> bool {
        let now = self.clock.now();
        #[cfg(any(windows, target_os = "linux"))]
        let woke = self.show_wake.swap(false, Ordering::AcqRel);
        #[cfg(not(any(windows, target_os = "linux")))]
        let woke = false;
        if !woke
            && self
                .show_checked
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(1))
        {
            return false;
        }
        self.show_checked = Some(now);
        ctx.request_repaint_after(Duration::from_secs(1));
        crate::show_request::take(&self.paths.data)
    }

    fn bring_forward(&mut self, ctx: &egui::Context, frame: &eframe::Frame, consent_opened: bool) {
        self.hidden = false;
        self.put_away_at = None;
        self.start_hidden = false; // asked for before the first frame hid it
        self.on_top |= consent_opened;
        #[cfg(windows)]
        if let Some(window) = frame.winit_window() {
            show_windows(window, consent_opened);
            return;
        }
        #[cfg(target_os = "linux")]
        if let Some(window) = frame.winit_window() {
            restore_x11(window);
        }
        #[cfg(target_os = "macos")]
        if let Some(mtm) = objc2::MainThreadMarker::new() {
            objc2_app_kit::NSApplication::sharedApplication(mtm).unhide(None);
        }
        let _ = frame;
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        if consent_opened {
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(WindowLevel::AlwaysOnTop));
            ctx.send_viewport_cmd(ViewportCommand::RequestUserAttention(
                UserAttentionType::Critical,
            ));
        }
        ctx.send_viewport_cmd(ViewportCommand::Focus);
    }

    fn tray_tick(&mut self, ctx: &egui::Context) -> bool {
        let Some(tray) = &mut self.tray else {
            return false;
        };
        let (incoming, sessions, sound) = self.host.as_ref().map_or((false, 0, None), |h| {
            let s = h.status.borrow();
            (
                s.incoming_enabled,
                s.sessions.len(),
                s.sessions
                    .iter()
                    .filter(|i| i.permissions.contains(rc_core::Permissions::AUDIO))
                    .max_by_key(|i| i.sharing_sound)
                    .map(|i| (i.id, i.sharing_sound)),
            )
        });
        let state = match sound {
            Some((_, true)) => TrayState::SharingSound(sessions),
            Some((_, false)) => TrayState::SoundPaused(sessions),
            None => TrayState::of(incoming, sessions),
        };
        tray.update(state, incoming, self.lang);
        let actions: Vec<_> = std::iter::from_fn(|| tray.poll()).collect();
        let mut open = false;
        for a in actions {
            match a {
                TrayAction::Open => open = true,
                TrayAction::ToggleIncoming => self.send(HostCommand::SetIncoming(!incoming)),
                TrayAction::StopSound => {
                    if let Some((session, _)) = sound {
                        self.send(HostCommand::ReducePermissions {
                            session,
                            keep: rc_core::Permissions::ALL_EXCEPT_SOUND,
                        });
                    }
                }
                TrayAction::Quit => {
                    if self.flush_settings(ctx, sessions != 0) {
                        self.quitting = true;
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                    } else {
                        open = true;
                    }
                }
            }
        }
        open
    }

    /// [X]: with a tray the window hides there; without one the app closes. During a session it
    /// never closes: a short toast says the sessions keep running, then the window goes to the
    /// tray (or the taskbar). The session banner is its own window and stays either way.
    fn close_request(&mut self, ctx: &egui::Context, sessions: bool, opening: bool) {
        let close_requested = ctx.input(|i| i.viewport().close_requested());
        if self.quitting {
            return;
        }
        if opening || self.consent.as_ref().is_some_and(|c| c.modal.open) {
            if close_requested {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            }
            return;
        }
        let now = self.clock.now();
        if self.put_away_at.is_some_and(|t| now >= t) {
            self.put_away_at = None;
            self.put_away(ctx);
        }
        if !close_requested {
            return;
        }
        if !self.flush_settings(ctx, sessions) {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            return;
        }
        if sessions {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            if self.put_away_at.is_none() {
                let at = now.saturating_duration_since(self.t0).as_secs_f64();
                let msg = i18n::s(self.lang).close_keeps_sessions;
                self.toast = Some((msg.to_owned(), at));
                self.put_away_at = Some(now + PUT_AWAY_AFTER);
                ctx.request_repaint_after(PUT_AWAY_AFTER);
            }
        } else if self.tray.is_some() {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.put_away(ctx);
        }
    }

    fn put_away(&mut self, ctx: &egui::Context) {
        if self.tray.is_some() {
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            self.hidden = true;
        } else {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
        }
    }

    /// B12-UPDATE (Linux): the package replaced this binary and nothing runs: close, and the app
    /// crate starts the new one. Not while a sheet waits for an answer.
    fn restart_for_update(&mut self, ctx: &egui::Context) {
        let Some(u) = &self.update else { return };
        let go = matches!(
            u.view.borrow().status,
            UpdateStatus::Installed { restart: true, .. }
        );
        if !go || self.quitting || self.consent.is_some() || self.connect.is_some() {
            return;
        }
        let minimized = ctx.input(|i| i.viewport().minimized).unwrap_or(false);
        u.hidden.store(
            self.hidden || minimized,
            std::sync::atomic::Ordering::Relaxed,
        );
        if !self.flush_settings(ctx, false) {
            return;
        }
        self.quitting = true;
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }

    /// M2.5: show the host's connection code and port mapping state on Home.
    pub fn with_reach(
        mut self,
        reach: Option<tokio::sync::watch::Receiver<rc_core::HostReach>>,
    ) -> Self {
        self.reach = reach;
        self
    }

    /// The config the running host started with (not re-read: the file may have changed since).
    pub fn with_boot(mut self, boot: Option<rc_store::Config>) -> Self {
        self.boot = boot.filter(|_| self.host.is_some());
        self
    }

    pub fn with_signin_check(mut self, check: Option<crate::SignInCheck>) -> Self {
        self.signin_checks = check.map(signin_check::Checks::new);
        self
    }

    /// Data a page shows is (re)read when the page is entered.
    fn enter(&mut self, page: Page) {
        self.page = page;
        self.page_epoch += 1;
        self.book = load_book(&self.paths);
        self.home.unattended_on = rc_store::Unattended::is_on(&self.paths);
        self.home.tailnet_exceptions = crate::screens::security::load_rules(&self.paths)
            .is_ok_and(|rules| crate::screens::security::allows_tailnet_without_otp(&rules));
        match page {
            Page::Home | Page::Devices => {}
            Page::History => self.history = Some(History::load(&self.paths)),
            Page::Settings => {
                let cfg = rc_store::load_config(&self.paths).map_err(|e| e.to_string());
                let mut fresh = Settings::new(cfg);
                if let Some(a) = &self.autostart {
                    fresh.set_autostart(a.is_on());
                }
                let mut st = match self.settings.take() {
                    Some(mut previous) => {
                        previous.refresh(fresh);
                        previous
                    }
                    None => fresh,
                };
                st.tailnet_exceptions = self.home.tailnet_exceptions;
                st.key_storage = rc_store::device_key_storage(&self.paths);
                st.tailnet = self.home.tailnet.clone();
                // M4-UNAT: only next to the host it changes
                st.security = self
                    .host
                    .is_some()
                    .then(|| crate::screens::security::Security::load(&self.paths));
                if let Some((_, at)) = &mut self.service {
                    *at = None; // read again for this visit
                }
                // B9-AUTO: status only (the installer adds the virtual display)
                st.display = Some(Default::default());
                st.boot = self.boot.clone();
                self.settings = Some(st);
            }
        }
    }

    fn update_book(&mut self, f: impl FnOnce(&mut Book)) -> Result<(), String> {
        let r = rc_store::book::update_book(&self.paths, f).map_err(|e| e.to_string());
        self.book = load_book(&self.paths);
        r.map(|_| ())
    }

    fn apply_settings(
        &mut self,
        ctx: &egui::Context,
        cfg: &rc_store::Config,
        incoming_changed: bool,
    ) {
        apply_theme(ctx, cfg.theme);
        let lang = Lang::from_tag(&cfg.language);
        if lang != self.lang {
            t::install_fonts(ctx, lang);
        }
        self.lang = lang;
        self.motion.pref = cfg.motion.into();
        self.home.set_id_enabled(cfg.directory_url.is_some());
        self.label = cfg.host_label.clone();
        if incoming_changed {
            self.send(HostCommand::SetIncoming(cfg.incoming_enabled));
        }
    }

    fn flush_settings(&mut self, ctx: &egui::Context, sessions: bool) -> bool {
        if self.page == Page::Settings
            && let Some(st) = &mut self.settings
        {
            st.sessions = sessions;
            if let Some(cfg) = st.candidate(true) {
                return self.save_settings(ctx, cfg);
            }
        }
        true
    }

    fn save_settings(&mut self, ctx: &egui::Context, cfg: rc_store::Config) -> bool {
        let Some(st) = &self.settings else {
            return false;
        };
        if st.sessions && st.locked_change(&cfg) {
            return false;
        }
        let autostart = self
            .autostart
            .as_ref()
            .filter(|_| st.autostart_changed(&cfg));
        let incoming_changed = st.incoming_changed(&cfg);
        let disk = rc_store::load_config(&self.paths).map_err(|e| e.to_string());
        let result = disk.as_ref().map_err(Clone::clone).and_then(|_| {
            // The OS login entry is authoritative. Restore it if writing its mirror fails.
            if let Some(port) = autostart {
                port.set(cfg.autostart)?;
            }
            let result = rc_store::save_config(&self.paths, &cfg).map_err(|e| e.to_string());
            if let (Err(error), Some(port)) = (&result, autostart)
                && let Err(rollback) = port.set(!cfg.autostart)
            {
                return Err(format!("{error} ({rollback})"));
            }
            result
        });
        if result.is_ok() {
            self.apply_settings(ctx, &cfg, incoming_changed);
        }
        let saved = result.is_ok();
        if let Some(st) = &mut self.settings {
            match result {
                Ok(()) => st.mark_saved(cfg),
                Err(error) => st.failed(&cfg, error),
            }
            if let Err(error) = disk {
                st.config_unreadable(error);
            }
        }
        ctx.request_repaint();
        saved
    }

    fn recent_rows(&self) -> Vec<RecentRow> {
        let s = i18n::s(self.lang);
        let Ok(b) = &self.book else {
            return Vec::new();
        };
        b.recent
            .iter()
            .take(home::RECENT_ROWS)
            .map(|r| RecentRow {
                title: clean_label(b.label_for(Some(&r.target), None).unwrap_or(&r.target), 48),
                sub: format!(
                    "{} · {}",
                    (s.last_try)(&local_time(r.last_used_ms)),
                    r.fingerprint.as_deref().unwrap_or(s.unverified)
                ),
                target: r.target.clone(),
            })
            .collect()
    }

    /// M4-UNAT: unattended on/off goes to the host loop (it registers, stores and audits);
    /// revoke removes the pin here, then the host audits it and ends the device's sessions.
    fn security(&mut self, o: crate::screens::security::SecurityOut) {
        use crate::screens::security::{SecurityOut, host_pins};
        let Some(sec) = self.settings.as_mut().and_then(|s| s.security.as_mut()) else {
            return;
        };
        let Some(h) = &self.host else { return };
        match o {
            SecurityOut::Set(password) => {
                let (reply, rx) = tokio::sync::oneshot::channel();
                match h
                    .commands
                    .try_send(HostCommand::SetUnattended { password, reply })
                {
                    Ok(()) => sec.wait(rx),
                    Err(e) => sec.fail(e.to_string()),
                }
            }
            SecurityOut::Revoke(id) => {
                if let Err(e) = host_pins(&self.paths).remove(&id) {
                    sec.fail(e.to_string());
                }
                sec.reload_pins(&self.paths);
                // ends its sessions even if the file write failed: revoking never waits, and a
                // full queue never drops it
                if let Err(TrySendError::Full(cmd)) =
                    h.commands.try_send(HostCommand::RevokeDevice(id))
                {
                    let tx = h.commands.clone();
                    std::thread::spawn(move || tx.blocking_send(cmd));
                }
            }
            // B6-PERMS: the host checks (no session), stores and audits it
            // B7-SECFIX: the elevated window does the work; the row re-reads the state
            SecurityOut::Service(cmd) => {
                if let Some((port, _)) = &self.service {
                    sec.service_launch = Some(port.run_elevated(cmd));
                }
            }
            // B11-TAILACL: the host checks (no session), stores and audits them
            SecurityOut::SetTailnetRules(rules) => {
                let (reply, rx) = tokio::sync::oneshot::channel();
                match h
                    .commands
                    .try_send(HostCommand::SetTailnetRules { rules, reply })
                {
                    Ok(()) => sec.wait_access(rx),
                    Err(e) => sec.fail_access(e.to_string()),
                }
            }
            SecurityOut::ForgetTailnetKey(node_id) => {
                let (reply, rx) = tokio::sync::oneshot::channel();
                match h
                    .commands
                    .try_send(HostCommand::ForgetTailnetKey { node_id, reply })
                {
                    Ok(()) => sec.wait_access(rx),
                    Err(e) => sec.fail_access(e.to_string()),
                }
            }
            SecurityOut::SetAccess(peer, access) => {
                let (reply, rx) = tokio::sync::oneshot::channel();
                let cmd = HostCommand::SetAccess {
                    peer,
                    access,
                    reply,
                };
                match h.commands.try_send(cmd) {
                    Ok(()) => sec.wait_access(rx),
                    Err(e) => sec.fail_access(e.to_string()),
                }
            }
        }
    }

    fn send(&self, cmd: HostCommand) {
        if let Some(h) = &self.host {
            // Full queue: the click is dropped; the user can press again.
            let _ = h.commands.try_send(cmd);
        }
    }

    fn frame(&mut self, ui: &mut Ui) {
        let now_i = self.clock.now();
        let now = now_i.saturating_duration_since(self.t0).as_secs_f64();
        self.motion.begin_frame(now);
        let ctx = ui.ctx().clone();
        let (tab, pressed) = ui.input(|i| (i.key_pressed(Key::Tab), i.pointer.any_pressed()));
        if tab {
            self.keyboard_focus = true;
        }
        if pressed {
            self.keyboard_focus = false;
        }

        if std::mem::take(&mut self.start_hidden)
            && !self.consent.as_ref().is_some_and(|c| c.modal.open)
        {
            // After the first painted frame (eframe shows the window then).
            self.put_away(&ctx);
        }

        let status = self.host.as_ref().map(|h| h.status.borrow().clone());
        let reach = self.reach.as_ref().map(|r| r.borrow().clone());
        if let Some(rx) = &mut self.tailnet
            && rx.has_changed().unwrap_or(false)
        {
            self.home.tailnet = rx.borrow_and_update().clone();
            if let Some(s) = &mut self.settings {
                s.tailnet = self.home.tailnet.clone();
            }
        }

        let dark = ctx.theme() == egui::Theme::Dark;
        let p = if dark { DARK } else { LIGHT };
        ctx.all_styles_mut(|s| {
            s.visuals.selection.bg_fill = p.accent.gamma_multiply(0.35);
            s.visuals.selection.stroke.color = p.accent;
            s.visuals.disabled_alpha = 1.0;
            s.visuals.weak_text_color = Some(p.text_tertiary);
            s.visuals.text_cursor.stroke = egui::Stroke::new(2.0, p.accent);
            s.visuals.extreme_bg_color = p.surface;
            s.visuals.window_fill = p.surface_raised;
            s.visuals.panel_fill = p.canvas;
            s.spacing.scroll.floating = true;
        });

        let consent_open = self.consent.as_ref().is_some_and(|c| c.modal.open);
        let connect_open = self.connect.as_ref().is_some_and(|c| c.modal.open);
        let book_open = self.book_sheet.as_ref().is_some_and(|c| c.modal.open);
        let recent = self.recent_rows();
        let mut kit = Kit {
            p,
            dark,
            s: i18n::s(self.lang),
            m: &mut self.motion,
            keyboard_focus: self.keyboard_focus,
            interactive: !consent_open && !connect_open && !book_open,
        };

        // sidebar (or a tab row when narrow) + the current page
        let full = ui.max_rect();
        ui.painter().rect_filled(full, 0, p.canvas);
        let mut page = self.page;
        let content = if full.width() >= 640.0 {
            let side = Rect::from_min_size(full.min, vec2(nav::SIDEBAR_W, full.height()));
            nav::sidebar(ui, &mut kit, &mut page, side);
            Rect::from_min_max(pos2(side.max.x, full.min.y), full.max)
        } else {
            let bar = Rect::from_min_size(
                full.min + vec2(16.0, 12.0),
                vec2(full.width() - t::SP32, t::COMPACT_H),
            );
            let bottom = nav::top_tabs(ui, &mut kit, &mut page, bar);
            Rect::from_min_max(
                pos2(full.min.x, bottom + t::TEXT_GAP),
                full.max - vec2(0.0, 24.0),
            )
        };
        ui.painter().text(
            full.left_bottom() + vec2(20.0, -4.0),
            Align2::LEFT_BOTTOM,
            concat!("v", env!("CARGO_PKG_VERSION")),
            t::version(),
            p.text_tertiary,
        );
        // page entrance: 8 px + fade 160 ms; only the current page is drawn (one a11y tree)
        let a = kit.m.tween_from(
            Id::unique(("page_in", self.page_epoch)),
            0.0,
            1.0,
            EASE_ENTER,
        );
        let dy = if kit.m.decorative() {
            8.0 * (1.0 - a)
        } else {
            0.0
        };
        let mut pui =
            ui.new_child(egui::UiBuilder::new().max_rect(content.translate(vec2(0.0, dy))));
        pui.set_clip_rect(content);
        pui.multiply_opacity(a);

        let mut cmds = Vec::new();
        let mut connect_to = None;
        let mut edit = None;
        let mut save_cfg = None;
        let mut display_help = false;
        let mut security_out = None;
        let mut display_out = None;
        match self.page {
            Page::Home => {
                match home::show(
                    &mut pui,
                    &mut kit,
                    &mut self.home,
                    status.as_ref(),
                    reach.as_ref(),
                    &recent,
                    now_i,
                    now,
                ) {
                    Some(HomeOut::Cmd(c)) => cmds.push(c),
                    Some(HomeOut::Connect(target)) => connect_to = Some(target),
                    // B7-VDD: Windows offers the virtual display in Settings, elsewhere the guide
                    Some(HomeOut::NoDisplayHelp) if cfg!(windows) => {
                        page = Page::Settings;
                        display_help = true;
                    }
                    Some(HomeOut::NoDisplayHelp) => display::open_url(display::GUIDE_URL),
                    None => {}
                }
            }
            Page::Devices => {
                let display = self.signin_checks.as_ref().map(|c| signin_check::Display {
                    ko: self.lang == Lang::Ko,
                    busy: c.busy(),
                    now_ms: self.clock.unix_ms(),
                    unsaved: &c.unsaved,
                });
                match devices::show(&mut pui, &mut kit, &self.book, display.as_ref()) {
                    Some(DevicesOut::Connect(t)) => connect_to = Some(t),
                    Some(DevicesOut::Edit(e)) => edit = Some(e),
                    Some(DevicesOut::Check(target)) => {
                        if let (Some(checks), Ok(book)) = (&mut self.signin_checks, &self.book) {
                            checks.start(book, target.as_deref(), self.clock.clone(), ctx.clone());
                        }
                    }
                    None => {}
                }
            }
            Page::History => {
                if let Some(h) = &mut self.history {
                    history::show(&mut pui, &mut kit, h, self.book.as_ref().ok());
                }
            }
            Page::Settings => {
                if let Some(st) = &mut self.settings {
                    if let Some(sec) = &mut st.security {
                        let busy = status.as_ref().is_some_and(|s| !s.sessions.is_empty());
                        if sec.sessions && !busy {
                            // B11-TAILACL: the session may have bound an app key to its device
                            sec.reload_rules(&self.paths);
                        }
                        sec.sessions = busy;
                        sec.poll(&self.paths);
                        st.tailnet_exceptions = sec.tailnet_exceptions();
                        if let Some((port, at)) = &mut self.service
                            && at.is_none_or(|t| now_i.saturating_duration_since(t) >= SERVICE_POLL)
                        {
                            *at = Some(now_i);
                            st.service = Some(port.status());
                            sec.service = st.service;
                            sec.service_manage = port.can_manage();
                            ctx.request_repaint_after(SERVICE_POLL);
                        }
                    }
                    if let (Some(d), Some((port, _))) = (&mut st.display, &self.service)
                        && d.installed.is_none()
                    {
                        d.installed = Some(port.virtual_display()); // once per visit
                    }
                    st.live_incoming = status.as_ref().map(|s| s.incoming_enabled);
                    st.sessions = status.as_ref().is_some_and(|s| !s.sessions.is_empty());
                    st.update = self.update.as_ref().map(|u| u.view.borrow().clone());
                    let (cfg, action) = settings::show(&mut pui, &mut kit, st, page != self.page);
                    save_cfg = cfg;
                    match action {
                        Some(SettingsOut::OpenHome) => page = Page::Home,
                        Some(SettingsOut::Security(o)) => security_out = Some(o),
                        Some(SettingsOut::Display(o)) => display_out = Some(o),
                        Some(SettingsOut::OpenUrl(u)) => display::open_url(&u),
                        Some(SettingsOut::OpenFile(path)) => display::open_target(path.as_os_str()),
                        Some(SettingsOut::Update(action)) => {
                            if let Some(port) = &self.update {
                                let _ = port.actions.try_send(action);
                            }
                        }
                        None => {}
                    }
                }
            }
        }
        // B11-TAILACL: the viewer went without an OTP and the host needs one: ask for it
        let mut otp_for = None;
        if self.connect.is_none()
            && let Some(rx) = &self.otp_needed
            && let Ok(t) = rx.try_recv()
        {
            connect_to = Some(t.clone());
            otp_for = Some(t);
        }
        let mut launched = None;
        if let Some(t) = connect_to {
            // the viewer process writes the fingerprint after a session: read what it wrote
            if let Ok(b) = load_book(&self.paths) {
                self.book = Ok(b);
            }
            let fp = self.book.as_ref().ok().and_then(|b| {
                let recent = b.recent.iter().map(|r| (&r.target, &r.fingerprint));
                let entries = b.entries.iter().map(|e| (&e.target, &e.fingerprint));
                recent
                    .chain(entries)
                    .find_map(|(tt, f)| f.clone().filter(|_| *tt == t))
            });
            let expect = remembered_host(&self.paths, &t, fp.as_deref());
            let mut sheet = ConnectSheet::new(t.clone(), fp.is_some() || expect.is_some(), expect);
            if otp_for.is_some() {
                sheet.set_error(kit.s.otp_needed.to_owned());
                self.connect = Some(sheet);
            } else if tailnet_peer(&self.home.tailnet, &t) {
                // B11-TAILACL: a tailnet device goes without the sheet; the host's Tailscale rule
                // decides, and a host that needs an OTP sends the user back here (`otp_needed`)
                let req = ConnectRequest {
                    tailnet_rule_only: true,
                    ..sheet.request(&self.label)
                };
                match (self.launch_viewer)(req) {
                    Ok(()) => launched = Some(t),
                    Err(e) => {
                        sheet.set_error((kit.s.launch_failed)(&e));
                        self.connect = Some(sheet);
                    }
                }
            } else {
                self.connect = Some(sheet);
            }
        }
        if let Some(e) = edit {
            self.book_sheet = Some(EditSheet::new(e));
        }

        // consent first; the connect sheet waits underneath, not drawn, while it shows
        let mut consent_visible = false;
        if let Some(sheet) = &mut self.consent {
            let (visible, decided) = consent::show(ui, &mut kit, sheet, now_i);
            consent_visible = visible;
            if let Some(d) = decided {
                let msg = match d {
                    ConsentDecision::Deny => kit.s.denied_toast,
                    ConsentDecision::Grant { .. } => kit.s.allowed_toast,
                };
                self.toast = Some((msg.to_owned(), now));
            }
            if !sheet.modal.open && std::mem::take(&mut self.on_top) {
                ctx.send_viewport_cmd(ViewportCommand::WindowLevel(WindowLevel::Normal));
            }
            if !visible {
                self.consent = None;
            }
        }
        if !consent_visible && let Some(sheet) = &mut self.connect {
            let (visible, out) = connect::show(ui, &mut kit, sheet);
            match out {
                Some(ConnectOut::Cancel) => sheet.close(),
                Some(ConnectOut::Submit) => {
                    let req = sheet.request(&self.label);
                    let target = req.target.clone();
                    match (self.launch_viewer)(req) {
                        Ok(()) => {
                            sheet.close();
                            launched = Some(target);
                        }
                        Err(e) => sheet.set_error((kit.s.launch_failed)(&e)),
                    }
                }
                None => {}
            }
            if !visible {
                self.connect = None;
            }
        }

        let mut book_out = None;
        if !consent_visible && let Some(sheet) = &mut self.book_sheet {
            let (visible, out) = devices::show_sheet(ui, &mut kit, sheet);
            book_out = out;
            if !visible {
                self.book_sheet = None;
            }
        }

        // B12-UPDATE: drawn only here, so it waits until the window shows (tray, minimized)
        if std::mem::take(&mut self.update_toast) {
            self.toast = Some(((kit.s.updated_toast)(env!("CARGO_PKG_VERSION")), now));
        }
        if let Some(s) = &status
            && s.clip_over_limit > self.clip_over_limit
        {
            self.clip_over_limit = s.clip_over_limit;
            self.toast = Some((kit.s.clip_files_over_limit.to_owned(), now));
        }
        toast(ui, &mut kit, &mut self.toast, now);

        if let (Some(s), Some(port)) = (&status, &self.banner) {
            let first = !s.sessions.is_empty()
                && !ctx.embed_viewports()
                && !ctx.input(|i| i.raw.viewports.contains_key(&banner::id()));
            banner::show(ui, port, &kit, &s.sessions);
            if first {
                // eframe makes the new window at the start of its next pass
                ctx.request_repaint_after(Duration::from_millis(50));
            }
        }
        for c in cmds {
            self.send(c);
        }
        if let Some(cfg) = save_cfg
            && !self.save_settings(&ctx, cfg)
        {
            page = self.page;
        }
        if page != self.page {
            self.enter(page);
            if display_help && let Some(st) = &mut self.settings {
                st.pane = settings::Pane::Access;
            }
        }
        if let Some(t) = launched {
            // a failed write leaves the book error on screen; the launch already happened
            let now_ms = self.clock.unix_ms();
            let _ = self.update_book(|b| b.touch_recent(&t, now_ms));
        }
        if let Some(o) = book_out {
            let r = match &o {
                EditOut::Cancel => Ok(()),
                o => self.update_book(|b| devices::apply(b, o)),
            };
            if r.is_ok()
                && let EditOut::Delete(entry) = &o
            {
                if let Some(fingerprint) = &entry.fingerprint {
                    let _ =
                        rc_store::view_preferences::forget_fingerprint(&self.paths, fingerprint);
                } else if let Ok(Some(id)) =
                    rc_store::KnownHosts::new(&self.paths).get(&entry.target)
                {
                    let _ = rc_store::view_preferences::forget(&self.paths, id);
                }
            }
            if let Some(sheet) = &mut self.book_sheet {
                match r {
                    Ok(()) => sheet.modal.open = false,
                    Err(e) => sheet.set_error((i18n::s(self.lang).save_failed)(&e)),
                }
            }
        }
        if let Some(o) = security_out {
            self.security(o);
        }
        if let Some(DisplayOut::OpenGuide) = display_out {
            display::open_url(display::GUIDE_URL);
        }
        // repaint only while something moves; otherwise a 1 s tick for countdowns
        if self.motion.is_animating() || self.consent.as_ref().is_some_and(|c| c.in_delay(now_i)) {
            ctx.request_repaint();
        } else if self.host.is_some() || self.consent.is_some() || self.toast.is_some() {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }
}

/// M4-UNAT: the host device ID this viewer remembers for `t` (its known_hosts entry, or the one
/// whose fingerprint the book noted for `t`). None = no unattended offer.
fn remembered_host(
    paths: &rc_store::Paths,
    t: &str,
    fp: Option<&str>,
) -> Option<rc_core::DeviceId> {
    let known = rc_store::KnownHosts::new(paths);
    if let Some(id) = known.get(t).ok()? {
        return Some(id);
    }
    let fp = fp?;
    known
        .list()
        .ok()?
        .into_iter()
        .find(|k| k.device_id.fingerprint() == fp)
        .map(|k| k.device_id)
}

fn load_book(p: &rc_store::Paths) -> Result<Book, String> {
    rc_store::book::load_book(p).map_err(|e| e.to_string())
}

fn apply_theme(ctx: &egui::Context, t: rc_store::Theme) {
    ctx.set_theme(match t {
        rc_store::Theme::System => egui::ThemePreference::System,
        rc_store::Theme::Light => egui::ThemePreference::Light,
        rc_store::Theme::Dark => egui::ThemePreference::Dark,
    });
}

/// Short confirmation after a consent decision or an update.
fn toast(ui: &mut Ui, k: &mut Kit, toast: &mut Option<(String, f64)>, now: f64) {
    let Some((msg, at)) = toast.clone() else {
        return;
    };
    let msg = msg.as_str();
    let alive = now - at < 2.2;
    let a = k.m.tween(
        Id::unique("toast"),
        if alive { 1.0 } else { 0.0 },
        EASE_ENTER,
    );
    if a <= 0.0 {
        if !alive {
            *toast = None;
        }
        return;
    }
    let screen = ui.ctx().content_rect();
    let tw = w::text_width(ui, msg, t::body_medium());
    let mut r = Rect::from_center_size(
        pos2(screen.center().x, screen.max.y - 40.0),
        vec2(tw + 40.0, 40.0),
    );
    if k.m.decorative() {
        r = r.translate(vec2(0.0, 8.0 * (1.0 - a)));
    }
    let painter = ui.ctx().layer_painter(egui::LayerId::new(
        egui::Order::Tooltip,
        Id::unique("toast_layer"),
    ));
    painter.rect_filled(
        r,
        CornerRadius::same(20),
        k.p.text_primary.gamma_multiply(a),
    );
    painter.text(
        r.center(),
        Align2::CENTER_CENTER,
        msg,
        t::body_medium(),
        k.p.canvas.gamma_multiply(a),
    );
}

impl eframe::App for MainApp {
    /// Runs even while the window is hidden in the tray.
    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        if let Some(checks) = &mut self.signin_checks {
            let results = checks.poll();
            if !results.is_empty() {
                checks.unsaved.extend(results);
                match rc_store::book::update_book(&self.paths, |b| {
                    b.signin_checks.extend(checks.unsaved.clone());
                }) {
                    Ok(book) => {
                        self.book = Ok(book);
                        checks.unsaved.clear();
                    }
                    Err(_) => {
                        let msg = if self.lang == Lang::Ko {
                            "로그인 화면 확인 결과를 저장하지 못했습니다."
                        } else {
                            "Could not save the sign-in check result."
                        };
                        let now = self
                            .clock
                            .now()
                            .saturating_duration_since(self.t0)
                            .as_secs_f64();
                        self.toast = Some((msg.into(), now));
                    }
                }
            }
        }
        let consent_opened = self.pull_consent();
        let sessions = self
            .host
            .as_ref()
            .is_some_and(|h| !h.status.borrow().sessions.is_empty());
        if sessions {
            banner::note_monitors(ctx, frame);
        }
        let mut show = self.tray_tick(ctx) | consent_opened;
        #[cfg(target_os = "macos")]
        {
            show |= self
                .reopen
                .as_ref()
                .is_some_and(crate::mac_reopen::Reopen::take);
        }
        show |= self.show_request(ctx);
        self.close_request(ctx, sessions, show);
        if show {
            self.hidden = false; // also what an update restart passes on to the new process
        }
        self.restart_for_update(ctx);
        let now_i = self.clock.now();
        let ui_ran = std::mem::take(&mut self.ui_ran);
        let drawable = frame.winit_window().is_none_or(|w| {
            let size = w.inner_size();
            crate::gpu::drawable(size.width, size.height)
        });
        if !show
            && keep_banner_drawn(
                ctx,
                sessions,
                ui_ran,
                drawable,
                &mut self.banner_missing,
                now_i,
            )
        {
            self.hidden = false;
            self.put_away_at = None;
        }
        // eframe runs `logic` alone (no `ui`) when a redraw is overdue, and such a pass uses up
        // the repaint the last `ui` frame asked for: ask again, or a moving switch freezes on its
        // old position until the next input event. Bounded so a window hidden mid-animation
        // does not spin.
        let now = self
            .clock
            .now()
            .saturating_duration_since(self.t0)
            .as_secs_f64();
        if self.motion.is_animating() && now - self.motion.now() < 1.0 {
            ctx.request_repaint();
        }
        if show && !self.quitting {
            self.bring_forward(ctx, frame, consent_opened);
        }
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.ui_ran = true;
        self.frame(ui);
    }
}

/// The session banner window is declared from the main window's `ui`, which eframe skips while
/// that window is minimized, hidden or covered and no banner is on screen yet (a session that
/// starts then): a skipped `ui` asks for a full frame at once (Windows and X11 run it hidden).
/// Once the banner exists it draws itself and keeps the main window's `ui` running; nothing is
/// sent then, since a command also asks for an immediate repaint (sending every frame would spin).
/// Where a hidden window gets no frame at all (Wayland withholds frame callbacks from a minimized
/// window, and reports neither state), a banner still missing after [`BANNER_RETRY`] brings this
/// window up, again each interval until it shows. True = it was brought up.
fn keep_banner_drawn(
    ctx: &egui::Context,
    sessions: bool,
    ui_ran: bool,
    drawable: bool,
    missing: &mut Option<Instant>,
    now: Instant,
) -> bool {
    let exists =
        ctx.embed_viewports() || ctx.input(|i| i.raw.viewports.contains_key(&banner::id()));
    if !sessions || exists {
        *missing = None;
        return false;
    }
    if !ui_ran && drawable {
        ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::RequestPaintWhileHidden);
    }
    // a skipped `ui` asks for no tick of its own: come back for the clock
    ctx.request_repaint_after(Duration::from_secs(1));
    let since = *missing.get_or_insert(now);
    if now.saturating_duration_since(since) < BANNER_RETRY {
        return false;
    }
    *missing = Some(now);
    ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Visible(true));
    ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Minimized(false));
    true
}

impl Drop for MainApp {
    /// Host UI gone (window closed or UI panic) ⇒ end attended sessions (plan §7.4 B1).
    /// The inbox drops with us, which denies any pending consent.
    fn drop(&mut self) {
        if let Some(h) = &self.host {
            let ids: Vec<_> = h.status.borrow().sessions.iter().map(|s| s.id).collect();
            for id in ids {
                let _ = h.commands.try_send(HostCommand::EndSession(id));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One logic pass; the commands sent to the main window and whether it was brought up.
    fn pass(
        ctx: &egui::Context,
        sessions: bool,
        ui_ran: bool,
        missing: &mut Option<Instant>,
        now: Instant,
    ) -> (Vec<ViewportCommand>, bool) {
        ctx.set_embed_viewports(false); // as under eframe: the banner is a window of its own
        let mut up = false;
        let out = ctx.run_logic(&egui::RawInput::default(), |ctx| {
            up = keep_banner_drawn(ctx, sessions, ui_ran, true, missing, now);
        });
        let cmds = out
            .viewport_commands
            .into_iter()
            .filter(|(id, _)| *id == ViewportId::ROOT)
            .flat_map(|(_, c)| c)
            .collect();
        (cmds, up)
    }

    fn commands(sessions: bool, ui_ran: bool) -> Vec<ViewportCommand> {
        pass(
            &egui::Context::default(),
            sessions,
            ui_ran,
            &mut None,
            Instant::now(),
        )
        .0
    }

    #[test]
    fn a_zero_sized_main_window_skips_hidden_paint() {
        let ctx = egui::Context::default();
        ctx.set_embed_viewports(false);
        let out = ctx.run_logic(&egui::RawInput::default(), |ctx| {
            keep_banner_drawn(ctx, true, false, false, &mut None, Instant::now());
        });
        assert!(
            out.viewport_commands
                .values()
                .flatten()
                .all(|c| !matches!(c, ViewportCommand::RequestPaintWhileHidden))
        );
    }

    /// F-UI: a minimized / hidden / covered main window must not take the session banner with it.
    #[test]
    fn a_session_keeps_the_banner_drawn_while_the_window_is_away() {
        let paint = |c: &[ViewportCommand]| {
            c.iter()
                .any(|c| matches!(c, ViewportCommand::RequestPaintWhileHidden))
        };
        assert!(
            paint(&commands(true, false)),
            "skipped ui: ask for a full frame"
        );
        assert!(
            !paint(&commands(true, true)),
            "ui runs: nothing sent (it would spin)"
        );
        assert!(
            !paint(&commands(false, false)),
            "no session: the window may rest"
        );
    }

    /// [X] during a session: never closes; a toast, then the window goes (taskbar without a tray).
    #[test]
    fn closing_during_a_session_puts_the_window_away() {
        let clock = rc_testkit::FakeClock::new();
        let dir = std::env::temp_dir().join(format!("rc-ui-close-{}", std::process::id()));
        let (host, _ctl) = rc_testkit::fake_host_handle(rc_core::HostStatus {
            device_id: rc_testkit::device(1),
            short_id: None,
            listen_addrs: vec![],
            incoming_enabled: true,
            otp: None,
            sessions: vec![],
            last_error: None,
            clip_over_limit: 0,
        });
        let ctx = egui::Context::default();
        let ports = UiPorts {
            host: Some(host),
            consent: None,
            launch_viewer: Box::new(|_| Ok(())),
            otp_needed: None,
            paths: rc_store::Paths::at(&dir),
            tailnet: None,
            start_hidden: false,
            autostart: None,
            service: None,
            update: None,
            lan_browse: None,
        };
        let mut app = MainApp::new(&ctx, ports, clock.clone());
        let mut pass = |close: bool, sessions: bool| {
            let mut input = egui::RawInput::default();
            if close {
                let mut v = egui::ViewportInfo::default();
                v.events.push(egui::ViewportEvent::Close);
                input.viewports.insert(ViewportId::ROOT, v);
            }
            let out = ctx.run_logic(&input, |ctx| app.close_request(ctx, sessions, false));
            out.viewport_commands
                .into_values()
                .flatten()
                .collect::<Vec<_>>()
        };
        let c = pass(true, true);
        assert!(c.contains(&ViewportCommand::CancelClose), "{c:?}");
        assert!(
            !c.contains(&ViewportCommand::Minimized(true)),
            "toast first"
        );
        assert!(pass(false, true).is_empty());
        clock.advance(PUT_AWAY_AFTER);
        assert!(pass(false, true).contains(&ViewportCommand::Minimized(true)));
        let c = pass(true, false);
        assert!(c.is_empty(), "no session, no tray: the app closes ({c:?})");
        assert!(app.toast.is_some(), "the toast said why");
    }

    #[test]
    fn opening_a_consent_sheet_cancels_autostart_hide_and_session_put_away() {
        use eframe::App as _;

        for start_hidden in [false, true] {
            let clock = rc_testkit::FakeClock::new();
            let ctx = egui::Context::default();
            let dir = std::env::temp_dir().join(format!("rc-ui-consent-{}", std::process::id()));
            let (sender, rx) = std::sync::mpsc::channel();
            let ports = UiPorts {
                host: None,
                consent: Some(ConsentInbox {
                    rx,
                    ctx: Default::default(),
                }),
                launch_viewer: Box::new(|_| Ok(())),
                otp_needed: None,
                paths: rc_store::Paths::at(&dir),
                tailnet: None,
                start_hidden,
                autostart: None,
                service: None,
                update: None,
                lan_browse: None,
            };
            let mut app = MainApp::new(&ctx, ports, clock.clone());
            let mut frame = eframe::Frame::_new_kittest();
            let mut close = egui::RawInput::default();
            close
                .viewports
                .get_mut(&ViewportId::ROOT)
                .unwrap()
                .events
                .push(egui::ViewportEvent::Close);
            if !start_hidden {
                let _ = ctx.run_logic(&close, |ctx| app.close_request(ctx, true, false));
                assert!(app.put_away_at.is_some());
                clock.advance(PUT_AWAY_AFTER);
            }

            let peer = rc_testkit::device(2);
            let (reply, _answer) = tokio::sync::oneshot::channel();
            assert!(
                sender
                    .send(crate::Pending {
                        req: rc_core::ConsentRequest {
                            request_id: [1; 16],
                            peer,
                            fingerprint: peer.fingerprint(),
                            claimed_label: "Viewer".into(),
                            rebind: false,
                            first_seen: true,
                            path: rc_core::PathKind::Lan,
                            tailnet: None,
                            requested: rc_core::Permissions::VIEW,
                            suggested: rc_core::Permissions::VIEW,
                            expires_in: Duration::from_secs(60),
                            current: rc_core::Permissions::empty(),
                        },
                        reply,
                        asked: clock.now(),
                    })
                    .is_ok()
            );

            let shown = ctx.run_logic(&egui::RawInput::default(), |ctx| app.logic(ctx, &mut frame));
            let commands = &shown.viewport_commands[&ViewportId::ROOT];
            assert!(commands.contains(&ViewportCommand::Minimized(false)));
            assert_eq!(commands.last(), Some(&ViewportCommand::Focus));
            assert!(!commands.contains(&ViewportCommand::Minimized(true)));
            assert!(app.put_away_at.is_none());
            assert!(!app.start_hidden);

            let mut ui = ctx.run_ui(egui::RawInput::default(), |ui| app.ui(ui, &mut frame));
            ui.textures_delta.clear();
            assert!(
                ui.viewport_output
                    .values()
                    .flat_map(|output| &output.commands)
                    .all(|command| {
                        !matches!(
                            command,
                            ViewportCommand::Visible(false) | ViewportCommand::Minimized(true)
                        )
                    })
            );
            assert!(app.consent.as_ref().is_some_and(|sheet| sheet.modal.open));

            let closed = ctx.run_logic(&close, |ctx| app.logic(ctx, &mut frame));
            assert_eq!(
                closed.viewport_commands[&ViewportId::ROOT],
                [ViewportCommand::CancelClose]
            );
            assert!(app.put_away_at.is_none());
        }
    }

    /// Wayland: a minimized window may get no frame at all, so a banner that does not appear
    /// brings the window up, once per interval, until it exists.
    #[test]
    fn a_banner_that_does_not_appear_brings_the_window_up() {
        let ctx = egui::Context::default();
        let t0 = Instant::now();
        let mut missing = None;
        let up = |c: &[ViewportCommand]| c.contains(&ViewportCommand::Minimized(false));
        let (c, b) = pass(&ctx, true, false, &mut missing, t0);
        assert!(!up(&c) && !b, "first: wait for the full frame");
        let (c, b) = pass(&ctx, true, false, &mut missing, t0 + BANNER_RETRY);
        assert!(up(&c) && b, "still missing: bring the window up");
        let (c, _) = pass(&ctx, true, false, &mut missing, t0 + BANNER_RETRY * 3 / 2);
        assert!(!up(&c), "not every pass");
        let (c, _) = pass(&ctx, true, false, &mut missing, t0 + BANNER_RETRY * 2);
        assert!(up(&c), "again after the interval");
        let (c, _) = pass(&ctx, false, false, &mut missing, t0 + BANNER_RETRY * 5);
        assert!(!up(&c) && missing.is_none(), "session over: rest");
    }
}

/// An online device in this computer's Tailscale status: a tailnet IP (optionally with a port)
/// or its MagicDNS name (full or first label).
pub(crate) fn tailnet_peer(st: &rc_core::TailnetStatus, target: &str) -> bool {
    use std::net::{IpAddr, SocketAddr};
    if st.state != rc_core::TailnetState::Running {
        return false;
    }
    let t = target.trim();
    let ip = t.parse::<SocketAddr>().map(|a| a.ip()).ok().or_else(|| {
        let bare = t.strip_prefix('[').and_then(|r| r.strip_suffix(']'));
        bare.unwrap_or(t).parse::<IpAddr>().ok()
    });
    let name = match t.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => h,
        _ => t,
    }
    .trim_end_matches('.')
    .to_ascii_lowercase();
    st.peers.iter().filter(|p| p.online).any(|p| match ip {
        Some(ip) => p.ips.contains(&ip.to_canonical()),
        None => {
            let d = p.dns_name.trim_end_matches('.').to_ascii_lowercase();
            !d.is_empty() && (d == name || d.split('.').next() == Some(name.as_str()))
        }
    })
}

#[cfg(test)]
mod tailnet_peer_tests {
    use super::tailnet_peer;
    use rc_core::{TailnetPeer, TailnetState, TailnetStatus};

    #[test]
    fn only_online_tailnet_devices_skip_the_sheet() {
        let peer = |name: &str, ip: &str, online| TailnetPeer {
            name: name.into(),
            dns_name: format!("{name}.tail1234.ts.net."),
            ips: vec![ip.parse().unwrap()],
            os: String::new(),
            online,
            id: String::new(),
            login: String::new(),
        };
        let mut st = TailnetStatus {
            state: TailnetState::Running,
            peers: vec![
                peer("work-pc", "100.64.0.2", true),
                peer("nas", "100.64.0.9", false),
            ],
            ..Default::default()
        };
        for t in [
            "100.64.0.2",
            "100.64.0.2:47809",
            "work-pc",
            "Work-PC.tail1234.ts.net",
            "work-pc:47809",
        ] {
            assert!(tailnet_peer(&st, t), "{t}");
        }
        for t in [
            "100.64.0.9",
            "nas",
            "192.168.0.2",
            "100.64.0.3",
            "rc1-abc",
            "",
        ] {
            assert!(!tailnet_peer(&st, t), "{t}");
        }
        st.state = TailnetState::NotConnected;
        assert!(
            !tailnet_peer(&st, "100.64.0.2"),
            "Tailscale off: the sheet as before"
        );
    }
}
