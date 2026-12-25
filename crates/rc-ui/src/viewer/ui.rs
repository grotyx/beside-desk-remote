//! egui pass of the viewer window: letterbox + video callback, auto-hiding toolbar, fixed name + [종료] strip,
//! connection progress and close screens (spikes/s3-ui/src/viewer.rs, plan §7.4 V1/C2, plan-ui §8.1).
//! The video rect is never animated; only the toolbar moves.

use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{
    self, Align2, Area, Color32, CornerRadius, Id, Margin, Order, Rect, RichText, Stroke,
};
use eframe::egui_wgpu::{self, wgpu};
use rc_core::{
    CloseReason, ConnectPhase, DataDirection, DisplayId, DisplayInfo, Frame, Permissions,
    QualityPreset, TransferList, TransferState, ViewerStats,
};

use super::geometry::Zoom;
use super::render::I420Renderer;
use super::style::{self, Strings};
use crate::design::{self as t, Palette};
use crate::motion::{EASE_ENTER, EASE_EXIT, MotionDriver, MotionPref, SPRING_SOFT};

/// Session state the window shows. Owned by the event loop, updated from `ViewerEvent`s.
pub struct Model {
    pub peer: String,
    pub phase: ConnectPhase,
    pub phase_at: f64,
    pub granted: bool,
    pub perms: Permissions,
    pub control_requested: bool,
    pub zoom: Zoom,
    pub quality: QualityPreset,
    pub sound_supported: bool,
    pub sound: rc_core::SoundPreferences,
    pub sound_status: rc_core::SoundStatus,
    pub sound_requested: bool,
    pub(super) shortcut_direction: Option<super::shortcut_map::Direction>,
    pub translate_shortcuts: bool,
    #[cfg(target_os = "macos")]
    pub forward_system_shortcuts: bool,
    #[cfg(target_os = "macos")]
    pub shortcut_accessibility: bool,
    #[cfg(target_os = "macos")]
    pub shortcut_tap_failed: bool,
    pub stats: ViewerStats,
    pub notice: Option<(String, f64)>,
    pub return_failure: Option<String>,
    pub preference_failed_at: Option<f64>,
    pub closed: Option<CloseReason>,
    pub has_frame: bool,
    /// M4: transfers in arrival order (upserted by id), local clipboard switches, panel open,
    /// permission requests in flight.
    pub transfers: TransferList,
    pub clip_transfers: [Option<(rc_core::ClipboardFileStatus, f64)>; 2],
    pub screen_drop: bool,
    pub clip_send: bool,
    pub clip_recv: bool,
    pub files_open: bool,
    pub clip_requested: bool,
    pub files_requested: bool,
    /// M3-MON: host layout, and the display on screen (that of the latest frame).
    pub displays: Vec<DisplayInfo>,
    pub remembered_monitor_missing: bool,
    pub display: DisplayId,
    /// B5-UNAT: Some = an unattended attempt; its refusals read from these (main-app) strings.
    pub unattended: Option<&'static crate::i18n::S>,
    /// B6-SECDESK: the host shows its secure desktop to this session and takes Ctrl+Alt+Del.
    pub secure_desktop: bool,
    /// The window fills the screen (toolbar button, F11).
    pub fullscreen: bool,
    /// The close card may offer [Reconnect] (the window can start the same session again).
    pub can_reconnect: bool,
    /// B9-SIGNIN: this session went to the remote PC's sign-in screen service.
    pub signin_service: bool,
    pub return_to_app: bool,
    pub auto_dial: bool,
    pub service_key_unknown: bool,
    /// A dropped session dials again by itself at this time (`now` clock).
    pub auto_reconnect_at: Option<f64>,
}

impl Model {
    /// A session about to dial: nothing granted, nothing shown yet.
    pub fn new(peer: String, unattended: Option<&'static crate::i18n::S>) -> Self {
        Self {
            peer,
            phase: ConnectPhase::Dialing,
            phase_at: 0.0,
            granted: false,
            perms: Permissions::empty(),
            control_requested: false,
            zoom: Zoom::Fit,
            quality: QualityPreset::Auto,
            sound_supported: false,
            sound: Default::default(),
            sound_status: rc_core::SoundStatus::Ready,
            sound_requested: false,
            shortcut_direction: None,
            translate_shortcuts: true,
            #[cfg(target_os = "macos")]
            forward_system_shortcuts: true,
            #[cfg(target_os = "macos")]
            shortcut_accessibility: false,
            #[cfg(target_os = "macos")]
            shortcut_tap_failed: false,
            stats: ViewerStats::default(),
            notice: None,
            return_failure: None,
            preference_failed_at: None,
            closed: None,
            has_frame: false,
            transfers: TransferList::default(),
            clip_transfers: [None, None],
            screen_drop: false,
            clip_send: true,
            clip_recv: true,
            files_open: false,
            clip_requested: false,
            files_requested: false,
            displays: Vec::new(),
            remembered_monitor_missing: false,
            display: 0,
            unattended,
            secure_desktop: false,
            fullscreen: false,
            can_reconnect: false,
            signin_service: false,
            return_to_app: false,
            auto_dial: false,
            service_key_unknown: false,
            auto_reconnect_at: None,
        }
    }
}

pub const CLIP: Permissions =
    Permissions::CLIP_HOST_TO_VIEWER.union(Permissions::CLIP_VIEWER_TO_HOST);
pub const FILES: Permissions =
    Permissions::FILE_HOST_TO_VIEWER.union(Permissions::FILE_VIEWER_TO_HOST);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    End,
    RequestControl,
    RequestSound,
    SetSound(rc_core::SoundPreferences, bool),
    ToggleZoom,
    CycleQuality,
    CloseWindow,
    RequestClipboard,
    RequestFiles,
    ToggleClipSend,
    ToggleClipRecv,
    ToggleFiles,
    SendFile(std::path::PathBuf),
    CancelTransfer(u32),
    CancelClipboardFiles {
        direction: DataDirection,
        seq: u64,
    },
    SelectDisplay(DisplayId),
    SecureAttention,
    Reconnect,
    CancelReconnect,
    ReturnToApp,
    ToggleFullscreen,
    SetShortcutTranslation(bool),
    #[cfg(target_os = "macos")]
    SetSystemShortcuts(bool),
    #[cfg(target_os = "macos")]
    ShortcutSettings,
    /// Files panel: the OS file dialog (its picks are sent like dropped files).
    PickFiles,
    /// Files panel: the OS folder dialog (a folder is sent with everything in it).
    PickFolder,
    OpenReceived,
}

/// Toolbar switches that fold into [More] when the window is too narrow, in toolbar order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tool {
    Sound,
    Zoom,
    Quality,
    Displays,
    Clip,
    Files,
    Fullscreen,
    ReturnToApp,
}

pub struct Chrome {
    pub s: &'static Strings,
    pub p: Palette,
    motion: MotionDriver,
    last_activity: f64,
    /// Files panel path entry.
    path: String,
    /// Why the typed path was not sent (cleared on edit).
    path_err: Option<&'static str>,
}

impl Chrome {
    pub fn new(s: &'static Strings, p: Palette, motion: MotionPref) -> Self {
        Self {
            s,
            p,
            motion: MotionDriver::new(motion),
            last_activity: 0.0,
            path: String::new(),
            path_err: None,
        }
    }

    pub(super) fn pan_easing(&self) -> bool {
        self.motion.decorative()
    }

    /// One egui pass. `video` = video rect in points; `upload` = frame to upload this pass (new frames only).
    /// Returns the user's actions and when the chrome next needs a repaint (motion, auto-hide, countdown).
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        m: &Model,
        video: Option<(Rect, [f32; 4])>,
        upload: Option<Arc<Frame>>,
        now: f64,
    ) -> (Vec<Action>, Option<Duration>) {
        let mut acts = Vec::new();
        self.motion.begin_frame(now);
        let full = ctx.content_rect();
        let bg = ctx.layer_painter(egui::LayerId::background());
        bg.rect_filled(full, 0, style::LETTERBOX);
        if let Some((r, crop)) = video {
            bg.add(egui_wgpu::Callback::new_paint_callback(
                r,
                VideoCallback(upload, crop),
            ));
        }

        let preference_notice = m
            .preference_failed_at
            .filter(|at| now - at < NOTICE_S)
            .map(|at| (self.s.preference_save_failed, at));
        let notice = preference_notice.or_else(|| {
            m.notice
                .as_ref()
                .filter(|(_, at)| now - at < NOTICE_S)
                .map(|(text, at)| (text.as_str(), *at))
        });
        if let Some(reason) = m.closed {
            // only where the same dial may work now; never past a changed key or a refusal
            // the sign-in service refusing this device: [Reconnect] dials the app again (once
            // the PC is unlocked, the app takes the session as before)
            let refused = m.signin_service && service_refusal(reason);
            let again = m.can_reconnect
                && (refused
                    || matches!(
                        reason,
                        CloseReason::Network | CloseReason::Timeout | CloseReason::Shutdown
                    ));
            let close = (self.s.close, Action::CloseWindow);
            let buttons: &[_] = if m.auto_reconnect_at.is_some() {
                &[
                    (self.s.reconnect_now, Action::Reconnect),
                    (self.s.cancel, Action::CancelReconnect),
                ]
            } else if again {
                &[(self.s.reconnect, Action::Reconnect), close]
            } else {
                &[close]
            };
            let mut text = if m.service_key_unknown && reason == CloseReason::HostKeyMismatch {
                self.s.service_key_unknown.to_owned()
            } else if refused {
                self.s.signin_refused.to_owned()
            } else {
                close_text(self.s, m.unattended, reason)
            };
            if let Some(at) = m.auto_reconnect_at {
                let left = (at - now).max(0.0).ceil() as u64;
                text = format!("{text}\n{}", (self.s.reconnect_in)(left));
                ctx.request_repaint_after(std::time::Duration::from_millis(250));
            }
            append_notice(&mut text, m.return_failure.as_deref());
            append_notice(&mut text, preference_notice.map(|(text, _)| text));
            self.card(ctx, &text, buttons, &mut acts);
            return (acts, preference_notice.map(|_| Duration::from_secs(1)));
        }
        if !m.granted || !m.has_frame {
            // no fake screen before the first frame (plan §7.4 V1)
            let mut text = match m.phase {
                ConnectPhase::Dialing => self.s.dialing.to_owned(),
                ConnectPhase::Authenticating => self.s.authenticating.to_owned(),
                ConnectPhase::AwaitingConsent { expires_in } => {
                    let left = (expires_in.as_secs_f64() - (now - m.phase_at))
                        .max(0.0)
                        .ceil();
                    format!(
                        "{} · {left:.0}{}",
                        self.s.awaiting_consent, self.s.seconds_left
                    )
                }
                // a host notice (e.g. no monitor attached) says why the picture is not there yet
                ConnectPhase::Active => match &m.notice {
                    Some((n, at)) if now - at < NOTICE_S => n.clone(),
                    _ => self.s.preparing.to_owned(),
                },
            };
            let cancel = if m.auto_dial {
                Action::CancelReconnect
            } else {
                Action::End
            };
            append_notice(&mut text, m.return_failure.as_deref());
            append_notice(&mut text, preference_notice.map(|(text, _)| text));
            self.card(ctx, &text, &[(self.s.cancel, cancel)], &mut acts);
            // toolbar starts visible once the picture appears
            self.last_activity = now;
            let noticed = notice.is_some();
            let tick = matches!(m.phase, ConnectPhase::AwaitingConsent { .. }) || noticed;
            return (acts, tick.then_some(Duration::from_secs(1)));
        }

        // Reveal only near the top edge: while controlling, the pointer moves all the time and a toolbar
        // popping up over the remote screen would swallow clicks there.
        let zone = full.min.y + 14.0 + t::VIEWER_TOOLBAR_H + 8.0;
        if ctx.input(|i| i.pointer.hover_pos().is_some_and(|p| p.y < zone)) {
            self.last_activity = now;
        }
        // keyboard focus inside the toolbar keeps it open
        // (an open menu, e.g. the display picker, counts too)
        let focused = ctx.memory(|mem| mem.focused().is_some()) || egui::Popup::is_any_open(ctx);
        let visible = focused || now - self.last_activity < style::AUTO_HIDE_S;
        // full motion slides on spring-soft; reduced fades in place (80 ms); off is instant
        let slide = self.motion.decorative();
        let (pres_id, target) = (
            Id::unique("rc-viewer-toolbar"),
            if visible { 1.0 } else { 0.0 },
        );
        let pres = if slide {
            self.motion.spring(pres_id, target, SPRING_SOFT)
        } else {
            let ease = if visible { EASE_ENTER } else { EASE_EXIT };
            self.motion.tween(pres_id, target, ease)
        };

        let hidden_y = -t::VIEWER_TOOLBAR_H - 16.0;
        let ty = hidden_y + (14.0 - hidden_y) * if slide { pres } else { 1.0 };
        if pres > 0.01 {
            Area::new(Id::unique("rc-viewer-toolbar"))
                .order(Order::Foreground)
                .anchor(Align2::CENTER_TOP, [0.0, ty])
                .interactable(visible)
                .show(ctx, |ui| {
                    if !slide {
                        ui.multiply_opacity(pres);
                    }
                    self.toolbar(ui, m, full.width(), &mut acts);
                });
        }
        // fixed strip: name + [종료] stay reachable while the toolbar is away (plan-ui §8.1)
        if pres < 0.35 {
            Area::new(Id::unique("rc-viewer-strip"))
                .order(Order::Foreground)
                .anchor(Align2::CENTER_TOP, [0.0, 8.0])
                .show(ctx, |ui| self.strip(ui, m, &mut acts));
        }
        if m.files_open {
            Area::new(Id::unique("rc-viewer-files"))
                .order(Order::Foreground)
                .anchor(
                    Align2::RIGHT_TOP,
                    [-14.0, 14.0 + t::VIEWER_TOOLBAR_H + 10.0],
                )
                .show(ctx, |ui| self.files_panel(ui, m, &mut acts));
        }
        super::clipboard_status::show(self, ctx, m, now, &mut acts);
        if let Some((text, _)) = notice {
            Area::new(Id::unique("rc-viewer-notice"))
                .order(Order::Foreground)
                .anchor(Align2::CENTER_TOP, [0.0, 14.0 + t::VIEWER_TOOLBAR_H + 10.0])
                .interactable(false)
                .show(ctx, |ui| {
                    self.surface(t::R_CONTROL).show(ui, |ui| {
                        ui.set_max_width(wrap_width(full.width()));
                        ui.label(
                            RichText::new(text)
                                .font(t::helper_medium())
                                .color(self.p.chrome_text),
                        );
                    });
                });
        }
        let secs = |s: f64| Duration::from_secs_f64(s.max(0.0));
        let mut wake = self.motion.is_animating().then_some(Duration::ZERO);
        if visible && !focused {
            let hide = secs(style::AUTO_HIDE_S - (now - self.last_activity));
            wake = Some(wake.map_or(hide, |w| w.min(hide)));
        }
        if let Some((_, at)) = notice {
            let gone = secs(NOTICE_S - (now - at));
            wake = Some(wake.map_or(gone, |w| w.min(gone)));
        }
        (acts, wake)
    }

    pub(super) fn surface(&self, radius: u8) -> egui::Frame {
        // tinted opaque, no blur behind remote video (plan §7.2)
        egui::Frame::new()
            .fill(self.p.chrome)
            .stroke(Stroke::new(1.0, self.p.chrome_border))
            .corner_radius(CornerRadius::same(radius))
            .shadow(egui::Shadow {
                offset: [0, 8],
                blur: 24,
                spread: 0,
                color: Color32::from_black_alpha(80),
            })
            .inner_margin(Margin::symmetric(12, 8))
    }

    pub(super) fn style_buttons(&self, ui: &mut egui::Ui) {
        let v = &mut ui.style_mut().visuals;
        for w in [
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
        ] {
            w.corner_radius = CornerRadius::same(t::R_CONTROL);
            w.fg_stroke.color = self.p.chrome_text;
            w.bg_stroke = Stroke::NONE;
        }
        v.widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
        v.widgets.hovered.weak_bg_fill = self.p.chrome_hover;
        v.widgets.active.weak_bg_fill = self.p.chrome_hover;
        v.disabled_alpha = 1.0;
        v.weak_text_color = Some(self.p.chrome_text_secondary);
        v.text_edit_bg_color = Some(self.p.surface_sunken);
        v.widgets.noninteractive.fg_stroke.color = self.p.text_tertiary;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, self.p.chrome_border);
        // keyboard focus ring 2 px accent
        v.selection.bg_fill = self.p.accent_soft;
        v.selection.stroke = Stroke::new(t::FOCUS_RING, self.p.accent);
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, self.p.chrome_border);
    }

    fn end_button(&self, ui: &mut egui::Ui, h: f32, acts: &mut Vec<Action>) {
        let b = egui::Button::new(
            RichText::new(self.s.end)
                .font(t::body_medium())
                .color(self.p.on_danger),
        )
        .fill(self.p.danger)
        .corner_radius(CornerRadius::same(t::R_CONTROL))
        .min_size(egui::vec2(0.0, h));
        if ui.add(b).clicked() {
            acts.push(Action::End);
        }
    }

    /// The host's name (up to 64 characters) is cut so [End] stays inside a narrow window.
    fn peer_label(&self, ui: &mut egui::Ui, peer: &str, font: egui::FontId) {
        ui.scope(|ui| {
            ui.set_max_width(PEER_MAX_W);
            ui.add(
                egui::Label::new(RichText::new(peer).font(font).color(self.p.chrome_text))
                    .truncate(),
            );
        });
    }

    /// `win_w` = window width: switches that do not fit go into [More], so [End] always shows.
    fn toolbar(&self, ui: &mut egui::Ui, m: &Model, win_w: f32, acts: &mut Vec<Action>) {
        self.surface(t::R_CARD).show(ui, |ui| {
            self.style_buttons(ui);
            ui.set_min_height(t::BUTTON_H);
            ui.spacing_mut().interact_size.y = t::BUTTON_H;
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let control = m.perms.contains(Permissions::INPUT);
                let mode = if control {
                    self.s.controlling
                } else {
                    self.s.view_only
                };
                let mode = format!("{} · {mode}", self.s.encrypted);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    self.peer_label(ui, &m.peer, t::body_medium());
                    ui.label(
                        RichText::new(&mode)
                            .font(t::helper_medium())
                            .color(self.p.chrome_text_secondary),
                    );
                });
                ui.separator();
                let first = if !control {
                    Some(if m.control_requested {
                        self.s.requested
                    } else {
                        self.s.request_control
                    })
                } else {
                    m.secure_desktop.then_some(self.s.ctrl_alt_del)
                };
                if let Some(label) = first
                    && btn(ui, label, control || !m.control_requested)
                {
                    acts.push(if control {
                        Action::SecureAttention
                    } else {
                        Action::RequestControl
                    });
                }

                // always shown: name, the first button, the pill and [End]; then the switches
                // in order while they fit, the rest under [More]
                let w = |s: &str| self.button_w(ui, s);
                let gap = ui.spacing().item_spacing.x;
                let peer_w = crate::design::widgets::text_width(ui, &m.peer, t::body_medium());
                let mode_w = crate::design::widgets::text_width(ui, &mode, t::helper_medium());
                let fixed = peer_w.min(PEER_MAX_W).max(mode_w)
                    + 2.0 * gap
                    + 1.0
                    + first.map_or(0.0, |l| w(l) + gap)
                    + w(self.s.end)
                    + 2.0 * (t::COMPACT_PAD + 1.0 + 15.0); // frame padding, stroke, anchor clearance
                let pill = self.pill_text(&m.stats);
                let pill_w =
                    crate::design::widgets::text_width(ui, &pill, t::helper_medium()) + 20.0 + gap;
                let tools = self.tools(m);
                let mut room = win_w - fixed - pill_w;
                let all: f32 = tools.iter().map(|&t| self.tool_w(ui, m, t) + gap).sum();
                let mut shown = tools.len();
                let shortcuts_menu = cfg!(target_os = "macos") || m.shortcut_direction.is_some();
                if shortcuts_menu || all > room {
                    room -= w(self.s.more) + gap;
                    let mut used = 0.0;
                    shown = tools
                        .iter()
                        .take_while(|&&t| {
                            used += self.tool_w(ui, m, t) + gap;
                            used <= room
                        })
                        .count();
                }
                for &t in &tools[..shown] {
                    self.tool(ui, m, t, acts);
                }
                if shortcuts_menu || shown < tools.len() {
                    ui.menu_button(RichText::new(self.s.more).font(t::body_medium()), |ui| {
                        self.style_buttons(ui);
                        for &t in &tools[shown..] {
                            self.tool(ui, m, t, acts);
                        }
                        #[cfg(target_os = "macos")]
                        self.shortcuts_menu(ui, m, acts);
                        if let Some(direction) = m.shortcut_direction {
                            let mut on = m.translate_shortcuts;
                            let checkbox = ui.checkbox(&mut on, self.s.translate_shortcuts);
                            let changed = checkbox.changed();
                            if direction == super::shortcut_map::Direction::ToMac {
                                checkbox.on_hover_text(self.s.translate_shortcuts_hint);
                            }
                            if changed {
                                acts.push(Action::SetShortcutTranslation(on));
                            }
                        }
                    });
                }
                // too narrow even for [More] beside it: the pill goes, [End] stays
                if room >= 0.0 {
                    self.stats_pill(ui, &m.stats, pill);
                }
                self.end_button(ui, t::BUTTON_H, acts);
            });
        });
    }

    fn tools(&self, m: &Model) -> Vec<Tool> {
        let mut v = Vec::new();
        if m.sound_supported && m.perms.contains(Permissions::VIEW) {
            v.push(Tool::Sound);
        }
        v.extend([Tool::Zoom, Tool::Quality]);
        if m.displays.len() > 1 || (m.remembered_monitor_missing && !m.displays.is_empty()) {
            v.push(Tool::Displays);
        }
        v.extend([Tool::Clip, Tool::Files, Tool::Fullscreen]);
        if m.return_to_app {
            v.push(Tool::ReturnToApp);
        }
        v
    }

    /// The button labels a switch shows (clipboard: one per granted direction, else a request).
    fn tool_labels(&self, m: &Model, t: Tool) -> Vec<String> {
        let s = self.s;
        let one = |l: &str| vec![l.to_owned()];
        match t {
            Tool::Sound => one(s.sound.label),
            Tool::Zoom => one(match m.zoom {
                Zoom::Fit => s.actual,
                Zoom::Actual => s.fit,
            }),
            Tool::Quality => one(s.quality[m.quality as usize]),
            Tool::Displays => vec![(s.display_n)(usize::from(m.display) + 1)],
            Tool::Clip if m.perms.intersects(CLIP) => [
                (Permissions::CLIP_VIEWER_TO_HOST, s.clip_send),
                (Permissions::CLIP_HOST_TO_VIEWER, s.clip_recv),
            ]
            .into_iter()
            .filter(|(p, _)| m.perms.contains(*p))
            .map(|(_, l)| l.to_owned())
            .collect(),
            Tool::Clip => one(s.clipboard),
            Tool::Files => one(s.files),
            Tool::ReturnToApp => one(s.return_to_app),
            Tool::Fullscreen if m.fullscreen => one(s.exit_fullscreen),
            Tool::Fullscreen => one(s.fullscreen),
        }
    }

    fn tool_w(&self, ui: &egui::Ui, m: &Model, t: Tool) -> f32 {
        let labels = self.tool_labels(m, t);
        let gaps = labels.len().saturating_sub(1) as f32 * ui.spacing().item_spacing.x;
        let icon_w = if t == Tool::Sound { 20.0 } else { 0.0 };
        labels.iter().map(|l| self.button_w(ui, l)).sum::<f32>() + gaps + icon_w
    }

    fn button_w(&self, ui: &egui::Ui, label: &str) -> f32 {
        crate::design::widgets::text_width(ui, label, t::body_medium())
            + 2.0 * ui.spacing().button_padding.x
    }

    fn tool(&self, ui: &mut egui::Ui, m: &Model, t: Tool, acts: &mut Vec<Action>) {
        let labels = self.tool_labels(m, t);
        let label = labels.first().map_or("", String::as_str);
        match t {
            Tool::Sound => self.sound_menu(ui, m, acts),
            Tool::Zoom if btn(ui, label, true) => acts.push(Action::ToggleZoom),
            Tool::Quality if btn(ui, label, true) => acts.push(Action::CycleQuality),
            Tool::Displays => self.display_picker(ui, m, acts),
            Tool::Clip if m.perms.intersects(CLIP) => {
                if m.perms.contains(Permissions::CLIP_VIEWER_TO_HOST)
                    && switch(ui, m.clip_send, self.s.clip_send)
                {
                    acts.push(Action::ToggleClipSend);
                }
                if m.perms.contains(Permissions::CLIP_HOST_TO_VIEWER)
                    && switch(ui, m.clip_recv, self.s.clip_recv)
                {
                    acts.push(Action::ToggleClipRecv);
                }
            }
            Tool::Clip if btn(ui, label, !m.clip_requested) => {
                acts.push(Action::RequestClipboard);
            }
            Tool::Files if m.perms.intersects(FILES) || !m.transfers.is_empty() => {
                if switch(ui, m.files_open, label) {
                    acts.push(Action::ToggleFiles);
                }
            }
            Tool::Files if btn(ui, label, !m.files_requested) => acts.push(Action::RequestFiles),
            Tool::ReturnToApp if btn(ui, label, true) => acts.push(Action::ReturnToApp),
            Tool::Fullscreen if switch(ui, m.fullscreen, label) => {
                acts.push(Action::ToggleFullscreen);
            }
            _ => {}
        }
    }

    #[cfg(target_os = "macos")]
    fn shortcuts_menu(&self, ui: &mut egui::Ui, m: &Model, acts: &mut Vec<Action>) {
        let strings = &self.s.shortcuts;
        let mut on = m.forward_system_shortcuts;
        if ui
            .checkbox(&mut on, strings.label)
            .on_hover_text(strings.hint)
            .changed()
        {
            acts.push(Action::SetSystemShortcuts(on));
        }
        let settings = if !m.shortcut_accessibility {
            Some(strings.permissions)
        } else {
            m.shortcut_tap_failed.then_some(strings.input_monitoring)
        };
        if settings.is_some_and(|label| btn(ui, label, true)) {
            acts.push(Action::ShortcutSettings);
        }
    }

    fn sound_menu(&self, ui: &mut egui::Ui, m: &Model, acts: &mut Vec<Action>) {
        let strings = self.s.sound;
        let icon = if m.sound.muted || !m.perms.contains(Permissions::AUDIO) {
            t::widgets::Icon::SpeakerMuted
        } else {
            t::widgets::Icon::Speaker
        };
        let speaker = egui::Atom::paint(egui::vec2(14.0, 14.0), move |ui, paint| {
            t::widgets::draw_icon(
                ui.painter(),
                icon,
                paint.rect,
                paint.fallback_text_color,
                0.0,
            );
        });
        ui.menu_button(
            (speaker, RichText::new(strings.label).font(t::body_medium())),
            |ui| {
                self.style_buttons(ui);
                let granted = m.perms.contains(Permissions::AUDIO);
                if granted || m.sound_status == rc_core::SoundStatus::Unavailable {
                    ui.label(strings.status(m.sound_status));
                }
                if granted {
                    let mut prefs = m.sound;
                    let mute = ui.checkbox(&mut prefs.muted, strings.mute).changed();
                    let volume = ui
                        .add(
                            egui::Slider::new(&mut prefs.volume, 0..=100)
                                .text(strings.volume)
                                .suffix("%"),
                        )
                        .changed();
                    let retry = matches!(
                        m.sound_status,
                        rc_core::SoundStatus::Busy
                            | rc_core::SoundStatus::Unavailable
                            | rc_core::SoundStatus::Denied
                            | rc_core::SoundStatus::Stopped
                    ) && !prefs.muted
                        && ui.button(strings.request).clicked();
                    if mute || volume || retry {
                        acts.push(Action::SetSound(prefs, retry));
                    }
                } else {
                    let label = if m.sound_requested {
                        self.s.requested
                    } else {
                        strings.request
                    };
                    if btn(ui, label, !m.sound_requested) {
                        acts.push(Action::RequestSound);
                        ui.close();
                    }
                }
            },
        );
    }

    /// "Display n" menu. Entries carry what the host says about each monitor (size, primary,
    /// place in its layout) so two of the same size can be told apart; the shown one is a
    /// checked radio item for screen readers, and the menu button names it.
    fn display_picker(&self, ui: &mut egui::Ui, m: &Model, acts: &mut Vec<Action>) {
        let label = RichText::new((self.s.display_n)(usize::from(m.display) + 1));
        let r = ui.menu_button(label.font(t::body_medium()), |ui| {
            self.style_buttons(ui);
            for d in &m.displays {
                let text = self.display_text(d);
                let on = d.id == m.display;
                let b = egui::Button::selectable(on, RichText::new(&text).font(t::body_medium()))
                    .min_size(egui::vec2(0.0, t::BUTTON_H));
                let r = ui.add(b);
                r.widget_info(|| {
                    egui::WidgetInfo::selected(egui::accesskit::Role::RadioButton, true, on, &text)
                });
                if r.clicked() && (!on || m.remembered_monitor_missing) {
                    acts.push(Action::SelectDisplay(d.id));
                }
            }
        });
        let shown = m.displays.iter().find(|d| d.id == m.display);
        let desc = shown.map_or_else(
            || (self.s.display_n)(usize::from(m.display) + 1),
            |d| self.display_text(d),
        );
        r.response.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::accesskit::Role::Button,
                true,
                format!("{}: {desc}", self.s.showing),
            )
        });
    }

    /// "Display 2 · 2560×1440 · primary · at 1920, 0"
    fn display_text(&self, d: &DisplayInfo) -> String {
        let n = (self.s.display_n)(usize::from(d.id) + 1);
        let mut t = format!("{n} · {}×{}", d.width, d.height);
        if d.primary {
            t = format!("{t} · {}", self.s.primary);
        }
        format!("{t} · {}", (self.s.position)(d.x, d.y))
    }

    /// V3: path entry (dropping a file on the window also sends) + transfers with progress.
    fn files_panel(&mut self, ui: &mut egui::Ui, m: &Model, acts: &mut Vec<Action>) {
        self.style_buttons(ui);
        let (text, secondary) = (self.p.chrome_text, self.p.chrome_text_secondary);
        self.surface(t::R_CARD)
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(380.0);
                ui.label(
                    RichText::new(self.s.files)
                        .font(t::body_semibold())
                        .color(text),
                );
                if m.perms.contains(Permissions::FILE_VIEWER_TO_HOST) {
                    ui.horizontal(|ui| {
                        let send_w = crate::design::widgets::text_width(
                            ui,
                            self.s.send_file,
                            t::body_medium(),
                        ) + 2.0 * ui.spacing().button_padding.x;
                        let path_w = ui.available_width() - send_w - ui.spacing().item_spacing.x;
                        let edit = egui::TextEdit::singleline(&mut self.path)
                            .font(t::body())
                            .text_color(text)
                            .hint_text(self.s.path_hint)
                            .align(Align2::LEFT_CENTER)
                            .min_size(egui::vec2(0.0, t::BUTTON_H));
                        let r = ui.add_sized(egui::vec2(path_w, t::BUTTON_H), edit);
                        if r.changed() {
                            self.path_err = None;
                        }
                        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let path = self.path.trim().trim_matches('"').to_owned();
                        let b = egui::Button::new(
                            RichText::new(self.s.send_file)
                                .font(t::body_medium())
                                .color(if path.is_empty() {
                                    self.p.text_tertiary
                                } else {
                                    text
                                }),
                        )
                        .min_size(egui::vec2(send_w, t::BUTTON_H));
                        let clicked = ui.add_enabled(!path.is_empty(), b).clicked();
                        if (clicked || enter) && !path.is_empty() {
                            // checked here so the reason shows next to the field; the transfer
                            // itself would only end as "Failed"
                            match std::fs::metadata(&path) {
                                Ok(_) => {
                                    acts.push(Action::SendFile(path.into()));
                                    self.path.clear();
                                }
                                Err(_) => self.path_err = Some(self.s.path_missing),
                            }
                        }
                    });
                    if let Some(e) = self.path_err {
                        ui.label(RichText::new(e).font(t::helper()).color(self.p.danger));
                    }
                    ui.horizontal(|ui| {
                        if btn(ui, self.s.pick_files, true) {
                            acts.push(Action::PickFiles);
                        }
                        if btn(ui, self.s.pick_folder, true) {
                            acts.push(Action::PickFolder);
                        }
                    });
                    for note in [self.s.send_note, self.s.drop_hint] {
                        ui.label(RichText::new(note).font(t::helper()).color(secondary));
                    }
                }
                ui.add_space(6.0);
                let received = m.transfers.received_file();
                if received && btn(ui, self.s.open_folder, true) {
                    acts.push(Action::OpenReceived);
                }
                if m.transfers.is_empty() {
                    ui.label(
                        RichText::new(self.s.no_transfers)
                            .font(t::helper())
                            .color(secondary),
                    );
                }
                egui::ScrollArea::vertical()
                    .max_height(300.0)
                    .show(ui, |ui| {
                        for tr in m.transfers.display_order() {
                            ui.separator();
                            ui.horizontal(|ui| {
                                let dir = match tr.direction {
                                    DataDirection::ViewerToHost => self.s.to_remote,
                                    DataDirection::HostToViewer => self.s.from_remote,
                                };
                                let state = (self.s.transfer_state)(tr.state);
                                let live = !tr.state.is_final();
                                let cancel_w = if live {
                                    crate::design::widgets::text_width(
                                        ui,
                                        self.s.cancel,
                                        t::body_medium(),
                                    ) + 28.0
                                } else {
                                    0.0
                                };
                                ui.vertical(|ui| {
                                    ui.set_width(ui.available_width() - cancel_w);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&tr.name)
                                                .font(t::body_medium())
                                                .color(text),
                                        )
                                        .truncate(),
                                    );
                                    let pct = tr
                                        .done
                                        .saturating_mul(100)
                                        .checked_div(tr.size)
                                        .unwrap_or(0);
                                    let detail = if tr.state == TransferState::Active {
                                        format!("{dir} · {pct} % · {}", bytes(tr.size))
                                    } else {
                                        format!("{dir} · {state} · {}", bytes(tr.size))
                                    };
                                    ui.label(
                                        RichText::new(detail).font(t::helper()).color(secondary),
                                    );
                                    if tr.state == TransferState::Active {
                                        self.transfer_progress(ui, pct);
                                    }
                                });
                                if live && self.transfer_cancel(ui) {
                                    acts.push(Action::CancelTransfer(tr.id));
                                }
                            });
                        }
                    });
            });
    }

    pub(super) fn transfer_progress(&self, ui: &mut egui::Ui, pct: u64) {
        ui.scope(|ui| {
            ui.visuals_mut().extreme_bg_color = self.p.surface_sunken;
            ui.add(
                egui::ProgressBar::new(pct as f32 / 100.0)
                    .desired_height(4.0)
                    .fill(self.p.accent),
            );
        });
    }

    pub(super) fn transfer_cancel(&self, ui: &mut egui::Ui) -> bool {
        ui.add(
            egui::Button::new(RichText::new(self.s.cancel).font(t::body_medium()))
                .min_size(egui::vec2(0.0, t::BUTTON_H)),
        )
        .clicked()
    }

    /// "Direct · 35 ms · 60 fps"
    fn pill_text(&self, st: &ViewerStats) -> String {
        let path = st.path.map_or("", self.s.path_kind);
        let rest = format!("{} ms · {:.0} fps", st.rtt.as_millis(), st.fps);
        if path.is_empty() {
            rest
        } else {
            format!("{path} · {rest}")
        }
    }

    /// Text and fill share the latency's colour family (no red text on green).
    fn stats_pill(&self, ui: &mut egui::Ui, st: &ViewerStats, text: String) {
        let (color, fill) = match st.rtt.as_millis() {
            0..=80 => (self.p.success, self.p.success_soft),
            81..=180 => (self.p.warning, self.p.warning_soft),
            _ => (self.p.danger, self.p.danger_soft),
        };
        egui::Frame::new()
            .fill(fill)
            .corner_radius(CornerRadius::same(13))
            .inner_margin(Margin::symmetric(10, 4))
            .show(ui, |ui| {
                ui.label(RichText::new(text).font(t::helper_medium()).color(color));
            });
    }

    fn strip(&self, ui: &mut egui::Ui, m: &Model, acts: &mut Vec<Action>) {
        self.style_buttons(ui);
        self.surface(15)
            .inner_margin(Margin::symmetric(10, 3))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    self.peer_label(ui, &m.peer, t::helper_medium());
                    self.end_button(ui, 22.0, acts);
                });
            });
    }

    fn card(
        &self,
        ctx: &egui::Context,
        text: &str,
        buttons: &[(&str, Action)],
        acts: &mut Vec<Action>,
    ) {
        Area::new(Id::unique("rc-viewer-card"))
            .order(Order::Foreground)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                self.style_buttons(ui);
                self.surface(t::R_CARD)
                    .inner_margin(Margin::same(24))
                    .show(ui, |ui| {
                        ui.set_max_width(wrap_width(ctx.content_rect().width()));
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new(text)
                                    .font(t::body_medium())
                                    .color(self.p.chrome_text),
                            );
                            ui.add_space(12.0);
                            for (label, act) in buttons {
                                let b =
                                    egui::Button::new(RichText::new(*label).font(t::body_medium()))
                                        .stroke(Stroke::new(1.0, self.p.chrome_border))
                                        .min_size(egui::vec2(96.0, t::BUTTON_H));
                                if ui.add(b).clicked() {
                                    acts.push(act.clone());
                                }
                            }
                        });
                    });
            });
    }
}

fn btn(ui: &mut egui::Ui, label: &str, enabled: bool) -> bool {
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(label).font(t::body_medium()))
            .min_size(egui::vec2(0.0, t::BUTTON_H)),
    )
    .clicked()
}

fn switch(ui: &mut egui::Ui, on: bool, label: &str) -> bool {
    ui.add(
        egui::Button::selectable(on, RichText::new(label).font(t::body_medium()))
            .min_size(egui::vec2(0.0, t::BUTTON_H)),
    )
    .clicked()
}

fn append_notice(text: &mut String, notice: Option<&str>) {
    if let Some(notice) = notice {
        text.push_str("\n\n");
        text.push_str(notice);
    }
}

/// A host notice stays this long; the host repeats lasting ones (secure desktop, no display).
const NOTICE_S: f64 = 5.0;
/// Widest the host's name may get in the toolbar and the strip.
const PEER_MAX_W: f32 = 200.0;

/// Notices and cards wrap at this width: a long (or Korean) sentence stays whole and readable.
fn wrap_width(window: f32) -> f32 {
    (window - 96.0).clamp(160.0, 560.0)
}

/// "1.5 MB" (decimal units, one decimal).
pub(super) fn bytes(n: u64) -> String {
    let n = n as f64;
    match n {
        n if n >= 1e9 => format!("{:.1} GB", n / 1e9),
        n if n >= 1e6 => format!("{:.1} MB", n / 1e6),
        n if n >= 1e3 => format!("{:.0} KB", n / 1e3),
        n => format!("{n:.0} B"),
    }
}

/// SEC-AUTHZ-7: a host Notice as shown in the viewer's own chrome. Known codes (rc-host
/// router.rs: 1 input paused, 2 capture paused, 4 host permission missing, 6 clipboard files over
/// limit) get the viewer's own text; anything else is marked as the remote computer's words, never
/// the viewer's.
pub(super) fn host_notice(s: &Strings, code: u32, text: &str) -> String {
    match code {
        1 => s.notice_input_paused.into(),
        2 => s.notice_capture_paused.into(),
        4 => s.notice_host_permission.into(),
        6 => s.notice_clip_files_over_limit.into(),
        7 => s.drop_clipboard_only.into(),
        8 => s.drop_unavailable.into(),
        _ => format!("{}{text}", s.notice_from_host),
    }
}

/// The sign-in service turning this device away (no Tailscale rule copied for it).
pub fn service_refusal(r: CloseReason) -> bool {
    matches!(
        r,
        CloseReason::OtpRequired
            | CloseReason::Policy
            | CloseReason::Denied
            | CloseReason::AuthFailed
    )
}

pub(super) fn close_text(
    s: &Strings,
    unattended: Option<&crate::i18n::S>,
    r: CloseReason,
) -> String {
    match (unattended, r) {
        (Some(u), CloseReason::AuthFailed) => return u.unat_wrong.to_owned(),
        (Some(u), CloseReason::RateLimited { retry_after_ms }) => {
            return (u.unat_locked)(retry_after_ms.div_ceil(1000));
        }
        // off on the host, not pinned there, not remembered here, or turned off mid-session
        (Some(u), CloseReason::Policy) => return u.unat_refused.to_owned(),
        _ => {}
    }
    match r {
        CloseReason::LocalClose | CloseReason::Shutdown => s.ended.to_owned(),
        CloseReason::Denied => s.declined.to_owned(),
        CloseReason::ConsentTimeout => s.no_answer.to_owned(),
        CloseReason::AuthFailed => s.wrong_password.to_owned(),
        CloseReason::RateLimited { retry_after_ms } => (s.retry_in)(retry_after_ms.div_ceil(1000)),
        CloseReason::HostKeyMismatch => s.key_mismatch.to_owned(),
        CloseReason::Busy => s.busy.to_owned(),
        CloseReason::VersionMismatch => s.version_mismatch.to_owned(),
        CloseReason::Timeout | CloseReason::Network => s.no_response.to_owned(),
        CloseReason::Kicked => s.kicked.to_owned(),
        CloseReason::OtpRequired => s.needs_otp.to_owned(),
        CloseReason::Policy | CloseReason::PermissionViolation | CloseReason::ProtocolError => {
            s.refused.to_owned()
        }
    }
}

/// prepare: upload the new frame (if any); paint: draw into the callback rect (egui sets the viewport).
struct VideoCallback(Option<Arc<Frame>>, [f32; 4]);

impl egui_wgpu::CallbackTrait for VideoCallback {
    fn prepare(
        &self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        _sd: &egui_wgpu::ScreenDescriptor,
        _enc: &mut wgpu::CommandEncoder,
        res: &mut egui_wgpu::CallbackResources,
    ) -> Vec<wgpu::CommandBuffer> {
        if let Some(r) = res.get_mut::<I420Renderer>() {
            r.set_crop(queue, self.1);
            if let Some(f) = &self.0 {
                // invalid frames are dropped; the previous picture stays
                let _ = r.upload(device, queue, f);
            }
        }
        Vec::new()
    }

    fn paint(
        &self,
        _info: egui::PaintCallbackInfo,
        rp: &mut wgpu::RenderPass<'static>,
        res: &egui_wgpu::CallbackResources,
    ) {
        if let Some(r) = res.get::<I420Renderer>() {
            r.draw(rp);
        }
    }
}

#[cfg(test)]
mod data_tests {
    //! M4-DATA: toolbar clipboard switches / requests and the files panel, EN/KO; PNGs go to
    //! target/tmp/rc-ui-viewer-data/ for a visual check.
    use super::*;
    use crate::i18n::Lang;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use egui_kittest::wgpu::{WgpuTestRenderer, create_render_state, default_wgpu_setup};
    use std::cell::RefCell;
    use std::rc::Rc;

    use rc_core::TransferInfo;

    fn model(perms: Permissions, transfers: Vec<TransferInfo>) -> Model {
        Model {
            phase: ConnectPhase::Active,
            granted: true,
            perms,
            has_frame: true,
            files_open: !transfers.is_empty(),
            transfers: transfers.into(),
            clip_recv: false,
            ..Model::new("Office PC".into(), None)
        }
    }

    fn run(
        lang: Lang,
        s: &'static Strings,
        m: Model,
        shot: &str,
        act: impl FnOnce(&mut Harness<'_>),
    ) -> Vec<Action> {
        run_at(1000.0, crate::design::DARK, lang, s, m, shot, act)
    }

    fn run_at(
        width: f32,
        palette: Palette,
        lang: Lang,
        s: &'static Strings,
        m: Model,
        shot: &str,
        act: impl FnOnce(&mut Harness<'_>),
    ) -> Vec<Action> {
        let acts = Rc::new(RefCell::new(Vec::new()));
        let out = acts.clone();
        let mut chrome = Chrome::new(s, palette, MotionPref::Reduced);
        let mut fonts = false;
        let mut h = Harness::builder()
            .with_size([width, 640.0])
            .renderer(WgpuTestRenderer::from_render_state(create_render_state(
                default_wgpu_setup(),
                Default::default(),
            )))
            .build_ui(move |ui| {
                let ctx = &ui.ctx().clone();
                if !fonts {
                    crate::design::install_fonts(ctx, lang);
                    fonts = true;
                }
                let (a, _) = chrome.show(ctx, &m, None, None, 1.0);
                if m.zoom == Zoom::Actual {
                    use super::super::{geometry, scrollbars};
                    let win = (width as u32, 640);
                    let limits = geometry::pan_limits(win, (1920, 1080));
                    let bars = std::array::from_fn(|i| {
                        geometry::Scrollbar::new(i, win, limits[i], limits[i] / 2.0, 1.0)
                    });
                    scrollbars::paint(ctx, bars, 1.0, 1.0, palette.chrome_text_secondary);
                }
                out.borrow_mut().extend(a);
            });
        h.run_steps(3);
        // unit tests get no CARGO_TARGET_TMPDIR
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/tmp/rc-ui-viewer-data");
        std::fs::create_dir_all(&dir).unwrap();
        h.render()
            .expect("offscreen render")
            .save(dir.join(format!("{shot}.png")))
            .unwrap();
        acts.borrow_mut().clear();
        act(&mut h);
        h.run_steps(2);
        acts.take()
    }

    fn t(
        id: u32,
        direction: DataDirection,
        name: &str,
        done: u64,
        state: TransferState,
    ) -> TransferInfo {
        TransferInfo {
            id,
            direction,
            name: name.into(),
            size: 12_500_000,
            done,
            state,
        }
    }

    #[test]
    fn a_refusing_sign_in_service_and_a_drop_offer_reconnect() {
        let closed = |r| Model {
            closed: Some(r),
            can_reconnect: true,
            ..model(Permissions::VIEW, vec![])
        };
        // the service turned this device away: said so, and [Reconnect] goes back to the app
        let m = Model {
            signin_service: true,
            ..closed(CloseReason::OtpRequired)
        };
        let a = run(Lang::En, &style::EN, m, "signin_refused_en", |h| {
            assert!(
                h.query_by_label_contains("sign-in screen service does not allow")
                    .is_some()
            );
            h.get_by_label(style::EN.reconnect).click();
        });
        assert_eq!(a, [Action::Reconnect]);
        // the app refusing the same way: no [Reconnect]
        run(
            Lang::En,
            &style::EN,
            closed(CloseReason::OtpRequired),
            "otp_closed",
            |h| {
                assert!(h.query_by_label(style::EN.reconnect).is_none());
            },
        );
        // a dropped session counts down to its automatic reconnect
        let m = Model {
            auto_reconnect_at: Some(1.0 + 5.0),
            ..closed(CloseReason::Network)
        };
        run(Lang::Ko, &style::KO, m, "auto_reconnect_ko", |h| {
            assert!(h.query_by_label_contains("자동으로 다시 연결").is_some());
            assert!(h.query_by_label(style::KO.reconnect_now).is_some());
            h.get_by_label(style::KO.cancel).click();
        });
    }

    #[test]
    fn not_granted_asks_for_each_kind() {
        let m = || model(Permissions::VIEW, vec![]);
        let a = run(Lang::En, &style::EN, m(), "ask_en", |h| {
            h.get_by_label(style::EN.clipboard).click();
        });
        assert_eq!(a, [Action::RequestClipboard]);
        let a = run(Lang::Ko, &style::KO, m(), "ask_ko", |h| {
            h.get_by_label(style::KO.files).click();
        });
        assert_eq!(a, [Action::RequestFiles]);
    }

    #[test]
    fn granted_switches_and_panel() {
        let perms = Permissions::VIEW | CLIP | FILES;
        for (lang, s, tag) in [(Lang::En, &style::EN, "en"), (Lang::Ko, &style::KO, "ko")] {
            let ts = vec![
                t(
                    1,
                    DataDirection::ViewerToHost,
                    "quarterly report.pdf",
                    12_500_000,
                    TransferState::Done,
                ),
                t(
                    2,
                    DataDirection::HostToViewer,
                    "로그 파일 모음 2026-11-16 서버 점검 결과 (최종) 압축본.zip",
                    4_100_000,
                    TransferState::Active,
                ),
            ];
            for (palette, suffix) in [(t::DARK, ""), (t::LIGHT, "_light")] {
                let a = run_at(
                    1000.0,
                    palette,
                    lang,
                    s,
                    model(perms, ts.clone()),
                    &format!("files_{tag}{suffix}"),
                    |h| {
                        assert!(h.query_by_label(s.clip_send).is_some());
                        h.get_by_label(s.clip_recv).click();
                        h.step();
                        h.get_by_label(s.cancel).click(); // only the live transfer has one
                    },
                );
                assert_eq!(a, [Action::ToggleClipRecv, Action::CancelTransfer(2)]);
            }
        }
    }

    #[test]
    fn clipboard_status_shows_ready_and_cancels_the_live_batch() {
        let outgoing = rc_core::ClipboardFileStatus {
            seq: 12,
            direction: DataDirection::ViewerToHost,
            roots: 2,
            bytes: 10_000,
            done: 5_000,
            state: TransferState::Active,
            failure: None,
        };
        for (lang, s, tag) in [(Lang::Ko, &style::KO, "ko"), (Lang::En, &style::EN, "en")] {
            for width in [480.0, 1280.0] {
                let mut m = model(Permissions::VIEW | CLIP | FILES, vec![]);
                m.zoom = Zoom::Actual;
                m.clip_transfers = [
                    Some((outgoing.clone(), 1.0)),
                    Some((
                        rc_core::ClipboardFileStatus {
                            direction: DataDirection::HostToViewer,
                            state: TransferState::Done,
                            done: outgoing.bytes,
                            ..outgoing.clone()
                        },
                        1.0,
                    )),
                ];
                let actions = run_at(
                    width,
                    t::DARK,
                    lang,
                    s,
                    m,
                    &format!("clipboard_scrollbars_{tag}_{width}"),
                    |h| {
                        assert!(h.query_by_label(s.clipboard_ready).is_some());
                        let detail = format!("50% · {}", (s.clipboard_remaining)(bytes(5_000)));
                        assert!(h.query_by_label(&detail).is_some());
                        h.get_by_label(s.cancel).click();
                    },
                );
                assert_eq!(
                    actions,
                    [Action::CancelClipboardFiles {
                        direction: DataDirection::ViewerToHost,
                        seq: 12,
                    }]
                );
            }
        }
    }

    /// B5-UX: a typed path that is missing is not sent, and the panel says why; a file or a
    /// folder is sent.
    #[test]
    fn send_path_must_exist() {
        let dir = env!("CARGO_MANIFEST_DIR");
        let s = &style::EN;
        let cases = [
            (format!("{dir}/no-such-file.bin"), Some(s.path_missing)),
            (dir.to_owned(), None),
            (format!("{dir}/Cargo.toml"), None),
        ];
        for (i, (path, err)) in cases.into_iter().enumerate() {
            let mut m = model(Permissions::VIEW | FILES, vec![]);
            m.files_open = true;
            let typed = path.clone();
            let a = run(Lang::En, s, m, &format!("send_path_{i}"), |h| {
                let field = h.get_by_role(egui::accesskit::Role::TextInput);
                field.focus();
                field.type_text(&typed);
                h.step();
                h.get_by_label(s.send_file).click();
                h.run_steps(2);
                assert_eq!(
                    h.query_by_label(s.path_missing).is_some(),
                    err.is_some(),
                    "{typed}"
                );
            });
            let want = match err {
                Some(_) => vec![],
                None => vec![Action::SendFile(path.into())],
            };
            assert_eq!(a, want);
        }
    }

    /// M3-MON: the picker shows with more than one display and asks for the one clicked.
    #[test]
    fn display_picker_selects() {
        let d = |id, width, height| DisplayInfo {
            id,
            width,
            height,
            x: 0,
            y: 0,
            scale_milli: 1000,
            primary: id == 0,
        };
        let one = run(
            Lang::En,
            &style::EN,
            model(Permissions::VIEW, vec![]),
            "display_one",
            |h| {
                assert!(h.query_by_label(&(style::EN.display_n)(1)).is_none());
            },
        );
        assert!(one.is_empty());
        for (lang, s, tag) in [(Lang::En, &style::EN, "en"), (Lang::Ko, &style::KO, "ko")] {
            let mut m = model(Permissions::VIEW | Permissions::INPUT, vec![]);
            // two of the same size: told apart by primary and position
            m.displays = vec![d(0, 1920, 1080), d(1, 1920, 1080)];
            m.displays[1].x = 1920;
            let a = run(lang, s, m, &format!("displays_{tag}"), |h| {
                let first = format!(
                    "{} · 1920×1080 · {} · {}",
                    (s.display_n)(1),
                    s.primary,
                    (s.position)(0, 0)
                );
                // the picker names the shown display for screen readers
                h.get_by_label(&format!("{}: {first}", s.showing)).click();
                h.run_steps(2);
                let shown = h.get_by_label(&first);
                assert_eq!(
                    shown.accesskit_node().role(),
                    egui::accesskit::Role::RadioButton
                );
                assert_eq!(
                    shown.accesskit_node().toggled(),
                    Some(egui::accesskit::Toggled::True)
                );
                let second = format!(
                    "{} · 1920×1080 · {}",
                    (s.display_n)(2),
                    (s.position)(1920, 0)
                );
                let other = h.get_by_label(&second);
                assert_eq!(
                    other.accesskit_node().toggled(),
                    Some(egui::accesskit::Toggled::False)
                );
                other.click();
            });
            assert_eq!(a, [Action::SelectDisplay(1)]);
        }
    }

    /// [Reconnect] only after a network error or a timeout, never after a changed host key or a
    /// refusal.
    #[test]
    fn close_card_offers_reconnect_for_network_errors() {
        use CloseReason::*;
        for (lang, s, tag) in [(Lang::En, &style::EN, "en"), (Lang::Ko, &style::KO, "ko")] {
            for (i, (reason, offered)) in [
                (Network, true),
                (Timeout, true),
                (HostKeyMismatch, false),
                (Denied, false),
                (Policy, false),
                (Shutdown, true),
                (Kicked, false),
            ]
            .into_iter()
            .enumerate()
            {
                let mut m = model(Permissions::VIEW, vec![]);
                m.closed = Some(reason);
                m.can_reconnect = true;
                let a = run(lang, s, m, &format!("closed_{tag}_{i}"), |h| {
                    assert!(h.query_by_label(s.close).is_some());
                    match h.query_by_label(s.reconnect) {
                        Some(b) => b.click(),
                        None => assert!(!offered, "{reason:?}"),
                    }
                });
                let want = if offered {
                    vec![Action::Reconnect]
                } else {
                    vec![]
                };
                assert_eq!(a, want, "{reason:?}");
            }
        }
        // a window that cannot start the session again offers none
        let mut m = model(Permissions::VIEW, vec![]);
        m.closed = Some(Network);
        run(Lang::En, &style::EN, m, "closed_no_reconnect", |h| {
            assert!(h.query_by_label(style::EN.reconnect).is_none());
        });
    }

    #[test]
    fn speaker_menu_shows_status_and_changes_local_mute() {
        for lang in [Lang::En, Lang::Ko] {
            let s = crate::i18n::viewer(lang);
            let mut model = model(Permissions::VIEW | Permissions::AUDIO, vec![]);
            model.sound_supported = true;
            model.sound_status = rc_core::SoundStatus::Playing;
            let actions = run(
                lang,
                s,
                model,
                &format!("viewer_sound_{}", lang.tag()),
                |h| {
                    h.get_by_label(s.sound.label).click();
                    h.run_steps(2);
                    assert!(
                        h.query_by_label(s.sound.status(rc_core::SoundStatus::Playing))
                            .is_some()
                    );
                    h.get_by_label(s.sound.mute).click();
                },
            );
            assert_eq!(
                actions,
                [Action::SetSound(
                    rc_core::SoundPreferences {
                        muted: true,
                        volume: 75
                    },
                    false
                )]
            );
        }
    }

    #[test]
    fn shortcut_translation_is_in_more_only_for_a_different_family() {
        let s = &style::KO;
        let mut cross_family = model(Permissions::VIEW | Permissions::INPUT, vec![]);
        cross_family.shortcut_direction = Some(super::super::shortcut_map::Direction::ToMac);
        let actions = run(Lang::Ko, s, cross_family, "shortcut_translation", |h| {
            h.get_by_label(s.more).click();
            h.run_steps(2);
            h.get_by_label(s.translate_shortcuts).click();
        });
        assert_eq!(actions, [Action::SetShortcutTranslation(false)]);

        let same_family = model(Permissions::VIEW | Permissions::INPUT, vec![]);
        run(
            Lang::Ko,
            s,
            same_family,
            "shortcut_translation_same_family",
            |h| {
                if let Some(more) = h.query_by_label(s.more) {
                    more.click();
                    h.run_steps(2);
                }
                assert!(h.query_by_label(s.translate_shortcuts).is_none());
            },
        );
    }

    /// A narrow window (Korean, every permission, two displays): [End] stays inside, the
    /// switches that do not fit are under [More] and still work. Mac keeps More for shortcuts.
    #[test]
    fn narrow_toolbar_keeps_end_and_folds_switches() {
        let perms = Permissions::ALL_EXCEPT_SOUND;
        let d = |id| DisplayInfo {
            id,
            width: 1920,
            height: 1080,
            x: 1920 * i32::from(id),
            y: 0,
            scale_milli: 1000,
            primary: id == 0,
        };
        let mk = || {
            let mut m = model(perms, vec![]);
            m.displays = vec![d(0), d(1)];
            m.stats.rtt = std::time::Duration::from_millis(250);
            m.stats.path = Some(rc_core::PathKind::Relay);
            m
        };
        let s = &style::KO;
        for width in [480.0, 640.0] {
            let a = run_at(
                width,
                t::DARK,
                Lang::Ko,
                s,
                mk(),
                &format!("narrow_{width}"),
                |h| {
                    let end = h.get_by_label(s.end).rect();
                    assert!(end.min.x >= 0.0 && end.max.x <= width, "{width}: {end:?}");
                    h.get_by_label(s.more).click();
                    h.run_steps(2);
                    h.get_by_label(s.fullscreen).click();
                },
            );
            assert_eq!(a, [Action::ToggleFullscreen], "{width}");
        }
        // [More] is always there on macOS and takes room itself
        let width = if cfg!(target_os = "macos") {
            1100.0
        } else {
            900.0
        };
        let wide = run_at(width, t::DARK, Lang::Ko, s, mk(), "wide", |h| {
            // the pill speaks Korean
            assert!(h.query_by_label_contains("중계 · 250 ms").is_some());
            h.get_by_label(s.fullscreen).click();
            h.run_steps(2);
            #[cfg(target_os = "macos")]
            {
                h.get_by_label(s.more).click();
                h.run_steps(2);
                assert!(h.query_by_label(s.shortcuts.label).is_some());
            }
            #[cfg(not(target_os = "macos"))]
            assert!(h.query_by_label(s.more).is_none());
        });
        assert_eq!(wide, [Action::ToggleFullscreen]);
    }

    /// [Choose files…] / [Choose folder…] ask for the OS dialog; a finished incoming file offers
    /// its folder.
    #[test]
    fn files_panel_picker_and_received_folder() {
        let s = &style::KO;
        let mut m = model(Permissions::VIEW | FILES, vec![]);
        m.files_open = true;
        let a = run(Lang::Ko, s, m, "pick_files", |h| {
            assert!(h.query_by_label(s.open_folder).is_none());
            h.get_by_label(s.pick_files).click();
        });
        assert_eq!(a, [Action::PickFiles]);
        let mut m = model(Permissions::VIEW | FILES, vec![]);
        m.files_open = true;
        let a = run(Lang::En, &style::EN, m, "pick_folder", |h| {
            h.get_by_label(style::EN.pick_folder).click();
        });
        assert_eq!(a, [Action::PickFolder]);
        let done = t(
            1,
            DataDirection::HostToViewer,
            "a.txt",
            12_500_000,
            TransferState::Done,
        );
        let a = run(Lang::Ko, s, model(FILES, vec![done]), "received", |h| {
            h.get_by_label(s.open_folder).click();
        });
        assert_eq!(a, [Action::OpenReceived]);
    }

    /// F-UI: a 64-character host name is cut; [End] stays inside the window.
    #[test]
    fn long_host_name_keeps_end_in_view() {
        let mut m = model(Permissions::VIEW, vec![]);
        m.peer = "W".repeat(64);
        let s = &style::EN;
        run(Lang::En, s, m, "long_peer", |h| {
            let end = h.get_by_label(s.end).rect();
            assert!(end.min.x >= 0.0 && end.max.x <= 1000.0, "{end:?}");
            let name = h.get_by_label_contains("WWW").rect();
            assert!(name.width() <= PEER_MAX_W + 1.0, "{name:?}");
        });
    }

    #[test]
    fn return_failure_is_shown_on_dialing_and_authenticating_cards() {
        let reason = style::EN.declined;
        for (phase, progress) in [
            (ConnectPhase::Dialing, style::EN.dialing),
            (ConnectPhase::Authenticating, style::EN.authenticating),
        ] {
            let mut m = Model::new("Office PC".into(), None);
            m.phase = phase;
            m.return_failure = Some(reason.into());
            let label = format!("{progress}\n\n{reason}");
            run(
                Lang::En,
                &style::EN,
                m,
                &format!("return_failure_{phase:?}"),
                |h| {
                    h.get_by_label(&label);
                },
            );
        }
    }

    /// B5-HEADLESS: a long notice (no display, secure desktop; EN and KO) is shown whole, wrapped
    /// inside the window, both before the first frame (in the card) and over the picture.
    #[test]
    fn long_notices_wrap() {
        let secure =
            "Paused: the remote PC shows a secure screen (UAC prompt, lock screen or Ctrl+Alt+Del)";
        for (lang, s, tag) in [(Lang::En, &style::EN, "en"), (Lang::Ko, &style::KO, "ko")] {
            // longer than one line at the wrap width
            let long = format!("{secure} {}", s.no_display);
            for has_frame in [false, true] {
                let mut m = model(Permissions::VIEW, vec![]);
                m.has_frame = has_frame;
                m.notice = Some((long.clone(), 0.0));
                run(lang, s, m, &format!("notice_{tag}_{has_frame}"), |h| {
                    let r = h.get_by_label(&long).rect();
                    assert!(r.width() <= wrap_width(1000.0) + 1.0, "{r:?}");
                    assert!(r.min.x >= 0.0 && r.max.x <= 1000.0, "{r:?}");
                    assert!(r.height() > 24.0, "did not wrap: {r:?}");
                });
            }
        }
    }
}

#[cfg(test)]
mod close_tests {
    use super::*;

    #[test]
    fn host_notice_is_attributed() {
        let fake = "Session expired. Type your password to continue";
        assert_eq!(
            host_notice(&style::EN, 99, fake),
            format!("Remote computer: {fake}")
        );
        assert_eq!(
            host_notice(&style::KO, 2, fake),
            style::KO.notice_capture_paused
        );
        assert_eq!(
            host_notice(&style::EN, 1, ""),
            style::EN.notice_input_paused
        );
    }

    #[test]
    fn unattended_refusals_say_what_happened() {
        let u = Some(&crate::i18n::EN);
        let t = |u, r| close_text(&style::EN, u, r);
        assert_eq!(t(u, CloseReason::AuthFailed), crate::i18n::EN.unat_wrong);
        assert_eq!(t(u, CloseReason::Policy), crate::i18n::EN.unat_refused);
        let locked = CloseReason::RateLimited {
            retry_after_ms: 1_500,
        };
        assert_eq!(
            t(u, locked),
            "Unattended access is locked. Try again in 2 s"
        );
        // the OTP path and other reasons are unchanged
        assert_eq!(t(None, CloseReason::AuthFailed), style::EN.wrong_password);
        assert_eq!(t(u, CloseReason::Busy), style::EN.busy);
    }
}
