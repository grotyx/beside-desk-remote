//! Settings panes and validation for changes written to config.toml.

use std::path::{Path, PathBuf};

use eframe::egui::{self, Align2, Id, Rect, Ui, pos2, vec2};
use rc_store::{Config, KeyStorage, MotionPref, Theme};

use crate::design::widgets::{self as w, Kind, Kit};
use crate::design::{self as t};
use crate::i18n::Lang;

pub struct Settings {
    /// Err = config.toml could not be read: saving is blocked so the file is not overwritten.
    saved: Result<Config, String>,
    draft: Config,
    relay_text: String,
    directory: String,
    quic: String,
    probe: String,
    receive: String,
    result: Option<String>,
    edits: [Edit; 6],
    focused_control: Option<Id>,
    pub(crate) pane: Pane,
    advanced: bool,
    pub service: Option<Option<bool>>,
    /// None = no autostart row; Err = the OS login entry could not be read.
    autostart: Option<Result<(), String>>,
    /// M2-KEY: shown read-only under This computer.
    pub key_storage: KeyStorage,
    /// M4: the local Tailscale, kept current by the app.
    pub tailnet: rc_core::TailnetStatus,
    /// M4-UNAT: Security section (unattended access, trusted devices). None = not shown.
    pub security: Option<super::security::Security>,
    pub tailnet_exceptions: bool,
    /// B7-VDD / B9-AUTO: Display section (virtual display status / guide). None = not shown.
    pub display: Option<super::display::VirtualDisplay>,
    /// The host's incoming state right now (`--allow-incoming` or Home can differ from config.toml).
    pub live_incoming: Option<bool>,
    /// A session is active (set by the app every frame): only appearance may be saved, so a remote
    /// controller cannot change startup or network settings.
    pub sessions: bool,
    /// B12-UPDATE: the version line (set by the app every frame). None = not shown.
    pub update: Option<crate::UpdateView>,
    /// config.toml as the running host read it at start (None = no host here).
    pub boot: Option<Config>,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Errs {
    pub relay_urls: bool,
    pub relay_needs_url: bool,
    pub directory: bool,
    pub ports: bool,
    pub receive_dir: bool,
}

impl Errs {
    fn advanced(&self, relay: bool) -> bool {
        (relay && (self.relay_urls || self.relay_needs_url)) || self.directory || self.ports
    }
}

/// Basic URL shape: http(s)://host[...], no spaces. The transport does the real parse.
pub fn url_ok(s: &str) -> bool {
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"));
    rest.is_some_and(|r| {
        let host = r.split(['/', '?', '#']).next().unwrap_or("");
        !host.is_empty()
            && !host.starts_with(':')
            && s.len() <= 2048
            && !s.chars().any(char::is_whitespace)
    })
}

impl Settings {
    pub fn new(saved: Result<Config, String>) -> Self {
        let draft = saved.clone().unwrap_or_default();
        Self {
            relay_text: draft.relay_urls.join("\n"),
            directory: draft.directory_url.clone().unwrap_or_default(),
            quic: draft.quic_port.to_string(),
            probe: draft.probe_port.to_string(),
            receive: draft
                .receive_dir
                .as_ref()
                .map(|d| d.display().to_string())
                .unwrap_or_default(),
            draft,
            saved,
            live_incoming: None,
            sessions: false,
            update: None,
            result: None,
            edits: [Edit::Clean; 6],
            focused_control: None,
            pane: Pane::General,
            advanced: false,
            service: None,
            autostart: None,
            key_storage: KeyStorage::File,
            tailnet: Default::default(),
            security: None,
            tailnet_exceptions: false,
            display: None,
            boot: None,
        }
    }

    pub fn refresh(&mut self, fresh: Self) {
        if self.saved != fresh.saved || self.autostart != fresh.autostart {
            let pane = self.pane;
            *self = fresh;
            self.pane = pane;
        }
    }

    /// Show the autostart row with the OS entry's state, which overrides config.toml.
    pub fn set_autostart(&mut self, state: Result<bool, String>) {
        if let Ok(on) = state {
            if let Ok(s) = &mut self.saved {
                s.autostart = on;
            }
            self.draft.autostart = on;
        }
        self.autostart = Some(state.map(|_| ()));
    }

    /// Saving `c` must create or remove the OS login entry.
    pub fn autostart_changed(&self, c: &Config) -> bool {
        self.autostart.is_some()
            && self
                .saved
                .as_ref()
                .is_ok_and(|s| s.autostart != c.autostart)
    }

    /// Saving `c` changes incoming: only then the host is told (a save must not undo `--allow-incoming`).
    pub fn incoming_changed(&self, c: &Config) -> bool {
        self.saved
            .as_ref()
            .is_ok_and(|s| s.incoming_enabled != c.incoming_enabled)
    }

    /// Saving `c` changes more than appearance (language, theme, motion).
    pub fn locked_change(&self, c: &Config) -> bool {
        let Ok(s) = &self.saved else { return false };
        let mut c = c.clone();
        (c.language, c.theme, c.motion) = (s.language.clone(), s.theme, s.motion);
        c != *s
    }

    /// The config the form describes, and what is wrong with it.
    pub fn parse(&self) -> (Config, Errs) {
        let mut c = self.draft.clone();
        let mut e = Errs::default();
        c.relay_urls = self
            .relay_text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();
        e.relay_urls = !c.relay_urls.iter().all(|u| url_ok(u));
        e.relay_needs_url = c.relay_enabled && c.relay_urls.is_empty();
        let dir = self.directory.trim();
        c.directory_url = (!dir.is_empty()).then(|| dir.to_owned());
        e.directory = !dir.is_empty() && !url_ok(dir);
        let port = |s: &str| s.trim().parse::<u16>().ok().filter(|p| *p != 0);
        match (port(&self.quic), port(&self.probe)) {
            (Some(q), Some(p)) if q != p => (c.quic_port, c.probe_port) = (q, p),
            _ => e.ports = true,
        }
        c.host_label = c.host_label.trim().to_owned();
        // only a full path: rc_store::receive_dir ignores a relative one
        let dir = self.receive.trim();
        c.receive_dir = (!dir.is_empty()).then(|| dir.into());
        e.receive_dir = !dir.is_empty() && !std::path::Path::new(dir).is_absolute();
        (c, e)
    }

    /// Saved settings the running host reads only at start that differ from what it started
    /// with: their labels, for the restart notice.
    pub fn restart_needed(&self, s: &crate::i18n::S) -> Vec<&'static str> {
        let (Some(b), Ok(c)) = (&self.boot, &self.saved) else {
            return vec![];
        };
        [
            (
                b.quic_port != c.quic_port || b.probe_port != c.probe_port,
                s.ports,
            ),
            (b.host_label != c.host_label, s.host_label),
            (b.lan_discovery != c.lan_discovery, s.lan),
            (b.port_mapping != c.port_mapping, s.port_map),
            (b.relay_enabled != c.relay_enabled, s.relay),
            (b.relay_urls != c.relay_urls, s.relay_urls),
            (b.directory_url != c.directory_url, s.directory),
            (b.tailnet_only != c.tailnet_only, s.ts_only),
            (b.receive_dir != c.receive_dir, s.receive_dir),
        ]
        .into_iter()
        .filter_map(|(changed, l)| changed.then_some(l))
        .collect()
    }

    /// Collect only completed, valid edits. Invalid drafts stay independent of other controls.
    pub fn candidate(&self, flush: bool) -> Option<Config> {
        let saved = self.saved.as_ref().ok()?;
        let (parsed, errs) = self.parse();
        let mut cfg = saved.clone();
        cfg.language = parsed.language;
        cfg.theme = parsed.theme;
        cfg.motion = parsed.motion;
        if !self.sessions {
            cfg.autostart = parsed.autostart;
            cfg.incoming_enabled = parsed.incoming_enabled;
            cfg.tailnet_only = parsed.tailnet_only;
            cfg.lan_discovery = parsed.lan_discovery;
            cfg.port_mapping = parsed.port_mapping;
            let ready = |field: Field| match self.edits[field as usize] {
                Edit::Clean => false,
                Edit::Editing => flush,
                Edit::Ready => true,
            };
            if ready(Field::Name) && !parsed.host_label.is_empty() {
                cfg.host_label = parsed.host_label;
            }
            if ready(Field::Receive) && !errs.receive_dir {
                cfg.receive_dir = parsed.receive_dir;
            }
            if ready(Field::Directory) && !errs.directory {
                cfg.directory_url = parsed.directory_url;
            }
            let port = |value: &str| value.trim().parse::<u16>().ok().filter(|p| *p != 0);
            let quic = if ready(Field::Quic) {
                port(&self.quic)
            } else {
                Some(saved.quic_port)
            };
            let probe = if ready(Field::Probe) {
                port(&self.probe)
            } else {
                Some(saved.probe_port)
            };
            match (quic, probe) {
                (Some(q), Some(p)) if q != p => (cfg.quic_port, cfg.probe_port) = (q, p),
                (Some(q), None) if q != saved.probe_port => cfg.quic_port = q,
                (None, Some(p)) if p != saved.quic_port => cfg.probe_port = p,
                _ => {}
            }
            if ready(Field::Relay) && !errs.relay_urls && !errs.relay_needs_url {
                cfg.relay_urls = parsed.relay_urls;
            }
            // Opening the switch with no saved URLs stages it until a valid URL is entered.
            cfg.relay_enabled = parsed.relay_enabled
                && (saved.relay_enabled
                    || (!cfg.relay_urls.is_empty() && cfg.relay_urls.iter().all(|u| url_ok(u))));
        }
        (cfg != *saved).then_some(cfg)
    }

    pub fn mark_saved(&mut self, cfg: Config) {
        self.restore_written(&cfg, true);
        self.saved = Ok(cfg);
        self.result = None;
    }

    pub fn config_unreadable(&mut self, error: String) {
        self.saved = Err(error);
        self.result = None;
    }

    pub fn failed(&mut self, attempted: &Config, error: String) {
        self.restore_written(attempted, false);
        self.result = Some(error);
    }

    /// Refresh only controls involved in this write, leaving other in-progress edits intact.
    fn restore_written(&mut self, attempted: &Config, success: bool) {
        if let Ok(saved) = &self.saved {
            let original = Self::new(Ok(if success { attempted } else { saved }.clone()));
            macro_rules! restore {
                ($name:ident, $($field:ident).+ $(, $edit:ident)?) => {
                    if attempted.$name != saved.$name {
                        self.$($field).+ = original.$($field).+;
                        $(self.edits[Field::$edit as usize] = Edit::Clean;)?
                    }
                };
            }
            restore!(language, draft.language);
            restore!(theme, draft.theme);
            restore!(motion, draft.motion);
            restore!(autostart, draft.autostart);
            restore!(incoming_enabled, draft.incoming_enabled);
            restore!(tailnet_only, draft.tailnet_only);
            restore!(lan_discovery, draft.lan_discovery);
            restore!(port_mapping, draft.port_mapping);
            restore!(relay_enabled, draft.relay_enabled);
            restore!(host_label, draft.host_label, Name);
            restore!(receive_dir, receive, Receive);
            restore!(directory_url, directory, Directory);
            restore!(relay_urls, relay_text, Relay);
            restore!(quic_port, quic, Quic);
            restore!(probe_port, probe, Probe);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Pane {
    General,
    Access,
    Security,
    Network,
}

impl Pane {
    const ALL: [Self; 4] = [Self::General, Self::Access, Self::Security, Self::Network];
}

const ROW_PAD: f32 = 10.0;
const CTRL_W: f32 = 260.0;

/// Row with label (+ wrapped helper) on the left and a control slot on the right.
/// Returns (row height, control slot of `ctrl_h` vertically centred).
#[allow(clippy::too_many_arguments)]
pub(super) fn row(
    ui: &Ui,
    k: &Kit,
    x: f32,
    right: f32,
    y: f32,
    label: &str,
    helper: Option<&str>,
    ctrl_w: f32,
    ctrl_h: f32,
) -> (f32, Rect) {
    let painter = ui.painter();
    let available = right - x;
    let stacked = ctrl_w > available * 0.68;
    let ctrl_w = ctrl_w.min(available);
    let tw = if stacked || ctrl_w == 0.0 {
        available
    } else {
        available - ctrl_w - 14.0
    };
    if ui
        .ctx()
        .data(|data| data.get_temp::<f32>(Id::unique("settings_row_start")))
        .is_some_and(|start| y > start + 1.0)
    {
        w::hline(painter, x, right, y, &k.p);
    }
    let title = (!label.is_empty())
        .then(|| w::wrapped(painter, label, t::body_medium(), k.p.text_primary, tw));
    let helper = helper.map(|text| w::wrapped(painter, text, t::helper(), k.p.text_secondary, tw));
    let title_h = title.as_ref().map_or(0.0, |g| g.size().y);
    let gap = if title.is_some() && helper.is_some() {
        t::TEXT_GAP
    } else {
        0.0
    };
    let helper_offset = title_h + gap;
    let text_h = helper_offset + helper.as_ref().map_or(0.0, |g| g.size().y);
    let content_h = if stacked {
        text_h + t::CONTROL_GAP + ctrl_h
    } else {
        text_h.max(ctrl_h)
    };
    let min_height = match (&title, &helper) {
        (Some(_), Some(_)) => t::HELP_ROW_H,
        (Some(_), None) => t::SIMPLE_ROW_H,
        _ => 0.0,
    };
    let h = (ROW_PAD * 2.0 + content_h).max(min_height);
    let jump = Id::unique("settings_jump");
    if ui.ctx().data(|data| data.get_temp::<&'static str>(jump)) == Some(label) {
        ui.scroll_to_rect(
            Rect::from_min_size(pos2(x, y), vec2(right - x, h)),
            Some(egui::Align::Center),
        );
        ui.ctx().data_mut(|data| data.remove::<&'static str>(jump));
    }
    // text block centred against the control
    let ty = if stacked {
        y + ROW_PAD
    } else {
        y + (h - text_h) / 2.0
    };
    if let Some(title) = title {
        painter.galley(pos2(x, ty), title, k.p.text_primary);
    }
    if let Some(helper) = helper {
        painter.galley(pos2(x, ty + helper_offset), helper, k.p.text_secondary);
    }
    let slot = Rect::from_min_size(
        pos2(
            right - ctrl_w,
            if stacked {
                y + ROW_PAD + text_h + t::CONTROL_GAP
            } else {
                y + (h - ctrl_h) / 2.0
            },
        ),
        vec2(ctrl_w, ctrl_h),
    );
    (h, slot)
}

/// Full-width field block: label, field, helper or error. Returns height.
#[allow(clippy::too_many_arguments)]
fn field_block(
    ui: &mut Ui,
    k: &mut Kit,
    field: Field,
    edits: &mut [Edit; 6],
    saved: String,
    editable: bool,
    x: f32,
    right: f32,
    y: f32,
    label: &str,
    buf: &mut String,
    hint: &str,
    lines: usize,
    note: Option<(&str, bool)>,
) -> f32 {
    let p = k.p;
    w::hline(ui.painter(), x, right, y, &p);
    ui.painter().text(
        pos2(x, y + ROW_PAD),
        Align2::LEFT_TOP,
        label,
        t::body_medium(),
        p.text_primary,
    );
    let fh = if lines > 1 {
        20.0 * lines as f32 + 16.0
    } else {
        t::BUTTON_H
    };
    let f = Rect::from_min_size(pos2(x, y + ROW_PAD + 26.0), vec2(right - x, fh));
    let bad = note.is_some_and(|n| n.1);
    edit_field(
        ui, k, field, edits, saved, f, buf, label, hint, lines, bad, editable,
    );
    let mut h = ROW_PAD + 26.0 + fh + 6.0;
    if let Some((msg, bad)) = note {
        h += field_note(ui, k, field, pos2(x, y + h), right - x, msg, bad);
    }
    h + ROW_PAD
}

fn field_note(
    ui: &Ui,
    k: &Kit,
    field: Field,
    pos: egui::Pos2,
    width: f32,
    text: &str,
    invalid: bool,
) -> f32 {
    let color = if invalid {
        k.p.danger
    } else {
        k.p.text_secondary
    };
    let height = w::paragraph(ui.painter(), pos, text, t::helper(), color, width);
    if invalid {
        let rect = Rect::from_min_size(pos, vec2(width, height));
        let response = ui.interact(
            rect,
            Id::unique(("settings_validation", field as usize)),
            egui::Sense::hover(),
        );
        w::a11y(&response, k, || {
            egui::WidgetInfo::labeled(egui::Role::Alert, true, text)
        });
    }
    height
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Edit {
    Clean,
    Editing,
    Ready,
}

impl Edit {
    fn finish(&mut self) {
        if *self == Self::Editing {
            *self = Self::Ready;
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Field {
    Name,
    Receive,
    Relay,
    Directory,
    Quic,
    Probe,
}

#[allow(clippy::too_many_arguments)]
fn edit_field(
    ui: &mut Ui,
    k: &mut Kit,
    field: Field,
    edits: &mut [Edit; 6],
    saved: String,
    rect: Rect,
    text: &mut String,
    label: &str,
    hint: &str,
    lines: usize,
    invalid: bool,
    editable: bool,
) {
    let id = Id::unique(("settings_edit", field as usize));
    let focused = ui.memory(|m| m.has_focus(id));
    let enabled = editable && k.interactive;
    let escape = ui.memory(|m| m.had_focus_last_frame(id) || focused)
        && enabled
        && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    // egui's consume_key intentionally ignores Shift. Keep Shift+Enter for relay URL line breaks.
    let enter = focused
        && enabled
        && ui.input_mut(|input| {
            let mut enter = false;
            input.events.retain(|event| {
                let plain_enter = matches!(event, egui::Event::Key {
                key: egui::Key::Enter, pressed: true, modifiers, ..
            } if modifiers.is_none());
                enter |= plain_enter;
                !plain_enter
            });
            enter
        });
    let response = ui
        .scope(|ui| {
            if !editable {
                ui.disable();
            }
            w::text_field(
                ui,
                k,
                id,
                rect,
                text,
                label,
                hint,
                t::body(),
                lines,
                invalid,
            )
        })
        .inner;
    let pending = &mut edits[field as usize];
    if response.changed() {
        *pending = if *text == saved {
            Edit::Clean
        } else {
            Edit::Editing
        };
        ui.ctx().request_repaint();
    }
    if escape {
        *text = saved;
        *pending = Edit::Clean;
        ui.ctx().request_repaint();
    } else if editable && (enter || response.lost_focus()) {
        pending.finish();
    }
    if escape || enter {
        response.surrender_focus();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Check {
    Ok,
    Off,
    Unknown,
    SignIn,
    Temporary,
    Unverified,
}

fn reachability(
    incoming: Option<bool>,
    saved_incoming: Option<bool>,
    autostart: Option<bool>,
    tailnet: Option<bool>,
    windows: bool,
    service: Option<bool>,
) -> [Check; 4] {
    let check = |state| match state {
        Some(true) => Check::Ok,
        Some(false) => Check::Off,
        None => Check::Unknown,
    };
    [
        if incoming == Some(true) && saved_incoming == Some(false) {
            Check::Temporary
        } else if incoming == Some(true) && saved_incoming.is_none() {
            Check::Unverified
        } else {
            check(incoming)
        },
        check(autostart),
        check(tailnet),
        if windows {
            check(service)
        } else {
            Check::SignIn
        },
    ]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Readiness {
    Now,
    Attention,
    Unknown,
}

fn readiness([incoming, _, tailnet, _]: [Check; 4]) -> Readiness {
    if matches!(incoming, Check::Ok | Check::Temporary | Check::Unverified) && tailnet == Check::Ok
    {
        Readiness::Now
    } else if incoming == Check::Off || tailnet == Check::Off {
        Readiness::Attention
    } else {
        Readiness::Unknown
    }
}

#[derive(Clone, Copy)]
enum ReachTarget {
    Setting(Pane, &'static str),
    Home,
}

fn reach_card(
    ui: &mut Ui,
    k: &mut Kit,
    st: &Settings,
    x0: f32,
    right: f32,
    y: f32,
) -> (f32, Option<ReachTarget>) {
    let checks = reachability(
        st.live_incoming,
        st.saved.as_ref().ok().map(|cfg| cfg.incoming_enabled),
        st.autostart
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .map(|()| st.draft.autostart),
        match st.tailnet.state {
            rc_core::TailnetState::Running => Some(true),
            rc_core::TailnetState::NotConnected => Some(false),
            _ => None,
        },
        cfg!(windows),
        st.service.flatten(),
    );
    let s = k.s;
    let paused = st.live_incoming == Some(false) && st.draft.incoming_enabled;
    let (incoming_fix, incoming_target) = if paused {
        (s.reach_incoming_paused, ReachTarget::Home)
    } else {
        (
            s.reach_incoming_off,
            ReachTarget::Setting(Pane::Access, s.incoming),
        )
    };
    let rows = [
        (
            s.reach_incoming_on,
            incoming_fix,
            s.reach_incoming_unknown,
            Some(incoming_target),
            None,
        ),
        (
            s.reach_start_on,
            s.reach_start_off,
            s.reach_start_unknown,
            st.autostart
                .is_some()
                .then_some(ReachTarget::Setting(Pane::General, s.autostart)),
            None,
        ),
        (
            s.reach_tailnet_on,
            s.reach_tailnet_off,
            s.reach_tailnet_unknown,
            Some(ReachTarget::Setting(Pane::Network, s.ts_status)),
            None,
        ),
        (
            s.reach_service_on,
            s.reach_service_off,
            s.reach_service_unknown,
            st.service
                .is_some()
                .then_some(ReachTarget::Setting(Pane::Security, s.svc_section)),
            Some(s.reach_service_verify),
        ),
    ];
    let mut jump = None;
    let bottom = section(ui, k, x0, right, y, s.reach_title, |ui, k, mut y| {
        let inset = t::card_inset(ui.max_rect().width());
        let x = x0 + inset;
        let r = right - inset;
        let (headline, icon, color) = match readiness(checks) {
            Readiness::Now => (s.reach_now, w::Icon::Check, k.p.success),
            Readiness::Attention => (s.reach_attention, w::Icon::Warning, k.p.warning),
            Readiness::Unknown => (s.reach_unknown, w::Icon::Info, k.p.text_secondary),
        };
        let headline_pos = pos2(x, y + 10.0);
        w::draw_icon(
            ui.painter(),
            icon,
            Rect::from_min_size(headline_pos + vec2(0.0, 1.0), vec2(18.0, 18.0)),
            color,
            0.0,
        );
        let headline_h = w::paragraph(
            ui.painter(),
            headline_pos + vec2(26.0, 0.0),
            headline,
            t::section(),
            k.p.text_primary,
            r - x - 26.0,
        );
        let response = ui.interact(
            Rect::from_min_size(headline_pos, vec2(r - x, headline_h)),
            Id::unique("reach_headline"),
            egui::Sense::hover(),
        );
        w::a11y(&response, k, || {
            egui::WidgetInfo::labeled(egui::Role::Heading, true, headline)
        });
        y += headline_h + 14.0;
        for (index, (check, (ok, off, unknown, target, helper))) in
            checks.into_iter().zip(rows).enumerate()
        {
            let label = match check {
                Check::Ok => ok,
                Check::Off => off,
                Check::Unknown => unknown,
                Check::SignIn => s.reach_sign_in,
                Check::Temporary => s.reach_incoming_temporary,
                Check::Unverified => s.reach_incoming_unverified,
            };
            let target =
                target.filter(|_| matches!(check, Check::Off | Check::Unknown | Check::Temporary));
            let painter = ui.painter().clone();
            let (icon, color) = match check {
                Check::Ok => (w::Icon::Check, k.p.success),
                Check::Off | Check::Temporary => (w::Icon::Warning, k.p.warning),
                Check::Unknown | Check::SignIn | Check::Unverified => {
                    (w::Icon::Info, k.p.text_secondary)
                }
            };
            let text_left = x + 24.0;
            let text_right = if target.is_some() { r - 22.0 } else { r };
            let galley = painter.layout(
                label.to_owned(),
                t::helper(),
                k.p.text_primary,
                text_right - text_left,
            );
            let helper = helper.filter(|_| check == Check::Ok);
            let hint = helper.map(|text| {
                painter.layout(
                    text.to_owned(),
                    t::helper(),
                    k.p.text_secondary,
                    text_right - text_left,
                )
            });
            let main_h = galley.size().y;
            let text_h = main_h + hint.as_ref().map_or(0.0, |hint| 2.0 + hint.size().y);
            let h = (text_h + 10.0).max(30.0);
            let rect = Rect::from_min_size(pos2(x - 5.0, y), vec2(r - x + 10.0, h));
            let id = Id::unique(("reach_check", index));
            let response = w::interact(
                ui,
                k,
                rect,
                id,
                if target.is_some() {
                    egui::Sense::click()
                } else {
                    egui::Sense::hover()
                },
            );
            if response.clicked() {
                jump = target;
            }
            let accessible = helper.map(|hint| format!("{label}. {hint}"));
            w::a11y(&response, k, || {
                egui::WidgetInfo::labeled(
                    if target.is_some() {
                        egui::Role::Button
                    } else {
                        egui::Role::Label
                    },
                    true,
                    accessible.as_deref().unwrap_or(label),
                )
            });
            if target.is_some() {
                w::row_feedback(ui, k, &response);
                w::draw_icon(
                    &painter,
                    w::Icon::ChevronRight,
                    Rect::from_center_size(pos2(r - 7.0, rect.center().y), vec2(13.0, 13.0)),
                    k.p.text_secondary,
                    0.0,
                );
            }
            let ty = rect.center().y - text_h / 2.0;
            w::draw_icon(
                &painter,
                icon,
                Rect::from_center_size(pos2(x + 7.0, ty + main_h / 2.0), vec2(15.0, 15.0)),
                color,
                0.0,
            );
            painter.galley(pos2(text_left, ty), galley, k.p.text_primary);
            if let Some(hint) = hint {
                painter.galley(pos2(text_left, ty + main_h + 2.0), hint, k.p.text_secondary);
            }
            y += h;
        }
        y + 2.0
    });
    (bottom, jump)
}

pub enum SettingsOut {
    OpenHome,
    /// M4-UNAT: unattended access and remembered devices.
    Security(super::security::SecurityOut),
    /// B7-VDD: acts at once.
    Display(super::display::DisplayOut),
    /// B12-UPDATE: the new version's download page (from the signed manifest).
    /// Also used by the About card for its web links.
    OpenUrl(String),
    OpenFile(PathBuf),
    Update(crate::UpdateAction),
}

/// Pretendard has no Han glyphs. Use readable names when the current font chain
/// cannot draw a language's native label.
fn picker_name(ui: &Ui, lang: Lang) -> &'static str {
    let native = lang.native();
    if ui.fonts_mut(|fonts| fonts.has_glyphs(&t::body(), native)) {
        return native;
    }
    match lang {
        Lang::Ja => "Japanese",
        Lang::ZhHans => "Chinese (Simplified)",
        Lang::ZhHant => "Chinese (Traditional)",
        _ => native,
    }
}

pub fn show(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut Settings,
    leaving: bool,
) -> (Option<Config>, Option<SettingsOut>) {
    let full = ui.max_rect();
    let pad = t::page_gutter(full.width());
    let x0 = full.min.x + pad;
    let right = (full.max.x - pad).min(x0 + 760.0);
    let p = k.p;
    let old_pane = st.pane;
    let mut tab = old_pane as usize;
    let mut jump = None;
    ui.painter().text(
        pos2(x0, full.min.y + t::PAGE_TITLE_TOP),
        Align2::LEFT_TOP,
        k.s.nav_settings,
        t::title(),
        p.text_primary,
    );
    let tabs = [
        k.s.sec_general,
        k.s.sec_access,
        k.s.sec_security,
        k.s.sec_network,
    ];
    let tab_list = Id::unique("settings_panes");
    let width = right - x0;
    let height = w::segmented_height(ui, width, &tabs, t::BUTTON_H);
    let selector = Rect::from_min_size(pos2(x0, full.min.y + 76.0), vec2(width, height));
    let tabs = tabs.map(|label| (label, None));
    let response = ui.interact(selector, tab_list, egui::Sense::hover());
    w::a11y(&response, k, || {
        egui::WidgetInfo::labeled(egui::Role::TabList, true, k.s.nav_settings)
    });
    let mut tabs_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(selector)
            .accessibility_parent(tab_list),
    );
    w::segmented_with_track(
        &mut tabs_ui,
        k,
        tab_list,
        selector,
        k.s.nav_settings,
        &tabs,
        &mut tab,
        p.pane_selector_track,
    );
    let mut next = Pane::ALL[tab];

    let mut y = selector.max.y + t::COMPACT_PAD;
    let pending = st.restart_needed(k.s);
    let messages = [
        (!pending.is_empty()).then(|| ((k.s.restart_pending)(&pending.join(", ")), p.warning)),
        st.sessions
            .then(|| (k.s.set_end_session.to_owned(), p.text_secondary)),
        st.saved
            .as_ref()
            .err()
            .map(|e| ((k.s.config_error)(e), p.danger)),
        st.result.as_ref().map(|e| ((k.s.save_failed)(e), p.danger)),
    ];
    for (i, (msg, color)) in messages.into_iter().flatten().enumerate() {
        let h = w::paragraph(
            ui.painter(),
            pos2(x0, y),
            &msg,
            t::helper_medium(),
            color,
            right - x0,
        );
        let resp = ui.interact(
            Rect::from_min_size(pos2(x0, y), vec2(right - x0, h)),
            Id::unique(("settings_notice", i)),
            egui::Sense::hover(),
        );
        w::a11y(&resp, k, || {
            egui::WidgetInfo::labeled(egui::Role::Alert, true, &msg)
        });
        y += h + 10.0;
    }
    let body = Rect::from_min_max(pos2(full.min.x, y), full.max);
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(body));
    child.set_clip_rect(child.clip_rect().intersect(body));
    let mut action = egui::ScrollArea::vertical()
        .id_salt(("settings_scroll", old_pane))
        .show(&mut child, |ui| {
            let top = ui.max_rect().min;
            let area = Rect::from_min_max(pos2(x0, top.y + 4.0), pos2(right, full.max.y));
            let (y, output) = match old_pane {
                Pane::General => show_general(ui, k, st, area),
                Pane::Access => {
                    let (y, output, target) = show_access(ui, k, st, area);
                    jump = target;
                    (y, output)
                }
                Pane::Security => show_security(ui, k, st, area),
                Pane::Network => (show_network(ui, k, st, area), None),
            };
            ui.expand_to_include_rect(Rect::from_min_max(top, pos2(full.max.x, y + 10.0)));
            let focus = ui.memory(|m| m.focused());
            // Compare focus after laying out the pane. egui can assign focus at the end
            // of the previous pass (arrow navigation) or while laying out widgets (Tab).
            let previous = std::mem::replace(&mut st.focused_control, focus);
            let clip = ui.clip_rect();
            if k.interactive
                && focus != previous
                && !ui.input(|i| {
                    i.pointer.any_pressed() || i.pointer.any_released() || i.pointer.any_down()
                })
                && let Some(response) = focus.and_then(|id| ui.ctx().read_response(id))
                // The layer and interaction clip identify controls in this scroll area.
                && response.layer_id == ui.layer_id()
                && response.interact_rect == response.rect.intersect(clip)
                && !clip.contains_rect(response.rect)
            {
                response.scroll_to_me_animation(None, egui::style::ScrollAnimation::none());
            }
            output
        })
        .inner;

    match jump {
        Some(ReachTarget::Setting(pane, label)) => {
            next = pane;
            ui.ctx()
                .data_mut(|data| data.insert_temp(Id::unique("settings_jump"), label));
            ui.ctx().request_repaint();
        }
        Some(ReachTarget::Home) => action = Some(SettingsOut::OpenHome),
        None => {}
    }
    st.pane = next;
    if old_pane != next {
        ui.ctx().request_repaint();
    }
    let leaving = leaving || old_pane != next || matches!(action, Some(SettingsOut::OpenHome));
    (st.candidate(leaving), action)
}

fn show_general(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut Settings,
    area: Rect,
) -> (f32, Option<SettingsOut>) {
    let (x0, right, mut y) = (area.min.x, area.max.x, area.min.y);
    let inset = t::card_inset(ui.max_rect().width());
    let x = x0 + inset;
    let r = right - inset;
    let enabled = st.saved.is_ok();
    let editable = enabled && !st.sessions;
    let unat = st.security.as_ref().is_some_and(|s| s.on);
    let ctrl_w = CTRL_W.min((r - x) * 0.67);
    let mut update_out = None;
    y = section(ui, k, x0, right, y, "", |ui, k, mut y| {
        let (h, slot) = row(ui, k, x, r, y, k.s.language, None, ctrl_w, t::COMPACT_H);
        let mut cur = Lang::from_tag(&st.draft.language);
        let before = cur;
        let options = Lang::ALL.map(|lang| picker_name(ui, lang));
        if let Some(index) = w::dropdown(
            ui,
            k,
            Id::unique("set_lang"),
            slot,
            k.s.language,
            picker_name(ui, cur),
            &options,
            enabled,
        ) {
            cur = Lang::ALL[index];
        }
        if cur != before {
            st.draft.language = cur.tag().into();
        }
        y += h;
        let themes = [
            (k.s.theme_system, (!enabled).then_some(k.s.nav_settings)),
            (k.s.theme_light, (!enabled).then_some(k.s.nav_settings)),
            (k.s.theme_dark, (!enabled).then_some(k.s.nav_settings)),
        ];
        let mut ti = match st.draft.theme {
            Theme::System => 0,
            Theme::Light => 1,
            Theme::Dark => 2,
        };
        let height = w::segmented_height(ui, ctrl_w, &themes.map(|(label, _)| label), t::COMPACT_H);
        let (h, slot) = row(ui, k, x, r, y, k.s.theme, None, ctrl_w, height);
        if w::segmented(
            ui,
            k,
            Id::unique("set_theme"),
            slot,
            k.s.theme,
            &themes,
            &mut ti,
        ) {
            st.draft.theme = [Theme::System, Theme::Light, Theme::Dark][ti];
        }
        y += h;
        let motions = [
            (k.s.motion_system, (!enabled).then_some(k.s.nav_settings)),
            (k.s.motion_reduced, (!enabled).then_some(k.s.nav_settings)),
            (k.s.motion_off, (!enabled).then_some(k.s.nav_settings)),
        ];
        let mut mi = match st.draft.motion {
            MotionPref::System => 0,
            MotionPref::Reduced => 1,
            MotionPref::Off => 2,
        };
        let height =
            w::segmented_height(ui, ctrl_w, &motions.map(|(label, _)| label), t::COMPACT_H);
        let (h, slot) = row(ui, k, x, r, y, k.s.motion, None, ctrl_w, height);
        if w::segmented(
            ui,
            k,
            Id::unique("set_motion"),
            slot,
            k.s.motion,
            &motions,
            &mut mi,
        ) {
            st.draft.motion = [MotionPref::System, MotionPref::Reduced, MotionPref::Off][mi];
        }
        y += h;
        if let Some(a) = &st.autostart {
            let help = match a {
                Ok(()) if st.tailnet_exceptions => k.s.autostart_help_rules,
                Ok(()) if unat => k.s.autostart_help_unat,
                Ok(()) => k.s.autostart_help,
                Err(_) => k.s.autostart_unreadable,
            };
            let (h, slot) = row(
                ui,
                k,
                x,
                r,
                y,
                k.s.autostart,
                Some(help),
                t::SWITCH_W,
                t::COMPACT_H,
            );
            w::toggle(
                ui,
                k,
                Id::unique("set_autostart"),
                slot,
                &mut st.draft.autostart,
                enabled && !st.sessions && a.is_ok(),
                k.s.autostart,
            );
            y += h;
        }
        if let Some(u) = &st.update {
            if let Some(mut automatic) = u.automatic {
                let (h, slot) = row(
                    ui,
                    k,
                    x,
                    r,
                    y,
                    k.s.update_automatic,
                    None,
                    t::SWITCH_W,
                    t::COMPACT_H,
                );
                if w::toggle(
                    ui,
                    k,
                    Id::unique("set_update_automatic"),
                    slot,
                    &mut automatic,
                    enabled
                        && !st.sessions
                        && !u.activity.working()
                        && !matches!(u.status, crate::UpdateStatus::Installed { .. }),
                    k.s.update_automatic,
                )
                .clicked()
                {
                    update_out = Some(SettingsOut::Update(crate::UpdateAction::SetAutomatic(
                        automatic,
                    )));
                }
                y += h;
            }
            let (h, action) = update_row(ui, k, x, r, y, u, editable);
            update_out = action.or(update_out.take());
            y += h;
        }
        y
    });
    static ABOUT_FILES: std::sync::OnceLock<AboutFiles> = std::sync::OnceLock::new();
    let files = ABOUT_FILES.get_or_init(|| {
        std::env::current_exe()
            .ok()
            .map_or_else(AboutFiles::default, |exe| AboutFiles::beside(&exe))
    });
    let (y, about_out) = show_about(ui, k, area.with_min_y(y), files);
    (y - t::SECTION_GAP, about_out.or(update_out))
}

const HOMEPAGE: &str = "https://besidedesk.hwanis.com";
const PRIVACY: &str = "https://besidedesk.hwanis.com/privacy";
const GITHUB: &str = "https://github.com/grotyx/beside-desk-remote";
const USER_MANUAL: &str = "https://besidedesk.hwanis.com/manual";

#[derive(Default)]
struct AboutFiles {
    license: Option<PathBuf>,
    notices: Option<PathBuf>,
}

impl AboutFiles {
    fn beside(exe: &Path) -> Self {
        let Some(bin) = exe.parent() else {
            return Self::default();
        };
        // MSI puts documents next to the executable. The app bundle and Linux packages
        // keep them in their resource and doc directories, respectively.
        #[cfg(target_os = "macos")]
        let docs = bin.join("../Resources");
        #[cfg(target_os = "linux")]
        let docs = bin.join("../share/doc/besidedesk");
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let docs = bin.to_owned();

        let find = |names: &[&str]| {
            names
                .iter()
                .map(|name| docs.join(name))
                .find(|p| p.is_file())
        };
        Self {
            license: find(&["LICENSE.txt", "LICENSE", "copyright"]),
            notices: find(&["THIRD-PARTY-NOTICES.html", "THIRD-PARTY-NOTICES.txt"]),
        }
    }
}

fn show_about(
    ui: &mut Ui,
    k: &mut Kit,
    area: Rect,
    files: &AboutFiles,
) -> (f32, Option<SettingsOut>) {
    let inset = t::card_inset(ui.max_rect().width());
    let x = area.min.x + inset;
    let right = area.max.x - inset;
    let mut out = None;
    let y = section(
        ui,
        k,
        area.min.x,
        area.max.x,
        area.min.y,
        k.s.about,
        |ui, k, mut y| {
            let company = format!("{}\ncontact@hwanis.com", k.s.about_company);
            let company_font = if right - x < 300.0 {
                t::helper()
            } else {
                t::body()
            };
            let lines = [
                (
                    concat!("BesideDesk ", env!("CARGO_PKG_VERSION")),
                    t::body_medium(),
                    k.p.text_primary,
                ),
                (k.s.about_copyright, t::body(), k.p.text_secondary),
                (&company, company_font, k.p.text_primary),
                (k.s.about_terms, t::body(), k.p.text_secondary),
                (k.s.about_star_note, t::body(), k.p.text_secondary),
            ];
            y += t::CONTROL_GAP;
            for (i, (text, font, color)) in lines.into_iter().enumerate() {
                let pos = pos2(x, y);
                let h = w::paragraph(ui.painter(), pos, text, font, color, right - x);
                let rect = Rect::from_min_size(pos, vec2(right - x, h));
                let resp = w::interact(
                    ui,
                    k,
                    rect,
                    Id::unique(("about_text", i)),
                    egui::Sense::hover(),
                );
                w::a11y(&resp, k, || {
                    egui::WidgetInfo::labeled(egui::Role::Label, true, text)
                });
                y += h + t::CONTROL_GAP / 2.0;
            }

            y += t::CONTROL_GAP / 2.0;
            let links = [
                (
                    "homepage",
                    k.s.about_homepage,
                    Some(SettingsOut::OpenUrl(HOMEPAGE.into())),
                ),
                (
                    "privacy",
                    k.s.about_privacy,
                    Some(SettingsOut::OpenUrl(PRIVACY.into())),
                ),
                (
                    "license",
                    k.s.about_license,
                    files.license.clone().map(SettingsOut::OpenFile),
                ),
                (
                    "notices",
                    k.s.about_notices,
                    files.notices.clone().map(SettingsOut::OpenFile),
                ),
                (
                    "star",
                    k.s.about_star,
                    Some(SettingsOut::OpenUrl(GITHUB.into())),
                ),
                (
                    "manual",
                    k.s.about_manual,
                    Some(SettingsOut::OpenUrl(USER_MANUAL.into())),
                ),
            ];
            let mut left = x;
            for (id, label, target) in links {
                let width = (w::text_width(ui, label, t::body_medium()) + t::SP24).min(right - x);
                if left + width > right && left > x {
                    left = x;
                    y += t::BUTTON_H + t::CONTROL_GAP;
                }
                let rect = Rect::from_min_size(pos2(left, y), vec2(width, t::BUTTON_H));
                if w::button(
                    ui,
                    k,
                    Id::unique(("about_link", id)),
                    rect,
                    label,
                    Kind::Secondary,
                    target.is_some(),
                    None,
                )
                .clicked()
                {
                    out = target;
                }
                left += width + t::CONTROL_GAP;
            }
            y + t::BUTTON_H + t::CONTROL_GAP
        },
    );
    (y, out)
}

fn show_access(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut Settings,
    area: Rect,
) -> (f32, Option<SettingsOut>, Option<ReachTarget>) {
    let (x0, right, mut y) = (area.min.x, area.max.x, area.min.y);
    let inset = t::card_inset(ui.max_rect().width());
    let x = x0 + inset;
    let r = right - inset;
    let (_, errs) = st.parse();
    let errs_name = st.draft.host_label.trim().is_empty();
    let original = Settings::new(st.saved.clone());
    let editable = st.saved.is_ok() && !st.sessions;
    let unat = st.security.as_ref().is_some_and(|s| s.on);
    let ctrl_w = CTRL_W.min((r - x) * 0.67);
    let mut display_out = None;
    let (bottom, target) = reach_card(ui, k, st, x0, right, y);
    y = bottom;
    let jump = target;
    y = section(ui, k, x0, right, y, "", |ui, k, mut y| {
        let (h, slot) = row(
            ui,
            k,
            x,
            r,
            y,
            k.s.incoming,
            Some(
                if st.live_incoming == Some(true) && !st.draft.incoming_enabled {
                    k.s.incoming_live_on
                } else if st.tailnet_exceptions {
                    k.s.incoming_help_rules
                } else if unat {
                    k.s.incoming_help_unat
                } else {
                    k.s.incoming_help
                },
            ),
            t::SWITCH_W,
            32.0,
        );
        w::toggle(
            ui,
            k,
            Id::unique("set_incoming"),
            slot,
            &mut st.draft.incoming_enabled,
            editable,
            k.s.incoming,
        );
        y += h;
        let (h, slot) = row(
            ui,
            k,
            x,
            r,
            y,
            k.s.host_label,
            Some(k.s.host_label_help),
            ctrl_w,
            t::BUTTON_H,
        );
        edit_field(
            ui,
            k,
            Field::Name,
            &mut st.edits,
            original.draft.host_label,
            slot,
            &mut st.draft.host_label,
            k.s.host_label,
            "",
            1,
            errs_name,
            editable,
        );
        y += h;
        if errs_name {
            y += field_note(
                ui,
                k,
                Field::Name,
                pos2(x, y),
                r - x,
                k.s.name_required,
                true,
            ) + 8.0;
        }
        // M4: received files (the viewer's too); no native picker in this crate
        let default = Config::default();
        let default = rc_store::receive_dir(&default).map_or_else(
            || "Downloads/BesideDesk".into(),
            |d| d.display().to_string(),
        );
        let note = if errs.receive_dir {
            (k.s.receive_dir_bad.to_owned(), true)
        } else {
            ((k.s.receive_dir_help)(&default), false)
        };
        y + field_block(
            ui,
            k,
            Field::Receive,
            &mut st.edits,
            original.receive,
            editable,
            x,
            r,
            y,
            k.s.receive_dir,
            &mut st.receive,
            &default,
            1,
            Some((&note.0, note.1)),
        )
    });

    // ---- 디스플레이 (B7-VDD, B9-AUTO)
    if let Some(d) = &st.display {
        let (ny, o) = ui
            .scope(|ui| {
                if !editable {
                    ui.disable();
                }
                super::display::show(ui, k, d, x0, right, y, &mut st.draft.mac_virtual_display)
            })
            .inner;
        y = ny;
        display_out = o;
    }
    (y, display_out.map(SettingsOut::Display), jump)
}

fn show_security(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut Settings,
    area: Rect,
) -> (f32, Option<SettingsOut>) {
    let (x0, right, mut y) = (area.min.x, area.max.x, area.min.y);
    let inset = t::card_inset(ui.max_rect().width());
    let x = x0 + inset;
    let r = right - inset;
    let mut security_out = None;
    // ---- 보안 (M4-UNAT)
    if let Some(sec) = &mut st.security {
        sec.tailnet.clone_from(&st.tailnet); // B11-TAILACL: the device list
        let (ny, o) = super::security::show(ui, k, sec, x0, right, y);
        y = ny;
        security_out = o;
    }

    y = section(ui, k, x0, right, y, k.s.key_store, |ui, k, y| {
        let where_ = match st.key_storage {
            KeyStorage::Keystore => k.s.key_store_os,
            KeyStorage::File => k.s.key_store_file,
        };
        let (h, _) = row(ui, k, x, r, y, "", Some(where_), 0.0, 0.0);
        let name = format!("{}: {where_}", k.s.key_store);
        let response = ui.interact(
            Rect::from_min_size(pos2(x, y), vec2(r - x, h)),
            Id::unique("device_key_storage"),
            egui::Sense::hover(),
        );
        w::a11y(&response, k, || {
            egui::WidgetInfo::labeled(egui::Role::Label, true, &name)
        });
        y + h
    });
    (y, security_out.map(SettingsOut::Security))
}

fn show_network(ui: &mut Ui, k: &mut Kit, st: &mut Settings, area: Rect) -> f32 {
    let (x0, right, mut y) = (area.min.x, area.max.x, area.min.y);
    let inset = t::card_inset(ui.max_rect().width());
    let x = x0 + inset;
    let r = right - inset;
    let (_, errs) = st.parse();
    let original = Settings::new(st.saved.clone());
    let editable = st.saved.is_ok() && !st.sessions;
    let unat = st.security.as_ref().is_some_and(|s| s.on);
    // ---- Tailscale (M4)
    y = section(ui, k, x0, right, y, k.s.sec_tailscale, |ui, k, mut y| {
        use rc_core::TailnetState as S;
        let ts = &st.tailnet;
        let status = match ts.state {
            S::Running => {
                let ip = ts
                    .self_ips
                    .first()
                    .map(|i| i.to_string())
                    .unwrap_or_default();
                (k.s.ts_status_on)(format!("{} {ip}", ts.self_name).trim())
            }
            S::NotConnected => k.s.ts_status_stopped.to_owned(),
            S::Unavailable => k.s.ts_status_missing.to_owned(),
        };
        let (h, _) = row(ui, k, x, r, y, k.s.ts_status, Some(&status), 0.0, 0.0);
        let node = Rect::from_min_max(pos2(x, y), pos2(r, y + h));
        let resp = ui.interact(node, Id::unique("set_ts_status"), egui::Sense::hover());
        let text = format!("{}: {status}", k.s.ts_status);
        w::a11y(&resp, k, || {
            egui::WidgetInfo::labeled(egui::Role::Label, true, &text)
        });
        y += h;
        let (h, slot) = row(
            ui,
            k,
            x,
            r,
            y,
            k.s.ts_only,
            Some(k.s.ts_only_help),
            t::SWITCH_W,
            32.0,
        );
        // turning it on needs a running Tailscale (the host would not start); off always works
        let can = editable && (ts.state == S::Running || st.draft.tailnet_only);
        w::toggle(
            ui,
            k,
            Id::unique("set_tailnet_only"),
            slot,
            &mut st.draft.tailnet_only,
            can,
            k.s.ts_only,
        );
        y + h
    });
    let advanced_error = errs.advanced(st.draft.relay_enabled);
    st.advanced |= advanced_error;
    section(ui, k, x0, right, y, "", |ui, k, mut y| {
        let button = Rect::from_min_size(pos2(x, y), vec2(r - x, 50.0));
        let resp = w::disclosure(
            ui,
            k,
            Id::unique("settings_advanced"),
            button,
            k.s.sec_advanced,
            st.advanced,
        );
        // Keep the fields through the collapse frame to process focus loss.
        let was_expanded = st.advanced;
        if resp.clicked() && !advanced_error {
            st.advanced = !st.advanced;
            if was_expanded {
                for field in [Field::Relay, Field::Directory, Field::Quic, Field::Probe] {
                    st.edits[field as usize].finish();
                }
            }
            ui.ctx().request_repaint();
        }
        y += button.height();
        if was_expanded || st.advanced {
            let (h, slot) = row(
                ui,
                k,
                x,
                r,
                y,
                k.s.lan,
                Some(k.s.lan_help),
                t::SWITCH_W,
                t::COMPACT_H,
            );
            w::toggle(
                ui,
                k,
                Id::unique("set_lan"),
                slot,
                &mut st.draft.lan_discovery,
                editable,
                k.s.lan,
            );
            y += h;
            let (h, slot) = row(
                ui,
                k,
                x,
                r,
                y,
                k.s.port_map,
                Some(if st.tailnet_exceptions {
                    k.s.port_map_help_rules
                } else if unat {
                    k.s.port_map_help_unat
                } else {
                    k.s.port_map_help
                }),
                t::SWITCH_W,
                32.0,
            );
            w::toggle(
                ui,
                k,
                Id::unique("set_port_map"),
                slot,
                &mut st.draft.port_mapping,
                editable,
                k.s.port_map,
            );
            y += h;
            let (h, slot) = row(
                ui,
                k,
                x,
                r,
                y,
                k.s.relay,
                Some(k.s.relay_help),
                t::SWITCH_W,
                t::COMPACT_H,
            );
            let relay = w::toggle(
                ui,
                k,
                Id::unique("set_relay"),
                slot,
                &mut st.draft.relay_enabled,
                editable,
                k.s.relay,
            );
            if relay.clicked() && !st.draft.relay_enabled {
                st.edits[Field::Relay as usize].finish();
            }
            y += h;
            let note = if errs.relay_urls {
                Some((k.s.url_bad, true))
            } else if errs.relay_needs_url {
                Some((k.s.relay_need_url, true))
            } else {
                None
            };
            if st.draft.relay_enabled {
                y += field_block(
                    ui,
                    k,
                    Field::Relay,
                    &mut st.edits,
                    original.relay_text,
                    editable,
                    x,
                    r,
                    y,
                    k.s.relay_urls,
                    &mut st.relay_text,
                    k.s.url_hint,
                    3,
                    note,
                );
            }
            let note = if errs.directory {
                (k.s.url_bad, true)
            } else {
                (k.s.directory_help, false)
            };
            y += field_block(
                ui,
                k,
                Field::Directory,
                &mut st.edits,
                original.directory,
                editable,
                x,
                r,
                y,
                k.s.directory,
                &mut st.directory,
                k.s.dir_hint,
                1,
                Some(note),
            );
            // ports: two fields on one row
            ui.painter().text(
                pos2(x, y + ROW_PAD),
                Align2::LEFT_TOP,
                k.s.ports,
                t::body_medium(),
                k.p.text_primary,
            );
            let fy = y + ROW_PAD + 26.0;
            let half = ((r - x) - 16.0) / 2.0;
            for (i, (lbl, buf, field, old)) in [
                (k.s.quic_port, &mut st.quic, Field::Quic, original.quic),
                (k.s.probe_port, &mut st.probe, Field::Probe, original.probe),
            ]
            .into_iter()
            .enumerate()
            {
                let fx = x + i as f32 * (half + 16.0);
                ui.painter().text(
                    pos2(fx, fy),
                    Align2::LEFT_TOP,
                    lbl,
                    t::helper_medium(),
                    k.p.text_secondary,
                );
                let f = Rect::from_min_size(pos2(fx, fy + 20.0), vec2(half, t::BUTTON_H));
                edit_field(
                    ui,
                    k,
                    field,
                    &mut st.edits,
                    old,
                    f,
                    buf,
                    lbl,
                    "",
                    1,
                    errs.ports,
                    editable,
                );
            }
            let ny = fy + 20.0 + t::BUTTON_H + 6.0;
            let msg = if errs.ports {
                k.s.port_bad
            } else {
                k.s.restart_note
            };
            let nh = field_note(ui, k, Field::Quic, pos2(x, ny), r - x, msg, errs.ports);
            ny + nh + ROW_PAD
        } else {
            y
        }
    })
}

/// B12-UPDATE: installed version, the last check, and actions for the offered version.
#[allow(clippy::too_many_arguments)]
fn update_row(
    ui: &mut Ui,
    k: &mut Kit,
    x: f32,
    r: f32,
    y: f32,
    u: &crate::UpdateView,
    editable: bool,
) -> (f32, Option<SettingsOut>) {
    use crate::{UpdateAction as A, UpdateActivity, UpdateStatus as U};
    let managed = u.automatic.is_some();
    let mut help = match &u.status {
        U::Unknown => k.s.update_unknown.to_owned(),
        U::Latest => k.s.update_latest.to_owned(),
        U::Pending { version } => (k.s.update_pending)(version),
        // notify only (macOS, .rpm, copies): the download link is shown too
        U::Available {
            version,
            url: Some(url),
        } if !managed => {
            format!("{}: {url}", (k.s.update_available)(version))
        }
        U::Available { version, .. } => (k.s.update_available)(version),
        U::Installed { version, .. } => (k.s.update_installed)(version),
    };
    let activity = match &u.activity {
        UpdateActivity::Idle => None,
        UpdateActivity::Checking => Some(k.s.update_checking),
        UpdateActivity::Installing => Some(k.s.update_installing),
        UpdateActivity::Changing => Some(k.s.update_changing),
        UpdateActivity::SessionBusy => Some(k.s.update_session_busy),
        UpdateActivity::Failed(_) => Some(k.s.update_failed),
    };
    if let Some(activity) = activity {
        help.push('\n');
        help.push_str(activity);
    }
    if let Some(days) = u.held_days {
        help.push('\n');
        help.push_str(&(k.s.update_held)(days));
    }
    let action = match &u.status {
        U::Pending { .. } => Some(SettingsOut::Update(A::Install)),
        U::Available { url: Some(url), .. } => Some(if managed {
            SettingsOut::Update(A::Install)
        } else {
            SettingsOut::OpenUrl(url.clone())
        }),
        _ => None,
    };
    let title = (k.s.update_title)(env!("CARGO_PKG_VERSION"));
    let width = |label| w::text_width(ui, label, t::body_medium()).max(48.0) + 32.0;
    let mut check_w = width(k.s.update_check_now);
    let mut update_w = action
        .as_ref()
        .map_or(0.0, |_| width(k.s.update_install_now) + 8.0);
    if check_w + update_w > r - x {
        let scale = (r - x - 8.0) / (check_w + update_w - 8.0);
        check_w *= scale;
        update_w = 8.0 + (update_w - 8.0) * scale;
    }
    let (h, slot) = row(
        ui,
        k,
        x,
        r,
        y,
        &title,
        Some(&help),
        check_w + update_w,
        t::BUTTON_H,
    );
    let text = if check_w + update_w > (r - x) * 0.68 {
        Rect::from_min_max(pos2(x, y), pos2(r, slot.min.y))
    } else {
        Rect::from_min_size(pos2(x, y), vec2(slot.min.x - x, h))
    };
    let node = ui.interact(text, Id::unique("set_update_status"), egui::Sense::hover());
    let said = format!("{title}. {help}");
    w::a11y(&node, k, || {
        egui::WidgetInfo::labeled(egui::Role::Label, true, &said)
    });
    if let UpdateActivity::Failed(error) = &u.activity {
        node.on_hover_text(error);
    }
    let ready = editable && !u.activity.working() && !matches!(u.status, U::Installed { .. });
    let check = w::button(
        ui,
        k,
        Id::unique("set_update_check"),
        Rect::from_min_size(slot.min, vec2(check_w, slot.height())),
        k.s.update_check_now,
        Kind::Secondary,
        ready,
        None,
    );
    let install = action.filter(|_| {
        w::button(
            ui,
            k,
            Id::unique("set_update_install"),
            Rect::from_min_max(pos2(slot.min.x + check_w + 8.0, slot.min.y), slot.max),
            k.s.update_install_now,
            Kind::Primary,
            ready,
            None,
        )
        .clicked()
    });
    (
        h,
        install.or_else(|| check.clicked().then_some(SettingsOut::Update(A::Check))),
    )
}

/// Section heading + card around rows drawn by `rows` (which returns the bottom y).
#[allow(clippy::too_many_arguments)]
pub(super) fn section(
    ui: &mut Ui,
    k: &mut Kit,
    x0: f32,
    right: f32,
    y: f32,
    title: &str,
    rows: impl FnOnce(&mut Ui, &mut Kit, f32) -> f32,
) -> f32 {
    let painter = ui.painter().clone();
    let card_top = if title.is_empty() {
        y
    } else {
        let inset = t::card_inset(ui.max_rect().width());
        let pos = pos2(x0 + inset, y);
        let heading = w::wrapped(
            &painter,
            title,
            t::helper_medium(),
            k.p.text_secondary,
            right - x0 - 2.0 * inset,
        );
        let tr = Rect::from_min_size(pos, heading.size());
        painter.galley(pos, heading, k.p.text_secondary);
        let jump = Id::unique("settings_jump");
        if ui.ctx().data(|data| data.get_temp::<&'static str>(jump)) == Some(title) {
            ui.scroll_to_rect(tr, Some(egui::Align::Center));
            ui.ctx().data_mut(|data| data.remove::<&'static str>(jump));
        }
        let resp = ui.interact(tr, Id::unique(("set_section", title)), egui::Sense::hover());
        w::a11y(&resp, k, || {
            egui::WidgetInfo::labeled(egui::Role::Heading, true, title)
        });
        tr.max.y + t::CONTROL_GAP
    };
    // the card is painted under the rows: reserve a shape slot first
    let slot = painter.add(egui::Shape::Noop);
    let row_start = Id::unique("settings_row_start");
    ui.ctx()
        .data_mut(|data| data.insert_temp(row_start, card_top + 4.0));
    let bottom = rows(ui, k, card_top + 4.0) + 4.0;
    ui.ctx().data_mut(|data| data.remove::<f32>(row_start));
    let rect = Rect::from_min_max(pos2(x0, card_top), pos2(right, bottom));
    painter.set(slot, w::card_shape(rect, k, t::R_CARD));
    bottom + t::SECTION_GAP
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn general_tab_focus_stays_visible_at_minimum_size() {
        use egui::{Key, Modifiers};
        use egui_kittest::Harness;

        let mut settings = Settings::new(Ok(Config::default()));
        settings.set_autostart(Ok(false));
        settings.update = Some(crate::UpdateView {
            status: crate::UpdateStatus::Pending {
                version: "1.0.0".into(),
            },
            automatic: Some(false),
            ..Default::default()
        });
        let mut motion = crate::motion::MotionDriver::default();
        let mut harness = Harness::builder()
            .with_size([480.0, 480.0])
            .with_context_setup(|ctx| t::install_fonts(ctx, Lang::En))
            .build_ui(|ui| {
                let mut kit = Kit {
                    p: t::LIGHT,
                    dark: false,
                    s: crate::i18n::s(Lang::En),
                    m: &mut motion,
                    keyboard_focus: true,
                    interactive: true,
                };
                show(ui, &mut kit, &mut settings, false);
            });

        let mut order = Vec::new();
        order.extend((0..Pane::ALL.len()).map(|i| Id::unique("settings_panes").with(i)));
        order.push(Id::unique("set_lang"));
        for group in ["set_theme", "set_motion"] {
            order.extend((0..3_usize).map(|i| Id::unique(group).with(i)));
        }
        order.extend(
            [
                "set_autostart",
                "set_update_automatic",
                "set_update_check",
                "set_update_install",
            ]
            .map(Id::unique),
        );
        order.extend(
            [
                "homepage", "privacy", "license", "notices", "star", "manual",
            ]
            .into_iter()
            .filter_map(|link| {
                let id = Id::unique(("about_link", link));
                harness
                    .ctx
                    .read_response(id)
                    .unwrap()
                    .sense
                    .is_focusable()
                    .then_some(id)
            }),
        );
        assert!(order.contains(&Id::unique(("about_link", "privacy"))));

        for (modifiers, expected) in order
            .iter()
            .map(|id| (Modifiers::NONE, id))
            .chain(order.iter().rev().skip(1).map(|id| (Modifiers::SHIFT, id)))
        {
            harness.key_press_modifiers(modifiers, Key::Tab);
            harness.run();
            assert_eq!(harness.ctx.memory(|m| m.focused()), Some(*expected));
            let response = harness.ctx.read_response(*expected).unwrap();
            assert_eq!(
                response.interact_rect, response.rect,
                "{modifiers:?} Tab left {expected:?} clipped"
            );
        }
    }

    #[test]
    fn about_text_fits_at_minimum_size_and_zoom() {
        use egui_kittest::{Harness, kittest::Queryable};

        for lang in Lang::ALL {
            let s = crate::i18n::s(lang);
            let mut settings = Settings::new(Ok(Config::default()));
            let mut motion = crate::motion::MotionDriver::default();
            let zoom = 1.5;
            let size = vec2(480.0, 480.0);
            let mut harness = Harness::builder()
                .with_size(size / zoom)
                .with_context_setup(move |ctx| {
                    t::install_fonts(ctx, lang);
                    ctx.set_zoom_factor(zoom);
                })
                .build_ui(|ui| {
                    let mut kit = Kit {
                        p: t::LIGHT,
                        dark: false,
                        s,
                        m: &mut motion,
                        keyboard_focus: true,
                        interactive: true,
                    };
                    show(ui, &mut kit, &mut settings, false);
                });
            harness.run();
            assert_eq!(harness.ctx.zoom_factor(), zoom);
            assert_eq!(harness.ctx.content_rect().size() * zoom, size);
            let company = format!("{}\ncontact@hwanis.com", s.about_company);
            for text in [
                company.as_str(),
                s.about_star_note,
                s.about_star,
                s.about_manual,
            ] {
                harness.get_by_label(text).scroll_to_me();
                harness.run();
                let (bounds, clip) = harness
                    .output()
                    .shapes
                    .iter()
                    .find_map(|clipped| match &clipped.shape {
                        egui::Shape::Text(shape) if shape.galley.text() == text => {
                            Some((shape.visual_bounding_rect(), clipped.clip_rect))
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("{lang:?}: missing painted text {text:?}"));
                assert!(
                    clip.contains_rect(bounds),
                    "{lang:?}: {text:?} at {bounds:?} is clipped by {clip:?}"
                );
            }
        }
    }

    #[test]
    fn about_buttons_request_links_and_installed_documents_in_korean_and_english() {
        use egui_kittest::Harness;
        use egui_kittest::kittest::Queryable;
        use egui_kittest::wgpu::{WgpuTestRenderer, create_render_state, default_wgpu_setup};

        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp/rc-ui-about");
        let (bin, docs, license_name) = if cfg!(target_os = "linux") {
            (
                dir.join("usr/bin"),
                dir.join("usr/share/doc/besidedesk"),
                "copyright",
            )
        } else if cfg!(target_os = "macos") {
            (
                dir.join("Contents/MacOS"),
                dir.join("Contents/Resources"),
                "LICENSE.txt",
            )
        } else {
            (dir.clone(), dir.clone(), "LICENSE.txt")
        };
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&docs).unwrap();
        let license = docs.join(license_name);
        let notices = docs.join("THIRD-PARTY-NOTICES.html");
        std::fs::write(&license, "License fixture").unwrap();
        std::fs::write(&notices, "Notices fixture").unwrap();

        for (lang, title, copyright, labels) in [
            (
                Lang::Ko,
                "정보",
                "© 2026 주식회사 화니스",
                [
                    "홈페이지",
                    "개인정보 처리방침",
                    "라이선스",
                    "오픈소스 고지",
                    "GitHub에서 별 주기",
                    "사용 설명서",
                ],
            ),
            (
                Lang::En,
                "About",
                "© 2026 Hwanis Inc.",
                [
                    "Homepage",
                    "Privacy Policy",
                    "License",
                    "Open Source Notices",
                    "Star on GitHub",
                    "User manual",
                ],
            ),
        ] {
            let mut motion = crate::motion::MotionDriver::default();
            let files = AboutFiles::beside(&bin.join("besidedesk"));
            let mut harness = Harness::builder()
                .with_size([480.0, 480.0])
                .with_context_setup(move |ctx| t::install_fonts(ctx, lang))
                .renderer(WgpuTestRenderer::from_render_state(create_render_state(
                    default_wgpu_setup(),
                    Default::default(),
                )))
                .build_ui_state(
                    |ui, actions| {
                        let mut kit = Kit {
                            p: t::LIGHT,
                            dark: false,
                            s: crate::i18n::s(lang),
                            m: &mut motion,
                            keyboard_focus: true,
                            interactive: true,
                        };
                        let area = ui.max_rect().shrink(16.0);
                        if let (_, Some(out)) = show_about(ui, &mut kit, area, &files) {
                            actions.push(out);
                        }
                    },
                    Vec::new(),
                );
            harness.get_by_label(title);
            harness.get_by_label(copyright);
            harness.get_by_label(concat!("BesideDesk ", env!("CARGO_PKG_VERSION")));
            harness
                .render()
                .unwrap()
                .save(dir.join(format!("about-{}.png", lang.tag())))
                .unwrap();
            for label in labels {
                harness.get_by_label(label).click();
                harness.run();
            }
            let [
                SettingsOut::OpenUrl(home),
                SettingsOut::OpenUrl(privacy),
                SettingsOut::OpenFile(lic),
                SettingsOut::OpenFile(third_party),
                SettingsOut::OpenUrl(github),
                SettingsOut::OpenUrl(manual),
            ] = harness.state().as_slice()
            else {
                panic!("expected six link actions");
            };
            assert_eq!(home, "https://besidedesk.hwanis.com");
            assert_eq!(privacy, "https://besidedesk.hwanis.com/privacy");
            assert_eq!(github, "https://github.com/grotyx/beside-desk-remote");
            assert_eq!(manual, "https://besidedesk.hwanis.com/manual");
            assert_eq!(lic.canonicalize().unwrap(), license.canonicalize().unwrap());
            assert_eq!(
                third_party.canonicalize().unwrap(),
                notices.canonicalize().unwrap()
            );
        }
    }

    #[test]
    fn active_session_keeps_emergency_security_controls_enabled() {
        use crate::screens::security::{Security, SecurityOut};
        use egui_kittest::{
            Harness,
            kittest::{NodeT, Queryable},
        };

        let dir = std::env::temp_dir().join("besidedesk-security-controls-test");
        let key = rc_core::DeviceId([1; 32]);
        let mut security = Security::load(&rc_store::Paths::at(&dir));
        security.on = true;
        security.sessions = true;
        security.pins = Ok(vec![rc_store::Pin {
            previously_full: false,
            device_id: key,
            label: "Viewer".into(),
            first_seen_ms: 0,
            last_seen_ms: 0,
            access: Default::default(),
            last_tailnet_login: None,
        }]);
        let mut settings = Settings::new(Err("unreadable".into()));
        settings.sessions = true;
        settings.security = Some(security);
        let mut motion = crate::motion::MotionDriver::default();
        let mut harness = Harness::builder()
            .with_size([900.0, 1200.0])
            .with_context_setup(|ctx| t::install_fonts(ctx, Lang::En))
            .build_ui_state(
                |ui, (settings, actions)| {
                    let mut kit = Kit {
                        p: t::LIGHT,
                        dark: false,
                        s: crate::i18n::s(Lang::En),
                        m: &mut motion,
                        keyboard_focus: false,
                        interactive: true,
                    };
                    let area = ui.max_rect();
                    if let (_, Some(action)) = show_security(ui, &mut kit, settings, area) {
                        actions.push(action);
                    }
                },
                (settings, Vec::new()),
            );
        assert!(
            harness
                .get_by_label("Change password")
                .accesskit_node()
                .is_disabled()
        );
        harness.get_by_label("Revoke").click();
        harness.run();
        harness.get_by_label("Turn off").click();
        harness.run();
        assert!(matches!(
            harness.state().1.as_slice(),
            [SettingsOut::Security(SecurityOut::Revoke(id)), SettingsOut::Security(SecurityOut::Set(None))] if *id == key
        ));
    }

    #[test]
    fn reachability_reports_only_known_prerequisites() {
        use Check::*;
        assert_eq!(
            reachability(
                Some(true),
                Some(true),
                Some(true),
                Some(true),
                true,
                Some(true)
            ),
            [Ok; 4]
        );
        assert_eq!(
            reachability(None, None, Some(false), Some(true), true, None),
            [Unknown, Off, Ok, Unknown]
        );
        assert_eq!(
            reachability(Some(false), Some(false), None, None, true, Some(false)),
            [Off, Unknown, Unknown, Off]
        );
        assert_eq!(
            reachability(Some(true), Some(true), Some(true), Some(true), false, None),
            [Ok, Ok, Ok, SignIn]
        );
    }

    #[test]
    fn reachability_headline_only_reports_current_access() {
        use Check::*;
        assert_eq!(readiness([Ok; 4]), Readiness::Now);
        assert_eq!(readiness([Ok, Ok, Ok, SignIn]), Readiness::Now);
        let temporary = reachability(
            Some(true),
            Some(false),
            Some(true),
            Some(true),
            true,
            Some(true),
        );
        assert_eq!(temporary, [Temporary, Ok, Ok, Ok]);
        assert_eq!(readiness(temporary), Readiness::Now);
        assert_eq!(readiness([Off, Ok, Ok, SignIn]), Readiness::Attention);
        assert_eq!(readiness([Unknown, Ok, Ok, SignIn]), Readiness::Unknown);
    }

    #[test]
    fn settings_text_fits_supported_widths_in_every_language() {
        fn check_shape(shape: &egui::Shape, clip: Rect, lang: Lang, pane: Pane) {
            match shape {
                egui::Shape::Text(text) => {
                    let bounds = text.visual_bounding_rect();
                    if bounds.max.y > clip.min.y && bounds.min.y < clip.max.y {
                        assert!(
                            bounds.min.x >= clip.min.x - 1.0 && bounds.max.x <= clip.max.x + 1.0,
                            "{lang:?} pane {pane:?}: {:?} at {bounds:?} clipped by {clip:?}",
                            text.galley.text(),
                        );
                    }
                }
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        check_shape(shape, clip, lang, pane);
                    }
                }
                _ => {}
            }
        }

        let paths =
            rc_store::Paths::at(&std::env::temp_dir().join("besidedesk-settings-layout-test"));
        for lang in Lang::ALL {
            let ctx = egui::Context::default();
            t::install_fonts(&ctx, lang);
            let mut motion = crate::motion::MotionDriver::default();
            let mut st = Settings::new(Ok(Config {
                relay_enabled: true,
                relay_urls: vec!["https://relay.example.com".into()],
                ..Config::default()
            }));
            st.set_autostart(Ok(false));
            st.update = Some(crate::UpdateView {
                status: crate::UpdateStatus::Pending {
                    version: "1.2.3".into(),
                },
                automatic: Some(true),
                ..Default::default()
            });
            let mut security = super::super::security::Security::load(&paths);
            security.service = Some(Some(false));
            security.on = true;
            st.security = Some(security);
            st.display = Some(Default::default());
            st.tailnet.self_login = "test@example.com".into();
            st.tailnet.peers.push(rc_core::TailnetPeer {
                name: "Laptop".into(),
                dns_name: "laptop.example.ts.net".into(),
                ips: Vec::new(),
                os: String::new(),
                online: true,
                id: "node-1".into(),
                login: "test@example.com".into(),
            });
            for width in [480.0, 640.0, 720.0, 920.0, 1200.0] {
                for pane in Pane::ALL {
                    st.pane = pane;
                    st.advanced = false;
                    st.directory = "invalid".into();
                    let input = egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(width, 480.0))),
                        ..Default::default()
                    };
                    let mut output = ctx.run_ui(input, |ui| {
                        let size = ui.max_rect();
                        let content = if width < 640.0 {
                            Rect::from_min_max(
                                pos2(size.min.x, size.min.y + 48.0),
                                size.max - vec2(0.0, t::SP24),
                            )
                        } else {
                            Rect::from_min_max(size.min + vec2(t::SIDEBAR_W, 0.0), size.max)
                        };
                        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(content));
                        let mut kit = Kit {
                            p: t::LIGHT,
                            dark: false,
                            s: crate::i18n::s(lang),
                            m: &mut motion,
                            keyboard_focus: false,
                            interactive: true,
                        };
                        show(&mut child, &mut kit, &mut st, false);
                    });
                    if pane == Pane::Network {
                        assert!(st.advanced, "invalid ID server opens Advanced");
                    }
                    output.textures_delta.clear();
                    for clipped in output.shapes {
                        check_shape(&clipped.shape, clipped.clip_rect, lang, pane);
                    }
                }
            }
        }
    }

    #[test]
    fn save_tells_the_host_about_incoming_only_when_it_changed() {
        let saved = Config::default();
        let st = Settings::new(Ok(saved.clone()));
        let mut other = saved.clone();
        other.host_label = "renamed".into();
        // e.g. `--allow-incoming` turned it on for this run: saving another field keeps it on
        assert!(!st.incoming_changed(&other));
        other.incoming_enabled = !saved.incoming_enabled;
        assert!(st.incoming_changed(&other));
    }

    #[test]
    fn during_a_session_only_appearance_is_saved() {
        let mut st = Settings::new(Ok(Config::default()));
        let c = Config {
            theme: Theme::Dark,
            motion: MotionPref::Off,
            language: "en".into(),
            ..Default::default()
        };
        assert!(!st.locked_change(&c));
        for f in [
            |c: &mut Config| c.autostart = !c.autostart,
            |c: &mut Config| c.port_mapping = !c.port_mapping,
            |c: &mut Config| c.lan_discovery = !c.lan_discovery,
            |c: &mut Config| c.tailnet_only = !c.tailnet_only,
            |c: &mut Config| c.directory_url = Some("https://evil.example".into()),
            |c: &mut Config| c.relay_urls = vec!["https://evil.example".into()],
        ] {
            let mut d = c.clone();
            f(&mut d);
            assert!(st.locked_change(&d), "{d:?}");
        }
        st.saved = Err("unreadable".into()); // saving is blocked anyway
        assert!(!st.locked_change(&c));
    }

    #[test]
    fn urls_and_ports() {
        for ok in [
            "https://relay.example.com",
            "http://127.0.0.1:3340/",
            "https://[::1]:443",
        ] {
            assert!(url_ok(ok), "{ok}");
        }
        for bad in [
            "relay.example.com",
            "https://",
            "https:///x",
            "https://a b",
            "ftp://x",
            "https://:80",
        ] {
            assert!(!url_ok(bad), "{bad}");
        }
        let mut s = Settings::new(Ok(Config::default()));
        assert_eq!(s.parse(), (Config::default(), Errs::default()));
        s.draft.relay_enabled = true;
        assert!(s.parse().1.relay_needs_url);
        s.relay_text = "https://r1.example\n\n  https://r2.example  \n".into();
        s.quic = "47810".into();
        s.probe = "47810".into();
        let (c, e) = s.parse();
        assert_eq!(c.relay_urls, ["https://r1.example", "https://r2.example"]);
        assert!(e.ports && !e.relay_needs_url && !e.relay_urls);
    }

    #[test]
    fn receive_folder_must_be_a_full_path() {
        let mut s = Settings::new(Ok(Config::default()));
        assert_eq!(s.parse().0.receive_dir, None, "empty = the default folder");
        s.receive = "Downloads/in".into();
        assert!(s.parse().1.receive_dir);
        let abs = std::env::temp_dir().join("rc-in");
        s.receive = format!(" {} ", abs.display());
        let (c, e) = s.parse();
        assert!(!e.receive_dir);
        assert_eq!(c.receive_dir, Some(abs));
    }

    /// The notice lists only what the running host has not picked up yet.
    #[test]
    fn restart_notice_names_what_differs_from_the_running_host() {
        let en = &crate::i18n::EN;
        let mut s = Settings::new(Ok(Config::default()));
        assert!(s.restart_needed(en).is_empty(), "no host here");
        s.boot = Some(Config::default());
        let mut c = Config {
            theme: Theme::Dark,
            incoming_enabled: true,
            ..Default::default()
        };
        s.mark_saved(c.clone());
        assert!(s.restart_needed(en).is_empty(), "applied at once");
        c.quic_port = 40000;
        c.tailnet_only = true;
        s.mark_saved(c);
        assert_eq!(s.restart_needed(en), [en.ports, en.ts_only]);
    }
}
