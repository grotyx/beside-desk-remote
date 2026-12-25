//! H1 Home: "이 컴퓨터 공유" card (ID/address + OTP from `HostStatus`),
//! "다른 컴퓨터에 연결" card (ID | IP/LAN | Tailscale, one input, the single primary CTA)
//! and recent targets from `rc_store::book`. The IP / LAN tab adds "On this network" (mDNS);
//! after a macOS update a one-time note asks to check the system permissions again.

use std::f32::consts::TAU;
use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, CornerRadius, Id, Key, Rect, Sense, Ui, pos2, vec2};
use rc_core::{
    ConnectCode, HostCommand, HostReach, HostStatus, PortMapState, ShortId, TailnetState,
    TailnetStatus,
};

use crate::design::widgets::{self as w, Icon, Kind, Kit};
use crate::design::{self as t};
use crate::motion::{EASE_COLOR, EASE_ENTER, SPRING_SOFT};

/// Connect tabs.
pub const TAB_ID: usize = 0;
pub const TAB_IP: usize = 1;
pub const TAB_TS: usize = 2;
/// Rows on the Home recent card.
pub const RECENT_ROWS: usize = 3;

/// One recent target, already formatted by the app.
pub struct RecentRow {
    pub title: String,
    pub sub: String,
    pub target: String,
}

/// Decision #6: OTP TTL 5 min (only for the remaining-time bar).
const OTP_TTL_S: f32 = 300.0;

#[derive(Default)]
pub struct HomeState {
    pub otp_visible: bool,
    copied: Option<(u8, f64)>,
    pub partner: String,
    pub tab: usize,
    /// The user picked a tab (or a recent row): Tailscale-first no longer re-picks it.
    pub tab_chosen: bool,
    /// ID tab only with a directory configured; with none (the default) it's direct only.
    pub id_enabled: bool,
    first_gen: Option<u64>,
    had_sessions: bool,
    was_focused: bool,
    /// M4: the local Tailscale, kept current by the app.
    pub tailnet: TailnetStatus,
    /// Unattended access is on (read by the app when Home is entered): not every session asks.
    pub unattended_on: bool,
    pub tailnet_exceptions: bool,
    /// "On this network" on the IP / LAN tab. None = not offered (no mDNS, tests).
    pub lan: Option<Lan>,
    /// macOS, first start after an update: the permission note shows until dismissed.
    pub mac_update: bool,
}

/// How often the IP / LAN tab browses again while it shows.
const LAN_EVERY: Duration = Duration::from_secs(10);

/// Hosts found by mDNS. A browse runs on its own thread only while the IP / LAN tab is drawn.
pub struct Lan {
    browse: crate::LanBrowse,
    rx: Option<mpsc::Receiver<Result<Vec<SocketAddr>, String>>>,
    found: Option<Result<Vec<SocketAddr>, String>>,
    next: Option<Instant>,
}

impl Lan {
    pub fn new(browse: crate::LanBrowse) -> Self {
        Self {
            browse,
            rx: None,
            found: None,
            next: None,
        }
    }

    /// Collects a finished browse and starts the next one when due.
    fn poll(&mut self, ctx: &egui::Context, now: Instant) {
        if let Some(rx) = &self.rx {
            match rx.try_recv() {
                Err(mpsc::TryRecvError::Empty) => return,
                Ok(r) => self.found = Some(r),
                Err(mpsc::TryRecvError::Disconnected) => {} // the browse panicked: try again later
            }
            self.rx = None;
            self.next = Some(now + LAN_EVERY);
        }
        if self.next.is_some_and(|t| now < t) {
            ctx.request_repaint_after(self.next.map_or(LAN_EVERY, |t| t - now));
            return;
        }
        let (tx, rx) = mpsc::channel();
        let (browse, waker) = (self.browse.clone(), ctx.clone());
        let started = std::thread::Builder::new()
            .name("rc-ui-lan".into())
            .spawn(move || {
                let _ = tx.send(browse());
                waker.request_repaint();
            });
        match started {
            Ok(_) => self.rx = Some(rx),
            Err(_) => self.next = Some(now + LAN_EVERY),
        }
    }
}

impl HomeState {
    pub fn new() -> Self {
        Self {
            otp_visible: true,
            was_focused: true,
            tab: TAB_TS,
            ..Default::default()
        }
    }

    /// Turning the ID tab on (an ID server was set) also selects it; off falls back to Tailscale.
    pub fn set_id_enabled(&mut self, on: bool) {
        if on && !self.id_enabled {
            self.tab = TAB_ID;
        }
        if !on && self.tab == TAB_ID {
            self.tab = TAB_TS;
        }
        self.id_enabled = on;
    }
}

pub enum HomeOut {
    Cmd(HostCommand),
    Connect(String),
    /// B7-VDD: the no-display warning's link (Windows: Settings → Display, else the guide).
    NoDisplayHelp,
}

#[allow(clippy::too_many_arguments)]
pub fn show(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut HomeState,
    status: Option<&HostStatus>,
    reach: Option<&HostReach>,
    recent: &[RecentRow],
    now_i: Instant,
    now: f64,
) -> Option<HomeOut> {
    // Hide the OTP when the window loses focus or a session starts (plan-ui §6.1).
    let focused = ui.input(|i| i.focused);
    let sessions = status.is_some_and(|s| !s.sessions.is_empty());
    if (st.was_focused && !focused) || (sessions && !st.had_sessions) {
        st.otp_visible = false;
    }
    st.was_focused = focused;
    st.had_sessions = sessions;

    let full = ui.max_rect();
    let two_col = full.width() >= 640.0;
    let pad = t::page_gutter(full.width());
    let inset = t::card_inset(full.width());
    let inner_w = full.width() - pad * 2.0;
    let extra = extra_addrs(status);
    // the code exists only while sharing (status present, incoming on)
    let reach = reach.filter(|r| r.code.is_some() && status.is_some());
    let recent_h = recent_height(ui, k, recent.len(), inner_w - inset * 2.0);
    let lan_rows = match st.lan.as_mut().filter(|_| st.tab == TAB_IP) {
        Some(lan) => {
            lan.poll(ui.ctx(), now_i);
            Some(match &lan.found {
                Some(Ok(found)) => found.clone(),
                _ => vec![],
            })
        }
        None => None,
    };
    let lan_h = lan_rows
        .as_ref()
        .map_or(0.0, |r| list_height(r.len()) + t::GROUP_GAP);
    let note = st.mac_update.then(|| mac_note(ui, k, inner_w));
    let top = 76.0 + note.as_ref().map_or(0.0, |n| n.1 + 16.0);
    egui::ScrollArea::vertical()
        .id_salt("home_scroll")
        .show(ui, |ui| {
            let origin = ui.cursor().min;
            let x0 = origin.x + pad;
            let y0 = origin.y;
            ui.painter().text(
                pos2(x0, y0 + t::PAGE_TITLE_TOP),
                Align2::LEFT_TOP,
                k.s.nav_home,
                t::title(),
                k.p.text_primary,
            );
            let gap = t::GROUP_GAP;
            let sw = if two_col {
                ((inner_w - gap) * 0.53).round()
            } else {
                inner_w
            };
            let painter = ui.painter().clone();
            let share_bg = painter.add(egui::Shape::Noop);
            let connect_bg = painter.add(egui::Shape::Noop);
            let share_top = pos2(x0, y0 + top);
            let (mut share, action) = share_card(
                ui,
                k,
                st,
                status,
                reach,
                extra.as_deref(),
                share_top,
                sw,
                inset,
                now_i,
                now,
            );
            let (connect_top, cw) = if two_col {
                (share_top + vec2(sw + gap, 0.0), inner_w - sw - gap)
            } else {
                (pos2(x0, share.max.y + gap), inner_w)
            };
            let (mut connect, connect_action) = connect_card(ui, k, st, connect_top, cw, inset);
            if two_col {
                let bottom = share.max.y.max(connect.max.y);
                share.max.y = bottom;
                connect.max.y = bottom;
            }
            painter.set(share_bg, w::card_shape(share, k, t::R_CARD));
            painter.set(connect_bg, w::card_shape(connect, k, t::R_CARD));
            if let Some((text, h)) = &note {
                let r = Rect::from_min_size(pos2(x0, y0 + 76.0), vec2(inner_w, *h));
                if mac_note_card(ui, k, text, r) {
                    st.mac_update = false;
                }
            }
            let mut below = share.max.y.max(connect.max.y) + 16.0;
            if let Some(rows) = &lan_rows {
                let r = Rect::from_min_size(pos2(x0, below), vec2(inner_w, lan_h - 16.0));
                lan_card(ui, k, st, rows, recent, r);
                below += lan_h;
            }
            let rr = Rect::from_min_size(pos2(x0, below), vec2(inner_w, recent_h));
            recent_card(ui, k, st, recent, rr, inset);
            // The field advances the cursor. Set the scroll extent from the measured cards.
            ui.expand_to_include_rect(Rect::from_min_max(
                origin,
                pos2(origin.x + full.width(), rr.max.y + t::SP24),
            ));
            connect_action.or(action)
        })
        .inner
}

/// "this-pc · 100.101.102.103" while Tailscale runs here.
fn tailnet_line(ts: &TailnetStatus) -> Option<String> {
    let ip = ts
        .self_ips
        .iter()
        .find(|ip| ip.is_ipv4())
        .or(ts.self_ips.first())?;
    let name = ts.self_name.split('.').next().unwrap_or("");
    (ts.state == TailnetState::Running).then(|| match name {
        "" => ip.to_string(),
        n => format!("{n} · {ip}"),
    })
}

/// Addresses after the first, shown under it while there is no ShortId.
fn extra_addrs(status: Option<&HostStatus>) -> Option<String> {
    let s = status?;
    (s.short_id.is_none() && s.listen_addrs.len() > 1).then(|| {
        let rest: Vec<String> = s.listen_addrs[1..].iter().map(|a| a.to_string()).collect();
        rest.join(", ")
    })
}

#[allow(clippy::too_many_arguments)]
fn share_card(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut HomeState,
    status: Option<&HostStatus>,
    reach: Option<&HostReach>,
    extra: Option<&str>,
    top: egui::Pos2,
    width: f32,
    pad: f32,
    now_i: Instant,
    now: f64,
) -> (Rect, Option<HomeOut>) {
    let painter = ui.painter().clone();
    let p = k.p;
    let x = top.x + pad;
    let right = top.x + width - pad;
    let mut y = top.y + pad;

    let (pill_txt, pill_fg, pill_bg) = match status {
        None => (k.s.sharing_off, p.text_secondary, p.surface_sunken),
        Some(s) if !s.sessions.is_empty() => (k.s.sharing_now, p.accent, p.accent_soft),
        Some(s) if !s.incoming_enabled => (k.s.paused, p.warning, p.warning_soft),
        Some(_) => (k.s.ready, p.success, p.success_soft),
    };
    let pw = w::pill_width(ui, pill_txt);
    w::text_fit(
        &painter,
        pos2(x, y + 12.0),
        Align2::LEFT_CENTER,
        k.s.share_title,
        t::section(),
        p.text_primary,
        right - pw - 12.0 - x,
    );
    w::pill(
        &painter,
        ui,
        pos2(right - pw, y),
        pill_txt,
        pill_fg,
        pill_bg,
        true,
    );
    y += 24.0 + 18.0;

    let Some(status) = status else {
        let h = w::paragraph(
            &painter,
            pos2(x, y),
            k.s.sharing_off_body,
            t::body(),
            p.text_secondary,
            right - x,
        );
        let r = Rect::from_min_size(pos2(x, y), vec2(right - x, h));
        label_node(
            ui,
            k,
            r,
            "sharing_off",
            &format!("{}: {}", k.s.sharing_off, k.s.sharing_off_body),
        );
        return (
            Rect::from_min_size(top, vec2(width, y + h + pad - top.y)),
            None,
        );
    };
    let mut out = None;
    let copied_state = st.copied;
    let copied = |which: u8| copied_state.is_some_and(|(c, at)| c == which && now - at < 2.0);

    // My ID (M2) or address (M1: IP:port)
    let (label, value) = match (status.short_id, status.listen_addrs.first()) {
        (Some(id), _) => (k.s.my_id, Some(id.to_string())),
        (None, Some(a)) => (k.s.my_address, Some(a.to_string())),
        (None, None) => (k.s.my_address, None),
    };
    painter.text(
        pos2(x, y),
        Align2::LEFT_TOP,
        label,
        t::helper_medium(),
        p.text_secondary,
    );
    y += 20.0;
    match &value {
        Some(v) if status.short_id.is_some() => {
            w::tabular(&painter, pos2(x, y), v, t::my_id(), p.text_primary, 12.0);
        }
        Some(v) => {
            let clip = painter
                .with_clip_rect(Rect::from_min_max(pos2(x, y), pos2(right - 40.0, y + 36.0)));
            clip.text(
                pos2(x, y + 2.0),
                Align2::LEFT_TOP,
                v,
                t::otp(),
                p.text_primary,
            );
        }
        None => {
            painter.text(
                pos2(x, y + 4.0),
                Align2::LEFT_TOP,
                k.s.no_address,
                t::body(),
                p.text_secondary,
            );
        }
    }
    if let Some(v) = &value {
        let id_copied = copied(0);
        let cb = Rect::from_min_size(pos2(right - 32.0, y + 2.0), vec2(32.0, 32.0));
        let (icon, col) = if id_copied {
            (Icon::Check, p.success)
        } else {
            (Icon::Copy, p.text_secondary)
        };
        if w::icon_button(ui, k, Id::unique("copy_id"), cb, icon, k.s.copy, col, 0.0).clicked() {
            ui.ctx().copy_text(v.clone());
            st.copied = Some((0, now));
        }
    }
    let text = format!("{label} {}", value.as_deref().unwrap_or(k.s.no_address));
    label_node(
        ui,
        k,
        Rect::from_min_size(pos2(x, y), vec2(right - x - 40.0, 36.0)),
        "my_id",
        &text,
    );
    let ts = tailnet_line(&st.tailnet).map(|l| (k.s.ts_this_pc)(&l));
    for (id, line) in [
        ("other_addrs", extra.map(|e| (k.s.other_addrs)(e))),
        ("tailnet_addr", ts),
    ] {
        let Some(line) = line else { continue };
        let r = Rect::from_min_max(pos2(x, y + 36.0), pos2(right, y + 52.0));
        painter.with_clip_rect(r).text(
            r.left_top(),
            Align2::LEFT_TOP,
            &line,
            t::helper(),
            p.text_secondary,
        );
        label_node(ui, k, r, id, &line);
        y += 16.0;
    }
    y += 36.0 + 18.0;
    if let Some(r) = reach
        && let Some(code) = &r.code
    {
        y = code_block(ui, k, st, code, &r.mapping, x, right, y, now);
    }
    w::hline(&painter, x, right, y, &p);
    y += 18.0;

    // OTP
    painter.text(
        pos2(x, y),
        Align2::LEFT_TOP,
        k.s.otp,
        t::helper_medium(),
        p.text_secondary,
    );
    if copied(0) || copied(1) {
        painter.text(
            pos2(right, y),
            Align2::RIGHT_TOP,
            k.s.copied,
            t::helper(),
            p.success,
        );
    }
    y += 22.0;
    let row = Rect::from_min_size(pos2(x, y), vec2(right - x, 32.0));
    let otp_gen = status.otp.as_ref().map_or(0, |o| o.generation);
    let b3 = Rect::from_min_size(pos2(right - 32.0, y), vec2(32.0, 32.0));
    let b2 = b3.translate(vec2(-36.0, 0.0));
    let b1 = b2.translate(vec2(-36.0, 0.0));
    if let Some(otp) = &status.otp {
        // a new code fades in; digits never roll (plan-ui §6.1)
        let first = *st.first_gen.get_or_insert(otp.generation);
        let f = if otp.generation == first {
            1.0
        } else {
            k.m.tween_from(
                Id::unique(("otp_fade", otp.generation)),
                0.0,
                1.0,
                (EASE_ENTER.0, 0.24),
            )
        };
        let shift = if k.m.decorative() {
            6.0 * (1.0 - f)
        } else {
            0.0
        };
        let code = zeroize::Zeroizing::new(otp_display(&otp.code));
        let shown = if st.otp_visible {
            code.as_str()
        } else {
            "•••• ••••"
        };
        let clip =
            painter.with_clip_rect(Rect::from_min_max(row.min, pos2(b1.min.x - 4.0, row.max.y)));
        w::tabular(
            &clip,
            pos2(x, y + shift),
            shown,
            t::otp(),
            p.text_primary.gamma_multiply(f),
            10.0,
        );
        // hidden code stays out of the accessibility tree too
        let text = zeroize::Zeroizing::new(if st.otp_visible {
            format!("{} {}", k.s.otp, code.as_str())
        } else {
            k.s.otp_hidden.to_owned()
        });
        label_node(
            ui,
            k,
            Rect::from_min_max(row.min, pos2(b1.min.x - 4.0, row.max.y)),
            "otp_value",
            &text,
        );

        let (eye, eye_label) = if st.otp_visible {
            (Icon::EyeOff, k.s.hide)
        } else {
            (Icon::Eye, k.s.show)
        };
        if w::icon_button(
            ui,
            k,
            Id::unique("otp_eye"),
            b1,
            eye,
            eye_label,
            p.text_secondary,
            0.0,
        )
        .clicked()
        {
            st.otp_visible = !st.otp_visible;
        }
        let (icon, col) = if copied(1) {
            (Icon::Check, p.success)
        } else {
            (Icon::Copy, p.text_secondary)
        };
        if w::icon_button(ui, k, Id::unique("otp_copy"), b2, icon, k.s.copy, col, 0.0).clicked() {
            ui.ctx().copy_text(otp.code.as_str().to_owned());
            st.copied = Some((1, now));
        }
    } else {
        painter.text(
            pos2(x, row.center().y),
            Align2::LEFT_CENTER,
            k.s.otp_none,
            t::body(),
            p.text_secondary,
        );
    }
    // one full turn per new code on spring-soft; reduced motion: no rotation
    let turns =
        k.m.spring(Id::unique("otp_spin"), otp_gen as f32, SPRING_SOFT);
    let rot = if k.m.decorative() { turns * TAU } else { 0.0 };
    if w::icon_button(
        ui,
        k,
        Id::unique("otp_refresh"),
        b3,
        Icon::Refresh,
        k.s.refresh,
        p.text_secondary,
        rot,
    )
    .clicked()
    {
        out = Some(HomeOut::Cmd(HostCommand::RotateOtp));
    }
    y += 32.0 + 14.0;

    // remaining time
    if let Some(otp) = &status.otp {
        let remain = otp
            .expires_at
            .saturating_duration_since(now_i)
            .as_secs_f32();
        let frac = (remain / OTP_TTL_S).clamp(0.0, 1.0);
        let label = (k.s.remaining)(remain.ceil() as u64);
        let lw = w::text_width(ui, &label, t::stat());
        let bar = Rect::from_min_size(pos2(x, y + 7.0), vec2(right - x - lw - 12.0, 4.0));
        painter.rect_filled(
            bar,
            CornerRadius::same(2),
            p.surface_sunken
                .gamma_multiply(if k.dark { 1.6 } else { 1.0 }),
        );
        let mut fill = bar;
        fill.max.x = bar.min.x + bar.width() * frac;
        painter.rect_filled(fill, CornerRadius::same(2), p.accent);
        painter.text(
            pos2(right, y + 9.0),
            Align2::RIGHT_CENTER,
            label,
            t::stat(),
            p.text_secondary,
        );
    }
    y += 18.0 + 22.0;

    // note (or the host's last error) + pause
    let no_display = status.sessions.iter().any(|i| i.no_display);
    let tcc = *rc_core::missing_permissions().borrow(); // macOS only; default elsewhere
    let (icon, note, col) = match &status.last_error {
        Some(e) => (Icon::Warning, e.as_str(), p.danger),
        None if no_display => (Icon::Warning, k.s.no_display_host, p.warning),
        None if tcc.screen_recording || tcc.accessibility => {
            (Icon::Warning, k.s.mac_permissions_host, p.warning)
        }
        None if st.tailnet_exceptions => (Icon::Shield, k.s.approve_note_rules, p.text_secondary),
        None if st.unattended_on => (Icon::Shield, k.s.approve_note_unat, p.text_secondary),
        None => (Icon::Shield, k.s.approve_note, p.text_secondary),
    };
    w::draw_icon(
        &painter,
        icon,
        Rect::from_min_size(pos2(x, y + 1.0), vec2(14.0, 14.0)),
        col,
        0.0,
    );
    let h = w::paragraph(
        &painter,
        pos2(x + 20.0, y),
        note,
        t::helper(),
        col,
        right - x - 20.0,
    );
    // the host's error and the warnings are painted: give screen readers the same text
    label_node(
        ui,
        k,
        Rect::from_min_size(pos2(x, y), vec2(right - x, h)),
        "host_note",
        note,
    );
    y += h;
    if no_display && status.last_error.is_none() {
        // B7-VDD: link below the warning
        let fix = if cfg!(windows) {
            k.s.no_display_fix_win
        } else {
            k.s.no_display_fix
        };
        y += t::TEXT_GAP;
        let height = w::paragraph(
            &painter,
            pos2(x + 20.0, y),
            fix,
            t::helper_medium(),
            p.accent,
            right - x - 20.0,
        );
        let link = Rect::from_min_size(pos2(x + 20.0, y), vec2(right - x - 20.0, height));
        let resp = ui
            .interact(link, Id::unique("no_display_fix"), egui::Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        w::a11y(&resp, k, || {
            egui::WidgetInfo::labeled(egui::Role::Link, true, fix)
        });
        if resp.clicked() {
            out = Some(HomeOut::NoDisplayHelp);
        }
        y += height;
    }
    let br = Rect::from_min_size(pos2(x, y + t::GROUP_GAP), vec2(right - x, t::BUTTON_H));
    let enabled = status.incoming_enabled;
    let lbl = if enabled {
        k.s.pause_incoming
    } else {
        k.s.resume_incoming
    };
    if w::button(
        ui,
        k,
        Id::unique("pause"),
        br,
        lbl,
        Kind::Secondary,
        true,
        Some(if enabled { Icon::Pause } else { Icon::Play }),
    )
    .clicked()
    {
        out = Some(HomeOut::Cmd(HostCommand::SetIncoming(!enabled)));
    }
    (
        Rect::from_min_max(top, pos2(top.x + width, br.max.y + pad)),
        out,
    )
}

/// Height of the connection code block on the share card.
const CODE_H: f32 = 72.0;

/// M2.5 "Connection code" (copy button) + the router port mapping line. Returns the new y.
#[allow(clippy::too_many_arguments)]
fn code_block(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut HomeState,
    code: &ConnectCode,
    mapping: &PortMapState,
    x: f32,
    right: f32,
    y: f32,
    now: f64,
) -> f32 {
    let p = k.p;
    let painter = ui.painter().clone();
    let text = code.encode();
    w::text_fit(
        &painter,
        pos2(x, y),
        Align2::LEFT_TOP,
        k.s.code_label,
        t::helper_medium(),
        p.text_secondary,
        right - x,
    );
    let line = Rect::from_min_size(pos2(x, y + 20.0), vec2(right - x - 40.0, 26.0));
    w::text_fit(
        &painter,
        line.left_center(),
        Align2::LEFT_CENTER,
        &text,
        t::body_medium(),
        p.text_primary,
        line.width(),
    );
    let done = st.copied.is_some_and(|(c, at)| c == 2 && now - at < 2.0);
    let (icon, col) = if done {
        (Icon::Check, p.success)
    } else {
        (Icon::Copy, p.text_secondary)
    };
    let cb = Rect::from_center_size(pos2(right - 16.0, line.center().y), vec2(32.0, 32.0));
    if w::icon_button(ui, k, Id::unique("copy_code"), cb, icon, k.s.copy, col, 0.0).clicked() {
        ui.ctx().copy_text(text.clone());
        st.copied = Some((2, now));
    }
    label_node(ui, k, line, "code", &format!("{} {text}", k.s.code_label));
    let (msg, col) = match mapping {
        PortMapState::Off => (k.s.map_off.to_owned(), p.text_secondary),
        PortMapState::Pending => (k.s.map_pending.to_owned(), p.text_secondary),
        PortMapState::Mapped(a) => ((k.s.map_ok)(&a.to_string()), p.success),
        PortMapState::Cgnat(_) => (k.s.map_cgnat.to_owned(), p.warning),
        PortMapState::NoGateway => (k.s.map_none.to_owned(), p.warning),
        PortMapState::Failed(e) => ((k.s.map_failed)(e), p.warning),
    };
    let r = Rect::from_min_size(pos2(x, y + 46.0), vec2(right - x, 20.0));
    w::text_fit(
        &painter,
        r.left_center(),
        Align2::LEFT_CENTER,
        &msg,
        t::helper(),
        col,
        r.width(),
    );
    label_node(ui, k, r, "port_map", &msg);
    y + CODE_H
}

/// Non-interactive text a screen reader can reach (painted text is not in the tree).
fn label_node(ui: &Ui, k: &Kit, rect: Rect, id: &str, text: &str) {
    let resp = ui.interact(rect, Id::unique(("home_label", id)), egui::Sense::hover());
    w::a11y(&resp, k, || {
        egui::WidgetInfo::labeled(egui::Role::Label, true, text)
    });
}

/// "01234567" → "0123 4567".
fn otp_display(code: &str) -> String {
    if code.len() == 8 && code.is_ascii() {
        format!("{} {}", &code[..4], &code[4..])
    } else {
        code.to_owned()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Id,
    Ip,
    Host,
    /// M2.5 connection code (`rc1-…`).
    Code,
}

/// What the partner field holds. Ambiguous input is rejected, never silently routed
/// (plan-ui §6.2). The real parse is rc-transport's; this only drives the label.
pub fn classify(s: &str) -> Option<Target> {
    let s = s.trim();
    if ConnectCode::looks_like(s) {
        return ConnectCode::parse(s).map(|_| Target::Code);
    }
    if ShortId::parse(s).is_some() {
        return Some(Target::Id);
    }
    if s.parse::<SocketAddr>().is_ok() || s.parse::<IpAddr>().is_ok() {
        return Some(Target::Ip);
    }
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (s, None),
    };
    if port.is_some_and(|p| p.parse::<u16>().is_err()) {
        return None;
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let numeric = host.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    (!host.is_empty() && host.len() <= 253 && !numeric && host.split('.').all(label_ok))
        .then_some(Target::Host)
}

/// Per-tab check: the ID tab takes only a ShortId, IP / LAN only an address or host name.
/// Nothing is silently re-routed to the other tab (plan-ui §6.2).
pub fn target_for(tab: usize, s: &str) -> Option<String> {
    match tab {
        TAB_ID => ShortId::parse(s).map(|id| id.to_string()),
        TAB_IP => match classify(s)? {
            // canonical text: a pasted code with line breaks or lower case is one target
            Target::Code => ConnectCode::parse(s).map(|c| c.encode()),
            Target::Ip | Target::Host => Some(s.trim().to_owned()),
            Target::Id => None,
        },
        TAB_TS => {
            matches!(classify(s), Some(Target::Ip | Target::Host)).then(|| s.trim().to_owned())
        }
        _ => None,
    }
}

fn connect_card(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut HomeState,
    top: egui::Pos2,
    width: f32,
    pad: f32,
) -> (Rect, Option<HomeOut>) {
    let painter = ui.painter().clone();
    let p = k.p;
    let x = top.x + pad;
    let right = top.x + width - pad;
    let mut y = top.y + pad;
    let bottom = |button: Rect| Rect::from_min_max(top, pos2(top.x + width, button.max.y + pad));
    w::text_fit(
        &painter,
        pos2(x, y + 12.0),
        Align2::LEFT_CENTER,
        k.s.connect_title,
        t::section(),
        p.text_primary,
        right - x,
    );
    y += 24.0 + 18.0;
    let seg = Rect::from_min_size(pos2(x, y), vec2(right - x, t::ROUTE_TILE_H));
    let id_off = (!st.id_enabled).then_some(k.s.id_needs_server);
    // Tailscale first; its dot says whether it runs here
    let ts_dot = match st.tailnet.state {
        TailnetState::Running => p.success,
        _ => p.text_tertiary,
    };
    let tiles = [
        (TAB_TS, Icon::Network, k.s.tab_tailscale, None, Some(ts_dot)),
        (TAB_IP, Icon::Monitor, k.s.tab_ip, None, None),
        (TAB_ID, Icon::Hash, k.s.tab_id, id_off, None),
    ];
    let ts_on = st.tailnet.state == TailnetState::Running;
    if !st.tab_chosen && st.tab != TAB_ID {
        // Tailscale first while it runs here (the tailnet vouches, no code to read out);
        // without it, the address tab rather than an install hint
        st.tab = if ts_on { TAB_TS } else { TAB_IP };
    }
    let picked = w::choice_tiles(
        ui,
        k,
        Id::unique("conn_tab"),
        seg,
        k.s.conn_kind,
        &tiles,
        &mut st.tab,
    );
    y += t::ROUTE_TILE_H + 18.0;

    if picked {
        st.tab_chosen = true;
    }
    if st.tab == TAB_TS && !ts_on {
        // no auto-install: say what to do and where to get it
        let hint = match st.tailnet.state {
            TailnetState::NotConnected => k.s.ts_stopped,
            _ => k.s.ts_missing,
        };
        let h = w::paragraph(
            &painter,
            pos2(x, y),
            hint,
            t::body(),
            p.text_secondary,
            right - x,
        );
        label_node(
            ui,
            k,
            Rect::from_min_size(pos2(x, y), vec2(right - x, h)),
            "ts_hint",
            hint,
        );
        let br = Rect::from_min_size(
            pos2(x, y + h + t::GROUP_GAP),
            vec2(right - x, t::BUTTON_H_LARGE),
        );
        w::button(
            ui,
            k,
            Id::unique("connect"),
            br,
            k.s.connect,
            Kind::Secondary,
            false,
            None,
        );
        return (bottom(br), None);
    }
    let (label, hint) = match st.tab {
        TAB_ID => (k.s.partner_id, k.s.hint_id),
        TAB_TS => (k.s.ts_partner, k.s.ts_hint),
        _ => (k.s.partner_addr, k.s.hint_ip),
    };
    painter.text(
        pos2(x, y),
        Align2::LEFT_TOP,
        label,
        t::helper_medium(),
        p.text_secondary,
    );
    y += 22.0;
    let field = Rect::from_min_size(pos2(x, y), vec2(right - x, t::BUTTON_H_LARGE));
    let mut font = t::my_id();
    font.size = 18.0;
    let resp = w::text_field(
        ui,
        k,
        Id::unique("partner_field"),
        field,
        &mut st.partner,
        label,
        hint,
        font,
        1,
        false,
    );
    let submitted = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
    y += t::BUTTON_H_LARGE + 10.0;
    if st.tab == TAB_TS {
        ts_picker(
            ui,
            k,
            st,
            Rect::from_min_size(pos2(x, y - 2.0), vec2(right - x, t::DEVICE_PICKER_H)),
        );
        y += t::DEVICE_PICKER_H + 10.0;
    }

    let target = target_for(st.tab, &st.partner);
    let empty = st.partner.trim().is_empty();
    let ok = target.is_some();
    let (msg, col) = match (st.tab, ok, empty) {
        (TAB_ID, true, _) => (k.s.detected_id, p.success),
        (_, true, _) => match classify(&st.partner) {
            Some(Target::Host) => (k.s.detected_host, p.success),
            Some(Target::Code) => (k.s.detected_code, p.success),
            _ => (k.s.detected_ip, p.success),
        },
        (TAB_ID, false, true) => (k.s.detect_empty_id, p.text_secondary),
        (TAB_TS, false, true) => (k.s.ts_detect_empty, p.text_secondary),
        (TAB_ID, false, false) => (k.s.detect_bad_id, p.warning),
        (_, false, true) => (k.s.detect_empty, p.text_secondary),
        (_, false, false) if ConnectCode::looks_like(&st.partner) => {
            (k.s.detect_bad_code, p.warning)
        }
        (_, false, false) => (k.s.detect_bad_ip, p.warning),
    };
    let tx = if ok {
        w::draw_icon(
            &painter,
            Icon::Check,
            Rect::from_min_size(pos2(x, y + 1.0), vec2(14.0, 14.0)),
            col,
            0.0,
        );
        x + 20.0
    } else {
        x
    };
    let h = w::paragraph(
        &painter,
        pos2(tx, y),
        msg,
        t::helper_medium(),
        col,
        right - tx,
    );

    let br = Rect::from_min_size(
        pos2(x, y + h + t::GROUP_GAP),
        vec2(right - x, t::BUTTON_H_LARGE),
    );
    let clicked = w::button(
        ui,
        k,
        Id::unique("connect"),
        br,
        k.s.connect,
        Kind::Primary,
        ok,
        None,
    )
    .clicked();
    if (clicked || submitted)
        && let Some(t) = target
    {
        return (bottom(br), Some(HomeOut::Connect(t)));
    }
    (bottom(br), None)
}

/// Online tailnet devices; picking one fills the field with its tailnet IP (no auto-connect).
/// Drawn like the text field above it (sunken box, border, chevron) instead of egui's combo.
fn ts_picker(ui: &mut Ui, k: &Kit, st: &mut HomeState, slot: Rect) {
    let p = k.p;
    let online: Vec<(String, String)> = st
        .tailnet
        .peers
        .iter()
        .filter(|p| p.online)
        .filter_map(|peer| {
            let ip = peer.ips.iter().find(|i| i.is_ipv4()).or(peer.ips.first())?;
            Some((crate::screens::clean_label(&peer.name, 40), ip.to_string()))
        })
        .collect();
    // shortcut: the MagicDNS name under each row is not shown, the IP is enough to tell apart
    let enabled = k.interactive && !online.is_empty();
    let id = Id::unique("ts_pick");
    let resp = ui.interact(
        slot,
        id,
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let popup_id = egui::Popup::default_response_id(&resp);
    let open = egui::Popup::is_id_open(ui.ctx(), popup_id);
    let painter = ui.painter();
    w::field_surface(
        painter,
        k,
        slot,
        false,
        enabled && (open || resp.has_focus()),
    );
    if resp.is_pointer_button_down_on() {
        painter.rect_filled(slot, t::R_CONTROL, p.pressed);
    }
    let picked_now = online.iter().find(|(_, ip)| *ip == st.partner.trim());
    let (text, col) = match (picked_now, online.is_empty()) {
        (Some((name, _)), _) => (name.as_str(), p.text_primary),
        (None, true) => (k.s.ts_pick_none, p.text_tertiary),
        (None, false) => (k.s.ts_pick, p.text_secondary),
    };
    // how many are online, as a small count before the chevron
    let counted = !online.is_empty() && picked_now.is_none();
    if counted {
        let at = pos2(slot.max.x - 40.0, slot.center().y);
        let g = painter.layout_no_wrap(online.len().to_string(), t::helper_medium(), p.success);
        let pill = Rect::from_center_size(at, vec2(g.size().x + 14.0, 20.0));
        painter.rect_filled(pill, CornerRadius::same(10), p.success_soft);
        painter.galley(pill.center() - g.size() / 2.0, g, p.success);
    }
    let cy = slot.center().y;
    w::draw_icon(
        painter,
        Icon::Monitor,
        Rect::from_center_size(pos2(slot.min.x + 14.0 + 8.0, cy), vec2(16.0, 16.0)),
        if enabled {
            p.text_secondary
        } else {
            p.text_tertiary
        },
        0.0,
    );
    let tx = slot.min.x + 14.0 + 16.0 + 10.0;
    let clipped = painter.with_clip_rect(Rect::from_min_max(
        pos2(tx, slot.min.y),
        pos2(slot.max.x - if counted { 64.0 } else { 36.0 }, slot.max.y),
    ));
    clipped.text(pos2(tx, cy), Align2::LEFT_CENTER, text, t::body(), col);
    // Chevron: down when closed, up when open.
    let (cx, d) = (slot.max.x - 20.0, if open { -3.0 } else { 3.0 });
    painter.line(
        vec![
            pos2(cx - 5.0, cy - d),
            pos2(cx, cy + d),
            pos2(cx + 5.0, cy - d),
        ],
        egui::Stroke::new(
            1.5,
            if enabled {
                p.text_secondary
            } else {
                p.text_tertiary
            },
        ),
    );
    let name = k.s.ts_pick;
    w::a11y(&resp, k, || {
        egui::WidgetInfo::labeled(egui::Role::ComboBox, enabled, name)
    });

    let mut picked = None;
    egui::Popup::menu(&resp)
        .width(slot.width())
        .gap(4.0)
        .frame(
            egui::Frame::new()
                .fill(p.surface)
                .stroke(egui::Stroke::new(1.0, p.border_subtle))
                .corner_radius(CornerRadius::same(t::R_CONTROL))
                .shadow(t::card_shadow(k.dark))
                .inner_margin(4.0),
        )
        .show(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for (name, ip) in &online {
                let (row, r) = ui.allocate_exact_size(
                    vec2(ui.available_width(), t::BUTTON_H_LARGE),
                    Sense::click(),
                );
                let sel = *ip == st.partner.trim();
                let painter = ui.painter();
                if sel || r.hovered() {
                    painter.rect_filled(
                        row,
                        CornerRadius::same(t::R_CONTROL - 2),
                        if sel { p.accent_soft } else { p.hover },
                    );
                }
                let cy = row.center().y;
                // device badge: monitor in a soft circle, a green online dot on its corner
                let badge = pos2(row.min.x + 18.0, cy);
                painter.circle_filled(badge, 13.0, if sel { p.surface } else { p.surface_sunken });
                w::draw_icon(
                    painter,
                    Icon::Monitor,
                    Rect::from_center_size(badge, vec2(14.0, 14.0)),
                    if sel { p.accent } else { p.text_secondary },
                    0.0,
                );
                painter.circle_filled(badge + vec2(9.0, 9.0), 4.5, p.surface);
                painter.circle_filled(badge + vec2(9.0, 9.0), 3.0, p.success);
                let ipx = row.max.x - if sel { 34.0 } else { 12.0 };
                if sel {
                    w::draw_icon(
                        painter,
                        Icon::Check,
                        Rect::from_center_size(pos2(row.max.x - 18.0, cy), vec2(14.0, 14.0)),
                        p.accent,
                        0.0,
                    );
                }
                let ip_rect = painter.text(
                    pos2(ipx, cy),
                    Align2::RIGHT_CENTER,
                    ip,
                    t::helper(),
                    p.text_secondary,
                );
                painter
                    .with_clip_rect(Rect::from_min_max(
                        pos2(row.min.x, row.min.y),
                        pos2(ip_rect.min.x - 12.0, row.max.y),
                    ))
                    .text(
                        pos2(row.min.x + 40.0, cy),
                        Align2::LEFT_CENTER,
                        name,
                        t::body_medium(),
                        p.text_primary,
                    );
                let label = format!("{name} · {ip}");
                r.widget_info(|| {
                    egui::WidgetInfo::selected(egui::Role::MenuItemRadio, true, sel, &label)
                });
                if r.clicked() {
                    picked = Some(ip.clone());
                }
            }
        });
    if let Some(ip) = picked {
        st.partner = ip;
    }
}

fn list_height(rows: usize) -> f32 {
    if rows == 0 {
        96.0
    } else {
        t::HISTORY_ROW_H + rows as f32 * t::SIMPLE_ROW_H + t::CONTROL_GAP
    }
}

fn recent_inline(ui: &Ui, k: &Kit, width: f32) -> bool {
    w::text_width(ui, k.s.recent, t::section())
        + t::GROUP_GAP
        + w::text_width(ui, k.s.recent_empty, t::body())
        <= width
}

fn recent_height(ui: &Ui, k: &Kit, rows: usize, width: f32) -> f32 {
    if rows > 0 {
        list_height(rows)
    } else if recent_inline(ui, k, width) {
        t::HISTORY_ROW_H
    } else {
        let h = w::wrapped(
            ui.painter(),
            k.s.recent_empty,
            t::body(),
            k.p.text_secondary,
            width,
        )
        .size()
        .y;
        2.0 * t::COMPACT_PAD + 24.0 + t::CONTROL_GAP + h
    }
}

/// Recent targets; a row click fills the field and picks the matching tab (no auto-connect).
fn recent_card(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut HomeState,
    rows: &[RecentRow],
    rect: Rect,
    pad: f32,
) {
    let painter = ui.painter().clone();
    w::card(&painter, rect, k, t::R_CARD);
    let p = k.p;
    let x = rect.min.x + pad;
    let right = rect.max.x - pad;
    let inline = rows.is_empty() && recent_inline(ui, k, right - x);
    let heading = painter.text(
        pos2(
            x,
            if inline {
                rect.center().y
            } else if rows.is_empty() {
                rect.min.y + t::COMPACT_PAD + 12.0
            } else {
                rect.min.y + 32.0
            },
        ),
        Align2::LEFT_CENTER,
        k.s.recent,
        t::section(),
        p.text_primary,
    );
    if rows.is_empty() {
        let r = if inline {
            painter.text(
                pos2(heading.max.x + t::GROUP_GAP, rect.center().y),
                Align2::LEFT_CENTER,
                k.s.recent_empty,
                t::body(),
                p.text_secondary,
            )
        } else {
            let pos = pos2(x, rect.min.y + t::COMPACT_PAD + 24.0 + t::CONTROL_GAP);
            let h = w::paragraph(
                &painter,
                pos,
                k.s.recent_empty,
                t::body(),
                p.text_secondary,
                right - x,
            );
            Rect::from_min_size(pos, vec2(right - x, h))
        };
        label_node(ui, k, r, "recent_empty", k.s.recent_empty);
        return;
    }
    let avatar_cols = [p.accent, p.success, p.warning];
    let mut ry = rect.min.y + t::HISTORY_ROW_H;
    for (i, r) in rows.iter().enumerate() {
        let row = Rect::from_min_max(
            pos2(rect.min.x + 8.0, ry),
            pos2(rect.max.x - 8.0, ry + t::SIMPLE_ROW_H),
        );
        let id = Id::unique(("recent", i));
        let resp = w::interact(ui, k, row, id, Sense::click());
        let name = (k.s.recent_fill)(&r.title);
        w::a11y(&resp, k, || {
            egui::WidgetInfo::labeled(egui::Role::Button, true, &name)
        });
        if resp.clicked() {
            st.tab = if st.id_enabled && ShortId::parse(&r.target).is_some() {
                TAB_ID
            } else if crate::app::tailnet_peer(&st.tailnet, &r.target) {
                TAB_TS
            } else {
                TAB_IP
            };
            st.partner = r.target.clone();
            st.tab_chosen = true;
        }
        let h = k.m.tween(
            id.with("h"),
            if resp.hovered() { 1.0 } else { 0.0 },
            EASE_COLOR,
        );
        if resp.is_pointer_button_down_on() {
            painter.rect_filled(row, CornerRadius::same(10), p.pressed);
        } else if h > 0.0 {
            painter.rect_filled(row, CornerRadius::same(10), p.hover.gamma_multiply(h));
        }
        avatar(
            &painter,
            Rect::from_min_size(pos2(x, ry + 9.0), vec2(34.0, 34.0)),
            k,
            &r.title,
            avatar_cols[i % 3],
        );
        let tx = x + 46.0;
        let clip = painter.with_clip_rect(Rect::from_min_max(
            pos2(tx, ry),
            pos2(right, ry + t::SIMPLE_ROW_H),
        ));
        clip.text(
            pos2(tx, ry + 16.0),
            Align2::LEFT_CENTER,
            &r.title,
            t::body_medium(),
            p.text_primary,
        );
        clip.text(
            pos2(tx, ry + 35.0),
            Align2::LEFT_CENTER,
            &r.sub,
            t::helper(),
            p.text_secondary,
        );
        if k.keyboard_focus && resp.has_focus() {
            w::focus_ring(&painter, row, 10, k);
        }
        if i + 1 < rows.len() {
            w::hline(&painter, tx, right, ry + t::SIMPLE_ROW_H, &p);
        }
        ry += t::SIMPLE_ROW_H;
    }
}

/// "On this network": hosts mDNS found (probe address; the recent name when one matches). A row
/// click fills the field like a recent row (no auto-connect).
fn lan_card(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut HomeState,
    found: &[SocketAddr],
    recent: &[RecentRow],
    rect: Rect,
) {
    let painter = ui.painter().clone();
    w::card(&painter, rect, k, t::R_CARD);
    let p = k.p;
    let pad = t::SP24;
    let x = rect.min.x + pad;
    let right = rect.max.x - pad;
    painter.text(
        pos2(x, rect.min.y + 32.0),
        Align2::LEFT_CENTER,
        k.s.lan_title,
        t::section(),
        p.text_primary,
    );
    if found.is_empty() {
        let msg = match st.lan.as_ref().and_then(|l| l.found.as_ref()) {
            None => k.s.lan_searching.to_owned(),
            Some(Ok(_)) => k.s.lan_none.to_owned(),
            Some(Err(e)) => (k.s.lan_failed)(e),
        };
        let r = w::text_fit(
            &painter,
            pos2(x, rect.min.y + t::HISTORY_ROW_H),
            Align2::LEFT_TOP,
            &msg,
            t::body(),
            p.text_secondary,
            right - x,
        );
        label_node(ui, k, r, "lan_msg", &msg);
        return;
    }
    let mut ry = rect.min.y + t::HISTORY_ROW_H;
    for (i, a) in found.iter().enumerate() {
        let addr = a.to_string();
        let name = recent.iter().find(|r| r.target == addr).map(|r| &r.title);
        let row = Rect::from_min_max(
            pos2(rect.min.x + 8.0, ry),
            pos2(rect.max.x - 8.0, ry + t::SIMPLE_ROW_H),
        );
        let id = Id::unique(("lan", i));
        let resp = w::interact(ui, k, row, id, Sense::click());
        let said = (k.s.lan_fill)(&addr);
        w::a11y(&resp, k, || {
            egui::WidgetInfo::labeled(egui::Role::Button, true, &said)
        });
        if resp.clicked() {
            st.partner = addr.clone();
        }
        let h = k.m.tween(
            id.with("h"),
            if resp.hovered() { 1.0 } else { 0.0 },
            EASE_COLOR,
        );
        if resp.is_pointer_button_down_on() {
            painter.rect_filled(row, CornerRadius::same(10), p.pressed);
        } else if h > 0.0 {
            painter.rect_filled(row, CornerRadius::same(10), p.hover.gamma_multiply(h));
        }
        let cy = ry + 26.0;
        painter.circle_filled(pos2(x + 4.0, cy), 4.0, p.success);
        let tx = x + 20.0;
        let (title, sub) = match name {
            Some(n) => (n.as_str(), Some(addr.as_str())),
            None => (addr.as_str(), None),
        };
        let ty = if sub.is_some() { ry + 16.0 } else { cy };
        w::text_fit(
            &painter,
            pos2(tx, ty),
            Align2::LEFT_CENTER,
            title,
            t::body_medium(),
            p.text_primary,
            right - tx,
        );
        if let Some(sub) = sub {
            painter.text(
                pos2(tx, ry + 35.0),
                Align2::LEFT_CENTER,
                sub,
                t::helper(),
                p.text_secondary,
            );
        }
        if k.keyboard_focus && resp.has_focus() {
            w::focus_ring(&painter, row, 10, k);
        }
        ry += t::SIMPLE_ROW_H;
    }
}

/// The macOS after-update note: (text, card height). Status comes from the capture / input
/// preflights run at start-up; the keychain asks by itself if it needs to.
fn mac_note(ui: &Ui, k: &Kit, inner_w: f32) -> (String, f32) {
    let tcc = *rc_core::missing_permissions().borrow();
    let text = format!(
        "{}\n{} · {}",
        k.s.mac_update_body,
        (k.s.mac_perm_state)(k.s.mac_screen_recording, !tcc.screen_recording),
        (k.s.mac_perm_state)(k.s.mac_accessibility, !tcc.accessibility),
    );
    let g = ui.painter().layout(
        text.clone(),
        t::helper(),
        k.p.text_secondary,
        note_text_w(ui, k, inner_w),
    );
    (text, t::SP24 * 2.0 + 24.0 + g.size().y)
}

fn note_text_w(ui: &Ui, k: &Kit, inner_w: f32) -> f32 {
    inner_w - t::SP24 * 2.0 - 26.0 - w::text_width(ui, k.s.dismiss, t::body_medium()) - 56.0
}

/// Draws the note; true = dismissed.
fn mac_note_card(ui: &mut Ui, k: &mut Kit, text: &str, rect: Rect) -> bool {
    let painter = ui.painter().clone();
    w::card(&painter, rect, k, t::R_CARD);
    let p = k.p;
    let x = rect.min.x + t::SP24;
    let y = rect.min.y + t::SP24;
    w::draw_icon(
        &painter,
        Icon::Warning,
        Rect::from_min_size(pos2(x, y + 2.0), vec2(16.0, 16.0)),
        p.warning,
        0.0,
    );
    let tw = note_text_w(ui, k, rect.width());
    w::text_fit(
        &painter,
        pos2(x + 26.0, y),
        Align2::LEFT_TOP,
        k.s.mac_update_title,
        t::body_semibold(),
        p.text_primary,
        tw,
    );
    w::paragraph(
        &painter,
        pos2(x + 26.0, y + 24.0),
        text,
        t::helper(),
        p.text_secondary,
        tw,
    );
    let said = format!("{}. {text}", k.s.mac_update_title);
    label_node(
        ui,
        k,
        Rect::from_min_max(pos2(x, y), pos2(x + 26.0 + tw, rect.max.y - t::SP24)),
        "mac_update",
        &said,
    );
    let bw = w::text_width(ui, k.s.dismiss, t::body_medium()).max(48.0) + 32.0;
    let br = Rect::from_min_size(pos2(rect.max.x - t::SP24 - bw, y), vec2(bw, t::BUTTON_H));
    w::button(
        ui,
        k,
        Id::unique("mac_update_ok"),
        br,
        k.s.dismiss,
        Kind::Secondary,
        true,
        None,
    )
    .clicked()
}

/// Rounded square with the first letter of `name`.
pub fn avatar(painter: &egui::Painter, r: Rect, k: &Kit, name: &str, col: egui::Color32) {
    painter.rect_filled(
        r,
        CornerRadius::same(9),
        col.gamma_multiply(if k.dark { 0.25 } else { 0.12 }),
    );
    let letter: String = name.chars().take(1).flat_map(char::to_uppercase).collect();
    painter.text(
        r.center(),
        Align2::CENTER_CENTER,
        letter,
        t::body_semibold(),
        col,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_targets() {
        assert_eq!(classify("123 456 789"), Some(Target::Id));
        assert_eq!(classify("192.168.0.2:47810"), Some(Target::Ip));
        assert_eq!(classify("[::1]:47810"), Some(Target::Ip));
        assert_eq!(classify("fe80::1"), Some(Target::Ip));
        assert_eq!(classify("work-pc.tail1234.ts.net"), Some(Target::Host));
        assert_eq!(classify("work-pc:47810"), Some(Target::Host));
        for bad in [
            "",
            "12345",
            "1.2.3",
            "host:99999",
            "-bad",
            "a b",
            "http://x",
        ] {
            assert_eq!(classify(bad), None, "{bad}");
        }
    }

    #[test]
    fn tab_targets() {
        assert_eq!(
            target_for(TAB_ID, "123-456-789").as_deref(),
            Some("123 456 789")
        );
        assert_eq!(target_for(TAB_ID, "192.168.0.2"), None);
        assert_eq!(
            target_for(TAB_IP, " 192.168.0.2 ").as_deref(),
            Some("192.168.0.2")
        );
        assert_eq!(target_for(TAB_IP, "123 456 789"), None);
        // a connection code: canonical text on IP / LAN only; a damaged code is not a host name
        let code = ConnectCode {
            device_id: rc_core::DeviceId([5; 32]),
            addrs: vec!["192.168.0.2:47810".parse().unwrap()],
        }
        .encode();
        let messy = format!(" RC1-{}\n", code[4..].to_lowercase());
        assert_eq!(classify(&messy), Some(Target::Code));
        assert_eq!(target_for(TAB_IP, &messy), Some(code.clone()));
        assert_eq!(target_for(TAB_ID, &code), None);
        let cut = &code[..code.len() - 3];
        assert_eq!(classify(cut), None);
        assert_eq!(target_for(TAB_IP, cut), None);
        assert_eq!(target_for(TAB_TS, "work-pc").as_deref(), Some("work-pc"));
        assert_eq!(target_for(TAB_TS, "123 456 789"), None);
        assert_eq!(target_for(3, "192.168.0.2"), None);
    }

    #[test]
    fn otp_grouping() {
        assert_eq!(otp_display("01234567"), "0123 4567");
    }

    /// Labels a screen reader gets on Home (painted text is not in the tree by itself).
    fn labels(st: &mut HomeState, status: Option<&HostStatus>) -> Vec<String> {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        crate::design::install_fonts(&ctx, crate::i18n::Lang::En);
        let mut motion = crate::motion::MotionDriver::new(crate::motion::MotionPref::Off);
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(920.0, 900.0))),
            ..Default::default()
        };
        let mut run = |input: egui::RawInput| {
            ctx.run_ui(input, |ui| {
                let mut k = Kit {
                    p: crate::design::LIGHT,
                    dark: false,
                    s: &crate::i18n::EN,
                    m: &mut motion,
                    keyboard_focus: false,
                    interactive: true,
                };
                show(ui, &mut k, st, status, None, &[], Instant::now(), 0.0);
            })
        };
        run(input.clone()).textures_delta.clear(); // the first pass only sizes things
        let mut out = run(input);
        out.textures_delta.clear();
        let update = out.platform_output.accesskit_update.expect("accesskit");
        update
            .nodes
            .iter()
            .filter_map(|(_, n)| n.label().or(n.value()).map(str::to_owned))
            .collect()
    }

    /// F-UI a11y: the host's error, the approval note, an empty recent list and the macOS
    /// after-update note are reachable by a screen reader.
    #[test]
    fn notes_reach_the_accessibility_tree() {
        let status = HostStatus {
            device_id: rc_core::DeviceId([1; 32]),
            short_id: None,
            listen_addrs: vec!["192.168.0.10:47810".parse().unwrap()],
            incoming_enabled: false,
            otp: None,
            sessions: vec![],
            last_error: Some("port 47810 is in use".into()),
            clip_over_limit: 0,
        };
        let mut st = HomeState::new();
        st.mac_update = true;
        let l = labels(&mut st, Some(&status));
        let has = |s: &str| l.iter().any(|x| x.contains(s));
        assert!(has("port 47810 is in use"), "{l:?}");
        assert!(has(crate::i18n::EN.recent_empty), "{l:?}");
        assert!(has("Screen Recording: allowed"), "{l:?}");
        assert!(has(crate::i18n::EN.mac_update_title), "{l:?}");
        let fine = HostStatus {
            last_error: None,
            ..status
        };
        let ok = labels(&mut HomeState::new(), Some(&fine));
        assert!(
            ok.iter().any(|x| x == crate::i18n::EN.approve_note),
            "{ok:?}"
        );
        assert!(
            !ok.iter()
                .any(|x| x.contains(crate::i18n::EN.mac_update_title))
        );
    }
}
