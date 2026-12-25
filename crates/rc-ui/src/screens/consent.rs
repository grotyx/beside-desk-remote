//! A1 incoming-connection consent sheet.
//!
//! Semantics are immediate (deny/allow at click/Escape); motion only follows.
//! Rules (PLAN.md §6, §7.4): default focus on Deny, Escape = deny, the host owns expiry,
//! first-seen device ⇒ scam warning + 3 s allow delay (1 s for every other sheet, so a click meant
//! for something else never lands on Allow). Only a pointer click on Allow grants at once; Enter,
//! Space or a screen reader's click opens a confirm step that reads out the device and what is
//! granted, and its own button grants (the keyboard path, never a stray Tab Tab Space).
//! The body scrolls; the buttons stay below it, so they fit the 480 px minimum window.

use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align2, CornerRadius, Id, Key, Painter, PointerButton, Rect, Sense, Ui, pos2,
    text::Galley, vec2,
};
use rc_core::{ConsentDecision, ConsentRequest, Permissions};
use tokio::sync::oneshot;

use super::{Modal, clean_label, modal};
use crate::Pending;
use crate::design::widgets::{self as w, Icon, Kind, Kit};
use crate::design::{self as t};

pub const ALLOW_DELAY: Duration = Duration::from_secs(3);
pub const MIN_ALLOW_DELAY: Duration = Duration::from_secs(1);

pub struct ConsentSheet {
    pub modal: Modal,
    body: Body,
}

/// Where keyboard focus goes next frame.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Deny,
    Allow,
    Confirm,
}

struct Body {
    req: ConsentRequest,
    reply: Option<oneshot::Sender<ConsentDecision>>,
    shown_at: Instant,
    /// Switch state per permission row; starts at `suggested` (clipboard/file off unless held).
    chosen: Permissions,
    /// "Remember this device" (M2 pin): default off, offered only for first-seen devices.
    remember: bool,
    /// Unattended access is on here: a remembered device may then connect without asking.
    unattended_on: bool,
    focus: Option<Focus>,
    /// The keyboard / screen reader confirm step is showing.
    confirm: bool,
}

impl ConsentSheet {
    pub fn new(p: Pending, now: Instant, unattended_on: bool) -> Self {
        let chosen = p.req.suggested | Permissions::VIEW;
        let mut req = p.req;
        // the host's 60 s started when it asked; time spent queued is gone
        req.expires_in = req.expires_in.saturating_sub(p.asked.elapsed());
        Self {
            modal: Modal::new("consent", 520.0),
            body: Body {
                req,
                reply: Some(p.reply),
                shown_at: now,
                chosen,
                remember: false,
                unattended_on,
                focus: Some(Focus::Deny),
                confirm: false,
            },
        }
    }

    /// Still within the allow delay (the UI keeps repainting to animate the sweep).
    pub fn in_delay(&self, now: Instant) -> bool {
        self.modal.open && now < self.body.shown_at + allow_delay(&self.body.req)
    }

    fn decide(&mut self, d: ConsentDecision) {
        if let Some(r) = self.body.reply.take() {
            let _ = r.send(d);
        }
        self.modal.open = false;
    }
}

fn allow_delay(req: &ConsentRequest) -> Duration {
    if req.first_seen {
        ALLOW_DELAY
    } else {
        MIN_ALLOW_DELAY
    }
}

/// Returns (still visible, decision made this frame).
pub fn show(
    ui: &mut Ui,
    k: &mut Kit,
    sheet: &mut ConsentSheet,
    now: Instant,
) -> (bool, Option<ConsentDecision>) {
    let mut decided = None;
    if sheet.modal.open {
        if sheet.body.reply.as_ref().is_some_and(|r| r.is_closed()) {
            // host stopped waiting (its own timeout or disconnect): nothing to answer
            sheet.body.reply = None;
            sheet.modal.open = false;
        } else if ui.input(|i| i.key_pressed(Key::Escape)) {
            decided = Some(ConsentDecision::Deny);
        }
    }
    if let Some(d) = decided {
        sheet.decide(d);
    }
    let body = &mut sheet.body;
    let mut clicked = None;
    let visible = modal(ui, k, &mut sheet.modal, 600.0, |ui, k, rect| {
        draw(ui, k, body, rect, now, &mut clicked)
    });
    if let Some(d) = clicked {
        sheet.decide(d);
        decided = Some(d);
    }
    (visible, decided)
}

/// Every permission row: (bit, label, note). View is what this sheet grants; the others only
/// when requested.
fn perm_rows(k: &Kit) -> [(Permissions, &'static str, Option<&'static str>); 7] {
    [
        (Permissions::VIEW, k.s.perm_view, None),
        (
            Permissions::INPUT,
            k.s.perm_control,
            Some(k.s.perm_control_note),
        ),
        (
            Permissions::CLIP_HOST_TO_VIEWER,
            k.s.perm_clip_send,
            Some(k.s.perm_clip_send_note),
        ),
        (
            Permissions::CLIP_VIEWER_TO_HOST,
            k.s.perm_clip_recv,
            Some(k.s.perm_clip_recv_note),
        ),
        (
            Permissions::FILE_VIEWER_TO_HOST,
            k.s.perm_file_recv,
            Some(k.s.perm_file_recv_note),
        ),
        (
            Permissions::FILE_HOST_TO_VIEWER,
            k.s.perm_file_send,
            Some(k.s.perm_file_send_note),
        ),
        (Permissions::AUDIO, k.s.sound.label, Some(k.s.sound.warning)),
    ]
}

fn granted(b: &Body) -> ConsentDecision {
    let chosen = b.chosen | Permissions::VIEW;
    ConsentDecision::Grant {
        permissions: (chosen & b.req.requested).normalize(),
        remember: b.remember && b.req.first_seen,
    }
}

/// The confirm step's sentence: who, every permission that would be granted and, for a new
/// device, whether it is remembered (and what that means with unattended access).
fn confirm_text(k: &Kit, b: &Body) -> String {
    let ConsentDecision::Grant {
        permissions,
        remember,
    } = granted(b)
    else {
        return String::new();
    };
    let mut perms = perm_rows(k)
        .iter()
        .filter(|r| permissions.contains(r.0))
        .map(|r| r.1)
        .collect::<Vec<_>>()
        .join(", ");
    if remember {
        let note = if b.unattended_on {
            k.s.remember_note_unattended
        } else {
            k.s.remember_note
        };
        perms = format!("{perms}. {}. {note}", k.s.consent_confirm_remember);
        if b.req.rebind {
            perms.push_str(". ");
            perms.push_str(k.s.rebind_warning);
        }
    } else if b.req.first_seen {
        perms = format!("{perms}. {}", k.s.consent_confirm_not_remember);
    }
    let device = format!(
        "{} ({})",
        clean_label(&b.req.claimed_label, 40),
        b.req.fingerprint
    );
    (k.s.consent_confirm)(&device, &perms)
}

fn draw(
    ui: &mut Ui,
    k: &mut Kit,
    b: &mut Body,
    rect: Rect,
    now: Instant,
    out: &mut Option<ConsentDecision>,
) -> f32 {
    let p = k.p;
    let pad = consent_inset(rect.width());
    let x = rect.min.x + pad;
    let right = rect.max.x - pad;
    let width = right - x;
    let painter = ui.painter().clone();
    let confirm = b
        .confirm
        .then(|| painter.layout(confirm_text(k, b), t::body(), p.text_primary, width));
    let confirm_h = confirm.as_ref().map_or(0.0, |g| g.size().y + 16.0);

    let req = &b.req;
    let elapsed = now.saturating_duration_since(b.shown_at);
    let remain = req.expires_in.saturating_sub(elapsed).as_secs_f32().ceil() as u64;
    let delay = allow_delay(req);
    let ready = elapsed >= delay;
    let (second, allowed) = if b.confirm {
        (k.s.back, k.s.consent_confirm_allow)
    } else if !req.current.is_empty() {
        (k.s.deny, k.s.allow_change)
    } else {
        (k.s.deny, k.s.allow)
    };
    let primary = if ready || b.confirm {
        allowed.to_owned()
    } else {
        let left = (delay - elapsed).as_secs_f32().ceil() as u64;
        (k.s.allow_wait)(left)
    };
    // Reserve the widest button text for the entire countdown.
    let allow_w = w::text_width(ui, &(k.s.allow_wait)(3), t::body_medium()).max(w::text_width(
        ui,
        allowed,
        t::body_medium(),
    ));
    let deny_w = w::text_width(ui, second, t::body_medium()).max(48.0);
    let button_gap = if width >= allow_w + deny_w + 18.0 {
        10.0
    } else {
        6.0
    };
    let counter = painter.layout((k.s.expires)(remain), t::stat(), p.text_secondary, width);
    let hint = painter.layout(k.s.esc_hint.to_owned(), t::helper(), p.text_tertiary, width);
    let counter_size = painter
        .layout((k.s.expires)(60), t::stat(), p.text_secondary, width)
        .size();
    let counter_w = w::text_width(ui, &(k.s.expires)(60), t::stat());
    let status_w = counter_w.max(hint.size().x);
    let status_above = status_w + 12.0 + allow_w + deny_w + button_gap + 80.0 > width;
    let status_inline_w = counter_w + 12.0 + hint.size().x;
    let status_inset = if status_inline_w <= width { pad } else { 8.0 };
    let same_line = status_inline_w <= rect.width() - 2.0 * status_inset;
    let status_h = if !status_above {
        0.0
    } else if same_line {
        counter_size.y.max(hint.size().y) + 8.0
    } else {
        counter_size.y + hint.size().y + 10.0
    };
    let button_right = if width >= allow_w + deny_w + button_gap + 8.0 {
        right
    } else {
        rect.max.x - 2.0
    };
    let button_width = width + 2.0 * (button_right - right);
    let button_pad = ((button_width - allow_w - deny_w - button_gap) / 2.0).clamp(3.0, 40.0);
    let base_footer_h = 12.0 + confirm_h + status_h + t::BUTTON_H_LARGE + pad;
    let mut footer_h = base_footer_h;
    let mut header = Header::new(rect.width());
    let base_header_h = header.height();
    let warnings = Warnings::new(&painter, k, req, width);
    let warning_inset = if header.tight {
        4.0
    } else if header.compact {
        6.0
    } else {
        pad
    };
    let warning_width = rect.width() - 2.0 * warning_inset;
    let warning_x = rect.min.x + warning_inset;
    let mut fixed_rebind = None;
    let mut fixed_scam = None;
    let mut footer_gap = 12.0;
    if !b.confirm && req.first_seen {
        let identity = draw_identity(ui, k, req, x, right, 0.0, false);
        // Compare against the clip at scroll origin, using the same rounding as ScrollArea.
        use egui::emath::GuiRounding as _;
        let scroll_top = rect.min.round_to_pixels(ui.pixels_per_point()).round_ui().y;
        let clip_height = (rect.max.y - footer_h).min(ui.clip_rect().max.y) - scroll_top;
        let warning_top = header.height() + identity.bottom + 14.0;
        let (rebind_h, scam_bottom) = warnings.extent(warning_top);
        if scam_bottom > clip_height {
            let font_size = if header.tight { 12.0 } else { 13.0 };
            let mut scam = FixedWarning::new(&painter, k, k.s.scam_title, warning_width, font_size);
            footer_gap = 2.0;
            let extra_height = |height: f32| height + footer_gap - 12.0;
            if warnings.rebind.is_some()
                && warning_top + rebind_h > clip_height - extra_height(scam.height())
            {
                let font_size = if header.tight { 10.0 } else { font_size };
                scam = FixedWarning::new(&painter, k, k.s.scam_title, warning_width, font_size);
                fixed_rebind = Some(FixedWarning::new(
                    &painter,
                    k,
                    k.s.rebind_warning,
                    warning_width,
                    font_size,
                ));
            }
            let fixed_h = scam.height() + fixed_rebind.as_ref().map_or(0.0, FixedWarning::height);
            // Aim to keep the first line of the last verified row readable at scroll origin.
            let verified_room =
                clip_height - extra_height(fixed_h) - identity.verified_start - 18.0;
            header.fit(verified_room);
            footer_h += extra_height(fixed_h);
            if fixed_rebind.is_some() && header.badge == 0.0 && status_above {
                // The buttons stay bottom-aligned. Use the spare gap above them.
                footer_h -= 8.0;
            }
            fixed_scam = Some(scam);
        }
    }
    let body_rect = Rect::from_min_max(rect.min, pos2(rect.max.x, rect.max.y - footer_h));

    // body: scrolls inside the sheet; frozen (no input, no a11y nodes) during the confirm step,
    // which reads out the same choices
    let prev = k.interactive;
    k.interactive &= !b.confirm;
    let mut body_h = 0.0;
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(body_rect));
    egui::ScrollArea::vertical()
        .id_salt("consent_scroll")
        .max_height(body_rect.height())
        .show(&mut child, |ui| {
            let top = ui.max_rect().min;
            let r = Rect::from_min_size(top, vec2(rect.width(), 0.0));
            body_h = draw_body(
                ui,
                k,
                b,
                r,
                header,
                &warnings,
                (fixed_rebind.is_some(), fixed_scam.is_some()),
            );
            ui.expand_to_include_rect(Rect::from_min_size(top, vec2(rect.width(), body_h)));
        });
    k.interactive = prev;

    // footer: confirm sentence (keyboard path), countdown, buttons
    let fy = body_rect.max.y;
    if body_h > body_rect.height() + 0.5 {
        w::hline(&painter, rect.min.x, rect.max.x, fy, &p);
    }
    let mut by = fy + footer_gap;
    if let Some(g) = confirm {
        let text = g.text().to_owned();
        let gr = Rect::from_min_size(pos2(x, fy + 16.0), g.size());
        painter.galley(gr.min, g, p.text_primary);
        let resp = ui.interact(
            gr,
            Id::unique("consent_confirm_text"),
            Sense::focusable_noninteractive(),
        );
        w::a11y(&resp, k, || {
            egui::WidgetInfo::labeled(egui::Role::Alert, true, &text)
        });
        if b.focus == Some(Focus::Confirm) && k.interactive {
            resp.request_focus();
            b.focus = None;
        }
        by += confirm_h;
    }
    if let Some(warning) = fixed_rebind {
        by += warning.paint(
            ui,
            k,
            pos2(warning_x, by),
            warning_width,
            "fixed_rebind",
            k.s.rebind_warning,
        );
    }
    if let Some(warning) = fixed_scam {
        by += warning.paint(
            ui,
            k,
            pos2(warning_x, by),
            warning_width,
            "fixed_scam",
            &scam_alert(k),
        );
    }
    if status_above {
        let hint_y = if same_line {
            by
        } else {
            by + counter.size().y + 2.0
        };
        let status_x = if same_line {
            rect.min.x + status_inset
        } else {
            x
        };
        let hint_x = if same_line {
            rect.max.x - status_inset - hint.size().x
        } else {
            x
        };
        painter.galley(pos2(status_x, by), counter, p.text_secondary);
        painter.galley(pos2(hint_x, hint_y), hint, p.text_tertiary);
    } else {
        painter.galley(
            pos2(x, by + 12.0 - counter.size().y / 2.0),
            counter,
            p.text_secondary,
        );
        painter.galley(
            pos2(x, by + 31.0 - hint.size().y / 2.0),
            hint,
            p.text_tertiary,
        );
    }
    let by = rect.max.y - pad - t::BUTTON_H_LARGE;
    let aw = allow_w + button_pad;
    let dw = deny_w + button_pad;
    let ar = Rect::from_min_size(pos2(button_right - aw, by), vec2(aw, t::BUTTON_H_LARGE));
    let dr = Rect::from_min_size(
        pos2(ar.min.x - button_gap - dw, by),
        vec2(dw, t::BUTTON_H_LARGE),
    );
    let id = if b.confirm { "consent_back" } else { "deny" };
    let dresp = w::button(
        ui,
        k,
        Id::unique(id),
        dr,
        second,
        Kind::Secondary,
        true,
        None,
    );
    if b.focus == Some(Focus::Deny) && k.interactive {
        dresp.request_focus();
        b.focus = None;
    }
    if dresp.clicked() {
        if b.confirm {
            b.confirm = false;
            b.focus = Some(Focus::Allow);
        } else {
            *out = Some(ConsentDecision::Deny);
        }
    }
    let prog = (!ready).then(|| elapsed.as_secs_f32() / delay.as_secs_f32());
    let id = if b.confirm {
        "consent_confirm"
    } else {
        "allow"
    };
    let allow = w::button_ex(
        ui,
        k,
        Id::unique(id),
        ar,
        &primary,
        Kind::Primary,
        ready,
        None,
        prog,
    );
    if b.focus == Some(Focus::Allow) && k.interactive {
        allow.request_focus();
        b.focus = None;
    }
    if allow.clicked() && ready && out.is_none() {
        // egui turns Enter / Space on a focused button (and a screen reader's click) into a click:
        // only a real pointer click grants from the first button
        if b.confirm || allow.clicked_by(PointerButton::Primary) {
            *out = Some(granted(b));
        } else {
            b.confirm = true;
            b.focus = Some(Focus::Confirm);
        }
    }
    // The fixed warning borrows space from the scroll viewport. Keep the dialog's
    // preferred height independent of that choice as it settles.
    body_h + base_header_h - header.height() + base_footer_h
}

fn consent_inset(width: f32) -> f32 {
    if width < 400.0 { 16.0 } else { t::DIALOG_INSET }
}

struct IdentityBounds {
    bottom: f32,
    verified_start: f32,
}

fn draw_identity(
    ui: &Ui,
    k: &Kit,
    req: &ConsentRequest,
    x: f32,
    right: f32,
    top: f32,
    paint: bool,
) -> IdentityBounds {
    let p = k.p;
    let mut painter = ui.painter().clone();
    if !paint {
        painter.set_invisible();
    }
    let background = painter.add(egui::Shape::Noop);
    let name = clean_label(&req.claimed_label, 40);
    let note = format!("({})", k.s.peer_name_note);
    let tailnet = req.tailnet.as_ref().map(|ti| {
        (
            clean_label(&ti.login_name, 48),
            format!("({})", clean_label(&ti.node_name, 48)),
        )
    });
    let mut rows = vec![
        (k.s.peer_name, name.as_str(), Some(note.as_str())),
        (k.s.device, req.fingerprint.as_str(), None),
        (k.s.route, k.s.path(req.path), None),
    ];
    if let Some((login, node)) = &tailnet {
        rows.push((k.s.tailnet_id, login, Some(node)));
    }

    let compact = right - x < 360.0;
    let inset = if compact { 12.0 } else { 16.0 };
    let row_height = if compact { 24.0 } else { 30.0 };
    let lx = x + inset;
    let inner_w = right - inset - lx;
    let gap = 8.0;
    // Keep the original columns at normal widths. Long translations wrap inside their column.
    let label_w = rows
        .iter()
        .map(|(label, _, _)| w::text_width(ui, label, t::helper_medium()))
        .fold(96.0 - gap, f32::max)
        .min(inner_w * 0.4 - gap);
    let vx = lx + label_w + gap;
    let value_w = inner_w - label_w - gap;
    let note_w = w::text_width(ui, &note, t::helper());
    // The translated note and available width choose the layout before we measure the name.
    // A requester gets one line and cannot grow the row or move the verified fields.
    let inline_note = value_w - note_w - gap >= 64.0;
    let first_line_height = |g: &egui::Galley| g.rows.first().map_or(0.0, |r| r.size.y);
    let line_height = ui.fonts_mut(|f| f.row_height(&t::body_medium()));
    let row_pad = (row_height - line_height) / 2.0;
    let mut y = top + 8.0;
    let mut verified_start = top;
    for (i, &(label, value, detail)) in rows.iter().enumerate() {
        let label = painter.layout(
            label.to_string(),
            t::helper_medium(),
            p.text_secondary,
            label_w,
        );
        let label_y = y + (row_height - first_line_height(&label)) / 2.0;
        let value_y = y + row_pad;
        let mut bottom = label_y + label.size().y;
        painter.galley(pos2(lx, label_y), label, p.text_secondary);

        let detail = if i == 0 {
            let name_w = if inline_note {
                value_w - note_w - gap
            } else {
                value_w
            };
            let name_painter = painter.with_clip_rect(Rect::from_min_size(
                pos2(vx - 1.0, y),
                vec2(name_w + 2.0, row_height),
            ));
            let name_rect = w::text_fit(
                &name_painter,
                pos2(vx, y + row_height / 2.0),
                Align2::LEFT_CENTER,
                value,
                t::body_medium(),
                p.text_primary,
                name_w,
            );
            bottom = bottom.max(value_y + line_height);
            if inline_note {
                painter.text(
                    pos2(name_rect.max.x + gap, y + row_height / 2.0),
                    Align2::LEFT_CENTER,
                    &note,
                    t::helper(),
                    p.text_tertiary,
                );
            }
            detail.filter(|_| !inline_note)
        } else {
            let value =
                painter.layout(value.to_string(), t::body_medium(), p.text_primary, value_w);
            verified_start = label_y.max(value_y);
            bottom = bottom.max(value_y + value.size().y);
            painter.galley(pos2(vx, value_y), value, p.text_primary);
            detail
        };
        if let Some(detail) = detail {
            let (detail_x, detail_w) = if i == 0 && note_w > value_w {
                (lx, inner_w)
            } else {
                (vx, value_w)
            };
            let detail = painter.layout(detail.to_string(), t::helper(), p.text_tertiary, detail_w);
            let detail_y = bottom + 2.0;
            bottom = detail_y + detail.size().y;
            painter.galley(pos2(detail_x, detail_y), detail, p.text_tertiary);
        }
        y = (y + row_height).max(bottom + row_pad);
    }

    let info = Rect::from_min_max(pos2(x, top), pos2(right, y + 8.0));
    painter.set(
        background,
        egui::Shape::rect_filled(
            info,
            CornerRadius::same(12),
            p.surface_sunken
                .gamma_multiply(if k.dark { 1.3 } else { 1.0 }),
        ),
    );
    if paint {
        let info_text = rows
            .iter()
            .map(|(label, value, detail)| match detail {
                Some(detail) => format!("{label}: {value} {detail}"),
                None => format!("{label}: {value}"),
            })
            .collect::<Vec<_>>()
            .join(", ");
        let response = ui.interact(info, Id::unique("consent_info"), Sense::hover());
        w::a11y(&response, k, || {
            egui::WidgetInfo::labeled(egui::Role::Label, true, &info_text)
        });
    }
    IdentityBounds {
        bottom: info.max.y,
        verified_start,
    }
}

#[derive(Clone, Copy)]
struct Header {
    compact: bool,
    tight: bool,
    subtitle: bool,
    badge: f32,
    top: f32,
    rows: f32,
}

impl Header {
    fn new(width: f32) -> Self {
        let tight = width < 320.0;
        let compact = consent_inset(width) < t::DIALOG_INSET;
        Self {
            compact,
            tight,
            subtitle: true,
            badge: if tight { 18.0 } else { 22.0 },
            top: if compact { 12.0 } else { t::DIALOG_INSET },
            rows: if tight {
                43.0
            } else if compact {
                50.0
            } else {
                64.0
            },
        }
    }

    fn height(self) -> f32 {
        self.top + self.rows
    }

    fn fit(&mut self, available: f32) {
        if !self.compact || self.height() <= available {
            return;
        }
        self.subtitle = false;
        self.badge = 10.0;
        self.top = 2.0;
        self.rows = 23.0;
        if self.height() > available {
            self.badge = 0.0;
            self.top = 0.0;
            self.rows = 14.0;
        }
    }
}

struct Warnings {
    rebind: Option<Arc<Galley>>,
    scam: Option<(Arc<Galley>, Arc<Galley>)>,
}

impl Warnings {
    fn new(painter: &Painter, k: &Kit, req: &ConsentRequest, width: f32) -> Self {
        let p = k.p;
        Self {
            rebind: (req.first_seen && req.rebind).then(|| {
                painter.layout(
                    k.s.rebind_warning.into(),
                    t::body_semibold(),
                    p.warning,
                    width,
                )
            }),
            scam: req.first_seen.then(|| {
                let width = width - 44.0 - 16.0;
                (
                    painter.layout(
                        k.s.scam_title.into(),
                        t::body_semibold(),
                        p.text_primary,
                        width,
                    ),
                    painter.layout(k.s.scam_body.into(), t::helper(), p.text_secondary, width),
                )
            }),
        }
    }

    fn extent(&self, top: f32) -> (f32, f32) {
        let rebind_h = self.rebind.as_ref().map_or(0.0, |g| g.size().y);
        let scam_top = if self.rebind.is_some() {
            top + rebind_h + 14.0
        } else {
            top
        };
        let scam_bottom = self.scam.as_ref().map_or(scam_top, |(title, body)| {
            scam_top + scam_height(title, body)
        });
        (rebind_h, scam_bottom)
    }
}

fn scam_height(title: &Galley, body: &Galley) -> f32 {
    14.0 + title.size().y + 4.0 + body.size().y + 14.0
}

fn scam_alert(k: &Kit) -> String {
    format!("{} {}", k.s.scam_title, k.s.scam_body)
}

struct FixedWarning(Arc<Galley>);

impl FixedWarning {
    fn new(painter: &Painter, k: &Kit, message: &str, width: f32, size: f32) -> Self {
        let mut font = t::helper_medium();
        font.size = size;
        let mut job = egui::text::LayoutJob::default();
        job.wrap.max_width = width - 8.0;
        job.append(
            message,
            16.0,
            egui::TextFormat::simple(font, k.p.text_primary),
        );
        Self(painter.layout_job(job))
    }

    fn height(&self) -> f32 {
        self.0.size().y.max(14.0) + 3.0
    }

    fn paint(self, ui: &Ui, k: &Kit, pos: egui::Pos2, width: f32, id: &str, alert: &str) -> f32 {
        let height = self.height();
        let rect = Rect::from_min_size(pos, vec2(width, height - 1.0));
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(8), k.p.warning_soft);
        w::draw_icon(
            painter,
            Icon::Warning,
            Rect::from_min_size(pos + vec2(4.0, 1.0), vec2(12.0, 12.0)),
            k.p.warning,
            0.0,
        );
        painter.galley(pos + vec2(4.0, 1.0), self.0, k.p.text_primary);
        warning_alert(ui, k, rect, id, alert);
        height
    }
}

fn warning_alert(ui: &Ui, k: &Kit, rect: Rect, id: &str, alert: &str) {
    let response = ui.interact(rect, Id::unique(id), Sense::hover());
    w::a11y(&response, k, || {
        egui::WidgetInfo::labeled(egui::Role::Alert, true, alert)
    });
}

/// Header, identity, warnings, permission switches, remember. `r` = top edge at the scroll
/// origin; returns the height used.
fn draw_body(
    ui: &mut Ui,
    k: &mut Kit,
    b: &mut Body,
    r: Rect,
    header: Header,
    warnings: &Warnings,
    (fixed_rebind, fixed_scam): (bool, bool),
) -> f32 {
    let p = k.p;
    let painter = ui.painter().clone();
    let req = &b.req;
    let pad = consent_inset(r.width());
    let x = r.min.x + pad;
    let right = r.max.x - pad;
    let badge = header.badge;
    let text_x = if badge > 0.0 {
        x + 2.0 * badge + 14.0
    } else {
        x
    };
    let mut y = r.min.y + header.top;

    // header
    if badge > 0.0 {
        w::icon_badge(
            &painter,
            pos2(x + badge, y + badge),
            badge,
            Icon::Monitor,
            p.accent,
            p.accent_soft,
        );
    }
    let show_pill = req.first_seen && badge > 0.0;
    let pill_w = if show_pill {
        w::pill_width(ui, k.s.new_device) + 12.0
    } else {
        0.0
    };
    let change = !req.current.is_empty();
    let (title, sub) = if change {
        (k.s.consent_change_title, k.s.consent_change_sub)
    } else {
        (k.s.consent_title, k.s.consent_sub)
    };
    let title_rect = w::text_fit(
        &painter,
        pos2(text_x, y + 1.0),
        Align2::LEFT_TOP,
        title,
        if header.subtitle {
            t::title()
        } else if badge > 0.0 {
            t::section()
        } else {
            t::helper_medium()
        },
        p.text_primary,
        right - pill_w - text_x,
    );
    if header.subtitle {
        w::text_fit(
            &painter,
            pos2(text_x, y + if header.tight { 28.0 } else { 33.0 }),
            Align2::LEFT_TOP,
            sub,
            t::helper(),
            p.text_secondary,
            right - text_x,
        );
    }
    let tresp = ui.interact(
        title_rect,
        Id::unique("consent_title"),
        Sense::focusable_noninteractive(),
    );
    w::a11y(&tresp, k, || {
        egui::WidgetInfo::labeled(egui::Role::Heading, true, title)
    });
    if show_pill {
        let pw = w::pill_width(ui, k.s.new_device);
        w::pill(
            &painter,
            ui,
            pos2(right - pw, y + 2.0),
            k.s.new_device,
            p.warning,
            p.warning_soft,
            true,
        );
    }
    y += header.rows;
    y = draw_identity(ui, k, req, x, right, y, true).bottom + 14.0;

    if let Some(warning) = &warnings.rebind {
        let rect = Rect::from_min_size(pos2(x, y), warning.size());
        painter.galley(rect.min, warning.clone(), p.warning);
        if !fixed_rebind {
            warning_alert(ui, k, rect, "rebind_warning", k.s.rebind_warning);
        }
        y = rect.max.y + 14.0;
    }

    // scam warning for first-seen devices: never collapsed
    if let Some((g1, g2)) = &warnings.scam {
        let h1 = g1.size().y;
        let warn = Rect::from_min_size(pos2(x, y), vec2(right - x, scam_height(g1, g2)));
        painter.rect_filled(warn, CornerRadius::same(12), p.warning_soft);
        w::draw_icon(
            &painter,
            Icon::Warning,
            Rect::from_min_size(pos2(x + 14.0, y + 15.0), vec2(18.0, 18.0)),
            p.warning,
            0.0,
        );
        painter.galley(pos2(x + 44.0, y + 14.0), g1.clone(), p.text_primary);
        painter.galley(pos2(x + 44.0, y + 18.0 + h1), g2.clone(), p.text_secondary);
        if !fixed_scam {
            warning_alert(ui, k, warn, "scam_warn", &scam_alert(k));
        }
        y = warn.max.y + 20.0;
    }

    // permissions: view is what this sheet grants; every other row only if requested.
    painter.text(
        pos2(x, y),
        Align2::LEFT_TOP,
        k.s.allow_header,
        t::helper_medium(),
        p.text_secondary,
    );
    y += 26.0;
    // one switch per row at full width: translated notes are often twice the English length
    let text_w = right - x - 64.0;
    let rows = perm_rows(k);
    let data = rows[2..6]
        .iter()
        .filter(|r| req.requested.contains(r.0))
        .count();
    // 3+ data rows (an unusual all-at-once request) go two per line; the notes that warn about
    // what the other side can do to this computer follow below the grid
    let grid = data > 2;
    let cell_w = (right - x - 16.0) / 2.0;
    let mut cell = 0;
    for (i, (bit, label, note)) in rows.into_iter().enumerate() {
        let view = bit == Permissions::VIEW;
        if !view && !req.requested.contains(bit) {
            continue;
        }
        let mut on = view || b.chosen.contains(bit);
        if grid && (2..6).contains(&i) {
            let cx = x + (cell % 2) as f32 * (cell_w + 16.0);
            let row = Rect::from_min_size(pos2(cx, y), vec2(cell_w, 36.0));
            w::text_fit(
                &painter,
                pos2(cx, row.center().y),
                Align2::LEFT_CENTER,
                label,
                t::body(),
                p.text_primary,
                cell_w - 48.0,
            );
            w::toggle(ui, k, Id::unique(("perm", i)), row, &mut on, true, label);
            b.chosen.set(bit, on);
            cell += 1;
            if cell % 2 == 0 || cell == data {
                y += 44.0;
            }
            continue;
        }
        let cx = x;
        let row = Rect::from_min_size(pos2(cx, y), vec2(right - x, 40.0));
        let ty = if note.is_some() {
            row.min.y + 11.0
        } else {
            row.center().y
        };
        w::text_fit(
            &painter,
            pos2(cx, ty),
            Align2::LEFT_CENTER,
            label,
            t::body(),
            p.text_primary,
            text_w,
        );
        if let Some(n) = note {
            w::text_fit(
                &painter,
                pos2(cx, row.min.y + 30.0),
                Align2::LEFT_CENTER,
                n,
                t::helper(),
                p.text_tertiary,
                text_w,
            );
            if bit == Permissions::AUDIO {
                let label = ui.interact(row, Id::unique("sound_warning"), Sense::hover());
                w::a11y(&label, k, || {
                    egui::WidgetInfo::labeled(egui::Role::Label, true, n)
                });
            }
        }
        w::toggle(ui, k, Id::unique(("perm", i)), row, &mut on, !view, label);
        b.chosen.set(bit, on);
        y += 48.0;
    }
    if grid {
        for (bit, label, note) in &rows[2..6] {
            let key = [
                Permissions::CLIP_VIEWER_TO_HOST,
                Permissions::FILE_HOST_TO_VIEWER,
            ];
            let Some(note) = note.filter(|_| key.contains(bit) && req.requested.contains(*bit))
            else {
                continue;
            };
            let text = format!("{label}: {note}");
            w::draw_icon(
                &painter,
                Icon::Warning,
                Rect::from_min_size(pos2(x, y + 1.0), vec2(14.0, 14.0)),
                p.warning,
                0.0,
            );
            let h = w::paragraph(
                &painter,
                pos2(x + 20.0, y),
                &text,
                t::helper(),
                p.text_secondary,
                right - x - 20.0,
            );
            let nr = Rect::from_min_size(pos2(x, y), vec2(right - x, h));
            let resp = ui.interact(nr, Id::unique(("perm_note", bit.bits())), Sense::hover());
            w::a11y(&resp, k, || {
                egui::WidgetInfo::labeled(egui::Role::Label, true, &text)
            });
            y += h + 8.0;
        }
    }
    y += 8.0;

    // remember (pin): the pin keeps what is granted now (pre-checked next time, no warning);
    // with unattended access on, the device may then connect with exactly that without asking.
    if req.first_seen {
        let note = if b.unattended_on {
            k.s.remember_note_unattended
        } else {
            k.s.remember_note
        };
        let label = k.s.remember_device;
        let row = Rect::from_min_size(pos2(x, y), vec2(right - x, 40.0));
        w::text_fit(
            &painter,
            pos2(x, row.min.y + 11.0),
            Align2::LEFT_CENTER,
            label,
            t::body(),
            p.text_primary,
            text_w,
        );
        w::text_fit(
            &painter,
            pos2(x, row.min.y + 30.0),
            Align2::LEFT_CENTER,
            note,
            t::helper(),
            p.text_tertiary,
            text_w,
        );
        w::toggle(
            ui,
            k,
            Id::unique("remember"),
            row,
            &mut b.remember,
            true,
            label,
        );
        y += 48.0 + 8.0;
    }
    if req.requested.contains(Permissions::AUDIO) {
        let note = if req.first_seen {
            k.s.sound.remember
        } else {
            k.s.sound.existing_device
        };
        let h = w::paragraph(
            &painter,
            pos2(x, y),
            note,
            t::helper(),
            p.text_secondary,
            right - x,
        );
        let bounds = Rect::from_min_size(pos2(x, y), vec2(right - x, h));
        let node = ui.interact(bounds, Id::unique("sound_remember"), Sense::hover());
        w::a11y(&node, k, || {
            egui::WidgetInfo::labeled(egui::Role::Label, true, note)
        });
        y += h + 8.0;
    }
    y - r.min.y
}

#[cfg(test)]
mod tests {
    use super::*;

    fn warning_bounds(
        output: &egui::FullOutput,
        s: &crate::i18n::S,
        dialog: Rect,
        rebind: bool,
        desktop: bool,
        case: &str,
    ) -> Vec<Rect> {
        let text_shapes = |text| {
            output.shapes.iter().filter_map(move |clipped| {
                let egui::Shape::Text(shape) = &clipped.shape else {
                    return None;
                };
                (shape.galley.text() == text).then_some((shape, clipped.clip_rect))
            })
        };
        let (body, body_clip) = text_shapes(s.scam_body).next().expect("scam body");
        let (title, _) = text_shapes(s.scam_title)
            .find(|(_, clip)| *clip == body_clip)
            .expect("scam card title");
        assert!(
            !title.galley.elided && !body.galley.elided,
            "{case}: scam card elided"
        );
        let card = output
            .shapes
            .iter()
            .find_map(|clipped| {
                let egui::Shape::Rect(bg) = &clipped.shape else {
                    return None;
                };
                (clipped.clip_rect == body_clip
                    && bg.fill == t::LIGHT.warning_soft
                    && bg.rect.contains_rect(body.visual_bounding_rect())
                    && bg.rect.contains_rect(title.visual_bounding_rect()))
                .then_some(bg.rect)
            })
            .expect("scam card");
        let mut fixed = Vec::new();
        let mut check = |text, body_fits: bool| {
            let mut footer = text_shapes(text).filter(|(_, clip)| *clip != body_clip);
            if let Some((shape, clip)) = footer.next() {
                let rect = shape.visual_bounding_rect();
                assert!(footer.next().is_none(), "{case}: duplicate fixed warning");
                assert!(!desktop, "{case}: desktop shows a fixed warning");
                assert!(!shape.galley.elided, "{case}: fixed warning elided");
                assert!(
                    clip.contains_rect(rect) && dialog.contains_rect(rect),
                    "{case}: fixed warning {rect:?} clipped by {clip:?}"
                );
                assert!(
                    rect.min.y >= body_clip.max.y,
                    "{case}: warning isn't in the footer"
                );
                fixed.push(rect);
            } else {
                assert!(body_fits, "{case}: {text:?} has no fully visible warning");
            }
        };
        check(s.scam_title, body_clip.contains_rect(card));
        if rebind {
            let (warning, clip) = text_shapes(s.rebind_warning)
                .find(|(_, clip)| *clip == body_clip)
                .expect("body rebind warning");
            check(
                s.rebind_warning,
                clip.contains_rect(warning.visual_bounding_rect()),
            );
        }

        let tree = output
            .platform_output
            .accesskit_update
            .as_ref()
            .expect("AccessKit tree");
        for text in [format!("{} {}", s.scam_title, s.scam_body)]
            .into_iter()
            .chain(rebind.then(|| s.rebind_warning.to_owned()))
        {
            assert_eq!(
                tree.nodes
                    .iter()
                    .filter(|(_, node)| node.label() == Some(text.as_str())
                        && node.role() == egui::Role::Alert)
                    .count(),
                1,
                "{case}: expected one alert for {text:?}",
            );
        }
        fixed
    }

    #[test]
    fn identity_text_fits_at_supported_sizes_and_zooms() {
        check_identity_and_warning_layouts(false);
        check_identity_and_warning_layouts(true);
    }

    fn check_identity_and_warning_layouts(rebind: bool) {
        for lang in crate::i18n::Lang::ALL {
            let s = crate::i18n::s(lang);
            let peer = rc_testkit::device(2);
            let fingerprint = peer.fingerprint();
            let now = Instant::now();
            let (reply, _rx) = oneshot::channel();
            let mut sheet = ConsentSheet::new(
                Pending {
                    req: ConsentRequest {
                        request_id: [1; 16],
                        peer,
                        fingerprint: fingerprint.clone(),
                        claimed_label: String::new(),
                        rebind,
                        first_seen: true,
                        path: rc_core::PathKind::Tailnet,
                        tailnet: Some(rc_core::TailnetIdentity {
                            login_name: String::new(),
                            node_name: String::new(),
                            tags: vec![],
                            node_id: String::new(),
                            host_login: None,
                        }),
                        requested: Permissions::VIEW,
                        suggested: Permissions::VIEW,
                        expires_in: Duration::from_secs(60),
                        current: Permissions::empty(),
                    },
                    reply,
                    asked: now,
                },
                now,
                false,
            );
            let mut kit = Kit {
                p: t::LIGHT,
                dark: false,
                s,
                m: &mut crate::motion::MotionDriver::new(Default::default()),
                keyboard_focus: true,
                interactive: true,
            };
            let note = format!("({})", s.peer_name_note);
            let long_login = format!("{}@example.test", "w".repeat(35));
            let overlong_login = format!("{long_login}x");
            let cut_login = format!("{}…", &long_login[..47]);
            let long_node = "w".repeat(48);
            let long_name = "界".repeat(40);
            let injected_name = format!("{}\n{fingerprint}\u{202e}", "界".repeat(40));
            let cut_name = format!("{}…", "界".repeat(39));
            for size in [vec2(480.0, 480.0), vec2(920.0, 660.0)] {
                for zoom in [1.0, 1.25, 1.5] {
                    let mut previous_verified = None;
                    for (name, shown_name, login, shown_login, node) in [
                        (
                            "Support laptop",
                            "Support laptop",
                            "me@example.com",
                            "me@example.com",
                            "work-laptop",
                        ),
                        (&long_name, &long_name, &long_login, &long_login, &long_node),
                        (
                            &injected_name,
                            &cut_name,
                            &long_login,
                            &long_login,
                            &long_node,
                        ),
                        (
                            &long_name,
                            &long_name,
                            &overlong_login,
                            &cut_login,
                            &long_node,
                        ),
                    ] {
                        let case = format!("{lang:?} {size:?} {zoom}x {login:?} rebind={rebind}");
                        let identity = sheet.body.req.tailnet.as_mut().unwrap();
                        identity.login_name = login.to_owned();
                        identity.node_name = node.to_owned();
                        sheet.body.req.claimed_label = name.to_owned();

                        let ctx = egui::Context::default();
                        t::install_fonts(&ctx, lang);
                        ctx.run_ui(
                            egui::RawInput {
                                screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), size)),
                                ..Default::default()
                            },
                            |_| {},
                        )
                        .textures_delta
                        .clear();
                        ctx.set_zoom_factor(zoom);
                        let screen_input = egui::RawInput {
                            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), size / zoom)),
                            ..Default::default()
                        };
                        let draw_frame = |ui: &mut Ui,
                                          kit: &mut Kit,
                                          sheet: &mut ConsentSheet,
                                          at| {
                            assert_eq!(ui.ctx().pixels_per_point(), zoom);
                            let screen = ui.ctx().content_rect();
                            assert!(
                                (screen.size() * zoom - size).length() < 1.0,
                                "{case}: {screen:?}"
                            );
                            let dialog = Rect::from_center_size(
                                screen.center(),
                                vec2(600.0_f32.min(screen.width() - 32.0), screen.height() - 24.0),
                            );
                            draw(ui, kit, &mut sheet.body, dialog, at, &mut None);
                            dialog
                        };
                        let mut dialog = Rect::NOTHING;
                        ctx.enable_accesskit();
                        let mut waiting = ctx.run_ui(screen_input.clone(), |ui| {
                            dialog = draw_frame(ui, &mut kit, &mut sheet, now);
                        });
                        waiting.textures_delta.clear();
                        let desktop = size.x == 920.0 && zoom == 1.0;
                        let fixed = warning_bounds(&waiting, s, dialog, rebind, desktop, &case);
                        let ready_at = now + ALLOW_DELAY;
                        let mut output = ctx.run_ui(screen_input, |ui| {
                            dialog = draw_frame(ui, &mut kit, &mut sheet, ready_at);
                        });
                        output.textures_delta.clear();
                        assert_eq!(
                            warning_bounds(&output, s, dialog, rebind, desktop, &case),
                            fixed,
                            "{case}: fixed warning moved when Allow became ready",
                        );
                        let buttons = |output: &egui::FullOutput| -> Vec<Rect> {
                            let mut rects: Vec<_> = output
                                .shapes
                                .iter()
                                .filter_map(|clipped| {
                                    let egui::Shape::Rect(shape) = &clipped.shape else {
                                        return None;
                                    };
                                    (shape.rect.height() == t::BUTTON_H_LARGE
                                        && shape.rect.max.y
                                            == dialog.max.y - consent_inset(dialog.width()))
                                    .then_some(shape.rect)
                                })
                                .collect();
                            rects.dedup();
                            rects
                        };
                        let button_rects = buttons(&output);
                        assert!(button_rects.len() >= 2, "{case}: missing anchored buttons");
                        assert_eq!(buttons(&waiting), button_rects, "{case}: buttons moved");
                        let node = format!("({node})");
                        let expires = (s.expires)(57);
                        let mut rects = Vec::new();
                        for (text, may_elide) in [
                            (s.peer_name, false),
                            (s.device, false),
                            (s.route, false),
                            (s.tailnet_id, false),
                            (shown_name, true),
                            (&note, false),
                            (&fingerprint, false),
                            (s.path(rc_core::PathKind::Tailnet), false),
                            (shown_login, false),
                            (&node, false),
                            (&expires, false),
                            (s.esc_hint, false),
                            (s.deny, false),
                            (s.allow, false),
                        ] {
                            let mut matches = output.shapes.iter().filter_map(|clipped| {
                                let egui::Shape::Text(shape) = &clipped.shape else {
                                    return None;
                                };
                                (shape.galley.text() == text).then_some((shape, clipped.clip_rect))
                            });
                            let (shape, clip) = matches
                                .next()
                                .unwrap_or_else(|| panic!("{case}: missing {text:?}"));
                            assert!(matches.next().is_none(), "{case}: duplicate {text:?}");
                            assert!(may_elide || !shape.galley.elided, "{case}: elided {text:?}");
                            let rect = shape.visual_bounding_rect();
                            if [s.device, s.route, s.tailnet_id, shown_login].contains(&text) {
                                assert!(
                                    rect.min.y < clip.max.y,
                                    "{case}: {text:?} starts below the scroll viewport ({rect:?}, {clip:?})"
                                );
                            }
                            if [s.deny, s.allow].contains(&text) {
                                let button = output
                                    .shapes
                                    .iter()
                                    .find_map(|clipped| {
                                        let egui::Shape::Rect(bg) = &clipped.shape else {
                                            return None;
                                        };
                                        (bg.rect.height() == t::BUTTON_H_LARGE
                                            && bg.rect.contains(rect.center()))
                                        .then_some(bg.rect)
                                    })
                                    .unwrap_or_else(|| {
                                        panic!("{case}: missing button for {text:?}")
                                    });
                                assert!(
                                    dialog.contains_rect(button),
                                    "{case}: {text:?} button {button:?} escapes {dialog:?}"
                                );
                                assert!(
                                    button.contains_rect(rect),
                                    "{case}: {text:?} {rect:?} escapes button {button:?}"
                                );
                            }
                            assert!(
                                rect.min.x >= dialog.min.x && rect.max.x <= dialog.max.x,
                                "{case}: {text:?} {rect:?} escapes {dialog:?}"
                            );
                            // The visual bounds include the 1 px anti-aliasing fringe of the glyphs.
                            let painted = rect.shrink(1.0).intersect(clip);
                            for (other, other_rect, other_painted) in &rects {
                                assert!(
                                    !painted.intersects(*other_painted),
                                    "{case}: {text:?} {rect:?} overlaps {other:?} {other_rect:?}"
                                );
                            }
                            rects.push((text, rect, painted));
                        }
                        assert!(
                            rects[8].1.max.y < rects[9].1.min.y,
                            "{case}: node must follow login"
                        );
                        assert!(
                            rects[5].1.max.y < rects[1].1.min.y,
                            "{case}: note escapes requester row"
                        );
                        let trusted_positions =
                            [rects[1].1, rects[2].1, rects[3].1, rects[6].1, rects[7].1];
                        if let Some(previous) = previous_verified {
                            assert_eq!(trusted_positions, previous, "{case}: verified rows moved");
                        }
                        previous_verified = Some(trusted_positions);
                    }
                }
            }
        }
    }

    #[test]
    fn confirm_warns_only_when_remembering_a_rebind() {
        let req = ConsentRequest {
            request_id: [1; 16],
            peer: rc_testkit::device(2),
            fingerprint: rc_testkit::device(2).fingerprint(),
            claimed_label: "x".into(),
            rebind: true,
            first_seen: true,
            path: rc_core::PathKind::Lan,
            tailnet: None,
            requested: Permissions::VIEW,
            suggested: Permissions::VIEW,
            expires_in: Duration::from_secs(60),
            current: Permissions::empty(),
        };
        let (reply, _rx) = oneshot::channel();
        let now = Instant::now();
        let mut sheet = ConsentSheet::new(
            Pending {
                req,
                reply,
                asked: now,
            },
            now,
            false,
        );
        let kit = Kit {
            p: crate::design::LIGHT,
            dark: false,
            s: &crate::i18n::EN,
            m: &mut crate::motion::MotionDriver::new(Default::default()),
            keyboard_focus: true,
            interactive: true,
        };
        for (first_seen, remember) in [(true, true), (true, false), (false, true)] {
            sheet.body.req.first_seen = first_seen;
            sheet.body.remember = remember;
            assert_eq!(
                confirm_text(&kit, &sheet.body).contains(kit.s.rebind_warning),
                first_seen && remember
            );
        }
    }

    /// F-UI: time the request spent queued before the UI picked it up counts against the 60 s.
    #[test]
    fn the_countdown_starts_when_the_host_asked() {
        let req = ConsentRequest {
            request_id: [1; 16],
            peer: rc_testkit::device(2),
            fingerprint: rc_testkit::device(2).fingerprint(),
            claimed_label: "x".into(),
            rebind: false,
            first_seen: true,
            path: rc_core::PathKind::Lan,
            tailnet: None,
            requested: Permissions::VIEW,
            suggested: Permissions::VIEW,
            expires_in: Duration::from_secs(60),
            current: Permissions::empty(),
        };
        let (reply, _rx) = oneshot::channel();
        let asked = Instant::now() - Duration::from_secs(20);
        let s = ConsentSheet::new(Pending { req, reply, asked }, Instant::now(), false);
        let left = s.body.req.expires_in;
        assert!(
            left <= Duration::from_secs(40) && left > Duration::from_secs(35),
            "{left:?}"
        );
    }
}
