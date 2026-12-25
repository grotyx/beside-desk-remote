//! B1 session banner: its own always-on-top, undecorated viewport while any session is
//! active. `공유 중 · 상대 · 권한 · 03:24 [제어 중지] [끊기]`. No close button; a close
//! request is cancelled. Ending is immediate (no animation is awaited).
//! M4: one line per recent file transfer ([취소] while running); with FILE_HOST_TO_VIEWER a
//! file dropped on the banner is sent to that session's viewer.
//! It opens at the top centre of the screen and moves by dragging any empty part of it.

use std::time::Instant;

use eframe::egui::{
    self, Align2, Id, Pos2, Rect, ViewportBuilder, ViewportCommand, ViewportId, pos2, vec2,
};
use rc_core::{DataDirection, HostCommand, Permissions, SessionInfo, TransferInfo};

use super::{clean_label, clock_text};
use crate::design::widgets::{self as w, Kind, Kit};
use crate::design::{self as t};

const LINE_H: f32 = 30.0;
const WIDTH: f32 = 600.0;
/// Transfer lines visible before scrolling.
const SHOWN: usize = 3;

fn drop_target(s: &SessionInfo) -> bool {
    s.permissions.contains(Permissions::FILE_HOST_TO_VIEWER)
}

fn lines(s: &SessionInfo) -> usize {
    s.transfers.iter().len().min(SHOWN)
        + usize::from(drop_target(s))
        + usize::from(s.permissions.contains(Permissions::AUDIO))
}

/// The banner window's viewport.
pub(crate) fn id() -> ViewportId {
    ViewportId::from_hash_of("rc_session_banner")
}

/// What the app's banner window draws itself from: the host's rows and command queue, the clock,
/// and the banner's own motion state (it runs its own passes, apart from the main window's).
#[derive(Clone)]
pub(crate) struct Port {
    pub host: rc_core::HostHandle,
    pub clock: std::sync::Arc<dyn rc_core::Clock>,
    pub motion: std::sync::Arc<std::sync::Mutex<crate::motion::MotionDriver>>,
    pub t0: Instant,
}

/// Declares the banner window for this pass of the main window (call it every pass while a
/// session runs). A deferred viewport: eframe makes its window in its event loop, and it draws
/// itself whatever the main window does. An immediate one would have to be made from the main
/// window's pass, which eframe also runs outside the event loop for a hidden or minimized window
/// (Windows, X11): it then gets no window and egui panics ("the user callback was never called").
pub(crate) fn show(ui: &egui::Ui, port: &Port, k: &Kit, sessions: &[SessionInfo]) {
    if sessions.is_empty() {
        return;
    }
    let (p, dark, s, port) = (k.p, k.dark, k.s, port.clone());
    let pref = k.m.pref;
    let ctx = ui.ctx();
    let size = size(ui, s, sessions, port.clock.now());
    let mut b = builder(s.banner_title, size);
    // Centre new windows. Later size changes keep the position chosen by the user.
    if let Some(m) = ctx.input(|i| {
        if i.raw.viewports.contains_key(&id()) {
            None
        } else {
            i.viewport().monitor_size
        }
    }) {
        b = b.with_position(pos2(((m.x - size.x) / 2.0).max(0.0).round(), 12.0));
    }
    ctx.show_viewport_deferred(id(), b, move |ui, class| {
        if class == egui::ViewportClass::EmbeddedWindow {
            ui.set_min_size(size);
            ui.set_max_size(size);
        }
        let now = port.clock.now();
        let rows = port.host.status.borrow().sessions.clone();
        let mut m = port
            .motion
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        m.pref = pref;
        m.begin_frame(now.saturating_duration_since(port.t0).as_secs_f64());
        let mut k = Kit {
            p,
            dark,
            s,
            m: &mut m,
            keyboard_focus: false,
            interactive: true,
        };
        for c in contents(ui, &mut k, &rows, now) {
            // full queue: the click is dropped; the user can press again
            let _ = port.host.commands.try_send(c);
        }
        // the session clock ticks
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_secs(1));
    });
    // rows changed in the main window's pass: the banner's own passes show them now
    ctx.request_repaint_of(id());
}

/// The banner window (also the root window of the service agent's banner, B6-SECDESK).
pub(crate) fn builder(title: &str, size: egui::Vec2) -> ViewportBuilder {
    ViewportBuilder::default()
        .with_title(title)
        .with_inner_size(size)
        .with_resizable(false)
        .with_decorations(false)
        .with_close_button(false)
        .with_minimize_button(false)
        .with_always_on_top()
        .with_drag_and_drop(true)
}

pub(crate) const INITIAL_SIZE: egui::Vec2 = egui::vec2(WIDTH, t::SIMPLE_ROW_H + t::CONTROL_GAP);

struct RowText {
    name: String,
    elapsed: String,
    permission: &'static str,
    disconnect_w: f32,
    control_w: f32,
    fixed_w: f32,
}

impl RowText {
    fn measure(
        ui: &egui::Ui,
        strings: &crate::i18n::S,
        session: &SessionInfo,
        now: Instant,
    ) -> Self {
        let control = session.permissions.contains(Permissions::INPUT);
        let permission = match (control, session.input_paused) {
            (true, true) => strings.banner_input_paused,
            (true, false) => strings.banner_view_control,
            (false, _) => strings.banner_view,
        };
        let width = |text| w::text_width(ui, text, t::body_medium());
        let disconnect_w = width(strings.disconnect) + 2.0 * t::COMPACT_PAD;
        let control_w = if control {
            width(strings.resume_control).max(width(strings.stop_control)) + 2.0 * t::COMPACT_PAD
        } else {
            0.0
        };
        let elapsed = clock_text(now.saturating_duration_since(session.started_at).as_secs());
        let clock_template: String = elapsed
            .chars()
            .map(|c| if c.is_ascii_digit() { '8' } else { c })
            .collect();
        let clock_w = w::text_width(ui, &clock_template, t::stat());
        let status_w = width(strings.banner_sharing) + width(permission) + 2.0 * width(" · ");
        let fixed_w = t::GROUP_GAP
            + 14.0
            + status_w
            + clock_w
            + 10.0
            + 2.0 * t::COMPACT_PAD
            + disconnect_w
            + control_w
            + if control { t::CONTROL_GAP } else { 0.0 };
        Self {
            name: clean_label(&session.label, 40),
            elapsed,
            permission,
            disconnect_w,
            control_w,
            fixed_w,
        }
    }

    fn wraps(&self, width: f32) -> bool {
        width - self.fixed_w < t::BANNER_NAME_MIN
    }

    fn height(&self, width: f32) -> f32 {
        if self.wraps(width) {
            t::BANNER_WRAP_H
        } else {
            t::SIMPLE_ROW_H
        }
    }
}

pub(crate) fn size(
    ui: &egui::Ui,
    strings: &crate::i18n::S,
    sessions: &[SessionInfo],
    now: Instant,
) -> egui::Vec2 {
    let measured: Vec<_> = sessions
        .iter()
        .map(|s| RowText::measure(ui, strings, s, now))
        .collect();
    let available = ui.input(|i| {
        i.viewport()
            .monitor_size
            .map_or(ui.max_rect().width(), |m| m.x)
    });
    let width = measured
        .iter()
        .map(|row| {
            row.fixed_w
                + w::text_width(ui, &format!("“{}”", row.name), t::body()).max(t::BANNER_NAME_MIN)
        })
        .fold(WIDTH, f32::max)
        .ceil()
        .min(available);
    let height = sessions
        .iter()
        .zip(&measured)
        .map(|(s, row)| row.height(width) + lines(s) as f32 * LINE_H)
        .sum::<f32>()
        .max(t::SIMPLE_ROW_H)
        + t::CONTROL_GAP;
    vec2(width, height)
}

/// Rows, transfer lines and drops inside the banner window.
pub(crate) fn contents(
    ui: &mut egui::Ui,
    k: &mut Kit,
    sessions: &[SessionInfo],
    now: Instant,
) -> Vec<HostCommand> {
    if ui.input(|i| i.viewport().close_requested()) {
        ui.ctx().send_viewport_cmd(ViewportCommand::CancelClose);
    }
    // nor can it be minimized or hidden away (Super+H, Cmd+H; possibly by the remote controller)
    let (minimized, occluded) = ui.input(|i| {
        let v = i.viewport();
        (v.minimized == Some(true), v.occluded == Some(true))
    });
    if minimized {
        ui.ctx()
            .send_viewport_cmd(ViewportCommand::Minimized(false));
    }
    // hidden shows as occluded: ask once per occlusion, since a covering full-screen window is no
    // reason to keep pulling the banner forward
    let was = Id::unique("rc_banner_occluded");
    if occluded && !ui.data(|d| d.get_temp::<bool>(was).unwrap_or(false)) {
        ui.ctx().send_viewport_cmd(ViewportCommand::Visible(true));
    }
    ui.data_mut(|d| d.insert_temp(was, occluded));
    keep_on_screen(ui);
    let prev = k.interactive;
    k.interactive = true; // the banner stays usable under any main-window modal
    let full = ui.max_rect();
    ui.painter().rect_filled(full, 0, k.p.surface_raised);
    // undecorated: everything but the buttons is the title bar
    let bg = ui.interact(full, Id::unique("rc_banner_drag"), egui::Sense::drag());
    let mut buttons = vec![];
    let mut out = vec![];
    let mut y = full.min.y + 4.0;
    for s in sessions {
        let text = RowText::measure(ui, k.s, s, now);
        let height = text.height(full.width());
        let row = Rect::from_min_size(pos2(full.min.x, y), vec2(full.width(), height));
        out.extend(row_ui(ui, k, s, row, &text, &mut buttons));
        y += height;
        if s.permissions.contains(Permissions::AUDIO) {
            let row = Rect::from_min_size(pos2(full.min.x, y), vec2(full.width(), LINE_H));
            out.extend(sound_ui(ui, k, s, row, &mut buttons));
            y += LINE_H;
        }
        if !s.transfers.is_empty() {
            let height = s.transfers.iter().len().min(SHOWN) as f32 * LINE_H;
            let area = Rect::from_min_size(pos2(full.min.x, y), vec2(full.width(), height));
            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(area));
            egui::ScrollArea::vertical()
                .id_salt(("banner_transfers", s.id.0))
                .max_height(height)
                .show(&mut child, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for t in s.transfers.display_order() {
                        let (_, line) = ui.allocate_space(vec2(ui.available_width(), LINE_H));
                        if ui.is_rect_visible(line) {
                            out.extend(transfer_ui(ui, k, s, t, line, &mut buttons));
                        }
                    }
                });
            y += height;
        }
        if drop_target(s) {
            ui.painter().text(
                pos2(full.min.x + 30.0, y + LINE_H / 2.0),
                Align2::LEFT_CENTER,
                k.s.banner_drop_hint,
                t::helper(),
                k.p.text_tertiary,
            );
            y += LINE_H;
        }
    }
    // egui hands a drag that starts on a button to the background below it
    let on_button = ui
        .input(|i| i.pointer.press_origin())
        .is_some_and(|p| buttons.iter().any(|r: &Rect| r.contains(p)));
    if bg.drag_started() && !on_button {
        ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
    }
    // dropped files go to the first session that may receive them
    if let Some(s) = sessions.iter().find(|s| drop_target(s)) {
        let dropped = ui.input(|i| i.raw.dropped_files.clone());
        out.extend(dropped.iter().map(|f| HostCommand::SendFile {
            session: s.id,
            path: f.path().to_owned(),
        }));
    }
    k.interactive = prev;
    out
}

fn sound_ui(
    ui: &mut egui::Ui,
    k: &mut Kit,
    session: &SessionInfo,
    row: Rect,
    buttons: &mut Vec<Rect>,
) -> Option<HostCommand> {
    let icon = Rect::from_center_size(pos2(row.min.x + 22.0, row.center().y), vec2(14.0, 14.0));
    w::draw_icon(
        ui.painter(),
        w::Icon::Speaker,
        icon,
        k.p.text_secondary,
        0.0,
    );
    let label = if session.sharing_sound {
        k.s.sound.sharing
    } else {
        k.s.sound.sharing_paused
    };
    let id = Id::unique(("banner_sound", session.id.0));
    let width = w::text_width(ui, k.s.sound.stop, t::body_medium()) + 2.0 * t::COMPACT_PAD;
    let button = Rect::from_min_size(
        pos2(
            row.max.x - t::COMPACT_PAD - width,
            row.center().y - t::BUTTON_H / 2.0,
        ),
        vec2(width, t::BUTTON_H),
    );
    let x = icon.max.x + 8.0;
    w::text_fit(
        ui.painter(),
        pos2(x, row.center().y),
        Align2::LEFT_CENTER,
        label,
        t::body_medium(),
        k.p.text_primary,
        button.min.x - x,
    );
    let marked = Rect::from_min_max(row.min, pos2(button.min.x, row.max.y));
    let node = ui.interact(marked, id.with("state"), egui::Sense::hover());
    w::a11y(&node, k, || {
        egui::WidgetInfo::labeled(egui::Role::Label, true, label)
    });
    buttons.push(button);
    w::button(
        ui,
        k,
        id.with("stop"),
        button,
        k.s.sound.stop,
        Kind::Secondary,
        true,
        None,
    )
    .clicked()
    .then_some(HostCommand::ReducePermissions {
        session: session.id,
        keep: Permissions::ALL_EXCEPT_SOUND,
    })
}

fn row_ui(
    ui: &mut egui::Ui,
    k: &mut Kit,
    s: &SessionInfo,
    row: Rect,
    text: &RowText,
    buttons: &mut Vec<Rect>,
) -> Option<HostCommand> {
    let p = k.p;
    let painter = ui.painter().clone();
    let wrapped = text.wraps(row.width());
    let cy = row.min.y + t::SIMPLE_ROW_H / 2.0;
    let x = row.min.x + t::GROUP_GAP;
    painter.circle_filled(pos2(x + t::STATUS_DOT_R, cy), t::STATUS_DOT_R, p.success);
    let mut out = None;
    let id = Id::unique(("banner", s.id.0));
    let dw = text.disconnect_w;
    let dr = Rect::from_min_size(
        pos2(row.max.x - t::COMPACT_PAD - dw, cy - t::BUTTON_H / 2.0),
        vec2(dw, t::BUTTON_H),
    );
    buttons.push(dr);
    if w::button(
        ui,
        k,
        id.with("end"),
        dr,
        k.s.disconnect,
        Kind::Danger,
        true,
        None,
    )
    .clicked()
    {
        out = Some(HostCommand::EndSession(s.id));
    }
    let mut text_right = dr.min.x - t::COMPACT_PAD;
    if text.control_w > 0.0 {
        let label = if s.input_paused {
            k.s.resume_control
        } else {
            k.s.stop_control
        };
        let cw = text.control_w;
        let cr = Rect::from_min_size(
            pos2(dr.min.x - t::CONTROL_GAP - cw, cy - t::BUTTON_H / 2.0),
            vec2(cw, t::BUTTON_H),
        );
        buttons.push(cr);
        if w::button(
            ui,
            k,
            id.with("pause"),
            cr,
            label,
            Kind::Secondary,
            true,
            None,
        )
        .clicked()
        {
            out = Some(HostCommand::PauseInput {
                session: s.id,
                paused: !s.input_paused,
            });
        }
        text_right = cr.min.x - t::COMPACT_PAD;
    }
    let ew = w::text_width(ui, &text.elapsed, t::stat());
    painter.text(
        pos2(text_right, cy),
        Align2::RIGHT_CENTER,
        &text.elapsed,
        t::stat(),
        p.text_secondary,
    );
    // Keep peer-chosen text in its own quoted segment.
    let font = t::body_medium();
    let head = format!("{} · ", k.s.banner_sharing);
    let hx = x + 14.0;
    let start = hx + w::text_width(ui, &head, font.clone());
    let tail = format!(" · {}", text.permission);
    let nf = t::body();
    let qw = w::text_width(ui, "“”", nf.clone());
    let right = text_right - ew - 10.0;
    let state_on_own_line =
        wrapped && w::text_width(ui, text.permission, font.clone()) > right - start;
    painter.text(
        pos2(
            hx,
            if state_on_own_line {
                cy - t::CONTROL_GAP
            } else {
                cy
            },
        ),
        Align2::LEFT_CENTER,
        &head,
        font.clone(),
        p.text_primary,
    );
    let (name_x, name_y, name_right) = if wrapped {
        painter.text(
            if state_on_own_line {
                pos2(hx, cy + t::CONTROL_GAP)
            } else {
                pos2(start, cy)
            },
            Align2::LEFT_CENTER,
            text.permission,
            font.clone(),
            p.text_primary,
        );
        (
            hx,
            cy + t::BODY_LINE
                + if state_on_own_line {
                    t::CONTROL_GAP
                } else {
                    0.0
                },
            row.max.x - t::COMPACT_PAD,
        )
    } else {
        (start, cy, right - w::text_width(ui, &tail, font.clone()))
    };
    let open = painter.text(
        pos2(name_x, name_y),
        Align2::LEFT_CENTER,
        "“",
        nf.clone(),
        p.text_secondary,
    );
    let fit = w::text_fit(
        &painter,
        pos2(open.max.x, name_y),
        Align2::LEFT_CENTER,
        &text.name,
        nf.clone(),
        p.text_secondary,
        (name_right - name_x - qw).max(1.0),
    );
    let quote = painter.text(
        pos2(fit.max.x, name_y),
        Align2::LEFT_CENTER,
        "”",
        nf,
        p.text_secondary,
    );
    if !wrapped {
        painter.text(
            pos2(quote.max.x, cy),
            Align2::LEFT_CENTER,
            &tail,
            font,
            p.text_primary,
        );
    }
    let tresp = ui.interact(
        Rect::from_min_max(pos2(x, row.min.y), pos2(text_right, row.max.y)),
        id.with("status"),
        egui::Sense::hover(),
    );
    // a fixed sentence: the quoted name cannot imitate the parts around it
    let bare: String = text
        .name
        .chars()
        .filter(|c| !"“”\"'«»„‟".contains(*c))
        .collect();
    let a11y_text = (k.s.banner_a11y)(&bare, text.permission, &text.elapsed);
    w::a11y(&tresp, k, || {
        egui::WidgetInfo::labeled(egui::Role::Label, true, &a11y_text)
    });
    out
}

fn monitors_id() -> Id {
    Id::unique("rc_banner_monitors")
}

/// Notes every monitor's real area (physical pixels; left of or above the primary is negative)
/// for [`keep_on_screen`]: egui only knows the current monitor's size. From a pass that has the
/// eframe frame (the main window's `logic`, the service banner's `ui`).
pub(crate) fn note_monitors(ctx: &egui::Context, frame: &eframe::Frame) {
    let Some(w) = frame.winit_window() else {
        return; // tests
    };
    let ms: Vec<Rect> = w
        .available_monitors()
        .map(|m| {
            let (p, s) = (m.position(), m.size());
            Rect::from_min_size(
                pos2(p.x as f32, p.y as f32),
                vec2(s.width as f32, s.height as f32),
            )
        })
        .collect();
    ctx.data_mut(|d| d.insert_temp(monitors_id(), ms));
}

/// Where `r` goes to sit wholly on the monitor it overlaps most (the nearest if none); its top
/// left corner if it is larger than that monitor.
fn on_monitor(r: Rect, monitors: &[Rect]) -> Option<Pos2> {
    let score = |m: &Rect| {
        let i = m.intersect(r);
        if i.is_positive() {
            i.area()
        } else {
            -m.distance_to_pos(r.center())
        }
    };
    let m = monitors
        .iter()
        .max_by(|a, b| score(a).total_cmp(&score(b)))?;
    Some(r.min.clamp(m.min, (m.max - r.size()).max(m.min)))
}

/// Keeps the banner entirely on a monitor (a remote controller may drag it too): the one it
/// overlaps most, so it may sit on any of them. Without the monitor list ([`note_monitors`]),
/// the current monitor's size at the origin.
fn keep_on_screen(ui: &egui::Ui) {
    let (outer, monitor) = ui.input(|i| (i.viewport().outer_rect, i.viewport().monitor_size));
    let Some(r) = outer else {
        return; // Wayland: no positions (the compositor keeps it visible)
    };
    let ppp = ui.ctx().pixels_per_point();
    let noted = ui.data(|d| d.get_temp::<Vec<Rect>>(monitors_id()));
    let ms: Vec<Rect> = match (noted, monitor) {
        (Some(ms), _) if !ms.is_empty() => ms.into_iter().map(|m| m / ppp).collect(),
        (_, Some(m)) => vec![Rect::from_min_size(Pos2::ZERO, m)],
        _ => return,
    };
    let Some(at) = on_monitor(r, &ms) else { return };
    if (at - r.min).length() > 0.5 {
        ui.ctx()
            .send_viewport_cmd(ViewportCommand::OuterPosition(at));
    }
}

/// `↓ name · 42 %   [취소]` (↓ = coming to this computer).
fn transfer_ui(
    ui: &mut egui::Ui,
    k: &mut Kit,
    s: &SessionInfo,
    t: &TransferInfo,
    line: Rect,
    buttons: &mut Vec<Rect>,
) -> Option<HostCommand> {
    let p = k.p;
    let cy = line.center().y;
    let arrow = match t.direction {
        DataDirection::ViewerToHost => "↓",
        DataDirection::HostToViewer => "↑",
    };
    let state = if t.state == rc_core::TransferState::Active && t.size > 0 {
        format!("{} %", t.done.saturating_mul(100) / t.size)
    } else {
        (k.s.transfer_state)(t.state).to_owned()
    };
    let mut out = None;
    let mut right = line.max.x - 12.0;
    if !t.state.is_final() {
        let cw = w::text_width(ui, k.s.transfer_cancel, t::helper_medium()) + 24.0;
        let cr = Rect::from_min_size(pos2(right - cw, cy - 12.0), vec2(cw, 24.0));
        buttons.push(cr);
        let id = Id::unique(("banner_transfer", s.id.0, t.id));
        if w::button(
            ui,
            k,
            id,
            cr,
            k.s.transfer_cancel,
            Kind::Secondary,
            true,
            None,
        )
        .clicked()
        {
            out = Some(HostCommand::CancelTransfer {
                session: s.id,
                id: t.id,
            });
        }
        right = cr.min.x - 10.0;
    }
    let painter = ui.painter();
    let sr = painter.text(
        pos2(right, cy),
        Align2::RIGHT_CENTER,
        &state,
        t::stat(),
        p.text_secondary,
    );
    let x = line.min.x + 30.0;
    let name = format!("{arrow} {}", clean_label(&t.name, 64));
    w::text_fit(
        painter,
        pos2(x, cy),
        Align2::LEFT_CENTER,
        &name,
        t::helper_medium(),
        p.text_primary,
        sr.min.x - 10.0 - x,
    );
    let resp = ui.interact(
        Rect::from_min_max(pos2(x, line.min.y), pos2(right, line.max.y)),
        Id::unique(("banner_transfer_text", s.id.0, t.id)),
        egui::Sense::hover(),
    );
    let a11y_text = format!("{name} · {state}");
    w::a11y(&resp, k, || {
        egui::WidgetInfo::labeled(egui::Role::Label, true, &a11y_text)
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::{Pos2, RawInput, ViewportInfo};
    use rc_core::{PathKind, SessionId};

    /// One banner frame with the banner window in `info`; the commands it sent to itself.
    fn frame(ctx: &egui::Context, info: ViewportInfo) -> Vec<ViewportCommand> {
        frame_with(ctx, info, vec![])
    }

    fn frame_with(
        ctx: &egui::Context,
        info: ViewportInfo,
        events: Vec<egui::Event>,
    ) -> Vec<ViewportCommand> {
        frame_full(ctx, info, events, "Support laptop", INITIAL_SIZE).0
    }

    /// (commands, painted text runs with their rects)
    fn frame_full(
        ctx: &egui::Context,
        info: ViewportInfo,
        events: Vec<egui::Event>,
        label: &str,
        size: egui::Vec2,
    ) -> (Vec<ViewportCommand>, Vec<(String, Rect)>) {
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), size)),
            events,
            ..Default::default()
        };
        input.viewports.insert(ViewportId::ROOT, info);
        let s = SessionInfo {
            id: SessionId([9; 16]),
            peer: rc_testkit::device(2),
            label: label.into(),
            fingerprint: rc_testkit::device(2).fingerprint(),
            permissions: Permissions::VIEW | Permissions::INPUT,
            path: PathKind::Lan,
            started_at: Instant::now(),
            input_paused: false,
            transfers: Default::default(),
            no_display: false,
            sharing_sound: false,
        };
        let mut motion = crate::motion::MotionDriver::new(crate::motion::MotionPref::Off);
        let mut out = ctx.run_ui(input, |ui| {
            let mut k = Kit {
                p: crate::design::LIGHT,
                dark: false,
                s: &crate::i18n::EN,
                m: &mut motion,
                keyboard_focus: false,
                interactive: true,
            };
            contents(ui, &mut k, std::slice::from_ref(&s), Instant::now());
        });
        out.textures_delta.clear();
        let texts = out
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => Some((
                    t.galley.text().to_owned(),
                    t.galley.rect.translate(t.pos.to_vec2()),
                )),
                _ => None,
            })
            .collect();
        let cmds = out
            .viewport_output
            .into_values()
            .flat_map(|v| v.commands)
            .collect();
        (cmds, texts)
    }

    /// F-UI: minimized (Super+H) comes straight back; hidden / covered asks once per occlusion.
    #[test]
    fn the_banner_cannot_be_put_away() {
        let ctx = egui::Context::default();
        crate::design::install_fonts(&ctx, crate::i18n::Lang::En);
        let restored = |c: &[ViewportCommand]| {
            (
                c.contains(&ViewportCommand::Minimized(false)),
                c.contains(&ViewportCommand::Visible(true)),
            )
        };
        let shown = ViewportInfo {
            minimized: Some(false),
            occluded: Some(false),
            ..Default::default()
        };
        assert_eq!(restored(&frame(&ctx, shown.clone())), (false, false));
        let minimized = ViewportInfo {
            minimized: Some(true),
            ..shown.clone()
        };
        assert_eq!(restored(&frame(&ctx, minimized.clone())), (true, false));
        assert_eq!(
            restored(&frame(&ctx, minimized)),
            (true, false),
            "every frame"
        );
        let occluded = ViewportInfo {
            occluded: Some(true),
            ..shown.clone()
        };
        assert_eq!(restored(&frame(&ctx, occluded.clone())), (false, true));
        assert_eq!(
            restored(&frame(&ctx, occluded.clone())),
            (false, false),
            "once"
        );
        frame(&ctx, shown);
        assert_eq!(
            restored(&frame(&ctx, occluded)),
            (false, true),
            "again later"
        );
    }

    /// F-UI: dragging the banner's text (not a button) moves the undecorated window.
    #[test]
    fn dragging_the_banner_moves_it() {
        let ctx = egui::Context::default();
        crate::design::install_fonts(&ctx, crate::i18n::Lang::En);
        let info = ViewportInfo::default();
        let at = pos2(120.0, 30.0); // the status text
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame_with(&ctx, info.clone(), vec![egui::Event::PointerMoved(at)]);
        let mut cmds = frame_with(&ctx, info.clone(), vec![press(true)]);
        cmds.extend(frame_with(
            &ctx,
            info.clone(),
            vec![egui::Event::PointerMoved(at + vec2(30.0, 0.0))],
        ));
        assert!(cmds.contains(&ViewportCommand::StartDrag), "{cmds:?}");
        frame_with(&ctx, info.clone(), vec![press(false)]);
        // a button press is not a window drag
        let end = pos2(WIDTH - 40.0, 30.0);
        frame_with(&ctx, info.clone(), vec![egui::Event::PointerMoved(end)]);
        let press_end = |pressed| egui::Event::PointerButton {
            pos: end,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        let mut cmds = frame_with(&ctx, info.clone(), vec![press_end(true)]);
        cmds.extend(frame_with(
            &ctx,
            info,
            vec![egui::Event::PointerMoved(end + vec2(-30.0, 0.0))],
        ));
        assert!(!cmds.contains(&ViewportCommand::StartDrag), "{cmds:?}");
    }

    /// Security: a banner dragged (maybe by the remote side) past the monitor edge comes back.
    #[test]
    fn the_banner_stays_on_the_monitor() {
        let ctx = egui::Context::default();
        crate::design::install_fonts(&ctx, crate::i18n::Lang::En);
        let at = |min: Pos2| ViewportInfo {
            outer_rect: Some(Rect::from_min_size(min, vec2(WIDTH, 60.0))),
            monitor_size: Some(vec2(1920.0, 1080.0)),
            ..Default::default()
        };
        let moved = |c: Vec<ViewportCommand>| {
            c.into_iter().find_map(|c| match c {
                ViewportCommand::OuterPosition(p) => Some(p),
                _ => None,
            })
        };
        assert_eq!(moved(frame(&ctx, at(pos2(600.0, 12.0)))), None);
        assert_eq!(
            moved(frame(&ctx, at(pos2(1800.0, -40.0)))),
            Some(pos2(1920.0 - WIDTH, 0.0))
        );
        assert_eq!(
            moved(frame(&ctx, at(pos2(-500.0, 1070.0)))),
            Some(pos2(0.0, 1020.0))
        );
    }

    /// Any monitor will do, also one left of the primary (negative X); never off all of them.
    #[test]
    fn the_banner_stays_on_the_monitor_it_overlaps_most() {
        let left = Rect::from_min_size(pos2(-1280.0, 200.0), vec2(1280.0, 1024.0));
        let primary = Rect::from_min_size(pos2(0.0, 0.0), vec2(1920.0, 1080.0));
        let ms = [primary, left];
        let at =
            |x: f32, y: f32| on_monitor(Rect::from_min_size(pos2(x, y), vec2(WIDTH, 60.0)), &ms);
        assert_eq!(
            at(-900.0, 400.0),
            Some(pos2(-900.0, 400.0)),
            "fully on the left one"
        );
        assert_eq!(at(-400.0, 400.0), Some(pos2(-WIDTH, 400.0)), "mostly left");
        assert_eq!(at(-200.0, 400.0), Some(pos2(0.0, 400.0)), "mostly primary");
        assert_eq!(
            at(-900.0, 100.0),
            Some(pos2(-900.0, 200.0)),
            "above the left one"
        );
        assert_eq!(
            at(-5000.0, -5000.0),
            Some(pos2(-1280.0, 200.0)),
            "off all: the nearest"
        );
        assert_eq!(on_monitor(primary, &[]), None);
        // through a frame: the noted monitors (physical pixels) are used
        let ctx = egui::Context::default();
        crate::design::install_fonts(&ctx, crate::i18n::Lang::En);
        ctx.data_mut(|d| d.insert_temp(monitors_id(), ms.to_vec()));
        let info = ViewportInfo {
            outer_rect: Some(Rect::from_min_size(pos2(-900.0, 400.0), vec2(WIDTH, 60.0))),
            monitor_size: Some(vec2(1280.0, 1024.0)),
            ..Default::default()
        };
        assert!(
            !frame(&ctx, info)
                .iter()
                .any(|c| matches!(c, ViewportCommand::OuterPosition(_))),
            "kept where it is"
        );
    }

    /// Security: a long or crafted peer name never pushes out (or fakes) the state and clock.
    #[test]
    fn a_long_name_never_hides_the_state() {
        let ctx = egui::Context::default();
        crate::design::install_fonts(&ctx, crate::i18n::Lang::En);
        let label = "A very long laptop name that goes on · Viewing only · 00:00 and on and on";
        for (width, wrapped) in [(720.0, false), (600.0, true)] {
            let (_, texts) = frame_full(
                &ctx,
                ViewportInfo::default(),
                vec![],
                label,
                vec2(width, t::BANNER_WRAP_H + t::CONTROL_GAP),
            );
            let find = |s: &str| texts.iter().find(|t| t.0 == s).map(|t| t.1);
            let state = find(if wrapped {
                "Viewing & control"
            } else {
                " · Viewing & control"
            })
            .expect("state in full");
            let clock = texts
                .iter()
                .find(|t| t.0.len() == 5 && t.0.as_bytes()[2] == b':')
                .expect("clock")
                .1;
            assert!(state.max.x <= clock.min.x, "{state:?} {clock:?}");
            let name = texts
                .iter()
                .find(|t| t.0.starts_with("A very"))
                .expect("name");
            assert!(name.0.ends_with('…'), "{}", name.0);
            let quote = find("”").expect("closing quote");
            assert!(quote.min.x >= name.1.max.x - 0.5);
            if wrapped {
                assert!(name.1.min.y >= state.max.y);
            } else {
                assert!(quote.max.x <= state.min.x + 0.5);
            }
        }
    }
}
