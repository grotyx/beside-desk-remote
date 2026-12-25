//! D1 address book (local only, plan-ui §6.4): saved {label, target, last fingerprint} with
//! connect / edit, plus the add/edit sheet. Storage is `rc_store::book`; the app applies
//! [`EditOut`] with a fresh read-modify-write.

use eframe::egui::text::{LayoutJob, TextFormat, TextWrapping};
use eframe::egui::{self, Align2, Id, Key, Rect, Ui, pos2, vec2};
use rc_store::book::{Book, Entry};

use super::home::{Target, avatar, classify};
use super::signin_check;
use super::{Modal, clean_label, modal};
use crate::design::widgets::{self as w, Icon, Kind, Kit};
use crate::design::{self as t};

pub enum DevicesOut {
    Connect(String),
    /// None = add a new entry.
    Edit(Option<Entry>),
    Check(Option<String>),
}

const MAX_LABEL: usize = 64;

pub(crate) fn show(
    ui: &mut Ui,
    k: &mut Kit,
    book: &Result<Book, String>,
    checks: Option<&signin_check::Display<'_>>,
) -> Option<DevicesOut> {
    let full = ui.max_rect();
    let pad = t::page_gutter(full.width());
    let inset = t::card_inset(full.width());
    let x = full.min.x + pad;
    let right = full.max.x - pad;
    let mut out = None;
    let rows = book.as_ref().map_or(0, |b| b.entries.len());
    let add_w = w::text_width(ui, k.s.add_device, t::body_medium()) + 54.0;
    let bulk_w = checks.map_or(0.0, |c| {
        [c.idle_label(), c.busy_label()]
            .into_iter()
            .map(|label| w::text_width(ui, label, t::body_medium()))
            .fold(0.0, f32::max)
            + 28.0
    });
    let title_w = w::text_width(ui, k.s.nav_devices, t::title());
    let stacked =
        checks.is_some() && (full.width() < 540.0 || title_w + add_w + bulk_w + 24.0 > right - x);
    let compact_rows = checks.is_some() && full.width() < 540.0;
    let row_action_top = if compact_rows { 7.0 } else { 16.0 };
    let address_center = if compact_rows { 48.0 } else { 42.0 };
    let status_top = if compact_rows { 59.0 } else { 53.0 };
    let action_top = if stacked { 64.0 } else { 24.0 };
    let desc_top = action_top + t::BUTTON_H + 8.0;
    let desc = checks.map(|c| {
        ui.painter().layout(
            c.description().to_owned(),
            t::helper(),
            k.p.text_secondary,
            right - x,
        )
    });
    let card_top = desc.as_ref().map_or(76.0, |g| desc_top + g.size().y + 12.0);
    let statuses: Vec<_> = match (checks, book) {
        (Some(checks), Ok(b)) => b
            .entries
            .iter()
            .map(|e| {
                let check = checks
                    .unsaved
                    .get(&e.target)
                    .or_else(|| b.signin_checks.get(&e.target))?;
                let (text, dot, lines) = checks.status(check, k);
                let mut job = LayoutJob::single_section(
                    text,
                    TextFormat::simple(t::helper(), k.p.text_secondary),
                );
                job.wrap = TextWrapping {
                    max_width: (right - x - 2.0 * inset - 58.0).max(1.0),
                    max_rows: lines,
                    ..Default::default()
                };
                Some((ui.painter().layout_job(job), dot))
            })
            .collect(),
        _ => Vec::new(),
    };
    let row_h = |i: usize| {
        statuses
            .get(i)
            .and_then(Option::as_ref)
            .map_or(t::DEVICE_ROW_H, |(g, _)| {
                t::DEVICE_ROW_H.max(status_top + g.size().y + 8.0)
            })
    };
    let card_h = if rows == 0 {
        112.0
    } else {
        (0..rows).map(row_h).sum::<f32>() + 16.0
    };
    egui::ScrollArea::vertical()
        .id_salt("devices_scroll")
        .show(ui, |ui| {
            let (area, _) = ui.allocate_exact_size(
                vec2(full.width(), (card_top + card_h + 24.0).max(full.height())),
                egui::Sense::hover(),
            );
            let y0 = area.min.y;
            let p = k.p;
            let painter = ui.painter().clone();
            painter.text(
                pos2(x, y0 + t::PAGE_TITLE_TOP),
                Align2::LEFT_TOP,
                k.s.nav_devices,
                t::title(),
                p.text_primary,
            );
            let add_x = if stacked {
                x + bulk_w + 8.0
            } else {
                right - add_w
            };
            let ar = Rect::from_min_size(pos2(add_x, y0 + action_top), vec2(add_w, t::BUTTON_H));
            if let Some(checks) = checks {
                let bulk = Rect::from_min_size(
                    pos2(add_x - 8.0 - bulk_w, y0 + action_top),
                    vec2(bulk_w, t::BUTTON_H),
                );
                if w::button(
                    ui,
                    k,
                    Id::unique("book_check_all"),
                    bulk,
                    checks.bulk_label(),
                    Kind::Canvas,
                    rows != 0 && !checks.busy,
                    None,
                )
                .clicked()
                {
                    out = Some(DevicesOut::Check(None));
                }
            }
            if w::button(
                ui,
                k,
                Id::unique("book_add"),
                ar,
                k.s.add_device,
                Kind::Canvas,
                book.is_ok(),
                Some(Icon::Plus),
            )
            .clicked()
            {
                out = Some(DevicesOut::Edit(None));
            }
            if let Some(desc) = &desc {
                let at = pos2(x, y0 + desc_top);
                painter.galley(at, desc.clone(), p.text_secondary);
                note(
                    ui,
                    k,
                    Rect::from_min_size(at, desc.size()),
                    "check_description",
                    desc.text(),
                );
            }
            let card =
                Rect::from_min_max(pos2(x, y0 + card_top), pos2(right, y0 + card_top + card_h));
            w::card(&painter, card, k, t::R_CARD);
            let cx = card.min.x + inset;
            let cr = card.max.x - inset;
            let b = match book {
                Err(e) => {
                    w::draw_icon(
                        &painter,
                        Icon::Warning,
                        Rect::from_min_size(pos2(cx, card.min.y + 26.0), vec2(16.0, 16.0)),
                        p.danger,
                        0.0,
                    );
                    let msg = (k.s.book_error)(e);
                    w::paragraph(
                        &painter,
                        pos2(cx + 26.0, card.min.y + 24.0),
                        &msg,
                        t::body(),
                        p.danger,
                        cr - cx - 26.0,
                    );
                    note(ui, k, card, "book_error", &msg);
                    return;
                }
                Ok(b) => b,
            };
            if b.entries.is_empty() {
                painter.text(
                    pos2(cx, card.min.y + 28.0),
                    Align2::LEFT_TOP,
                    k.s.book_empty,
                    t::body_semibold(),
                    p.text_primary,
                );
                w::paragraph(
                    &painter,
                    pos2(cx, card.min.y + 54.0),
                    k.s.book_empty_body,
                    t::body(),
                    p.text_secondary,
                    cr - cx,
                );
                let msg = format!("{} {}", k.s.book_empty, k.s.book_empty_body);
                note(ui, k, card, "book_empty", &msg);
                return;
            }
            let cols = [p.accent, p.success, p.warning];
            let mut y = card.min.y + 8.0;
            for (i, e) in b.entries.iter().enumerate() {
                let label = clean_label(&e.label, MAX_LABEL);
                let sub = format!(
                    "{} · {}",
                    clean_label(&e.target, 64),
                    match &e.fingerprint {
                        Some(f) => format!("{} {f}", k.s.fingerprint),
                        None => k.s.not_connected_yet.to_owned(),
                    }
                );
                avatar(
                    &painter,
                    Rect::from_min_size(pos2(cx, y + 15.0), vec2(34.0, 34.0)),
                    k,
                    &label,
                    cols[i % 3],
                );
                let eb = Rect::from_min_size(
                    pos2(cr - t::COMPACT_H, y + row_action_top),
                    egui::Vec2::splat(t::COMPACT_H),
                );
                let check_rect = eb.translate(vec2(-t::COMPACT_H - 8.0, 0.0));
                let trailing_x = if checks.is_some() {
                    check_rect.min.x
                } else {
                    eb.min.x
                };
                let cw = w::text_width(ui, k.s.connect, t::body_medium()) + 28.0;
                let cb = Rect::from_min_size(
                    pos2(trailing_x - 8.0 - cw, y + row_action_top),
                    vec2(cw, t::COMPACT_H),
                );
                let tx = cx + 46.0;
                let text_w = cb.min.x - tx - 8.0;
                let address_w = if compact_rows { cr - tx } else { text_w };
                w::text_fit(
                    &painter,
                    pos2(tx, y + 22.0),
                    Align2::LEFT_CENTER,
                    &label,
                    t::body_medium(),
                    p.text_primary,
                    text_w,
                );
                w::text_fit(
                    &painter,
                    pos2(tx, y + address_center),
                    Align2::LEFT_CENTER,
                    &sub,
                    t::helper(),
                    p.text_secondary,
                    address_w,
                );
                let row_note = note(
                    ui,
                    k,
                    Rect::from_min_size(pos2(tx, y), vec2(address_w, t::DEVICE_ROW_H)),
                    &format!("row{i}"),
                    &format!("{label}, {sub}"),
                );
                if w::text_width(ui, &sub, t::helper()) > address_w {
                    row_note.on_hover_text(&sub);
                }
                let id = Id::unique(("book_row", i));
                let connect_label = format!("{} {label}", k.s.connect);
                if w::button(
                    ui,
                    k,
                    id.with("c"),
                    cb,
                    k.s.connect,
                    Kind::Secondary,
                    true,
                    None,
                )
                .on_hover_text(&connect_label)
                .clicked()
                {
                    out = Some(DevicesOut::Connect(e.target.clone()));
                }
                if let Some(checks) = checks {
                    let scope = egui::UiBuilder::new().id_salt(id).max_rect(check_rect);
                    let mut action_ui =
                        ui.new_child(if checks.busy { scope.disabled() } else { scope });
                    if w::icon_button(
                        &mut action_ui,
                        k,
                        id.with("check"),
                        check_rect,
                        Icon::Monitor,
                        checks.row_label(),
                        p.text_secondary,
                        0.0,
                    )
                    .clicked()
                    {
                        out = Some(DevicesOut::Check(Some(e.target.clone())));
                    }
                }
                let edit_label = format!("{} {label}", k.s.edit);
                if w::icon_button(
                    ui,
                    k,
                    id.with("e"),
                    eb,
                    Icon::Edit,
                    &edit_label,
                    p.text_secondary,
                    0.0,
                )
                .clicked()
                {
                    out = Some(DevicesOut::Edit(Some(e.clone())));
                }
                if let Some(Some((status, dot))) = statuses.get(i) {
                    let at = pos2(tx + 12.0, y + status_top);
                    painter.circle_filled(
                        pos2(tx + 4.0, at.y + t::HELP_LINE / 2.0),
                        t::STATUS_DOT_R,
                        *dot,
                    );
                    painter.galley(at, status.clone(), p.text_secondary);
                    let resp = note(
                        ui,
                        k,
                        Rect::from_min_size(at, status.size()),
                        &format!("check{i}"),
                        status.text(),
                    );
                    if status.elided {
                        resp.on_hover_text(status.text());
                    }
                }
                y += row_h(i);
                if i + 1 < b.entries.len() {
                    w::hline(&painter, tx, cr, y, &p);
                }
            }
        });
    out
}

/// Painted text for screen readers.
fn note(ui: &Ui, k: &Kit, rect: Rect, id: &str, text: &str) -> egui::Response {
    let resp = ui.interact(rect, Id::unique(("book_note", id)), egui::Sense::hover());
    w::a11y(&resp, k, || {
        egui::WidgetInfo::labeled(egui::Role::Label, true, text)
    });
    resp
}

pub struct EditSheet {
    pub modal: Modal,
    orig: Option<Entry>,
    label: String,
    target: String,
    error: Option<String>,
    focus: bool,
}

pub enum EditOut {
    Cancel,
    /// Replace `orig` (or add when None) with `new`.
    Save {
        orig: Option<Entry>,
        new: Entry,
    },
    Delete(Entry),
}

impl EditSheet {
    pub fn new(orig: Option<Entry>) -> Self {
        let (label, target) = orig
            .as_ref()
            .map_or_else(Default::default, |e| (e.label.clone(), e.target.clone()));
        Self {
            modal: Modal::new("book_edit", 360.0),
            orig,
            label,
            target,
            error: None,
            focus: true,
        }
    }
    pub fn set_error(&mut self, e: String) {
        self.error = Some(e);
    }
}

/// Stored form of a typed target: a ShortId in canonical "123 456 789", else trimmed.
pub fn normalize_target(s: &str) -> Option<String> {
    match classify(s)? {
        Target::Id => rc_core::ShortId::parse(s).map(|id| id.to_string()),
        Target::Ip | Target::Host => Some(s.trim().to_owned()),
        Target::Code => rc_core::ConnectCode::parse(s).map(|c| c.encode()),
    }
}

/// Returns (still visible, action).
pub fn show_sheet(ui: &mut Ui, k: &mut Kit, sheet: &mut EditSheet) -> (bool, Option<EditOut>) {
    let mut out = None;
    if sheet.modal.open && ui.input(|i| i.key_pressed(Key::Escape)) {
        out = Some(EditOut::Cancel);
    }
    let EditSheet {
        modal: m,
        orig,
        label,
        target,
        error,
        focus,
    } = sheet;
    let visible = modal(ui, k, m, 460.0, |ui, k, rect| {
        let p = k.p;
        let painter = ui.painter().clone();
        let pad = t::DIALOG_INSET;
        let x = rect.min.x + pad;
        let right = rect.max.x - pad;
        let mut y = rect.min.y + pad;
        let title = if orig.is_some() {
            k.s.edit_device
        } else {
            k.s.add_device
        };
        let tr = painter.text(
            pos2(x, y),
            Align2::LEFT_TOP,
            title,
            t::section(),
            p.text_primary,
        );
        let tresp = ui.interact(
            tr,
            Id::unique("book_title"),
            egui::Sense::focusable_noninteractive(),
        );
        w::a11y(&tresp, k, || {
            egui::WidgetInfo::labeled(egui::Role::Heading, true, title)
        });
        y += 24.0 + 20.0;

        let name_ok = !label.trim().is_empty();
        let norm = normalize_target(target);
        for (i, (lbl, hint, buf, bad)) in [
            (
                k.s.name,
                k.s.name_hint,
                &mut *label,
                error.is_some() && !name_ok,
            ),
            (
                k.s.target,
                k.s.hint_id,
                &mut *target,
                error.is_some() && norm.is_none(),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            painter.text(
                pos2(x, y),
                Align2::LEFT_TOP,
                lbl,
                t::helper_medium(),
                p.text_secondary,
            );
            y += 22.0;
            let f = Rect::from_min_size(pos2(x, y), vec2(right - x, t::BUTTON_H_LARGE));
            let resp = w::text_field(
                ui,
                k,
                Id::unique(("book_field", i)),
                f,
                buf,
                lbl,
                hint,
                t::body(),
                1,
                bad,
            );
            if i == 0 && *focus && k.interactive {
                resp.request_focus();
                *focus = false;
            }
            y += t::BUTTON_H_LARGE + 14.0;
        }
        let (msg, col) = match (&*error, norm.is_some()) {
            (Some(e), _) => (e.as_str(), p.danger),
            (None, true) => (k.s.book_note, p.text_secondary),
            (None, false) => (k.s.detect_empty, p.text_secondary),
        };
        let mh = w::paragraph(&painter, pos2(x, y - 4.0), msg, t::helper(), col, right - x);
        note(
            ui,
            k,
            Rect::from_min_size(pos2(x, y - 4.0), vec2(right - x, mh)),
            "sheet_msg",
            msg,
        );
        y += mh + 20.0;

        let sw = w::text_width(ui, k.s.save, t::body_medium()).max(48.0) + 40.0;
        let sr = Rect::from_min_size(pos2(right - sw, y), vec2(sw, t::BUTTON_H_LARGE));
        let cw = w::text_width(ui, k.s.cancel, t::body_medium()).max(48.0) + 40.0;
        let cr = Rect::from_min_size(pos2(sr.min.x - 10.0 - cw, y), vec2(cw, t::BUTTON_H_LARGE));
        if let Some(o) = orig.as_ref() {
            let dw = w::text_width(ui, k.s.delete, t::body_medium()).max(48.0) + 40.0;
            let dr = Rect::from_min_size(pos2(x, y), vec2(dw, t::BUTTON_H_LARGE));
            if w::button(
                ui,
                k,
                Id::unique("book_delete"),
                dr,
                k.s.delete,
                Kind::Destructive,
                true,
                None,
            )
            .clicked()
            {
                out = Some(EditOut::Delete(o.clone()));
            }
        }
        if w::button(
            ui,
            k,
            Id::unique("book_cancel"),
            cr,
            k.s.cancel,
            Kind::Secondary,
            true,
            None,
        )
        .clicked()
        {
            out = Some(EditOut::Cancel);
        }
        if w::button(
            ui,
            k,
            Id::unique("book_save"),
            sr,
            k.s.save,
            Kind::Primary,
            true,
            None,
        )
        .clicked()
        {
            match (name_ok, &norm) {
                (true, Some(tg)) => {
                    out = Some(EditOut::Save {
                        orig: orig.clone(),
                        new: Entry {
                            label: label.trim().chars().take(MAX_LABEL).collect(),
                            target: tg.clone(),
                            // a changed target is a different device until it connects again
                            fingerprint: orig
                                .as_ref()
                                .filter(|o| &o.target == tg)
                                .and_then(|o| o.fingerprint.clone()),
                        },
                    })
                }
                (false, _) => *error = Some(k.s.name_empty.to_owned()),
                (true, None) => *error = Some(k.s.detect_bad.to_owned()),
            }
        }
        y + t::BUTTON_H_LARGE + pad - rect.min.y
    });
    (visible, out)
}

/// Apply a sheet result to the book. Entries are matched by value, not index, because the
/// book is re-read from disk before every change.
pub fn apply(b: &mut Book, out: &EditOut) {
    match out {
        EditOut::Cancel => {}
        EditOut::Save { orig, new } => match orig
            .as_ref()
            .and_then(|o| b.entries.iter().position(|e| e == o))
        {
            Some(i) => b.entries[i] = new.clone(),
            None => b.entries.push(new.clone()),
        },
        EditOut::Delete(o) => b.entries.retain(|e| e != o),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crud_by_value() {
        let mut b = Book::default();
        let e = |l: &str, t: &str| Entry {
            label: l.into(),
            target: t.into(),
            fingerprint: None,
        };
        apply(
            &mut b,
            &EditOut::Save {
                orig: None,
                new: e("a", "1.2.3.4"),
            },
        );
        apply(
            &mut b,
            &EditOut::Save {
                orig: None,
                new: e("b", "123 456 789"),
            },
        );
        apply(
            &mut b,
            &EditOut::Save {
                orig: Some(e("a", "1.2.3.4")),
                new: e("A", "1.2.3.4"),
            },
        );
        assert_eq!(b.entries, [e("A", "1.2.3.4"), e("b", "123 456 789")]);
        apply(&mut b, &EditOut::Delete(e("b", "123 456 789")));
        assert_eq!(b.entries, [e("A", "1.2.3.4")]);
        assert_eq!(
            normalize_target("123-456-789").as_deref(),
            Some("123 456 789")
        );
        assert_eq!(normalize_target("nope nope"), None);
    }
}
