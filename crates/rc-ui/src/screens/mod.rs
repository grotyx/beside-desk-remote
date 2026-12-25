//! M1 screens (PLAN.md §7.4): H1 Home, C1 connect sheet, A1 consent sheet, B1 session banner.
//! M2 (U2): sidebar, D1 address book, L1 history, S1 settings.

pub mod banner;
pub mod connect;
pub mod consent;
pub mod devices;
pub mod display;
pub mod history;
pub mod home;
pub mod nav;
pub mod security;
pub mod settings;
pub(crate) mod signin_check;
pub mod ts_access;

use eframe::egui::{
    self, Area, CornerRadius, Id, LayerId, Order, Rect, Sense, Ui, emath::TSTransform, vec2,
};

use crate::design::{self as t, widgets::Kit};
use crate::motion::{EASE_ENTER, EASE_EXIT, SPRING_SOFT};

/// Dialog presentation state. Semantics (open/closed) change instantly; motion follows.
pub struct Modal {
    pub open: bool,
    fresh: bool,
    /// Content-driven height (wrapping differs per language), applied next frame.
    height: f32,
    id: &'static str,
}

impl Modal {
    pub fn new(id: &'static str, height: f32) -> Self {
        Self {
            open: true,
            fresh: true,
            height,
            id,
        }
    }
}

/// Scrim + sheet: dim 120 ms, surface y 8→0 and scale 0.98→1 on `spring-soft`, opacity
/// `ease-enter`; exit 120 ms. While closing it is drawn but not interactive and absent
/// from the accessibility tree. `content` returns the height it needs.
/// Returns false once fully hidden.
pub fn modal(
    ui: &mut Ui,
    k: &mut Kit,
    m: &mut Modal,
    width: f32,
    content: impl FnOnce(&mut Ui, &mut Kit, Rect) -> f32,
) -> bool {
    let screen = ui.ctx().content_rect();
    let (pos_id, alpha_id, dim_id) = (
        Id::unique((m.id, "pos")),
        Id::unique((m.id, "alpha")),
        Id::unique((m.id, "dim")),
    );
    if m.fresh {
        m.fresh = false;
        for id in [pos_id, alpha_id, dim_id] {
            k.m.set(id, 0.0);
        }
    }
    let target = if m.open { 1.0 } else { 0.0 };
    let pres = k.m.spring(pos_id, target, SPRING_SOFT);
    let alpha = k.m.tween(
        alpha_id,
        target,
        if m.open { EASE_ENTER } else { EASE_EXIT },
    );
    let dim = k.m.tween(dim_id, target, (EASE_ENTER.0, 0.120));
    if !m.open && alpha <= 0.0 && dim <= 0.0 {
        return false;
    }

    // scrim blocks pointer input to the page below
    let interactive = m.open;
    Area::new(Id::unique((m.id, "scrim")))
        .order(Order::Middle)
        .fixed_pos(screen.min)
        .show(ui.ctx(), |ui| {
            let sense = if interactive {
                Sense::click()
            } else {
                Sense::hover()
            };
            let (r, _) = ui.allocate_exact_size(screen.size(), sense);
            ui.painter()
                .rect_filled(r, 0, k.p.scrim.gamma_multiply(dim));
        });

    let size = vec2(
        width.min(screen.width() - 32.0),
        m.height.min(screen.height() - 24.0),
    );
    let rect = Rect::from_center_size(screen.center(), size);
    let sheet_id = Id::unique((m.id, "sheet"));
    let (dy, sc) = if k.m.decorative() {
        (8.0 * (1.0 - pres), 0.98 + 0.02 * pres)
    } else {
        (0.0, 1.0)
    };
    let c = rect.center();
    ui.ctx().set_transform_layer(
        LayerId::new(Order::Foreground, sheet_id),
        TSTransform::new(c.to_vec2() * (1.0 - sc) + vec2(0.0, dy), sc),
    );

    let prev = k.interactive;
    k.interactive = interactive;
    Area::new(sheet_id)
        .order(Order::Foreground)
        .fixed_pos(rect.min)
        .interactable(interactive)
        .show(ui.ctx(), |ui| {
            // egui has no group opacity: make the surface opaque early, fade the content.
            surface(ui.painter(), rect, k, (alpha * 2.5).min(1.0));
            ui.multiply_opacity(alpha);
            ui.set_min_size(size);
            m.height = content(ui, k, rect);
        });
    k.interactive = prev;
    true
}

fn surface(painter: &egui::Painter, rect: Rect, k: &Kit, a: f32) {
    let p = k.p;
    let mut sh = t::dialog_shadow(&p, k.dark);
    sh.color = sh.color.gamma_multiply(a);
    painter.add(sh.as_shape(rect, CornerRadius::same(t::R_DIALOG)));
    let border = p
        .border_subtle
        .gamma_multiply(if k.dark { 1.0 } else { 0.6 } * a);
    painter.rect(
        rect,
        CornerRadius::same(t::R_DIALOG),
        p.surface_raised.gamma_multiply(a),
        egui::Stroke::new(1.0, border),
        egui::StrokeKind::Inside,
    );
}

/// Display form of a peer-chosen name: no control, format (bidi, zero-width, tags) or
/// line/paragraph separator characters, whitespace runs as one space, bounded length. The host
/// sanitizes too (rc_proto::sanitize_text); the UI does not trust that alone.
pub fn clean_label(s: &str, max_chars: usize) -> String {
    use unicode_properties::{GeneralCategory as G, UnicodeGeneralCategory};
    let shown = |c: &char| {
        !c.is_control()
            && !matches!(
                c.general_category(),
                G::Format | G::LineSeparator | G::ParagraphSeparator
            )
    };
    let mut out: String = s
        .split_whitespace()
        .map(|w| w.chars().filter(shown).collect::<String>())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_chars + 1)
        .collect();
    if out.chars().count() > max_chars {
        out = out.chars().take(max_chars - 1).collect();
        out.push('…');
    }
    out
}

/// Unix ms as local "2026-11-16 14:20:05".
pub fn local_time(ms: u64) -> String {
    use chrono::TimeZone;
    i64::try_from(ms)
        .ok()
        .and_then(|ms| chrono::Local.timestamp_millis_opt(ms).single())
        .map_or_else(|| "-".into(), |d| d.format("%Y-%m-%d %H:%M:%S").to_string())
}

/// "03:24" or "1:02:03".
pub fn clock_text(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_strips_controls_and_bidi() {
        assert_eq!(clean_label("a\u{202E}b\nc\u{2066}", 16), "ab c");
        assert_eq!(clean_label("abcdef", 4), "abc…");
        assert_eq!(clean_label("abcd", 4), "abcd");
        // SEC-AUTHZ-5: separators, zero-width, BOM, soft hyphen, tags; whitespace runs
        let s = "Dad\u{200B}'s PC\u{2028}Ok\u{2029}\u{FEFF}\u{2060}\u{00AD}\u{E0041} \t x";
        assert_eq!(clean_label(s, 64), "Dad's PC Ok x");
    }

    #[test]
    fn clock() {
        assert_eq!(clock_text(204), "03:24");
        assert_eq!(clock_text(3723), "1:02:03");
    }
}
