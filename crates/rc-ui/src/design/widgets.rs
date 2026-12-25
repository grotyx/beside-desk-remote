//! Thin design-system components on top of egui's painter (ported from spikes/s3-ui).
//! Every interactive component registers AccessKit info (role + label) and draws a
//! visible focus ring after keyboard navigation.

use std::f32::consts::PI;

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Id, Painter, Pos2, Rect, Response, Role, Sense,
    Stroke, StrokeKind, Ui, Vec2, WidgetInfo, epaint::PathShape, pos2, vec2,
};

use super::{self as t, Palette, lerp_color};
use crate::i18n::S;
use crate::motion::{EASE_COLOR, MotionDriver, SPRING_CONTROL};

/// Per-frame bundle handed to screens.
pub struct Kit<'a> {
    pub p: Palette,
    pub dark: bool,
    pub s: &'static S,
    pub m: &'a mut MotionDriver,
    /// `:focus-visible`: rings only after keyboard navigation.
    pub keyboard_focus: bool,
    /// False while a screen is visible but not active (under a modal, or animating
    /// out): no hit-test, no Tab stop, no accessibility node.
    pub interactive: bool,
}

/// Interact only when the owning screen is active.
pub fn interact(ui: &Ui, k: &Kit, rect: Rect, id: Id, sense: Sense) -> Response {
    ui.interact(rect, id, if k.interactive { sense } else { Sense::hover() })
}

/// Register an accessibility node only for the active screen.
pub fn a11y(resp: &Response, k: &Kit, info: impl Fn() -> WidgetInfo) {
    if k.interactive {
        resp.widget_info(|| {
            let mut info = info();
            info.enabled &= resp.enabled();
            info
        });
    }
}

pub fn text_width(ui: &Ui, s: &str, font: FontId) -> f32 {
    ui.painter()
        .layout_no_wrap(s.to_owned(), font, Color32::WHITE)
        .size()
        .x
}

/// Wrapped paragraph; returns height used.
pub fn paragraph(
    painter: &Painter,
    pos: Pos2,
    s: &str,
    font: FontId,
    color: Color32,
    width: f32,
) -> f32 {
    let g = wrapped(painter, s, font, color, width);
    let h = g.size().y;
    painter.galley(pos, g, color);
    h
}

pub fn wrapped(
    painter: &Painter,
    text: &str,
    font: FontId,
    color: Color32,
    width: f32,
) -> std::sync::Arc<egui::Galley> {
    painter.layout_job(wrap_job(painter, text, font, color, width))
}

fn wrap_job(
    painter: &Painter,
    text: &str,
    font: FontId,
    color: Color32,
    width: f32,
) -> egui::text::LayoutJob {
    let line_height = match font.size {
        12.0 => 16.0,
        13.0 => t::HELP_LINE,
        14.0 => t::BODY_LINE,
        17.0 => 24.0,
        24.0 => 30.0,
        28.0 => 34.0,
        _ => painter.fonts_mut(|f| f.row_height(&font)),
    };
    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = width;
    job.append(
        text,
        0.0,
        egui::TextFormat {
            font_id: font,
            color,
            line_height: Some(line_height),
            ..Default::default()
        },
    );
    job
}

/// Digits drawn in fixed-width cells (egui has no `tnum` OpenType feature).
pub fn tabular(
    painter: &Painter,
    pos: Pos2,
    s: &str,
    font: FontId,
    color: Color32,
    group_gap: f32,
) -> Rect {
    let cell = "0123456789"
        .chars()
        .map(|c| {
            painter
                .layout_no_wrap(c.to_string(), font.clone(), color)
                .size()
                .x
        })
        .fold(0.0f32, f32::max);
    let h = painter
        .layout_no_wrap("0".into(), font.clone(), color)
        .size()
        .y;
    let mut x = pos.x;
    for ch in s.chars() {
        if ch == ' ' {
            x += group_gap;
            continue;
        }
        painter.text(
            pos2(x + cell / 2.0, pos.y),
            Align2::CENTER_TOP,
            ch,
            font.clone(),
            color,
        );
        x += cell;
    }
    Rect::from_min_size(pos, vec2(x - pos.x, h))
}

pub fn card(painter: &Painter, rect: Rect, k: &Kit, radius: u8) {
    painter.add(card_shape(rect, k, radius));
}

/// Cards painted after their rows can reserve a painter slot and reuse the same surface.
pub fn card_shape(rect: Rect, k: &Kit, radius: u8) -> egui::Shape {
    egui::Shape::Vec(vec![
        t::card_shadow(k.dark)
            .as_shape(rect, CornerRadius::same(radius))
            .into(),
        egui::Shape::rect_filled(rect, radius, k.p.surface),
        egui::Shape::rect_stroke(
            rect,
            radius,
            Stroke::new(1.0, k.p.border_subtle),
            StrokeKind::Inside,
        ),
    ])
}

fn raised_control(painter: &Painter, rect: Rect, radius: u8, k: &Kit, selected: f32) {
    let shadow = egui::Shadow {
        offset: [0, 1],
        blur: 4,
        spread: 0,
        color: Color32::from_black_alpha(if k.dark { 55 } else { 20 }).gamma_multiply(selected),
    };
    painter.add(shadow.as_shape(rect, CornerRadius::same(radius)));
    painter.rect_filled(rect, radius, k.p.surface_raised.gamma_multiply(selected));
}

pub fn focus_ring(painter: &Painter, rect: Rect, radius: u8, k: &Kit) {
    painter.rect_stroke(
        rect.expand(3.0),
        CornerRadius::same(radius.saturating_add(3)),
        Stroke::new(t::FOCUS_RING, k.p.accent),
        StrokeKind::Outside,
    );
}

fn show_focus(resp: &Response, k: &Kit) -> bool {
    k.keyboard_focus && resp.has_focus()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Primary,
    Secondary,
    Canvas,
    Destructive,
    Danger,
}

/// Rounded button. The hit target never moves or shrinks; press scale affects the
/// background only.
#[allow(clippy::too_many_arguments)]
pub fn button(
    ui: &mut Ui,
    k: &mut Kit,
    id: Id,
    rect: Rect,
    label: &str,
    kind: Kind,
    enabled: bool,
    icon: Option<Icon>,
) -> Response {
    button_ex(ui, k, id, rect, label, kind, enabled, icon, None)
}

/// [`button`] with `progress` (0..1): a fill sweep used by the delayed Allow.
#[allow(clippy::too_many_arguments)]
pub fn button_ex(
    ui: &mut Ui,
    k: &mut Kit,
    id: Id,
    rect: Rect,
    label: &str,
    kind: Kind,
    enabled: bool,
    icon: Option<Icon>,
    progress: Option<f32>,
) -> Response {
    let enabled = enabled && ui.is_enabled();
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let resp = interact(ui, k, rect, id, sense);
    a11y(&resp, k, || {
        WidgetInfo::labeled(Role::Button, enabled, label)
    });

    let hover = k.m.tween(
        id.with("h"),
        if enabled && resp.hovered() { 1.0 } else { 0.0 },
        EASE_COLOR,
    );
    let pressed = enabled && resp.is_pointer_button_down_on();
    let press = k.m.spring(
        id.with("p"),
        if pressed { 1.0 } else { 0.0 },
        SPRING_CONTROL,
    );
    let scale = if enabled && k.m.decorative() {
        1.0 - 0.02 * press
    } else {
        1.0
    };
    let bg = Rect::from_center_size(rect.center(), rect.size() * scale);
    let r = CornerRadius::same(t::R_CONTROL);
    let p = &k.p;
    let painter = ui.painter();

    let (fill, fg, stroke) = match (enabled, kind) {
        (false, _) if progress.is_some() => (p.surface_sunken, p.text_secondary, Stroke::NONE),
        (false, _) => (p.canvas, p.text_tertiary, Stroke::NONE),
        (true, Kind::Primary) => (p.primary_fill, p.on_primary, Stroke::NONE),
        (true, Kind::Danger) => (p.danger, p.on_danger, Stroke::NONE),
        (true, Kind::Secondary) => (p.surface_sunken, p.text_primary, Stroke::NONE),
        (true, Kind::Canvas) => (p.surface, p.text_primary, Stroke::new(1.0, p.border_subtle)),
        (true, Kind::Destructive) => (Color32::TRANSPARENT, p.danger, Stroke::NONE),
    };
    painter.rect(bg, r, fill, stroke, StrokeKind::Inside);
    if let Some(prog) = progress.filter(|&prog| prog < 1.0) {
        let mut clip = bg;
        clip.min.y = bg.max.y - t::CONSENT_PROGRESS_H;
        clip.max.x = bg.min.x + bg.width() * prog.clamp(0.0, 1.0);
        painter.with_clip_rect(clip).rect_filled(bg, r, p.accent);
    }
    if enabled && matches!(kind, Kind::Secondary | Kind::Canvas | Kind::Destructive) {
        let overlay = if kind == Kind::Destructive {
            p.danger_soft
                .gamma_multiply(if pressed { 1.0 } else { hover })
        } else if pressed {
            p.pressed
        } else {
            p.hover.gamma_multiply(hover)
        };
        painter.rect_filled(bg, r, overlay);
    }

    let font = t::body_medium();
    let tw = text_width(ui, label, font.clone());
    let iw = if icon.is_some() { 16.0 + 6.0 } else { 0.0 };
    let x0 = rect.center().x - (tw + iw) / 2.0;
    if let Some(ic) = icon {
        draw_icon(
            painter,
            ic,
            Rect::from_center_size(pos2(x0 + 8.0, rect.center().y), Vec2::splat(16.0)),
            fg,
            0.0,
        );
    }
    painter.text(
        pos2(x0 + iw, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font,
        fg,
    );
    if show_focus(&resp, k) {
        focus_ring(painter, rect, t::R_CONTROL, k);
    }
    resp
}

/// 32x32 icon-only button with an accessible name and tooltip.
#[allow(clippy::too_many_arguments)]
pub fn icon_button(
    ui: &mut Ui,
    k: &mut Kit,
    id: Id,
    rect: Rect,
    icon: Icon,
    a11y_label: &str,
    color: Color32,
    rotation: f32,
) -> Response {
    let resp = interact(ui, k, rect, id, Sense::click());
    a11y(&resp, k, || {
        WidgetInfo::labeled(Role::Button, true, a11y_label)
    });
    let hover = k.m.tween(
        id.with("h"),
        if resp.hovered() { 1.0 } else { 0.0 },
        EASE_COLOR,
    );
    let painter = ui.painter();
    if hover > 0.0 {
        painter.rect_filled(
            rect,
            CornerRadius::same(t::R_CONTROL),
            k.p.hover.gamma_multiply(hover),
        );
    }
    draw_icon(
        painter,
        icon,
        Rect::from_center_size(rect.center(), Vec2::splat(t::UTILITY_ICON)),
        if color == k.p.text_secondary {
            lerp_color(color, k.p.text_primary, hover)
        } else {
            color
        },
        rotation,
    );
    if show_focus(&resp, k) {
        focus_ring(painter, rect, t::R_CONTROL, k);
    }
    resp.on_hover_text(a11y_label)
}

/// macOS-like switch, knob on `spring-control`.
pub fn toggle(
    ui: &mut Ui,
    k: &mut Kit,
    id: Id,
    rect: Rect,
    on: &mut bool,
    enabled: bool,
    label: &str,
) -> Response {
    let enabled = enabled && ui.is_enabled();
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let hit = Rect::from_center_size(
        rect.center(),
        vec2(rect.width(), rect.height().max(t::BUTTON_H)),
    );
    let resp = interact(ui, k, hit, id, sense);
    if resp.clicked() {
        *on = !*on;
    }
    let v = *on;
    a11y(&resp, k, || {
        WidgetInfo::selected(Role::Switch, enabled, v, label)
    });
    let x =
        k.m.spring(id.with("k"), if v { 1.0 } else { 0.0 }, SPRING_CONTROL);
    let track = Rect::from_min_size(
        pos2(
            rect.max.x - t::SWITCH_W,
            rect.center().y - t::SWITCH_H / 2.0,
        ),
        vec2(t::SWITCH_W, t::SWITCH_H),
    );
    let p = &k.p;
    let fill = lerp_color(p.toggle_off, p.toggle_on, x);
    let fill = if resp.is_pointer_button_down_on() {
        fill.gamma_multiply(0.8)
    } else {
        fill
    };
    let a = if enabled { 1.0 } else { 0.45 };
    let painter = ui.painter();
    painter.rect_filled(track, CornerRadius::same(11), fill.gamma_multiply(a));
    let knob = pos2(
        track.min.x + t::SWITCH_H / 2.0 + (t::SWITCH_W - t::SWITCH_H) * x,
        track.center().y,
    );
    painter.circle_filled(
        knob + vec2(0.0, 1.0),
        t::SWITCH_KNOB / 2.0,
        Color32::from_black_alpha(30).gamma_multiply(a),
    );
    painter.circle_filled(knob, t::SWITCH_KNOB / 2.0, Color32::WHITE.gamma_multiply(a));
    if show_focus(&resp, k) {
        focus_ring(painter, track, 11, k);
    }
    resp
}

/// Segmented control (ported from spikes/s3-ui). The indicator slides on `spring-control`;
/// labels stay fixed. An option with `Some(reason)` is disabled: skipped by the pointer and
/// by Tab, with the reason as tooltip and in its accessible name ("`group`: option").
/// Returns true when the selection changed.
pub fn segmented(
    ui: &mut Ui,
    k: &mut Kit,
    id: Id,
    rect: Rect,
    group: &str,
    options: &[(&str, Option<&str>)],
    selected: &mut usize,
) -> bool {
    segmented_with_track(
        ui,
        k,
        id,
        rect,
        group,
        options,
        selected,
        k.p.surface_sunken,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn segmented_with_track(
    ui: &mut Ui,
    k: &mut Kit,
    id: Id,
    rect: Rect,
    group: &str,
    options: &[(&str, Option<&str>)],
    selected: &mut usize,
    track: Color32,
) -> bool {
    let p = k.p;
    let painter = ui.painter().clone();
    painter.rect_filled(rect, t::R_CONTROL, track);
    let w = (rect.width() - 2.0 * t::INSET) / options.len() as f32;
    let x = k.m.spring(id.with("ind"), *selected as f32, SPRING_CONTROL);
    let cell = |i: f32| {
        Rect::from_min_size(
            pos2(rect.min.x + t::INSET + w * i, rect.min.y + t::INSET),
            vec2(w, rect.height() - 2.0 * t::INSET),
        )
    };
    let ind = cell(x);
    raised_control(&painter, ind, t::R_THUMB, k, 1.0);
    painter.rect_stroke(
        ind,
        t::R_THUMB,
        Stroke::new(1.0, p.border_subtle),
        StrokeKind::Inside,
    );
    let before = *selected;
    for (i, (opt, reason)) in options.iter().enumerate() {
        let r = cell(i as f32);
        let enabled = reason.is_none() && ui.is_enabled();
        let sense = if enabled {
            Sense::click()
        } else {
            Sense::hover()
        };
        let resp = interact(ui, k, r, id.with(i), sense);
        let sel = *selected == i;
        let name = match reason {
            None => format!("{group}: {opt}"),
            Some(why) => format!("{group}: {opt}. {why}"),
        };
        a11y(&resp, k, || {
            WidgetInfo::selected(Role::Tab, enabled, sel, &name)
        });
        let resp = match reason {
            Some(why) => resp.on_hover_text(*why),
            None => resp,
        };
        if resp.clicked() {
            *selected = i;
        }
        let pressed = enabled && resp.is_pointer_button_down_on();
        let hover = k.m.tween(
            id.with(("hover", i)),
            if enabled && !sel && resp.hovered() {
                1.0
            } else {
                0.0
            },
            EASE_COLOR,
        );
        let col = if !enabled {
            p.text_tertiary
        } else if pressed {
            p.text_primary
        } else if sel && (x - i as f32).abs() < 0.01 {
            p.accent
        } else if sel {
            p.text_primary
        } else {
            p.text_secondary
        };
        let font = if sel { t::body_medium() } else { t::body() };
        if pressed {
            painter.rect_filled(r, t::R_THUMB, p.pressed);
        } else if enabled && !sel {
            painter.rect_filled(r, t::R_THUMB, p.hover.gamma_multiply(hover));
        }
        let mut job = wrap_job(&painter, opt, font, col, r.width() - t::CONTROL_GAP);
        job.halign = egui::Align::Center;
        let galley = painter.layout_job(job);
        let pos = r.center() - vec2(0.0, galley.size().y / 2.0);
        painter.with_clip_rect(r).galley(pos, galley, col);
        if show_focus(&resp, k) {
            focus_ring(&painter, r, 6, k);
        }
    }
    *selected != before
}

pub fn segmented_height(ui: &Ui, width: f32, labels: &[&str], min: f32) -> f32 {
    let width = ((width - 2.0 * t::INSET) / labels.len() as f32 - t::CONTROL_GAP).max(1.0);
    labels
        .iter()
        .flat_map(|label| {
            [t::body(), t::body_medium()].map(|font| {
                wrapped(ui.painter(), label, font, Color32::WHITE, width)
                    .size()
                    .y
            })
        })
        .fold(min - t::COMPACT_PAD, f32::max)
        + t::COMPACT_PAD
}

/// (index, icon, name, why disabled, status dot)
pub type Tile<'a> = (usize, Icon, &'a str, Option<&'a str>, Option<Color32>);

/// Feedback shared by clickable list rows and disclosure controls.
pub fn row_feedback(ui: &Ui, k: &Kit, response: &Response) {
    let p = k.p;
    if response.is_pointer_button_down_on() {
        ui.painter()
            .rect_filled(response.rect, t::R_CONTROL, p.pressed);
    } else if response.hovered() {
        ui.painter()
            .rect_filled(response.rect, t::R_CONTROL, p.hover);
    }
    if show_focus(response, k) {
        focus_ring(ui.painter(), response.rect, t::R_CONTROL, k);
    }
}

pub fn disclosure(
    ui: &Ui,
    k: &mut Kit,
    id: Id,
    rect: Rect,
    label: &str,
    expanded: bool,
) -> Response {
    let response = interact(ui, k, rect, id, Sense::click());
    row_feedback(ui, k, &response);
    ui.painter().text(
        rect.left_center(),
        Align2::LEFT_CENTER,
        label,
        t::body_medium(),
        k.p.text_primary,
    );
    let turn = k.m.spring(
        id.with("chevron"),
        if expanded { 1.0 } else { 0.0 },
        SPRING_CONTROL,
    );
    draw_icon(
        ui.painter(),
        Icon::ChevronRight,
        Rect::from_center_size(rect.right_center() - vec2(8.0, 0.0), Vec2::splat(16.0)),
        k.p.text_secondary,
        turn * std::f32::consts::FRAC_PI_2,
    );
    a11y(&response, k, || {
        WidgetInfo::labeled(Role::Button, true, label)
    });
    if k.interactive {
        ui.ctx()
            .accesskit_node_builder(response.id, |node| node.set_expanded(expanded));
    }
    response
}

#[allow(clippy::too_many_arguments)]
pub fn dropdown(
    ui: &Ui,
    k: &Kit,
    id: Id,
    rect: Rect,
    label: &str,
    selected: &str,
    options: &[&str],
    enabled: bool,
) -> Option<usize> {
    let enabled = enabled && ui.is_enabled();
    let response = interact(
        ui,
        k,
        rect,
        id,
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let p = k.p;
    field_surface(ui.painter(), k, rect, false, response.has_focus());
    if enabled && response.is_pointer_button_down_on() {
        ui.painter().rect_filled(rect, t::R_CONTROL, p.pressed);
    }
    let color = if enabled {
        p.text_primary
    } else {
        p.text_tertiary
    };
    text_fit(
        ui.painter(),
        rect.left_center() + vec2(12.0, 0.0),
        Align2::LEFT_CENTER,
        selected,
        t::body(),
        color,
        rect.width() - 38.0,
    );
    draw_icon(
        ui.painter(),
        Icon::ChevronRight,
        Rect::from_center_size(rect.right_center() - vec2(16.0, 0.0), Vec2::splat(14.0)),
        color,
        std::f32::consts::FRAC_PI_2,
    );
    a11y(&response, k, || {
        WidgetInfo::labeled(Role::ComboBox, enabled, label)
    });
    let popup_id = id.with("options");
    if k.interactive {
        let expanded = egui::Popup::is_id_open(ui.ctx(), popup_id);
        ui.ctx().accesskit_node_builder(response.id, |node| {
            node.set_value(selected);
            node.set_expanded(expanded);
        });
    }
    if !enabled || !k.interactive {
        egui::Popup::close_id(ui.ctx(), popup_id);
        return None;
    }
    let mut picked = None;
    let frame = egui::Frame::popup(ui.style())
        .fill(p.surface_raised)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(t::R_CONTROL)
        .inner_margin(t::TEXT_GAP)
        .shadow(t::card_shadow(k.dark));
    let inner_width = (rect.width() - frame.total_margin().sum().x).max(1.0);
    egui::Popup::from_toggle_button_response(&response)
        .id(popup_id)
        .width(rect.width())
        .gap(t::TEXT_GAP)
        .frame(frame)
        .show(|ui| {
            ui.set_width(inner_width);
            egui::ScrollArea::vertical()
                .max_height(250.0)
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for (index, option) in options.iter().enumerate() {
                        let (row, _) = ui.allocate_exact_size(
                            vec2(ui.available_width(), t::MENU_ROW_H),
                            Sense::hover(),
                        );
                        let resp = interact(ui, k, row, id.with(index), Sense::click());
                        let active = selected == *option;
                        if active {
                            ui.painter().rect_filled(row, t::R_CONTROL, p.accent_soft);
                        }
                        row_feedback(ui, k, &resp);
                        text_fit(
                            ui.painter(),
                            row.left_center() + vec2(10.0, 0.0),
                            Align2::LEFT_CENTER,
                            option,
                            t::body(),
                            p.text_primary,
                            row.width() - 20.0,
                        );
                        a11y(&resp, k, || {
                            WidgetInfo::selected(Role::ListBoxOption, true, active, *option)
                        });
                        if resp.clicked() {
                            picked = Some(index);
                            egui::Popup::close_id(ui.ctx(), popup_id);
                            response.request_focus();
                        }
                    }
                });
        });
    picked
}

/// One choice of a few, as tiles (icon over name): `options` are (index, icon, name, why
/// disabled, status dot) drawn left to right; `selected` holds the index. Tabs to AccessKit
/// like `segmented`. -> true when the user picked one.
#[allow(clippy::too_many_arguments)]
pub fn choice_tiles(
    ui: &mut Ui,
    k: &mut Kit,
    id: Id,
    rect: Rect,
    group: &str,
    options: &[Tile<'_>],
    selected: &mut usize,
) -> bool {
    let p = k.p;
    let painter = ui.painter().clone();
    let gap = t::CONTROL_GAP;
    let n = options.len() as f32;
    let w = (rect.width() - gap * (n - 1.0)) / n;
    // a click on the tile already selected counts too (it confirms the choice)
    let mut picked = false;
    for (slot, &(i, icon, opt, reason, dot)) in options.iter().enumerate() {
        let r = Rect::from_min_size(
            pos2(rect.min.x + (w + gap) * slot as f32, rect.min.y),
            vec2(w, rect.height()),
        );
        let enabled = reason.is_none();
        let sense = if enabled {
            Sense::click()
        } else {
            Sense::hover()
        };
        let resp = interact(ui, k, r, id.with(i), sense);
        let sel = *selected == i;
        let name = match reason {
            None => format!("{group}: {opt}"),
            Some(why) => format!("{group}: {opt}. {why}"),
        };
        a11y(&resp, k, || {
            WidgetInfo::selected(Role::Tab, enabled, sel, &name)
        });
        let resp = match reason {
            Some(why) => resp.on_hover_text(why),
            None => resp,
        };
        if resp.clicked() {
            *selected = i;
            picked = true;
        }
        let hov = k.m.tween(
            id.with(("hov", i)),
            if resp.hovered() && enabled && !sel {
                1.0
            } else {
                0.0
            },
            EASE_COLOR,
        );
        let radius = CornerRadius::same(t::R_CONTROL + 2);
        if sel {
            painter.rect_filled(r.shrink(t::INSET), t::R_CONTROL, p.accent_soft);
        }
        if enabled && resp.is_pointer_button_down_on() {
            painter.rect_filled(r, radius, p.pressed);
        } else if enabled && !sel && hov > 0.0 {
            painter.rect_filled(r, radius, p.hover.gamma_multiply(hov));
        }
        let fg = if !enabled {
            p.text_tertiary
        } else if sel && !resp.is_pointer_button_down_on() {
            p.accent
        } else if resp.is_pointer_button_down_on() {
            p.text_primary
        } else {
            p.text_secondary
        };
        let ic = Rect::from_center_size(pos2(r.center().x, r.min.y + 20.0), vec2(18.0, 18.0));
        draw_icon(&painter, icon, ic, fg, 0.0);
        let col = match (enabled, sel) {
            (false, _) => p.text_tertiary,
            (true, true) => p.text_primary,
            (true, false) => p.text_secondary,
        };
        let font = if sel { t::helper_medium() } else { t::helper() };
        painter.with_clip_rect(r.shrink(4.0)).text(
            pos2(r.center().x, r.max.y - 14.0),
            Align2::CENTER_CENTER,
            opt,
            font,
            col,
        );
        if let Some(c) = dot {
            let at = pos2(r.max.x - 10.0, r.min.y + 10.0);
            painter.circle_filled(at, t::STATUS_DOT_R, c);
        }
        if show_focus(&resp, k) {
            focus_ring(&painter, r, t::R_CONTROL + 2, k);
        }
    }
    picked
}

pub fn field_surface(painter: &Painter, k: &Kit, rect: Rect, invalid: bool, focused: bool) {
    let p = k.p;
    painter.rect(
        rect,
        t::R_CONTROL,
        p.surface_sunken,
        Stroke::new(1.0, p.border_subtle),
        StrokeKind::Inside,
    );
    if invalid || focused {
        let color = if invalid { p.danger } else { p.accent };
        painter.rect_stroke(
            rect.expand(1.0),
            t::R_CONTROL + 1,
            Stroke::new(t::FOCUS_RING, color),
            StrokeKind::Outside,
        );
    }
}

/// A single- or multi-line field with the shared focus and validation rings.
#[allow(clippy::too_many_arguments)]
pub fn text_field(
    ui: &mut Ui,
    k: &mut Kit,
    id: Id,
    rect: Rect,
    text: &mut String,
    label: &str,
    hint: &str,
    font: FontId,
    lines: usize,
    invalid: bool,
) -> Response {
    let p = k.p;
    let has_focus = ui.memory(|m| m.has_focus(id)) && k.interactive && ui.is_enabled();
    field_surface(ui.painter(), k, rect, invalid, has_focus);
    let hint = eframe::egui::RichText::new(hint)
        .font(t::body())
        .color(p.text_tertiary);
    let te = if lines > 1 {
        eframe::egui::TextEdit::multiline(text)
            .desired_rows(lines)
            .char_limit(2048)
    } else {
        eframe::egui::TextEdit::singleline(text)
            .char_limit(255)
            .align(Align2::LEFT_CENTER)
    };
    let te = te
        .id(id)
        .frame(eframe::egui::Frame::NONE)
        .font(font)
        .text_color(p.text_primary)
        .hint_text(hint)
        .interactive(k.interactive && ui.is_enabled());
    let inner = if lines > 1 {
        rect.shrink2(vec2(12.0, 8.0))
    } else {
        rect.shrink2(vec2(14.0, 4.0))
    };
    let resp = ui.put(inner, te);
    a11y(&resp, k, || {
        WidgetInfo::labeled(Role::TextInput, true, label)
    });
    resp
}

pub fn pill(
    painter: &Painter,
    ui: &Ui,
    pos: Pos2,
    label: &str,
    fg: Color32,
    bg: Color32,
    dot: bool,
) -> Rect {
    let font = t::helper_medium();
    let tw = text_width(ui, label, font.clone());
    let pad = 10.0;
    let dw = if dot { 12.0 } else { 0.0 };
    let r = Rect::from_min_size(pos, vec2(tw + pad * 2.0 + dw, 24.0));
    painter.rect_filled(r, CornerRadius::same(12), bg);
    if dot {
        painter.circle_filled(pos2(r.min.x + pad + 3.0, r.center().y), 3.5, fg);
    }
    painter.text(
        pos2(r.min.x + pad + dw, r.center().y),
        Align2::LEFT_CENTER,
        label,
        font,
        fg,
    );
    r
}

/// One line of text cut with "…" at `max_w`, so a long translation never runs under a control.
pub fn text_fit(
    painter: &Painter,
    pos: Pos2,
    align: Align2,
    text: &str,
    font: FontId,
    color: Color32,
    max_w: f32,
) -> Rect {
    use eframe::egui::text::{LayoutJob, TextFormat, TextWrapping};
    let mut job = LayoutJob::single_section(text.to_owned(), TextFormat::simple(font, color));
    job.wrap = TextWrapping {
        max_width: max_w.max(1.0),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    let galley = painter.layout_job(job);
    let rect = align.anchor_size(pos, galley.size());
    painter.galley(rect.min, galley, color);
    rect
}

pub fn pill_width(ui: &Ui, label: &str) -> f32 {
    text_width(ui, label, t::helper_medium()) + 32.0
}

pub fn hline(painter: &Painter, x0: f32, x1: f32, y: f32, p: &t::Palette) {
    let scale = painter.pixels_per_point();
    let snap = |v: f32| (v * scale).round() / scale;
    painter.rect_filled(
        Rect::from_min_max(
            pos2(snap(x0), snap(y)),
            pos2(snap(x1), snap(y) + 1.0 / scale),
        ),
        0,
        p.divider,
    );
}

// ---------------------------------------------------------------- icons
// 16 px line icons drawn with the painter (no icon font licence to track).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    Copy,
    Refresh,
    Eye,
    EyeOff,
    Check,
    ChevronRight,
    Shield,
    Warning,
    Info,
    Monitor,
    Pause,
    Play,
    Speaker,
    SpeakerMuted,
    Home,
    History,
    Sliders,
    Plus,
    Edit,
    /// Three linked devices: a private network (the Tailscale tab).
    Network,
    /// A number sign: connect by ID.
    Hash,
}

fn arc_points(c: Pos2, r: f32, a0: f32, a1: f32, n: usize) -> Vec<Pos2> {
    (0..=n)
        .map(|i| {
            let a = a0 + (a1 - a0) * i as f32 / n as f32;
            c + vec2(a.cos(), a.sin()) * r
        })
        .collect()
}

pub fn draw_icon(painter: &Painter, icon: Icon, rect: Rect, color: Color32, rotation: f32) {
    let s = rect.width() / 16.0; // design grid 16
    let st = Stroke::new(t::ICON_STROKE * s.clamp(1.0, 1.25), color);
    let o = rect.min;
    let p = |x: f32, y: f32| o + vec2(x * s, y * s);
    let c = rect.center();
    let rot = |q: Pos2| {
        if rotation == 0.0 {
            return q;
        }
        let d = q - c;
        let (sn, cs) = rotation.sin_cos();
        c + vec2(d.x * cs - d.y * sn, d.x * sn + d.y * cs)
    };
    let line = |pts: Vec<Pos2>| {
        painter.add(PathShape::line(pts.into_iter().map(rot).collect(), st));
    };
    match icon {
        Icon::Copy => {
            painter.rect_stroke(
                Rect::from_min_max(p(5.5, 5.5), p(14.0, 14.0)),
                CornerRadius::same((2.0 * s) as u8),
                st,
                StrokeKind::Middle,
            );
            line(vec![
                p(10.5, 3.0),
                p(10.5, 2.0),
                p(2.0, 2.0),
                p(2.0, 10.5),
                p(3.0, 10.5),
            ]);
        }
        Icon::Refresh => {
            let pts = arc_points(c, 5.5 * s, -PI * 0.35, PI * 1.45, 28);
            let end = pts[pts.len() - 1];
            line(pts);
            let a = PI * 1.45;
            let tangent = vec2(-a.sin(), a.cos());
            let normal = vec2(a.cos(), a.sin());
            line(vec![
                end + (tangent * -2.5 + normal * 2.5) * s,
                end,
                end + (tangent * -2.5 - normal * 2.5) * s,
            ]);
        }
        Icon::Eye | Icon::EyeOff => {
            line(arc_points(
                pos2(c.x, c.y + 5.0 * s),
                8.0 * s,
                -PI * 0.82,
                -PI * 0.18,
                16,
            ));
            line(arc_points(
                pos2(c.x, c.y - 5.0 * s),
                8.0 * s,
                PI * 0.18,
                PI * 0.82,
                16,
            ));
            painter.circle_stroke(c, 2.2 * s, st);
            if icon == Icon::EyeOff {
                line(vec![p(2.5, 2.5), p(13.5, 13.5)]);
            }
        }
        Icon::ChevronRight => line(vec![p(6.0, 3.5), p(10.5, 8.0), p(6.0, 12.5)]),
        Icon::Check => line(vec![p(3.0, 8.5), p(6.5, 12.0), p(13.0, 4.5)]),
        Icon::Monitor => {
            painter.rect_stroke(
                Rect::from_min_max(p(1.5, 2.5), p(14.5, 11.0)),
                CornerRadius::same((1.5 * s) as u8),
                st,
                StrokeKind::Middle,
            );
            line(vec![p(5.5, 14.0), p(10.5, 14.0)]);
            line(vec![p(8.0, 11.0), p(8.0, 14.0)]);
        }
        Icon::Shield => line(vec![
            p(8.0, 1.5),
            p(13.5, 3.5),
            p(13.0, 9.0),
            p(8.0, 14.5),
            p(3.0, 9.0),
            p(2.5, 3.5),
            p(8.0, 1.5),
        ]),
        Icon::Info => {
            painter.circle_stroke(p(8.0, 8.0), 6.4 * s, st);
            line(vec![p(8.0, 7.2), p(8.0, 11.1)]);
            painter.circle_filled(p(8.0, 4.8), 0.85 * s, color);
        }
        Icon::Warning => {
            line(vec![p(8.0, 2.0), p(14.5, 13.5), p(1.5, 13.5), p(8.0, 2.0)]);
            line(vec![p(8.0, 6.0), p(8.0, 9.5)]);
            painter.circle_filled(p(8.0, 11.6), 0.9 * s, color);
        }
        Icon::Network => {
            let (a, b, d) = (p(8.0, 3.0), p(3.0, 12.5), p(13.0, 12.5));
            line(vec![a, b]);
            line(vec![a, d]);
            line(vec![b, d]);
            for q in [a, b, d] {
                painter.circle_filled(rot(q), 2.4 * s, color);
            }
        }
        Icon::Hash => {
            line(vec![p(6.5, 2.0), p(5.0, 14.0)]);
            line(vec![p(11.0, 2.0), p(9.5, 14.0)]);
            line(vec![p(2.5, 5.75), p(14.0, 5.75)]);
            line(vec![p(2.0, 10.25), p(13.5, 10.25)]);
        }
        Icon::Home => {
            line(vec![p(2.0, 7.5), p(8.0, 2.5), p(14.0, 7.5)]);
            line(vec![p(3.5, 6.5), p(3.5, 13.5), p(12.5, 13.5), p(12.5, 6.5)]);
        }
        Icon::History => {
            painter.circle_stroke(c, 6.0 * s, st);
            line(vec![p(8.0, 4.5), p(8.0, 8.0), p(10.5, 9.5)]);
        }
        Icon::Sliders => {
            for (y, x) in [(4.0, 5.5), (8.0, 10.0), (12.0, 7.0)] {
                line(vec![p(2.0, y), p(x - 1.5, y)]);
                line(vec![p(x + 1.5, y), p(14.0, y)]);
                painter.circle_stroke(p(x, y), 1.5 * s, st);
            }
        }
        Icon::Plus => {
            line(vec![p(8.0, 3.0), p(8.0, 13.0)]);
            line(vec![p(3.0, 8.0), p(13.0, 8.0)]);
        }
        Icon::Edit => {
            line(vec![
                p(10.5, 2.5),
                p(13.5, 5.5),
                p(5.5, 13.5),
                p(2.5, 13.5),
                p(2.5, 10.5),
                p(10.5, 2.5),
            ]);
            line(vec![p(9.0, 4.0), p(12.0, 7.0)]);
        }
        Icon::Pause => {
            painter.rect_filled(
                Rect::from_min_max(p(4.0, 3.0), p(6.5, 13.0)),
                CornerRadius::same(1),
                color,
            );
            painter.rect_filled(
                Rect::from_min_max(p(9.5, 3.0), p(12.0, 13.0)),
                CornerRadius::same(1),
                color,
            );
        }
        Icon::Speaker | Icon::SpeakerMuted => {
            line(vec![
                p(2.0, 6.0),
                p(5.0, 6.0),
                p(8.5, 3.0),
                p(8.5, 13.0),
                p(5.0, 10.0),
                p(2.0, 10.0),
                p(2.0, 6.0),
            ]);
            if icon == Icon::SpeakerMuted {
                line(vec![p(11.0, 6.0), p(15.0, 10.0)]);
                line(vec![p(15.0, 6.0), p(11.0, 10.0)]);
            } else {
                line(vec![p(11.0, 5.0), p(12.0, 8.0), p(11.0, 11.0)]);
                line(vec![p(13.0, 3.5), p(15.0, 8.0), p(13.0, 12.5)]);
            }
        }
        Icon::Play => {
            painter.add(PathShape::convex_polygon(
                vec![p(4.5, 2.5), p(13.0, 8.0), p(4.5, 13.5)],
                color,
                Stroke::NONE,
            ));
        }
    }
}

/// Filled circle with an icon (sheet header).
pub fn icon_badge(painter: &Painter, center: Pos2, r: f32, icon: Icon, fg: Color32, bg: Color32) {
    painter.circle_filled(center, r, bg);
    draw_icon(
        painter,
        icon,
        Rect::from_center_size(center, Vec2::splat(r)),
        fg,
        0.0,
    );
}
