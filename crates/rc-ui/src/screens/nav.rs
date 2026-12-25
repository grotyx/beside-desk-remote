//! Sidebar (홈 / 주소록 / 접속 기록 / 설정) from spikes/s3-ui; a segmented row when narrow.

use eframe::egui::{self, Align2, CornerRadius, Id, Rect, Sense, Stroke, Ui, pos2, vec2};

use crate::design::widgets::{self as w, Icon, Kit};
use crate::design::{self as t};
use crate::motion::{EASE_COLOR, SPRING_CONTROL};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Page {
    #[default]
    Home,
    Devices,
    History,
    Settings,
}

pub const PAGES: [Page; 4] = [Page::Home, Page::Devices, Page::History, Page::Settings];

pub const SIDEBAR_W: f32 = t::SIDEBAR_W;
const ITEM_H: f32 = t::NAV_ITEM_H;
const GAP: f32 = 2.0;

fn label(k: &Kit, p: Page) -> &'static str {
    match p {
        Page::Home => k.s.nav_home,
        Page::Devices => k.s.nav_devices,
        Page::History => k.s.nav_history,
        Page::Settings => k.s.nav_settings,
    }
}

/// Full-height sidebar. The selection pill slides on `spring-control` between the top three
/// items; 설정 sits at the bottom with its own static highlight.
pub fn sidebar(ui: &mut Ui, k: &mut Kit, page: &mut Page, rect: Rect) {
    let p = k.p;
    let painter = ui.painter().clone();
    painter.rect_filled(rect, 0, p.sidebar);
    painter.line_segment(
        [rect.right_top(), rect.right_bottom()],
        Stroke::new(1.0, p.border_subtle.gamma_multiply(0.7)),
    );
    let mark = Rect::from_min_size(rect.min + vec2(20.0, 24.0), vec2(28.0, 28.0));
    painter.rect_filled(mark, CornerRadius::same(8), p.primary_fill);
    w::draw_icon(
        &painter,
        Icon::Monitor,
        Rect::from_center_size(mark.center(), vec2(16.0, 16.0)),
        p.on_primary,
        0.0,
    );
    painter.text(
        pos2(mark.max.x + 10.0, mark.center().y),
        Align2::LEFT_CENTER,
        k.s.app_name,
        t::body_semibold(),
        p.text_primary,
    );

    let item = |i: f32| {
        Rect::from_min_size(
            pos2(rect.min.x + 10.0, rect.min.y + 76.0 + i * (ITEM_H + GAP)),
            vec2(rect.width() - 20.0, ITEM_H),
        )
    };
    let sel_fill = if k.dark {
        p.chrome_hover
    } else {
        egui::Color32::from_black_alpha(14)
    };
    let idx = PAGES.iter().position(|x| x == page).unwrap_or(0);
    let sel =
        k.m.spring(Id::unique("nav_sel"), idx as f32, SPRING_CONTROL);
    if *page != Page::Settings {
        painter.rect_filled(
            item(sel.min(2.0)),
            CornerRadius::same(t::R_CONTROL),
            sel_fill,
        );
    }
    let icons = [Icon::Home, Icon::Monitor, Icon::History];
    for (i, (pg, icon)) in PAGES[..3].iter().zip(icons).enumerate() {
        nav_item(ui, k, item(i as f32), icon, *pg, page);
    }
    let r = Rect::from_min_size(
        pos2(rect.min.x + 10.0, rect.max.y - t::SP32 - ITEM_H),
        vec2(rect.width() - 20.0, ITEM_H),
    );
    if *page == Page::Settings {
        painter.rect_filled(r, CornerRadius::same(t::R_CONTROL), sel_fill);
    }
    nav_item(ui, k, r, Icon::Sliders, Page::Settings, page);
}

fn nav_item(ui: &mut Ui, k: &mut Kit, r: Rect, icon: Icon, this: Page, page: &mut Page) {
    let id = Id::unique(("nav", this as u8));
    let resp = w::interact(ui, k, r, id, Sense::click());
    let selected = *page == this;
    let l = label(k, this);
    w::a11y(&resp, k, || {
        egui::WidgetInfo::selected(egui::Role::Tab, true, selected, l)
    });
    if resp.clicked() {
        *page = this;
    }
    let h = k.m.tween(
        id.with("h"),
        if resp.hovered() && !selected {
            1.0
        } else {
            0.0
        },
        EASE_COLOR,
    );
    let painter = ui.painter();
    if resp.is_pointer_button_down_on() {
        painter.rect_filled(r, t::R_CONTROL, k.p.pressed);
    } else if h > 0.0 {
        painter.rect_filled(
            r,
            CornerRadius::same(t::R_CONTROL),
            k.p.hover.gamma_multiply(h),
        );
    }
    let col = if selected {
        k.p.accent
    } else {
        k.p.text_secondary
    };
    w::draw_icon(
        painter,
        icon,
        Rect::from_center_size(pos2(r.min.x + 20.0, r.center().y), vec2(16.0, 16.0)),
        col,
        0.0,
    );
    let font = if selected {
        t::body_medium()
    } else {
        t::body()
    };
    painter.text(
        pos2(r.min.x + 38.0, r.center().y),
        Align2::LEFT_CENTER,
        l,
        font,
        k.p.text_primary,
    );
    if k.keyboard_focus && resp.has_focus() {
        w::focus_ring(painter, r, t::R_CONTROL, k);
    }
}

/// Narrow windows (< 640 px): the same four pages as a segmented row on top.
pub fn top_tabs(ui: &mut Ui, k: &mut Kit, page: &mut Page, mut rect: Rect) -> f32 {
    let labels = PAGES.map(|page| label(k, page));
    rect.max.y = rect.min.y + w::segmented_height(ui, rect.width(), &labels, t::COMPACT_H);
    let opts = labels.map(|label| (label, None));
    let mut i = PAGES.iter().position(|x| x == page).unwrap_or(0);
    if w::segmented(
        ui,
        k,
        Id::unique("nav_tabs"),
        rect,
        k.s.nav_group,
        &opts,
        &mut i,
    ) {
        *page = PAGES[i];
    }
    rect.max.y
}
