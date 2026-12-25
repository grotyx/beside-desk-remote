//! Design tokens (PLAN.md §7.2, plan-ui-astra.md §3), ported from spikes/s3-ui.
//! Screens reference these by meaning only; no raw hex outside this file.

pub mod widgets;

use eframe::egui::{self, Color32, FontFamily, FontId, Shadow};

#[derive(Clone, Copy, Debug, PartialEq)]
// chrome_* tokens are for the viewer toolbar (G2); not every token is used by the shell.
#[allow(dead_code)]
pub struct Palette {
    pub canvas: Color32,
    /// Sidebar fill (tinted opaque; no blur in the MVP, plan §7.2).
    pub sidebar: Color32,
    pub surface: Color32,
    pub surface_raised: Color32,
    pub surface_sunken: Color32,
    pub pane_selector_track: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_tertiary: Color32,
    pub border_subtle: Color32,
    pub divider: Color32,
    pub accent: Color32,
    pub primary_fill: Color32,
    pub on_primary: Color32,
    pub accent_soft: Color32,
    pub success: Color32,
    pub success_soft: Color32,
    pub warning: Color32,
    pub warning_soft: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,
    pub on_danger: Color32,
    pub hover: Color32,
    pub pressed: Color32,
    pub scrim: Color32,
    pub shadow: Color32,
    pub chrome: Color32,
    pub chrome_text: Color32,
    pub chrome_text_secondary: Color32,
    pub chrome_border: Color32,
    pub chrome_hover: Color32,
    pub toggle_off: Color32,
    pub toggle_on: Color32,
}

const fn hex(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}
/// Premultiplied colour with alpha `a`.
const fn rgba(v: u32, a: u8) -> Color32 {
    let r = (((v >> 16) as u8) as u32 * a as u32 / 255) as u8;
    let g = (((v >> 8) as u8) as u32 * a as u32 / 255) as u8;
    let b = ((v as u8) as u32 * a as u32 / 255) as u8;
    Color32::from_rgba_premultiplied(r, g, b, a)
}

pub const LIGHT: Palette = Palette {
    canvas: hex(0xF5F5F7),
    sidebar: hex(0xECECEF),
    surface: hex(0xFFFFFF),
    surface_raised: hex(0xFFFFFF),
    surface_sunken: hex(0xF1F1F3),
    pane_selector_track: hex(0xE6E7EC),
    text_primary: hex(0x171A20),
    text_secondary: hex(0x535C6B),
    text_tertiary: hex(0x596170),
    border_subtle: hex(0xE1E3E8),
    divider: hex(0xE7E9ED),
    accent: hex(0x075FCC),
    primary_fill: hex(0x075FCC),
    on_primary: hex(0xFFFFFF),
    accent_soft: hex(0xE6EFFB),
    success: hex(0x176A42),
    success_soft: hex(0xE3F3EA),
    warning: hex(0x865600),
    warning_soft: hex(0xFDF3DC),
    danger: hex(0xB42332),
    danger_soft: hex(0xFBE7E9),
    on_danger: hex(0xFFFFFF),
    hover: rgba(0x171A20, 10),
    pressed: rgba(0x171A20, 20),
    scrim: rgba(0x0B0D12, 72),
    shadow: rgba(0x0B0D12, 20),
    chrome: hex(0xFBFBFC),
    chrome_text: hex(0x171A20),
    chrome_text_secondary: hex(0x535C6B),
    chrome_border: hex(0xDCE0E6),
    chrome_hover: rgba(0x171A20, 12),
    toggle_off: hex(0xB9BEC8),
    toggle_on: hex(0x075FCC),
};

pub const DARK: Palette = Palette {
    canvas: hex(0x17181B),
    sidebar: hex(0x1D1E22),
    surface: hex(0x222328),
    surface_raised: hex(0x303238),
    surface_sunken: hex(0x1A1C21),
    pane_selector_track: hex(0x1A1C21),
    text_primary: hex(0xF4F5F7),
    text_secondary: hex(0xB5BDCA),
    text_tertiary: hex(0xA0A8B6),
    border_subtle: hex(0x363941),
    divider: hex(0x303239),
    accent: hex(0x9AC8FF),
    primary_fill: hex(0x9AC8FF),
    on_primary: hex(0x0B1A2E),
    accent_soft: hex(0x23344B),
    success: hex(0x7EDAA3),
    success_soft: hex(0x1D3328),
    warning: hex(0xF5D17A),
    warning_soft: hex(0x3A3120),
    danger: hex(0xFF9BA6),
    danger_soft: hex(0x3E2328),
    on_danger: hex(0x2A0A0F),
    hover: rgba(0xFFFFFF, 12),
    pressed: rgba(0xFFFFFF, 22),
    scrim: rgba(0x000000, 120),
    shadow: rgba(0x000000, 70),
    chrome: hex(0x262A31),
    chrome_text: hex(0xF4F5F7),
    chrome_text_secondary: hex(0xB5BDCA),
    chrome_border: hex(0x424854),
    chrome_hover: rgba(0xFFFFFF, 16),
    toggle_off: hex(0x5F6571),
    toggle_on: hex(0x347DD0),
};

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let l = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_premultiplied(
        l(a.r(), b.r()),
        l(a.g(), b.g()),
        l(a.b(), b.b()),
        l(a.a(), b.a()),
    )
}

// ---- spacing / radius (logical px) ----
pub const SP24: f32 = 24.0;
pub const SP32: f32 = 32.0;

pub const INSET: f32 = 2.0;
pub const TEXT_GAP: f32 = 4.0;
pub const CONTROL_GAP: f32 = 8.0;
pub const COMPACT_PAD: f32 = 12.0;
pub const GROUP_GAP: f32 = 16.0;
pub const SECTION_GAP: f32 = 20.0;
pub const SIDEBAR_W: f32 = 184.0;
pub const NAV_ITEM_H: f32 = 34.0;
pub const DIALOG_INSET: f32 = 28.0;
pub const COMPACT_H: f32 = 32.0;
pub const SIMPLE_ROW_H: f32 = 52.0;
pub const HELP_ROW_H: f32 = 62.0;
pub const HISTORY_ROW_H: f32 = 56.0;
pub const DEVICE_ROW_H: f32 = 64.0;
pub const ROUTE_TILE_H: f32 = 56.0;
pub const DEVICE_PICKER_H: f32 = 40.0;
pub const MENU_ROW_H: f32 = COMPACT_H;
pub const VIEWER_TOOLBAR_H: f32 = 52.0;
pub const SWITCH_W: f32 = 38.0;
pub const SWITCH_H: f32 = 22.0;
pub const SWITCH_KNOB: f32 = 18.0;
pub const STATUS_DOT_R: f32 = 4.0;
pub const UTILITY_ICON: f32 = 16.0;
pub const ICON_STROKE: f32 = 1.5;
pub const BANNER_NAME_MIN: f32 = 96.0;
pub const BANNER_WRAP_H: f32 = SIMPLE_ROW_H + BODY_LINE;
pub const CONSENT_PROGRESS_H: f32 = 3.0;
pub const BODY_LINE: f32 = 20.0;
pub const HELP_LINE: f32 = 18.0;
pub const R_THUMB: u8 = 6;

pub fn page_gutter(width: f32) -> f32 {
    if width < 540.0 { GROUP_GAP } else { SP32 }
}

pub fn card_inset(width: f32) -> f32 {
    if width < 540.0 { GROUP_GAP } else { SP24 }
}

pub const R_CONTROL: u8 = 8;
pub const PAGE_TITLE_TOP: f32 = 26.0;

pub const R_CARD: u8 = 16;
pub const R_DIALOG: u8 = 20;

pub const BUTTON_H: f32 = 36.0;
pub const BUTTON_H_LARGE: f32 = 44.0;
pub const FOCUS_RING: f32 = 2.0;

/// Card shadow: light `y4 blur16 with alpha 9`; dark uses a 1 px edge instead (drawn by the caller).
pub fn card_shadow(dark: bool) -> Shadow {
    if dark {
        Shadow::NONE
    } else {
        Shadow {
            offset: [0, 4],
            blur: 16,
            spread: 0,
            color: rgba(0x0B0D12, 9),
        }
    }
}
pub fn dialog_shadow(p: &Palette, dark: bool) -> Shadow {
    Shadow {
        offset: [0, 12],
        blur: 32,
        spread: 0,
        color: if dark {
            p.shadow
        } else {
            p.shadow.gamma_multiply(0.9)
        },
    }
}

// ---- typography (Pretendard bundled; no network font download) ----
const REGULAR: &str = "pretendard-regular";
const MEDIUM: &str = "pretendard-medium";
const SEMIBOLD: &str = "pretendard-semibold";

fn fam(name: &'static str) -> FontFamily {
    FontFamily::Name(name.into())
}
pub fn title() -> FontId {
    FontId::new(24.0, fam(SEMIBOLD))
}
pub fn section() -> FontId {
    FontId::new(17.0, fam(SEMIBOLD))
}
pub fn body() -> FontId {
    FontId::new(14.0, fam(REGULAR))
}
pub fn body_medium() -> FontId {
    FontId::new(14.0, fam(MEDIUM))
}
pub fn body_semibold() -> FontId {
    FontId::new(14.0, fam(SEMIBOLD))
}
pub fn helper() -> FontId {
    FontId::new(13.0, fam(REGULAR))
}
pub fn helper_medium() -> FontId {
    FontId::new(13.0, fam(MEDIUM))
}
pub fn my_id() -> FontId {
    FontId::new(28.0, fam(SEMIBOLD))
}
pub fn otp() -> FontId {
    FontId::new(24.0, fam(MEDIUM))
}
pub fn version() -> FontId {
    FontId::new(12.0, fam(REGULAR))
}
pub fn stat() -> FontId {
    FontId::new(12.0, fam(MEDIUM))
}

/// Han ideographs are not in Pretendard: Japanese and Chinese add a system CJK face as the last
/// fallback (read only when one of those languages is picked; ~20 MB). None found = boxes.
fn cjk_fallback(lang: crate::i18n::Lang) -> Option<egui::FontData> {
    use crate::i18n::Lang;
    // Noto Sans CJK .ttc faces: 0 JP, 1 KR, 2 SC, 3 TC
    let (noto, files): (u32, &[&str]) = match lang {
        Lang::Ja => (
            0,
            &[
                "C:\\Windows\\Fonts\\YuGothM.ttc",
                "C:\\Windows\\Fonts\\meiryo.ttc",
                "/System/Library/Fonts/ヒラギノ角ゴシック W3.ttc",
            ],
        ),
        Lang::ZhHans => (
            2,
            &[
                "C:\\Windows\\Fonts\\msyh.ttc",
                "/System/Library/Fonts/Hiragino Sans GB.ttc",
                "/System/Library/Fonts/STHeiti Light.ttc",
            ],
        ),
        Lang::ZhHant => (
            3,
            &[
                "C:\\Windows\\Fonts\\msjh.ttc",
                "/System/Library/Fonts/STHeiti Light.ttc",
            ],
        ),
        _ => return None,
    };
    let noto_files = [
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
    ];
    let cands = noto_files
        .iter()
        .map(|f| (*f, noto))
        .chain(files.iter().map(|f| (*f, 0)));
    cands.into_iter().find_map(|(path, index)| {
        let mut d = egui::FontData::from_owned(std::fs::read(path).ok()?);
        d.index = index;
        Some(d)
    })
}

pub fn install_fonts(ctx: &egui::Context, lang: crate::i18n::Lang) {
    use egui::{FontData, FontDefinitions};
    use std::sync::Arc;
    let mut defs = FontDefinitions::default();
    let faces: [(&str, &'static [u8]); 3] = [
        (
            REGULAR,
            include_bytes!("../../assets/fonts/Pretendard-Regular.ttf"),
        ),
        (
            MEDIUM,
            include_bytes!("../../assets/fonts/Pretendard-Medium.ttf"),
        ),
        (
            SEMIBOLD,
            include_bytes!("../../assets/fonts/Pretendard-SemiBold.ttf"),
        ),
    ];
    let proportional = defs
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let cjk = cjk_fallback(lang).map(|d| {
        defs.font_data.insert("cjk".to_owned(), Arc::new(d));
        "cjk".to_owned()
    });
    for (name, bytes) in faces {
        defs.font_data
            .insert(name.to_owned(), Arc::new(FontData::from_static(bytes)));
        // each weight falls back to CJK (ja/zh only), then egui's default fonts (symbols/emoji)
        let mut chain = vec![name.to_owned()];
        chain.extend(cjk.clone());
        chain.extend(proportional.iter().cloned());
        defs.families.insert(fam(name), chain);
    }
    defs.families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, REGULAR.to_owned());
    ctx.set_fonts(defs);
}
