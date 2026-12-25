//! Pure parts of the macOS injector (B9-MAC), built on every OS so the Linux CI tests them.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use rc_core::{DisplayId, DisplayInfo, InputError, MouseButton};
use std::time::{Duration, Instant};

use crate::to_pixel;

/// kCGEventFlagMask{AlphaShift,Shift,Control,Alternate,Command} (CGEventTypes.h).
pub(crate) const ALPHA_SHIFT: u64 = 0x1_0000;
pub(crate) const SHIFT: u64 = 0x2_0000;
pub(crate) const CONTROL: u64 = 0x4_0000;
pub(crate) const ALTERNATE: u64 = 0x8_0000;
pub(crate) const COMMAND: u64 = 0x10_0000;
pub(crate) const SPECIAL_KEY_FLAGS: u64 = 0x20_0000 | 0x80_0000; // NumericPad | SecondaryFn
const NON_COALESCED: u64 = 0x100;
pub(crate) const DEVICE_MODIFIERS: u64 = 0xffff & !NON_COALESCED;

const HELD_MODIFIERS: u64 = SHIFT | CONTROL | ALTERNATE | COMMAND;

/// Let the key's own release clear its special flags from the HID state.
pub(crate) fn key_flags(event: u64, down: bool) -> u64 {
    if down {
        event
    } else {
        event & !SPECIAL_KEY_FLAGS
    }
}

/// Modifier flag of a HID modifier usage (LCtrl..RGui), 0 for other keys.
pub(crate) fn modifier_flag(usage: u16) -> u64 {
    match usage {
        0xE0 | 0xE4 => CONTROL,
        0xE1 | 0xE5 => SHIFT,
        0xE2 | 0xE6 => ALTERNATE,
        0xE3 | 0xE7 => COMMAND,
        _ => 0,
    }
}

/// Flags of all held keys: events carry them so Cmd+C and Shift+click work (posted modifier key
/// events alone do not set them on later events).
pub(crate) fn flags<'a>(held: impl IntoIterator<Item = &'a u16>) -> u64 {
    held.into_iter().fold(0, |f, u| f | modifier_flag(*u))
}

/// Replace hardware modifier bits with `held`. The event must come from a clean source so that
/// NumericPad and SecondaryFn belong to the key itself. Preserve other flags such as NonCoalesced.
pub(crate) fn with_modifiers(event: u64, held: u64) -> u64 {
    (event & !(HELD_MODIFIERS | DEVICE_MODIFIERS)) | held
}

/// Normalized 0..=65535 on display `id` -> global display point (macOS event coordinates). The
/// layout (rc-capture macOS) places each display at its point origin times the largest backing
/// scale in the layout (so mixed-DPI displays neither overlap nor touch wrongly) and sizes it in
/// its own pixels: origin / largest scale + offset / its own scale.
pub(crate) fn to_points(
    layout: &[DisplayInfo],
    id: DisplayId,
    x: u16,
    y: u16,
) -> Result<(f64, f64), InputError> {
    let (px, py) = to_pixel(layout, id, x, y)?;
    let (ox, oy, own) = layout
        .iter()
        .find(|d| d.id == id)
        .map_or((0, 0, 1000), |d| (d.x, d.y, d.scale_milli.max(1)));
    let max = layout
        .iter()
        .map(|d| d.scale_milli)
        .max()
        .unwrap_or(1000)
        .max(1);
    let pt = |o: i32, p: i32| {
        (f64::from(o) * 1000.0 / f64::from(max)) + f64::from(p - o) * 1000.0 / f64::from(own)
    };
    Ok((pt(ox, px), pt(oy, py)))
}

/// Use the live Quartz point bounds for a drop. On fractional-scale displays the announced
/// thousandths are sufficient to find the display, but can move an edge hit across a window.
pub(crate) fn drop_axis(origin: f64, points: f64, pixel: i32, pixels: u32) -> f64 {
    origin + points * f64::from(pixel) / f64::from(pixels)
}

/// A windowless AX focus is valid only for Finder's verified desktop-icon surface.
pub(crate) fn drop_focus_matches<T: PartialEq>(
    pinned_pid: i32,
    frontmost_pid: Option<i32>,
    desktop: bool,
    pinned_window: Option<&T>,
    focused_window: Option<&T>,
) -> bool {
    frontmost_pid == Some(pinned_pid)
        && pinned_window == focused_window
        && (pinned_window.is_some() || desktop)
}

/// macOS needs the click count on each mouse event for double / triple clicks (apps do not count
/// them). Same button again within this time and distance = the next click.
const MULTI_CLICK: Duration = Duration::from_millis(500);
const MULTI_CLICK_PT: f64 = 4.0;

#[derive(Default)]
pub(crate) struct Clicks {
    last: Option<(MouseButton, Instant, (f64, f64))>,
    count: i64,
}

impl Clicks {
    /// Count for a button-down at `pos`; button-ups reuse [`Self::current`].
    pub(crate) fn down(&mut self, b: MouseButton, now: Instant, pos: (f64, f64)) -> i64 {
        let again = self.last.is_some_and(|(lb, t, p)| {
            lb == b
                && now.duration_since(t) <= MULTI_CLICK
                && (p.0 - pos.0).abs() <= MULTI_CLICK_PT
                && (p.1 - pos.1).abs() <= MULTI_CLICK_PT
        });
        self.count = if again { self.count + 1 } else { 1 };
        self.last = Some((b, now, pos));
        self.count
    }

    pub(crate) fn current(&self) -> i64 {
        self.count.max(1)
    }
}

/// Max wheel units carried per axis (10 notches), as the other injectors.
const SCROLL_CAP: i32 = 1200;

/// Wheel units (120 = 1 notch) -> whole lines to send now + the rest to carry.
pub(crate) fn scroll_lines(acc: i32) -> (i32, i32) {
    let acc = acc.clamp(-SCROLL_CAP, SCROLL_CAP);
    (acc / 120, acc % 120)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disp(id: u8, x: i32, y: i32, width: u32, height: u32, scale_milli: u32) -> DisplayInfo {
        DisplayInfo {
            id,
            width,
            height,
            x,
            y,
            scale_milli,
            primary: id == 0,
        }
    }

    #[test]
    fn guarded_drop_checks_the_actual_finder_window_or_desktop() {
        let folder = 101;
        let other = 102;
        let front = Some(42);
        assert!(drop_focus_matches(
            42,
            front,
            false,
            Some(&folder),
            Some(&folder)
        ));
        assert!(!drop_focus_matches(
            42,
            front,
            false,
            Some(&folder),
            Some(&other)
        ));
        assert!(!drop_focus_matches(
            42,
            Some(77),
            false,
            Some(&folder),
            Some(&folder)
        ));
        assert!(drop_focus_matches::<i32>(42, front, true, None, None));
        assert!(!drop_focus_matches(42, front, true, None, Some(&other)));
        assert!(!drop_focus_matches::<i32>(42, front, false, None, None));
    }

    #[test]
    fn drop_on_fractionally_scaled_display_uses_exact_quartz_bounds() {
        // 6016 px / 3384 pt rounds to 1778 in DisplayInfo. The far-right pixel
        // on this left-hand display lies in (-1, 0), as Quartz hit testing expects.
        let x = drop_axis(-3384.0, 3384.0, 6015, 6016);
        assert_eq!(x, -0.5625);
        assert_eq!(drop_axis(-846.0, 846.0, 0, 1504), -846.0);
        assert_eq!(drop_axis(-846.0, 846.0, 752, 1504), -423.0);
    }

    #[test]
    fn points_follow_the_backing_scale() {
        // Retina 3840x2160 px = 1920x1080 pt, and a 1x display left of it at -1280 pt (layout
        // origin = points x the largest scale, 2)
        let l = [
            disp(0, 0, 0, 3840, 2160, 2000),
            disp(1, -2560, 0, 1280, 1024, 1000),
        ];
        assert_eq!(to_points(&l, 0, 0, 0).unwrap(), (0.0, 0.0));
        assert_eq!(to_points(&l, 0, 65535, 65535).unwrap(), (1919.5, 1079.5));
        assert_eq!(to_points(&l, 0, 32768, 32768).unwrap(), (960.0, 540.0));
        assert_eq!(to_points(&l, 1, 0, 0).unwrap(), (-1280.0, 0.0));
        assert!(to_points(&l, 2, 0, 0).is_err());
    }

    #[test]
    fn mixed_dpi_layout() {
        // the layout rc-capture builds: origin = point origin x the largest scale (2), size in
        // own pixels. Retina main 1512x982 pt; a 1x 1920x1080 display right of it; a 2x
        // 1920x1080 pt display left of it.
        let place = |pt: f64| (pt * 2.0).round() as i32;
        let l = [
            disp(0, 0, 0, 3024, 1964, 2000),
            disp(1, place(1512.0), 0, 1920, 1080, 1000),
            disp(2, place(-1920.0), 0, 3840, 2160, 2000),
        ];
        // no two displays overlap in the layout
        for a in &l {
            for b in &l {
                let apart = a.x + a.width as i32 <= b.x
                    || b.x + b.width as i32 <= a.x
                    || a.y + a.height as i32 <= b.y
                    || b.y + b.height as i32 <= a.y;
                assert!(a.id == b.id || apart, "{a:?} overlaps {b:?}");
            }
        }
        assert_eq!(to_points(&l, 1, 0, 0).unwrap(), (1512.0, 0.0));
        assert_eq!(
            to_points(&l, 1, 65535, 65535).unwrap(),
            (1512.0 + 1919.0, 1079.0)
        );
        assert_eq!(to_points(&l, 2, 0, 0).unwrap(), (-1920.0, 0.0));
        assert_eq!(to_points(&l, 2, 65535, 0).unwrap(), (-1920.0 + 1919.5, 0.0));
        assert_eq!(to_points(&l, 0, 65535, 65535).unwrap(), (1511.5, 981.5));
    }

    #[test]
    fn modifiers_keep_the_other_flags() {
        let arrow = SPECIAL_KEY_FLAGS | NON_COALESCED;
        assert_eq!(with_modifiers(arrow, SHIFT), arrow | SHIFT); // Shift+Left
        assert_eq!(with_modifiers(arrow, COMMAND), arrow | COMMAND); // Cmd+Left
        assert_eq!(with_modifiers(arrow | COMMAND, 0), arrow); // released: gone
        assert_eq!(with_modifiers(SHIFT | CONTROL, COMMAND), COMMAND);
    }

    #[test]
    fn modifiers_discard_device_bits() {
        // Cmd+C after a hardware modifier leaves its device-specific bits behind.
        assert_eq!(with_modifiers(0x2000_0008, COMMAND), 0x2010_0000);
        // Preserve Quartz's NonCoalesced flag without leaking device bits on Shift+click.
        assert_eq!(with_modifiers(0x2108, SHIFT), 0x2_0100);
    }

    #[test]
    fn key_up_clears_special_flags() {
        let other = ALPHA_SHIFT | COMMAND | NON_COALESCED;
        let arrow = SPECIAL_KEY_FLAGS | other;
        assert_eq!(key_flags(arrow, true), arrow);
        assert_eq!(key_flags(arrow, false), other);
    }

    #[test]
    fn modifier_flags() {
        assert_eq!(flags(&[0xE3, 0x06]), COMMAND); // Cmd+C: only Cmd sets a flag
        assert_eq!(flags(&[0xE1, 0xE5, 0xE0]), SHIFT | CONTROL);
        assert_eq!(flags(&[0xE6, 0xE7]), ALTERNATE | COMMAND);
        assert_eq!(flags(&[]), 0);
    }

    #[test]
    fn multi_click() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut c = Clicks::default();
        assert_eq!(c.current(), 1);
        assert_eq!(c.down(MouseButton::Left, t, (10.0, 10.0)), 1);
        assert_eq!(c.down(MouseButton::Left, t + ms(200), (11.0, 10.0)), 2);
        assert_eq!(c.down(MouseButton::Left, t + ms(400), (11.0, 12.0)), 3);
        assert_eq!(c.current(), 3);
        assert_eq!(c.down(MouseButton::Left, t + ms(1000), (11.0, 12.0)), 1); // too late
        assert_eq!(c.down(MouseButton::Right, t + ms(1100), (11.0, 12.0)), 1); // other button
        assert_eq!(c.down(MouseButton::Right, t + ms(1200), (30.0, 12.0)), 1); // moved away
    }

    #[test]
    fn scroll() {
        assert_eq!(scroll_lines(240), (2, 0));
        assert_eq!(scroll_lines(-130), (-1, -10));
        assert_eq!(scroll_lines(60), (0, 60));
        assert_eq!(scroll_lines(i32::MAX), (10, 0));
    }
}
