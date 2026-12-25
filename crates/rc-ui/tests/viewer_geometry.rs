//! Viewer geometry (letterbox, fit/100 %, round trip) and KeyCode -> HID table.
use egui_winit::winit::keyboard::KeyCode;
use proptest::prelude::*;
use rc_ui::viewer::geometry::{VideoRect, Zoom, to_remote, video_rect};
use rc_ui::viewer::keymap;

/// Host side of the normalization (rc-input `to_pixel`): 0 = first pixel, 65535 = last.
fn host_pixel(n: u16, len: u32) -> u32 {
    ((u64::from(n) * u64::from(len.max(1) - 1) + 32767) / 65535) as u32
}

fn zoom() -> impl Strategy<Value = Zoom> {
    prop_oneof![Just(Zoom::Fit), Just(Zoom::Actual)]
}

proptest! {
    // no regression file: the crate root is not next to this test
    #![proptest_config(ProptestConfig { cases: 4000, failure_persistence: None, ..ProptestConfig::default() })]

    /// No point outside the picture or outside the window ever maps to a remote point.
    #[test]
    fn letterbox_never_maps(
        win in (1u32..4000, 1u32..3000), frame in (1u32..7681, 1u32..4321), remote in (1u32..7681, 1u32..4321),
        z in zoom(), p in (-100.0f64..4100.0, -100.0f64..3100.0),
    ) {
        let r = video_rect(win, frame, z);
        let inside_rect = p.0 >= r.x && p.0 < r.x + r.w && p.1 >= r.y && p.1 < r.y + r.h;
        let inside_win = p.0 >= 0.0 && p.0 < f64::from(win.0) && p.1 >= 0.0 && p.1 < f64::from(win.1);
        let m = to_remote(p, r, win, remote);
        prop_assert_eq!(m.is_some(), inside_rect && inside_win, "p {:?} r {:?} -> {:?}", p, r, m);
    }

    /// Centre of every remote pixel maps back to that same host pixel.
    #[test]
    fn round_trip(
        win in (64u32..4000, 64u32..3000), frame in (1u32..7681, 1u32..4321), remote in (1u32..7681, 1u32..4321),
        z in zoom(), f in (0.0f64..1.0, 0.0f64..1.0),
    ) {
        let r = video_rect(win, frame, z);
        let px = (((f.0 * f64::from(remote.0)) as u32).min(remote.0 - 1), ((f.1 * f64::from(remote.1)) as u32).min(remote.1 - 1));
        let c = (
            r.x + (f64::from(px.0) + 0.5) * r.w / f64::from(remote.0),
            r.y + (f64::from(px.1) + 0.5) * r.h / f64::from(remote.1),
        );
        if let Some((x, y)) = to_remote(c, r, win, remote) {
            prop_assert_eq!((host_pixel(x, remote.0), host_pixel(y, remote.1)), px);
        } else {
            // only a 100 % picture larger than the window may put a pixel centre off-screen
            prop_assert!(z == Zoom::Actual && (c.0 < 0.0 || c.1 < 0.0 || c.0 >= f64::from(win.0) || c.1 >= f64::from(win.1)));
        }
    }

    /// Fit: inside the window, aspect kept, touches two opposite edges. 100 %: 1:1 and whole-pixel origin.
    #[test]
    fn fit_and_actual(win in (1u32..4000, 1u32..3000), frame in (1u32..7681, 1u32..4321)) {
        let (ww, wh) = (f64::from(win.0), f64::from(win.1));
        let r = video_rect(win, frame, Zoom::Fit);
        prop_assert!(r.x >= 0.0 && r.y >= 0.0 && r.x + r.w <= ww + 1e-9 && r.y + r.h <= wh + 1e-9, "{:?}", r);
        prop_assert!((r.w / r.h - f64::from(frame.0) / f64::from(frame.1)).abs() < 1e-6 * (r.w / r.h).max(1.0));
        prop_assert!((r.w - ww).abs() < 1e-6 || (r.h - wh).abs() < 1e-6);
        let a = video_rect(win, frame, Zoom::Actual);
        prop_assert_eq!((a.w, a.h), (f64::from(frame.0), f64::from(frame.1)));
        prop_assert!(a.x.fract() == 0.0 && a.y.fract() == 0.0);
        prop_assert!((a.x + a.w / 2.0 - ww / 2.0).abs() <= 0.5 && (a.y + a.h / 2.0 - wh / 2.0).abs() <= 0.5);
    }
}

#[test]
fn edges_and_odd_sizes() {
    // 1920x1080 in a 1001x999 window: letterbox top/bottom
    let r = video_rect((1001, 999), (1920, 1080), Zoom::Fit);
    assert_eq!((r.x, r.w), (0.0, 1001.0));
    assert!(r.y > 0.0);
    assert_eq!(
        to_remote((0.0, r.y), r, (1001, 999), (1920, 1080)),
        Some((0, 0))
    );
    let last = (r.x + r.w - 1e-6, r.y + r.h - 1e-6);
    assert_eq!(
        to_remote(last, r, (1001, 999), (1920, 1080)),
        Some((65535, 65535))
    );
    assert_eq!(
        to_remote((500.0, r.y - 0.5), r, (1001, 999), (1920, 1080)),
        None
    );
    assert_eq!(
        to_remote((500.0, r.y + r.h), r, (1001, 999), (1920, 1080)),
        None
    );
    // 1x1 remote
    let one = VideoRect {
        x: 0.0,
        y: 0.0,
        w: 10.0,
        h: 10.0,
    };
    assert_eq!(to_remote((5.0, 5.0), one, (10, 10), (1, 1)), Some((0, 0)));
    // zero-size window maps nothing
    let z = video_rect((0, 0), (1920, 1080), Zoom::Fit);
    assert_eq!(to_remote((0.0, 0.0), z, (0, 0), (1920, 1080)), None);
}

#[test]
fn keymap_table() {
    use KeyCode::*;
    let u = |k| keymap::hid_usage(k).unwrap_or_else(|| panic!("{k:?} unmapped"));
    // numpad is distinct from the main block (egui merges them)
    let pairs = [
        (Digit0, Numpad0),
        (Digit1, Numpad1),
        (Digit2, Numpad2),
        (Digit3, Numpad3),
        (Digit4, Numpad4),
        (Digit5, Numpad5),
        (Digit6, Numpad6),
        (Digit7, Numpad7),
        (Digit8, Numpad8),
        (Digit9, Numpad9),
        (Enter, NumpadEnter),
        (Minus, NumpadSubtract),
        (Equal, NumpadEqual),
        (Slash, NumpadDivide),
        (Period, NumpadDecimal),
        (Comma, NumpadComma),
        (Digit8, NumpadMultiply),
    ];
    for (main, pad) in pairs {
        assert_ne!(u(main), u(pad), "{main:?} vs {pad:?}");
    }
    assert_eq!(
        (u(Numpad1), u(Numpad0), u(NumpadMultiply), u(NumpadAdd)),
        (0x59, 0x62, 0x55, 0x57)
    );
    // modifiers: left and right distinct, exact HID usages
    let mods = [
        ControlLeft,
        ShiftLeft,
        AltLeft,
        SuperLeft,
        ControlRight,
        ShiftRight,
        AltRight,
        SuperRight,
    ];
    for (i, m) in mods.into_iter().enumerate() {
        assert_eq!(u(m), 0xE0 + i as u16, "{m:?}");
    }
    // Korean / Japanese keys egui lacks
    assert_eq!(u(Lang1), 0x90);
    assert_eq!(u(Lang2), 0x91);
    assert_eq!(u(IntlRo), 0x87);
    assert_eq!(u(IntlYen), 0x89);
    assert_eq!(u(IntlBackslash), 0x64);
    assert_eq!(
        (u(KeyA), u(KeyZ), u(Space), u(F24)),
        (0x04, 0x1D, 0x2C, 0x73)
    );
    // power keys must never reach the host
    assert_eq!(keymap::hid_usage(Power), None);
    assert_eq!(keymap::hid_usage(Sleep), None);

    // one usage per key, and every usage is one the host injector knows
    let mut seen = std::collections::HashSet::new();
    for &(k, usage) in keymap::TABLE {
        assert!(seen.insert(usage), "usage {usage:#x} twice ({k:?})");
        assert!(
            rc_input::keymap::hid_to_evdev(usage).is_some(),
            "{k:?} -> {usage:#x} not injectable"
        );
    }
    // the whole standard 104/105-key + keypad block is covered (0x32 NonUS# shares winit's Backslash)
    for usage in (0x04..=0x65).chain(0xE0..=0xE7).filter(|&x| x != 0x32) {
        assert!(seen.contains(&usage), "usage {usage:#x} has no KeyCode");
    }
}

#[test]
fn panned_corners_share_cursor_hit_test_and_crop() {
    use rc_ui::viewer::geometry::{Scrollbar, pan_limits, panned_rect};

    let win = (641, 479);
    for frame in [(1080, 1920), (1920, 1080), (320, 1080), (1920, 241)] {
        let limits = pan_limits(win, frame);
        for offsets in [[0.0, 0.0], [limits[0], 0.0], [0.0, limits[1]], limits] {
            let r = panned_rect(win, frame, Zoom::Actual, offsets);
            let (visible, crop) = r.viewport(win);
            assert!((f64::from(crop[0]) * r.w - (visible.x - r.x)).abs() < 0.001);
            assert!((f64::from(crop[1]) * r.h - (visible.y - r.y)).abs() < 0.001);
            for x in [visible.x, visible.x + visible.w - 1.0] {
                for y in [visible.y, visible.y + visible.h - 1.0] {
                    let (nx, ny) = to_remote((x, y), r, win, frame).unwrap();
                    assert_eq!(r.cursor((nx, ny), frame), (x + 0.5, y + 0.5));
                }
            }
            for i in 0..2 {
                if let Some(bar) = Scrollbar::new(i, win, limits[i], offsets[i], 1.5) {
                    let p = (
                        bar.thumb.x + bar.thumb.w / 2.0,
                        bar.thumb.y + bar.thumb.h / 2.0,
                    );
                    let grab = bar.grab(p).unwrap();
                    assert!((bar.offset(p, grab) - offsets[i]).abs() < 0.001);
                }
            }
        }
    }
}

#[test]
fn edge_pan_stops_at_the_limit_and_keeps_only_valid_offsets_on_switch() {
    use rc_ui::viewer::geometry::Pan;

    let mut pan = Pan::default();
    let limits = [80.0, 100.0];
    let mut moving = false;
    for _ in 0..30 {
        moving = pan.advance(limits, (640, 480), (639.0, 479.0), 1.0, 0.016, false);
    }
    assert!(!moving);
    assert_eq!(pan.offset, limits);
    pan.fit([120.0, 60.0], true);
    assert_eq!(pan.offset, [80.0, 30.0]);
    assert!(!pan.advance(limits, (640, 480), (320.0, 240.0), 1.0, 0.016, true));
    assert_eq!(pan.offset, [80.0, 30.0]);
}
