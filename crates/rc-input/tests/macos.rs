//! CGEvent injector on a real Mac (B9-MAC): moves the pointer, taps Left Shift, types into nothing
//! in particular (keep a scratch text field focused to see the Korean text arrive).
//! Needs Accessibility for the terminal running it:
//! `cargo test -p rc-input --test macos -- --ignored --nocapture`.
#![cfg(target_os = "macos")]

use objc2_core_graphics::{CGEvent, CGEventFlags, CGEventSource, CGEventSourceStateID};
use rc_core::{DisplayInfo, InputEvent};
use std::time::Duration;

fn pointer() -> (f64, f64) {
    let e = CGEvent::new(None).unwrap();
    let p = CGEvent::location(Some(&e));
    (p.x, p.y)
}

#[test]
#[ignore = "live: needs Accessibility for the terminal running the test; moves the pointer"]
fn moves_pointer_and_releases_keys() {
    assert!(
        rc_input::accessibility_allowed(),
        "allow the terminal in System Settings > Privacy & Security > Accessibility"
    );
    // the layout as rc-capture reports it: pixels, scale from the backing store
    let d = main_display();
    let mut inj = rc_input::default_injector().unwrap();
    inj.set_layout(std::slice::from_ref(&d)).unwrap();
    let s = f64::from(d.scale_milli) / 1000.0;
    for (x, y) in [(0u16, 0u16), (32768, 32768), (65535, 65535)] {
        inj.inject(&InputEvent::PointerAbs { display: 0, x, y })
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let want = |n: u16, len: u32| (f64::from(n) * f64::from(len - 1) / 65535.0).round() / s;
        let got = pointer();
        assert!(
            (got.0 - want(x, d.width)).abs() <= 1.0 && (got.1 - want(y, d.height)).abs() <= 1.0,
            "{x},{y}: {got:?}"
        );
    }
    inj.inject(&InputEvent::Key {
        usage: 0xE1,
        down: true,
    })
    .unwrap();
    inj.release_all().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let held = CGEventSource::flags_state(CGEventSourceStateID::HIDSystemState);
    assert!(!held.contains(CGEventFlags::MaskShift), "Shift stuck");
    inj.inject(&InputEvent::Text("안녕 BesideDesk".into()))
        .unwrap();
}

/// The main display in the units rc-capture's macOS backend reports (pixels = points x scale).
fn main_display() -> DisplayInfo {
    use objc2_core_graphics::{
        CGDisplayBounds, CGDisplayCopyDisplayMode, CGDisplayMode, CGMainDisplayID,
    };
    let id = CGMainDisplayID();
    let b = CGDisplayBounds(id);
    let mode = CGDisplayCopyDisplayMode(id);
    let pw = CGDisplayMode::pixel_width(mode.as_deref()) as f64;
    let ph = CGDisplayMode::pixel_height(mode.as_deref()) as f64;
    let scale = pw / b.size.width;
    DisplayInfo {
        id: 0,
        width: pw as u32,
        height: ph as u32,
        x: 0,
        y: 0,
        scale_milli: (scale * 1000.0).round() as u32,
        primary: true,
    }
}
