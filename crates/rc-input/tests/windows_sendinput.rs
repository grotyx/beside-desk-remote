//! Real SendInput on an interactive Windows desktop (moves the cursor, taps Left Shift).
//! Run on the Windows PC: `cargo test -p rc-input --test windows_sendinput`.
#![cfg(target_os = "windows")]
#![allow(unsafe_code)]

use rc_core::{DisplayInfo, InputEvent};
use windows_sys::Win32::Foundation::POINT;
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_LSHIFT};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetCursorPos, GetSystemMetrics, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

fn metric(i: i32) -> i32 {
    // SAFETY: GetSystemMetrics has no pointer arguments.
    unsafe { GetSystemMetrics(i) }
}

fn cursor() -> (i32, i32) {
    let mut p = POINT { x: 0, y: 0 };
    // SAFETY: `p` is a valid, writable POINT.
    assert_ne!(unsafe { GetCursorPos(&mut p) }, 0);
    (p.x, p.y)
}

fn shift_down() -> bool {
    // SAFETY: plain value argument.
    unsafe { GetAsyncKeyState(i32::from(VK_LSHIFT)) < 0 }
}

#[test]
fn sendinput_moves_cursor_and_releases_keys() {
    // physical pixels, like rc-capture (DXGI) reports them
    // SAFETY: plain value argument; failure (already set) is fine.
    unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    let (vx, vy) = (metric(SM_XVIRTUALSCREEN), metric(SM_YVIRTUALSCREEN));
    let (vw, vh) = (metric(SM_CXVIRTUALSCREEN), metric(SM_CYVIRTUALSCREEN));
    let (pw, ph) = (metric(SM_CXSCREEN), metric(SM_CYSCREEN));
    let d = |id, x, y, w: i32, h: i32| DisplayInfo {
        id,
        width: w as u32,
        height: h as u32,
        x,
        y,
        scale_milli: 1000,
        primary: id == 0,
    };
    // display 0 = primary at (0,0); display 9 spans the whole virtual desktop so the union is exact
    let mut inj = rc_input::default_injector().unwrap();
    inj.set_layout(&[d(0, 0, 0, pw, ph), d(9, vx, vy, vw, vh)])
        .unwrap();

    for (x, y, want) in [
        (0, 0, (0, 0)),
        (65535, 65535, (pw - 1, ph - 1)),
        (32768, 32768, (pw / 2, ph / 2)),
    ] {
        inj.inject(&InputEvent::PointerAbs { display: 0, x, y })
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let got = cursor();
        assert!(
            (got.0 - want.0).abs() <= 1 && (got.1 - want.1).abs() <= 1,
            "PointerAbs({x},{y}): cursor {got:?}, want {want:?}"
        );
    }

    inj.inject(&InputEvent::Key {
        usage: 0xE1,
        down: true,
    })
    .unwrap();
    assert!(shift_down(), "injected Left Shift not down");
    inj.release_all().unwrap();
    assert!(!shift_down(), "Left Shift still down after release_all");
}

/// Manual (M3-WIN): run from a NON-elevated terminal, then within 20 s click a window that runs as
/// administrator (e.g. regedit). `-- --ignored --nocapture uipi`
#[test]
#[ignore = "interactive: needs an elevated window to be focused"]
fn uipi_blocked_window_is_reported_once() {
    use std::time::{Duration, Instant};
    let mut inj = rc_input::default_injector().unwrap();
    let st = rc_core::platform_status();
    let start = st.borrow().input_blocked;
    let noop = InputEvent::Scroll { dx: 0, dy: 0 }; // no SendInput call, only the foreground check
    println!("focus a window that runs as administrator within 20 s");
    let end = Instant::now() + Duration::from_secs(20);
    while st.borrow().input_blocked == start && Instant::now() < end {
        inj.inject(&noop).unwrap();
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        st.borrow().input_blocked,
        start + 1,
        "no elevated window seen"
    );
    println!("reported; keep it focused for 2 s");
    for _ in 0..20 {
        inj.inject(&noop).unwrap();
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(st.borrow().input_blocked, start + 1, "reported twice");
}
