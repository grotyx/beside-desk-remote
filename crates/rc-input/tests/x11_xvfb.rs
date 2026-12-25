//! Real XTEST injection on Xvfb: a test window must receive exactly the injected events.
//! Run: `xvfb-run -a cargo test -p rc-input`. Skips on a real desktop unless RC_INPUT_X11_TEST=1.
#![cfg(target_os = "linux")]

use std::time::{Duration, Instant};

use rc_core::{DisplayInfo, InputEvent, MouseButton};
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::*;
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

#[derive(Debug, PartialEq)]
enum Got {
    Motion(i16, i16),
    Btn(u8, bool),
    Key(u32, bool), // keysym with Shift applied
}

/// Events until 300 ms pass with none, keycodes resolved through the server's current mapping.
fn collect(conn: &RustConnection) -> Vec<Got> {
    let mut raw = Vec::new();
    let mut last = Instant::now();
    while last.elapsed() < Duration::from_millis(300) {
        match conn.poll_for_event().unwrap() {
            Some(e) => {
                raw.push(e);
                last = Instant::now();
            }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    let s = conn.setup();
    let (min, n) = (s.min_keycode, s.max_keycode - s.min_keycode + 1);
    let m = conn.get_keyboard_mapping(min, n).unwrap().reply().unwrap();
    let per = usize::from(m.keysyms_per_keycode);
    let sym = |kc: u8, state: KeyButMask| {
        let base = usize::from(kc - min) * per;
        let shifted = m.keysyms[base + 1];
        if state.contains(KeyButMask::SHIFT) && shifted != 0 {
            shifted
        } else {
            m.keysyms[base]
        }
    };
    raw.into_iter()
        .filter_map(|e| match e {
            Event::MotionNotify(e) => Some(Got::Motion(e.root_x, e.root_y)),
            Event::ButtonPress(e) => Some(Got::Btn(e.detail, true)),
            Event::ButtonRelease(e) => Some(Got::Btn(e.detail, false)),
            Event::KeyPress(e) => Some(Got::Key(sym(e.detail, e.state), true)),
            Event::KeyRelease(e) => Some(Got::Key(sym(e.detail, e.state), false)),
            _ => None,
        })
        .collect()
}

fn on_xvfb() -> bool {
    std::env::var_os("DISPLAY").is_some()
        && (std::env::var("XAUTHORITY").is_ok_and(|a| a.contains("xvfb-run"))
            || std::env::var("RC_INPUT_X11_TEST").is_ok_and(|v| v == "1"))
}

#[test]
fn xtest_injection_reaches_window() {
    if !on_xvfb() {
        eprintln!("skipped: not under xvfb-run (set RC_INPUT_X11_TEST=1 to force)");
        return;
    }
    let (conn, screen) = x11rb::connect(None).unwrap();
    let scr = &conn.setup().roots[screen];
    let (w, h) = (scr.width_in_pixels, scr.height_in_pixels);
    let win = conn.generate_id().unwrap();
    let mask = EventMask::KEY_PRESS
        | EventMask::KEY_RELEASE
        | EventMask::BUTTON_PRESS
        | EventMask::BUTTON_RELEASE
        | EventMask::POINTER_MOTION;
    let aux = CreateWindowAux::new().override_redirect(1).event_mask(mask);
    conn.create_window(
        0,
        win,
        scr.root,
        0,
        0,
        w,
        h,
        0,
        WindowClass::INPUT_OUTPUT,
        0,
        &aux,
    )
    .unwrap();
    conn.map_window(win).unwrap();
    conn.set_input_focus(InputFocus::POINTER_ROOT, win, x11rb::CURRENT_TIME)
        .unwrap();
    conn.sync().unwrap();
    collect(&conn);

    let mut inj = rc_input::default_injector().unwrap();
    let disp = |id, x, width| DisplayInfo {
        id,
        width,
        height: u32::from(h),
        x,
        y: 0,
        scale_milli: 1000,
        primary: id == 0,
    };
    // display 1 = right half, to check the per-display offset
    let half = u32::from(w) / 2;
    inj.set_layout(&[
        disp(0, 0, u32::from(w)),
        disp(1, half as i32, u32::from(w) - half),
    ])
    .unwrap();

    use InputEvent::*;
    let ev = |e: InputEvent, inj: &mut Box<dyn rc_core::InputInjector>| inj.inject(&e).unwrap();
    ev(
        PointerAbs {
            display: 0,
            x: 0,
            y: 0,
        },
        &mut inj,
    );
    ev(
        PointerAbs {
            display: 0,
            x: 65535,
            y: 65535,
        },
        &mut inj,
    );
    ev(
        PointerAbs {
            display: 1,
            x: 0,
            y: 32768,
        },
        &mut inj,
    );
    assert_eq!(
        collect(&conn),
        [
            Got::Motion(0, 0),
            Got::Motion(w as i16 - 1, h as i16 - 1),
            Got::Motion(
                half as i16,
                ((32768 * (u32::from(h) - 1) + 32767) / 65535) as i16
            )
        ]
    );
    assert!(
        inj.inject(&PointerAbs {
            display: 7,
            x: 0,
            y: 0
        })
        .is_err()
    );

    for (b, n) in [
        (MouseButton::Left, 1),
        (MouseButton::Right, 3),
        (MouseButton::Back, 8),
    ] {
        ev(
            Button {
                button: b,
                down: true,
            },
            &mut inj,
        );
        ev(
            Button {
                button: b,
                down: false,
            },
            &mut inj,
        );
        assert_eq!(collect(&conn), [Got::Btn(n, true), Got::Btn(n, false)]);
    }

    ev(Scroll { dx: 0, dy: 120 }, &mut inj);
    ev(Scroll { dx: 0, dy: -60 }, &mut inj);
    ev(Scroll { dx: 0, dy: -60 }, &mut inj);
    ev(Scroll { dx: 240, dy: 0 }, &mut inj);
    let wheel = [4, 5, 7, 7]
        .iter()
        .flat_map(|&b| [Got::Btn(b, true), Got::Btn(b, false)]);
    assert_eq!(collect(&conn), wheel.collect::<Vec<_>>());

    // physical keys: HID usage -> keysym the keymap table promises
    for usage in [0x04u16, 0x1E, 0x28, 0x52, 0xE0] {
        ev(Key { usage, down: true }, &mut inj);
        ev(Key { usage, down: false }, &mut inj);
        let ks = rc_input::keymap::hid_to_x11_keysym(usage).unwrap();
        assert_eq!(
            collect(&conn),
            [Got::Key(ks, true), Got::Key(ks, false)],
            "usage {usage:#x}"
        );
    }

    // IME text: keymap keys and a shifted key (borrowed keycodes: tests/x11_text.rs)
    ev(Text("aZ\u{7}".into()), &mut inj);
    let downs: Vec<u32> = collect(&conn)
        .into_iter()
        .filter_map(|g| match g {
            Got::Key(k, true) if !(0xFFE1..=0xFFEE).contains(&k) => Some(k),
            _ => None,
        })
        .collect();
    assert_eq!(downs, [0x61, 0x5A]);

    // stuck-key safety: everything held is released, server shows 0 keys / buttons down
    ev(
        Key {
            usage: 0xE1,
            down: true,
        },
        &mut inj,
    );
    ev(
        Key {
            usage: 0x04,
            down: true,
        },
        &mut inj,
    );
    ev(
        Button {
            button: MouseButton::Left,
            down: true,
        },
        &mut inj,
    );
    collect(&conn);
    let keymap = conn.query_keymap().unwrap().reply().unwrap().keys;
    assert!(keymap.iter().any(|&b| b != 0));
    inj.release_all().unwrap();
    collect(&conn);
    assert_eq!(
        conn.query_keymap().unwrap().reply().unwrap().keys,
        [0u8; 32]
    );
    let ptr = conn.query_pointer(scr.root).unwrap().reply().unwrap();
    assert!(
        !ptr.mask
            .intersects(KeyButMask::BUTTON1 | KeyButMask::BUTTON2 | KeyButMask::BUTTON3)
    );

    assert!(matches!(
        inj.inject(&Key {
            usage: 0x66,
            down: true
        }),
        Err(rc_core::InputError::Unmapped(0x66))
    ));
    drop(inj);
}
