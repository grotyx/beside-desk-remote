//! IME text (Hangul) on Xvfb: characters the keymap lacks are typed through a borrowed keycode,
//! a client that follows MappingNotify reads the right keysyms, and the keymap is restored after.
//! Run: `xvfb-run -a cargo test -p rc-input`. Skips on a real desktop unless RC_INPUT_X11_TEST=1.
#![cfg(target_os = "linux")]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use rc_core::{DisplayInfo, InputEvent};
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::*;
use x11rb::rust_connection::RustConnection;

/// Tests share one X server (focus, keymap, Lock): one at a time.
static X: Mutex<()> = Mutex::new(());

fn on_xvfb() -> bool {
    std::env::var_os("DISPLAY").is_some()
        && (std::env::var("XAUTHORITY").is_ok_and(|a| a.contains("xvfb-run"))
            || std::env::var("RC_INPUT_X11_TEST").is_ok_and(|v| v == "1"))
}

fn mapping(conn: &RustConnection) -> GetKeyboardMappingReply {
    let s = conn.setup();
    let n = s.max_keycode - s.min_keycode + 1;
    conn.get_keyboard_mapping(s.min_keycode, n)
        .unwrap()
        .reply()
        .unwrap()
}

/// A focused window whose thread resolves each KeyPress with the keymap as of that event
/// (refetched on MappingNotify, like Xlib/xkbcommon clients): (level 0 keysym, modifier state).
fn client(stop: Arc<AtomicBool>) -> (mpsc::Receiver<(u32, u16)>, mpsc::Receiver<()>) {
    let (keys, keys_rx) = mpsc::channel();
    let (ready, ready_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (conn, screen) = x11rb::connect(None).unwrap();
        let scr = &conn.setup().roots[screen];
        let win = conn.generate_id().unwrap();
        let aux = CreateWindowAux::new()
            .override_redirect(1)
            .event_mask(EventMask::KEY_PRESS);
        let (w, h) = (scr.width_in_pixels, scr.height_in_pixels);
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
        conn.get_input_focus().unwrap().reply().unwrap();
        let min = conn.setup().min_keycode;
        let mut m = mapping(&conn);
        ready.send(()).unwrap();
        while !stop.load(Ordering::Relaxed) {
            match conn.poll_for_event().unwrap() {
                Some(Event::MappingNotify(_)) => m = mapping(&conn),
                Some(Event::KeyPress(e)) => {
                    let per = usize::from(m.keysyms_per_keycode);
                    let ks = m.keysyms[usize::from(e.detail - min) * per];
                    let _ = keys.send((ks, u16::from(e.state)));
                }
                Some(_) => {}
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    });
    (keys_rx, ready_rx)
}

#[test]
fn hangul_text_through_borrowed_keycodes_then_restored() {
    if !on_xvfb() {
        eprintln!("skipped: not under xvfb-run (set RC_INPUT_X11_TEST=1 to force)");
        return;
    }
    let _x = X.lock().unwrap_or_else(|e| e.into_inner());
    let (conn, _) = x11rb::connect(None).unwrap();
    let before = mapping(&conn);
    let stop = Arc::new(AtomicBool::new(false));
    let (keys, ready) = client(stop.clone());
    ready.recv_timeout(Duration::from_secs(5)).unwrap();

    let mut inj = injector();
    // two committed syllables (as the viewer sends them), then plain ASCII through the keymap
    for t in ["한", "글", " ok"] {
        inj.inject(&InputEvent::Text(t.into())).unwrap();
    }
    // restored as soon as inject returns, while the injector is still alive
    let after = mapping(&conn);
    assert_eq!(after.keysyms, before.keysyms, "keymap restored");

    let want = [0x0100_D55C, 0x0100_AE00, 0x20, 0x6F, 0x6B];
    let mut got = Vec::new();
    let until = Instant::now() + Duration::from_secs(5);
    while got.len() < want.len() && Instant::now() < until {
        if let Ok(k) = keys.recv_timeout(Duration::from_millis(100)) {
            got.push(k.0);
        }
    }
    stop.store(true, Ordering::Relaxed);
    assert_eq!(got, want);
    drop(inj);
}

fn injector() -> Box<dyn rc_core::InputInjector> {
    let mut inj = rc_input::default_injector().unwrap();
    inj.set_layout(&[DisplayInfo {
        id: 0,
        width: 640,
        height: 480,
        x: 0,
        y: 0,
        scale_milli: 1000,
        primary: true,
    }])
    .unwrap();
    inj
}

fn recv(keys: &mpsc::Receiver<(u32, u16)>, n: usize) -> Vec<(u32, u16)> {
    let until = Instant::now() + Duration::from_secs(5);
    let mut got = Vec::new();
    while got.len() < n && Instant::now() < until {
        if let Ok(k) = keys.recv_timeout(Duration::from_millis(100)) {
            got.push(k);
        }
    }
    got
}

/// B9 F-MEDIA: a keycode that was free when the injector started but got a real key since (a layout
/// switch) is not borrowed and unmapped; Caps Lock on the host still gives the text's case.
#[test]
fn layout_change_and_caps_lock() {
    if !on_xvfb() {
        eprintln!("skipped: not under xvfb-run (set RC_INPUT_X11_TEST=1 to force)");
        return;
    }
    let _x = X.lock().unwrap_or_else(|e| e.into_inner());
    let (conn, _) = x11rb::connect(None).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (keys, ready) = client(stop.clone());
    ready.recv_timeout(Duration::from_secs(5)).unwrap();
    let mut inj = injector();

    // "setxkbmap": the first free keycode becomes a real key after the injector read the keymap
    let m = mapping(&conn);
    let (min, per) = (conn.setup().min_keycode, usize::from(m.keysyms_per_keycode));
    let free = (0..m.keysyms.len() / per)
        .find(|&i| m.keysyms[i * per..(i + 1) * per].iter().all(|&k| k == 0))
        .unwrap();
    let kc = min + free as u8;
    const REAL: u32 = 0x1008_FF11; // XF86AudioLowerVolume
    conn.change_keyboard_mapping(1, kc, per as u8, &vec![REAL; per])
        .unwrap();
    conn.get_input_focus().unwrap().reply().unwrap();
    inj.inject(&InputEvent::Text("한".into())).unwrap();
    let k = &mapping(&conn).keysyms[free * per..(free + 1) * per];
    assert_eq!(k[0], REAL, "real key kept: {k:x?}");
    assert_eq!(recv(&keys, 1)[0].0, 0x0100_D55C);
    conn.change_keyboard_mapping(1, kc, per as u8, &vec![0; per])
        .unwrap();
    conn.get_input_focus().unwrap().reply().unwrap();

    // Caps Lock on: "aB" still types a lowercase a (Shift held) and an uppercase B (no Shift)
    let caps = |down| InputEvent::Key { usage: 0x39, down };
    for d in [true, false] {
        inj.inject(&caps(d)).unwrap();
    }
    let lock = u16::from(KeyButMask::LOCK);
    let shift = u16::from(KeyButMask::SHIFT);
    assert!(
        recv(&keys, 1)[0].1 & lock == 0,
        "Caps Lock pressed (Lock set after it)"
    );
    inj.inject(&InputEvent::Text("aB".into())).unwrap();
    let got: Vec<_> = recv(&keys, 3)
        .into_iter()
        .filter(|k| k.0 != 0xFFE1)
        .collect(); // Shift_L
    let shifted = got
        .iter()
        .map(|&(_, st)| (st & lock != 0, st & shift != 0))
        .collect::<Vec<_>>();
    assert_eq!(got.iter().map(|k| k.0).collect::<Vec<_>>(), [0x61, 0x62]);
    assert_eq!(shifted, [(true, true), (true, false)]);
    for d in [true, false] {
        inj.inject(&caps(d)).unwrap(); // Lock off again for the other tests
    }
    recv(&keys, 1);
    stop.store(true, Ordering::Relaxed);
    drop(inj);
}
