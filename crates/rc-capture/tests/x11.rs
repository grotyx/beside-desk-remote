//! X11 backend against a real X server: `xvfb-run -a cargo test -p rc-capture`.
#![cfg(target_os = "linux")]

use rc_capture::default_capturer;
use rc_core::{CaptureEvent, CaptureOpts, DisplayInfo, Frame, ScreenCapturer};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use x11rb::connection::Connection;
use x11rb::protocol::randr::{self, ConnectionExt as _};
use x11rb::protocol::xproto::*;
use x11rb::rust_connection::RustConnection;

const OPTS: CaptureOpts = CaptureOpts {
    max_fps: 30,
    with_cursor: false,
};
const CURSOR: CaptureOpts = CaptureOpts {
    max_fps: 30,
    with_cursor: true,
};

static X: Mutex<()> = Mutex::new(()); // tests share one X server and must not see each other's damage
// one connection for the whole run: Xvfb resets (and drops clients) when its last client leaves
static CONN: OnceLock<(RustConnection, usize)> = OnceLock::new();

struct X11 {
    conn: &'static RustConnection,
    root: Window,
    _lock: MutexGuard<'static, ()>,
}

fn x11() -> Option<X11> {
    if std::env::var_os("DISPLAY").is_none() {
        eprintln!("skipped: no DISPLAY (run under `xvfb-run -a`)");
        return None;
    }
    let lock = X.lock().unwrap_or_else(|e| e.into_inner());
    let (conn, n) = CONN.get_or_init(|| x11rb::connect(None).unwrap());
    let root = conn.setup().roots[*n].root;
    Some(X11 {
        conn,
        root,
        _lock: lock,
    })
}

impl X11 {
    fn randr15(&self) -> bool {
        let v = self
            .conn
            .randr_query_version(1, 5)
            .unwrap()
            .reply()
            .unwrap();
        let ok = (v.major_version, v.minor_version) >= (1, 5);
        if !ok {
            eprintln!("skipped: RandR < 1.5");
        }
        ok
    }

    fn sync(&self) {
        self.conn.get_input_focus().unwrap().reply().unwrap();
    }

    /// Override-redirect window at `r` (root coords) filled with `bg`, plus `rects` in window coords.
    fn window(&self, r: Rectangle, bg: u32, rects: &[(u32, Rectangle)]) -> Window {
        let c = &self.conn;
        let win = c.generate_id().unwrap();
        let aux = CreateWindowAux::new()
            .background_pixel(bg)
            .override_redirect(1);
        let class = WindowClass::INPUT_OUTPUT;
        c.create_window(
            0, win, self.root, r.x, r.y, r.width, r.height, 0, class, 0, &aux,
        )
        .unwrap();
        c.map_window(win).unwrap();
        let gc = c.generate_id().unwrap();
        c.create_gc(gc, win, &CreateGCAux::new()).unwrap();
        for (color, rect) in rects {
            c.change_gc(gc, &ChangeGCAux::new().foreground(*color))
                .unwrap();
            c.poly_fill_rectangle(win, gc, &[*rect]).unwrap();
        }
        c.free_gc(gc).unwrap();
        self.sync();
        win
    }

    fn destroy(&self, win: Window) {
        self.conn.destroy_window(win).unwrap();
        self.sync();
    }

    fn warp(&self, x: i16, y: i16) {
        self.conn
            .warp_pointer(x11rb::NONE, self.root, 0, 0, 0, 0, x, y)
            .unwrap();
        self.sync();
    }
}

fn rect(x: i16, y: i16, width: u16, height: u16) -> Rectangle {
    Rectangle {
        x,
        y,
        width,
        height,
    }
}

fn primary(cap: &mut dyn ScreenCapturer) -> DisplayInfo {
    let ds = cap.displays().unwrap();
    assert!(!ds.is_empty());
    assert_eq!(ds.iter().filter(|d| d.primary).count(), 1, "{ds:?}");
    ds.into_iter().find(|d| d.primary).unwrap()
}

fn frame(cap: &mut dyn ScreenCapturer) -> Frame {
    match cap.next(Duration::from_secs(2)).unwrap() {
        CaptureEvent::Frame(f) => {
            f.validate().unwrap();
            f
        }
        other => panic!("expected a frame, got {other:?}"),
    }
}

/// RGB at root coords (x, y) of a frame of display `d`.
fn rgb(f: &Frame, d: &DisplayInfo, x: i32, y: i32) -> u32 {
    let i = ((y - d.y) as u32 * f.strides[0] + (x - d.x) as u32 * 4) as usize;
    let b = &f.data[i..i + 4];
    u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & 0xff_ffff
}

#[test]
fn captures_known_pattern() {
    let Some(x) = x11() else { return };
    let mut cap = default_capturer().unwrap();
    let d = primary(cap.as_mut());
    let (ox, oy) = (d.x as i16 + 100, d.y as i16 + 80);
    let win = x.window(
        rect(ox, oy, 200, 100),
        0xff0000,
        &[
            (0x00ff00, rect(100, 0, 100, 100)),
            (0x0000ff, rect(20, 20, 10, 10)),
        ],
    );
    cap.start(d.id, OPTS).unwrap();
    let f = frame(cap.as_mut());
    assert_eq!((f.display, f.width, f.height), (d.id, d.width, d.height));
    let (ox, oy) = (i32::from(ox), i32::from(oy));
    assert_eq!(rgb(&f, &d, ox + 5, oy + 5), 0xff0000);
    assert_eq!(rgb(&f, &d, ox + 25, oy + 25), 0x0000ff);
    assert_eq!(rgb(&f, &d, ox + 30, oy + 30), 0xff0000);
    assert_eq!(rgb(&f, &d, ox + 150, oy + 50), 0x00ff00);
    assert_eq!(rgb(&f, &d, ox + 199, oy + 99), 0x00ff00);
    assert_ne!(rgb(&f, &d, ox + 200, oy + 100), 0x00ff00); // outside the window
    x.destroy(win);
}

#[test]
fn idle_until_damage() {
    let Some(x) = x11() else { return };
    let mut cap = default_capturer().unwrap();
    let d = primary(cap.as_mut());
    cap.start(d.id, OPTS).unwrap();
    frame(cap.as_mut()); // first frame is immediate
    let idle = cap.next(Duration::from_millis(300)).unwrap();
    assert!(matches!(idle, CaptureEvent::Idle), "{idle:?}");
    let win = x.window(
        rect(d.x as i16 + 10, d.y as i16 + 10, 50, 50),
        0x123456,
        &[],
    );
    let f = frame(cap.as_mut());
    assert_eq!(rgb(&f, &d, d.x + 30, d.y + 30), 0x123456);
    let idle = cap.next(Duration::from_millis(300)).unwrap();
    assert!(matches!(idle, CaptureEvent::Idle), "{idle:?}");
    x.destroy(win);
    cap.stop();
    assert!(cap.next(Duration::ZERO).is_err());
    cap.start(d.id, OPTS).unwrap(); // restart gives a fresh first frame
    frame(cap.as_mut());
}

#[test]
fn composites_cursor() {
    let Some(x) = x11() else { return };
    let mut cap = default_capturer().unwrap();
    let d = primary(cap.as_mut());
    let (wx, wy) = (d.x as i16 + 200, d.y as i16 + 200);
    let win = x.window(rect(wx, wy, 300, 200), 0x808080, &[]);
    // known cursor: solid 16x16 white square, hotspot (0, 0)
    let c = &x.conn;
    let pix = c.generate_id().unwrap();
    c.create_pixmap(1, pix, win, 16, 16).unwrap();
    let gc = c.generate_id().unwrap();
    c.create_gc(gc, pix, &CreateGCAux::new().foreground(1))
        .unwrap();
    c.poly_fill_rectangle(pix, gc, &[rect(0, 0, 16, 16)])
        .unwrap();
    let cursor = c.generate_id().unwrap();
    c.create_cursor(cursor, pix, pix, 0xffff, 0xffff, 0xffff, 0, 0, 0, 0, 0)
        .unwrap();
    let aux = ChangeWindowAttributesAux::new().cursor(cursor);
    c.change_window_attributes(win, &aux).unwrap();
    let (px, py) = (i32::from(wx) + 50, i32::from(wy) + 50);
    x.warp(px as i16, py as i16);

    cap.start(d.id, OPTS).unwrap();
    let plain = frame(cap.as_mut());
    assert_eq!(rgb(&plain, &d, px + 5, py + 5), 0x808080);
    cap.start(d.id, CURSOR).unwrap();
    let with = frame(cap.as_mut());
    assert_eq!(rgb(&with, &d, px + 5, py + 5), 0xffffff);
    assert_eq!(rgb(&with, &d, px + 20, py + 20), 0x808080);

    // pointer motion alone (no damage needed) gives a new frame with the moved cursor
    x.warp(px as i16 + 40, py as i16);
    let moved = frame(cap.as_mut());
    assert_eq!(rgb(&moved, &d, px + 5, py + 5), 0x808080);
    assert_eq!(rgb(&moved, &d, px + 45, py + 5), 0xffffff);

    // cursor stream: with_cursor = false reports shape + position instead of compositing
    assert!(cap.reports_cursor());
    cap.start(d.id, OPTS).unwrap();
    let plain = frame(cap.as_mut());
    assert_eq!(rgb(&plain, &d, px + 45, py + 5), 0x808080);
    let mut next_cursor = || {
        for _ in 0..50 {
            if let Some(c) = cap.cursor() {
                return c;
            }
            cap.next(Duration::from_millis(100)).unwrap();
        }
        panic!("no cursor update");
    };
    let cur = next_cursor();
    let s = cur.shape.clone().expect("shape");
    assert_eq!((s.width, s.height, s.hot_x, s.hot_y), (16, 16, 0, 0));
    assert!(s.bgra.chunks(4).all(|p| p == [255, 255, 255, 255]));
    let norm = |p: i32, o: i32, len: u32| rc_core::normalize_px(p - o, len).unwrap();
    let at = |x: i32| Some((norm(x, d.x, d.width), norm(py, d.y, d.height)));
    assert_eq!((cur.display, cur.pos), (d.id, at(px + 40)));
    // a move alone wakes `next` and keeps the shape
    x.warp(px as i16 + 10, py as i16);
    let cur = next_cursor();
    assert_eq!(cur.pos, at(px + 10));
    assert!(std::sync::Arc::ptr_eq(&s, cur.shape.as_ref().unwrap()));
    x.destroy(win);
    c.free_cursor(cursor).unwrap();
    c.free_pixmap(pix).unwrap();
}

#[test]
fn lists_randr_monitors() {
    let Some(x) = x11() else { return };
    if !x.randr15() {
        return;
    }
    let mut cap = default_capturer().unwrap();
    let before = cap.displays().unwrap();
    let atom = |n: &str| {
        x.conn
            .intern_atom(false, n.as_bytes())
            .unwrap()
            .reply()
            .unwrap()
            .atom
    };
    let names = [atom("RC-TEST-A"), atom("RC-TEST-B")];
    for (name, mx) in names.iter().zip([0i16, 640]) {
        let m = randr::MonitorInfo {
            name: *name,
            primary: false,
            automatic: false,
            x: mx,
            y: 0,
            width: 640,
            height: 480,
            width_in_millimeters: 170,
            height_in_millimeters: 127,
            outputs: vec![],
        };
        x.conn.randr_set_monitor(x.root, m).unwrap();
    }
    x.sync();
    let ds = cap.displays().unwrap();
    for name in names {
        x.conn.randr_delete_monitor(x.root, name).unwrap();
    }
    x.sync();

    assert_eq!(ds.len(), before.len() + 2, "{ds:?}");
    for (i, m) in ds.iter().enumerate() {
        assert_eq!(usize::from(m.id), i);
    }
    for mx in [0, 640] {
        let m = ds
            .iter()
            .find(|m| m.x == mx && m.width == 640 && m.height == 480);
        assert!(m.is_some(), "{ds:?}");
    }
    assert_eq!(ds.iter().filter(|d| d.primary).count(), 1, "{ds:?}");
    assert_eq!(cap.displays().unwrap(), before);
}

#[test]
fn reports_mode_change() {
    let Some(x) = x11() else { return };
    if !x.randr15() {
        return;
    }
    let c = x.conn;
    let res = c.randr_get_screen_resources_current(x.root).unwrap();
    let res = res.reply().unwrap();
    let (crtc, output, cfg_ts) = (res.crtcs[0], res.outputs[0], res.config_timestamp);
    let info = c
        .randr_get_crtc_info(crtc, cfg_ts)
        .unwrap()
        .reply()
        .unwrap();
    let set = |mode| {
        let r = c.randr_set_crtc_config(crtc, 0, cfg_ts, 0, 0, mode, info.rotation, &[output]);
        assert_eq!(
            r.unwrap().reply().unwrap().status,
            randr::SetConfig::SUCCESS
        );
    };
    let name = b"rc-test-640x480";
    let mode = randr::ModeInfo {
        id: 0,
        width: 640,
        height: 480,
        dot_clock: 25_175_000,
        hsync_start: 656,
        hsync_end: 752,
        htotal: 800,
        hskew: 0,
        vsync_start: 490,
        vsync_end: 492,
        vtotal: 525,
        name_len: name.len() as u16,
        mode_flags: randr::ModeFlag::default(),
    };
    let small = c
        .randr_create_mode(x.root, mode, name)
        .unwrap()
        .reply()
        .unwrap()
        .mode;
    c.randr_add_output_mode(output, small).unwrap();

    let mut cap = default_capturer().unwrap();
    let d = primary(cap.as_mut());
    cap.start(d.id, OPTS).unwrap();
    frame(cap.as_mut());

    set(small);
    let ev = cap.next(Duration::from_secs(2)).unwrap();
    let small_ok = matches!(&ev, CaptureEvent::DisplaysChanged(ds) if ds[0].width == 640);
    let small_frame = small_ok.then(|| frame(cap.as_mut()).width);
    set(info.mode);
    c.randr_delete_output_mode(output, small).unwrap();
    c.randr_destroy_mode(small).unwrap();
    x.sync();
    assert!(small_ok, "{ev:?}");
    assert_eq!(small_frame, Some(640)); // same display keeps streaming at its new size

    let ev = cap.next(Duration::from_secs(2)).unwrap();
    let back = matches!(&ev, CaptureEvent::DisplaysChanged(ds) if ds[0].width == d.width);
    assert!(back, "{ev:?}");
    assert_eq!(frame(cap.as_mut()).width, d.width);
}

/// M3-MON: capture of one monitor follows it by name when the ids shift (a monitor before it
/// went away) and moves to the primary when it goes away itself.
#[test]
fn capture_follows_monitor() {
    let Some(x) = x11() else { return };
    if !x.randr15() {
        return;
    }
    let atom = |n: &str| {
        x.conn
            .intern_atom(false, n.as_bytes())
            .unwrap()
            .reply()
            .unwrap()
            .atom
    };
    let (a, b) = (atom("RC-TEST-FA"), atom("RC-TEST-FB"));
    for (name, mx) in [(a, 0i16), (b, 640)] {
        let m = randr::MonitorInfo {
            name,
            primary: false,
            automatic: false,
            x: mx,
            y: 0,
            width: 640,
            height: 480,
            width_in_millimeters: 170,
            height_in_millimeters: 127,
            outputs: vec![],
        };
        x.conn.randr_set_monitor(x.root, m).unwrap();
    }
    x.sync();
    let win = x.window(rect(640, 0, 640, 480), 0x00ff00, &[]);
    let mut cap = default_capturer().unwrap();
    let ds = cap.displays().unwrap();
    let is_b = |d: &&DisplayInfo| d.x == 640 && d.width == 640 && d.height == 480;
    let db = ds.iter().find(is_b).cloned();
    // collected first, checked after the cleanup (other tests share the X server)
    let mut evs = vec![];
    if let Some(db) = &db {
        cap.start(db.id, OPTS).unwrap();
        evs.push(cap.next(Duration::from_secs(2)).unwrap());
        for name in [a, b] {
            x.conn.randr_delete_monitor(x.root, name).unwrap();
            x.sync();
            // Xvfb sends no RandR notify for user-defined monitors; a displays() call re-reads them
            evs.push(CaptureEvent::DisplaysChanged(cap.displays().unwrap()));
            evs.push(cap.next(Duration::from_secs(2)).unwrap());
        }
    }
    for name in [a, b] {
        let _ = x.conn.randr_delete_monitor(x.root, name);
    }
    x.destroy(win);

    let db = db.unwrap_or_else(|| panic!("{ds:?}"));
    let f = |e: &CaptureEvent| match e {
        CaptureEvent::Frame(f) => f.clone(),
        other => panic!("expected a frame, got {other:?}"),
    };
    let (frames, events) = ([f(&evs[0]), f(&evs[2]), f(&evs[4])], [&evs[1], &evs[3]]);
    assert_eq!((frames[0].display, frames[0].width), (db.id, 640));
    assert_eq!(rgb(&frames[0], &db, 700, 10), 0x00ff00);
    // A gone: B keeps streaming under its id in the new list
    let CaptureEvent::DisplaysChanged(ds) = &events[0] else {
        panic!("{:?}", events[0]);
    };
    let nb = ds.iter().find(is_b).unwrap_or_else(|| panic!("{ds:?}"));
    assert_eq!((frames[1].display, frames[1].width), (nb.id, 640));
    assert_eq!(rgb(&frames[1], nb, 700, 10), 0x00ff00);
    // B gone: the primary
    let CaptureEvent::DisplaysChanged(ds) = &events[1] else {
        panic!("{:?}", events[1]);
    };
    let p = ds.iter().find(|d| d.primary).unwrap();
    assert!(!ds.iter().any(|d| is_b(&d)), "{ds:?}");
    assert_eq!((frames[2].display, frames[2].width), (p.id, p.width));
}
