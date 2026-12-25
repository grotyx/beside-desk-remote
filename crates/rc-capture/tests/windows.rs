//! DXGI backend smoke test on a real Windows desktop: `cargo test -p rc-capture`.
#![cfg(target_os = "windows")]

use rc_capture::default_capturer;
use rc_core::{CaptureEvent, CaptureOpts};
use std::time::Duration;

#[test]
fn captures_primary_display() {
    let mut cap = default_capturer().unwrap();
    let ds = cap.displays().unwrap();
    println!("{ds:?}");
    assert_eq!(ds.iter().filter(|d| d.primary).count(), 1, "{ds:?}");
    let d = ds.iter().find(|d| d.primary).unwrap().clone();
    for with_cursor in [false, true] {
        let opts = CaptureOpts {
            max_fps: 30,
            with_cursor,
        };
        cap.start(d.id, opts).unwrap();
        let mut frames = 0;
        for _ in 0..30 {
            match cap.next(Duration::from_millis(500)).unwrap() {
                CaptureEvent::Frame(f) => {
                    f.validate().unwrap();
                    assert_eq!((f.display, f.width, f.height), (d.id, d.width, d.height));
                    assert!(f.data.chunks(4).any(|p| p[..3] != [0, 0, 0]), "black frame");
                    frames += 1;
                }
                CaptureEvent::Idle => {}
                other => panic!("{other:?}"),
            }
        }
        assert!(frames >= 1, "first frame must be immediate");
        cap.stop();
        assert!(cap.next(Duration::ZERO).is_err());
    }
}

/// Manual (M3-WIN): while it runs (RC_SOAK_SECS, default 120), change resolution, rotation and
/// scale, unplug/replug a monitor, press Win+L and log back in, open a UAC prompt. Prints every
/// change; capture must never fail. `-- --ignored --nocapture survives`
#[test]
#[ignore = "interactive: needs a person at the Windows console"]
fn survives_desktop_events() {
    use std::time::Instant;
    let secs = std::env::var("RC_SOAK_SECS").map_or(120, |s| s.parse().unwrap());
    let mut cap = default_capturer().unwrap();
    let d = cap.displays().unwrap();
    let d = d.into_iter().find(|d| d.primary).unwrap();
    let opts = CaptureOpts {
        max_fps: 30,
        with_cursor: true,
    };
    cap.start(d.id, opts).unwrap();
    let mut status = rc_core::platform_status().subscribe();
    let (mut size, mut frames) = (None, 0u64);
    let t0 = Instant::now();
    let t = || t0.elapsed().as_secs_f32();
    while t0.elapsed() < Duration::from_secs(secs) {
        match cap
            .next(Duration::from_millis(500))
            .expect("capture must survive")
        {
            CaptureEvent::Frame(f) => {
                f.validate().unwrap();
                frames += 1;
                let now = Some((f.display, f.width, f.height));
                if size != now {
                    size = now;
                    println!("{:6.1}s frame {now:?}", t());
                }
            }
            CaptureEvent::DisplaysChanged(ds) => println!("{:6.1}s displays: {ds:?}", t()),
            CaptureEvent::Idle => {}
            CaptureEvent::Lost(why) => panic!("lost: {why}"),
        }
        if status.has_changed().unwrap() {
            let s = *status.borrow_and_update();
            println!("{:6.1}s platform: {s:?}", t());
        }
    }
    println!("{frames} frames");
    assert!(frames > 0);
}
