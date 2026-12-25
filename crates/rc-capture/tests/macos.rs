//! ScreenCaptureKit backend on a real Mac (B9-MAC). `lists_displays` needs no permission (CoreGraphics
//! display list, no prompt). The live test needs Screen Recording for the app that runs it
//! (Terminal / iTerm): `cargo test -p rc-capture --test macos -- --ignored --nocapture`.
#![cfg(target_os = "macos")]

use rc_capture::default_capturer;
use rc_core::{CaptureEvent, CaptureOpts};
use std::time::Duration;

#[test]
fn lists_displays() {
    let mut cap = default_capturer().unwrap();
    let ds = cap.displays().unwrap();
    println!("{ds:?}");
    assert_eq!(ds.iter().filter(|d| d.primary).count(), 1, "{ds:?}");
    for (i, d) in ds.iter().enumerate() {
        assert_eq!(usize::from(d.id), i);
        assert!(
            d.width > 0 && d.height > 0 && d.scale_milli >= 1000,
            "{d:?}"
        );
    }
    // no stream yet: next() must refuse, not block
    assert!(cap.next(Duration::ZERO).is_err());
}

#[test]
#[ignore = "live: needs Screen Recording for the terminal running the test"]
fn captures_main_display() {
    assert!(
        rc_capture::screen_recording_allowed(),
        "allow the terminal in System Settings > Privacy & Security > Screen Recording, then reopen it"
    );
    let mut cap = default_capturer().unwrap();
    let ds = cap.displays().unwrap();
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
        println!("with_cursor={with_cursor}: {frames} frames in <= 15 s");
        assert!(frames >= 1, "the first frame must come at once");
        cap.stop();
        assert!(cap.next(Duration::ZERO).is_err());
    }
}
