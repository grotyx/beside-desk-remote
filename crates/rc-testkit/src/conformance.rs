//! Backend-agnostic checks of the frozen rc-core trait contracts (plan §4.4, Q1).
//! Every backend calls these from its own tests; a violation panics with a message.

use rc_core::{
    CaptureEvent, CaptureOpts, CapturerFactory, Connection, DisplayInfo, InputEvent, InputInjector,
    MouseButton, NetError, QuicRecv, QuicSend,
};
use std::collections::BTreeSet;
use std::future::poll_fn;
use std::pin::Pin;
use std::time::{Duration, Instant};
use tokio::io::ReadBuf;

const OPTS: CaptureOpts = CaptureOpts {
    max_fps: 30,
    with_cursor: true,
};

/// Drain events until `n` frames arrived (each validated, ts non-decreasing) or `budget` ran out.
fn collect_frames(c: &mut dyn rc_core::ScreenCapturer, display: u8, n: usize, budget: Duration) {
    let end = Instant::now() + budget;
    let (mut got, mut last_ts) = (0, 0);
    while got < n {
        assert!(
            Instant::now() < end,
            "only {got}/{n} frames within {budget:?}"
        );
        match c.next(Duration::from_millis(200)).expect("next") {
            CaptureEvent::Frame(f) => {
                f.validate().expect("frame.validate");
                assert_eq!(f.display, display, "frame from wrong display");
                assert!(f.capture_ts_us >= last_ts, "capture_ts_us went backwards");
                last_ts = f.capture_ts_us;
                got += 1;
            }
            CaptureEvent::Idle | CaptureEvent::DisplaysChanged(_) => {}
            CaptureEvent::Lost(why) => panic!("capture lost: {why}"),
        }
    }
}

/// displays, start, 30 valid frames, Idle on timeout, bad display = Err, stop then start again.
/// The source must produce at least 30 frames within 10 s (draw on it if it is a real screen).
pub fn capturer_conformance(make: &CapturerFactory) {
    let mut c = make().expect("factory");
    let ds: Vec<DisplayInfo> = c.displays().expect("displays");
    assert!(!ds.is_empty(), "no displays");
    let ids: BTreeSet<_> = ds.iter().map(|d| d.id).collect();
    assert_eq!(ids.len(), ds.len(), "duplicate display ids");
    assert!(
        ds.iter()
            .all(|d| d.width > 0 && d.height > 0 && d.scale_milli > 0),
        "empty display geometry"
    );
    let d0 = ds.iter().find(|d| d.primary).unwrap_or(&ds[0]).id;
    if let Some(bad) = (0..=u8::MAX).find(|i| !ids.contains(i)) {
        assert!(
            c.start(bad, OPTS).is_err(),
            "start on unknown display must fail"
        );
    }

    c.start(d0, OPTS).expect("start");
    collect_frames(&mut *c, d0, 30, Duration::from_secs(10));

    // A short timeout must return (Idle once nothing changed) and never block past it.
    let end = Instant::now() + Duration::from_secs(5);
    let mut idle = false;
    while !idle && Instant::now() < end {
        let t0 = Instant::now();
        idle = matches!(
            c.next(Duration::from_millis(5)).expect("next"),
            CaptureEvent::Idle
        );
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "next() ignored its timeout"
        );
    }
    assert!(idle, "no Idle within 5 s of 5 ms polls");

    c.stop();
    c.start(d0, OPTS).expect("restart");
    collect_frames(&mut *c, d0, 1, Duration::from_secs(10));
    c.stop();
}

/// Replays `observe()` output into a pressed set (keys by usage, buttons tagged); ReleaseAll clears.
fn replay(evs: &[InputEvent]) -> BTreeSet<u32> {
    let mut p = BTreeSet::new();
    for e in evs {
        match e {
            InputEvent::Key { usage, down } => {
                let k = u32::from(*usage);
                if *down {
                    p.insert(k);
                } else {
                    p.remove(&k);
                }
            }
            InputEvent::Button { button, down } => {
                let k = 0x10000 | *button as u32;
                if *down {
                    p.insert(k);
                } else {
                    p.remove(&k);
                }
            }
            InputEvent::ReleaseAll => p.clear(),
            _ => {}
        }
    }
    p
}

/// `observe` returns the events the OS side saw since the previous call (or all so far; both work).
/// After `release_all` nothing may stay pressed, and it must be idempotent.
pub fn injector_conformance(
    inj: &mut dyn InputInjector,
    observe: &mut dyn FnMut() -> Vec<InputEvent>,
) {
    let d = DisplayInfo {
        id: 0,
        width: 640,
        height: 480,
        x: 0,
        y: 0,
        scale_milli: 1000,
        primary: true,
    };
    inj.set_layout(&[d]).expect("set_layout");
    let mut seen = observe();
    let evs = [
        InputEvent::PointerAbs {
            display: 0,
            x: 32768,
            y: 32768,
        },
        InputEvent::Key {
            usage: 0x04,
            down: true,
        },
        InputEvent::Key {
            usage: 0xE1, // left shift
            down: true,
        },
        InputEvent::Button {
            button: MouseButton::Left,
            down: true,
        },
        InputEvent::Scroll { dx: 0, dy: -120 },
    ];
    for e in &evs {
        inj.inject(e).expect("inject");
    }
    seen.extend(observe());
    assert_eq!(
        replay(&seen).len(),
        3,
        "2 keys + 1 button must be held: {seen:?}"
    );

    inj.release_all().expect("release_all");
    seen.extend(observe());
    assert!(
        replay(&seen).is_empty(),
        "keys/buttons still pressed after release_all"
    );
    inj.release_all().expect("second release_all");
    seen.extend(observe());
    assert!(replay(&seen).is_empty());
    // the injector must stay usable after release_all
    inj.inject(&InputEvent::Key {
        usage: 0x04,
        down: false,
    })
    .expect("inject after release");
    inj.release_all().expect("release_all");
}

async fn write_all(w: &mut dyn QuicSend, mut buf: &[u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *w).poll_write(cx, buf)).await?;
        buf = &buf[n..];
    }
    Ok(())
}

/// Reads until EOF; Err on reset.
async fn read_to_end(r: &mut dyn QuicRecv) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut chunk = [0u8; 1024];
        let mut rb = ReadBuf::new(&mut chunk);
        poll_fn(|cx| Pin::new(&mut *r).poll_read(cx, &mut rb)).await?;
        if rb.filled().is_empty() {
            return Ok(out);
        }
        out.extend_from_slice(rb.filled());
    }
}

async fn fin(w: &mut dyn QuicSend) {
    within(poll_fn(|cx| Pin::new(&mut *w).poll_shutdown(cx)))
        .await
        .expect("shutdown");
}

async fn within<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), f)
        .await
        .expect("conformance step timed out")
}

/// `a`/`b` are the two ends of one connection, `other` an end of a different connection between the
/// same peers. Closes the connection at the end.
pub async fn connection_conformance(
    a: &dyn Connection,
    b: &dyn Connection,
    other: &dyn Connection,
) {
    assert_eq!(a.peer().device_id, b.local_id(), "a.peer != b.local_id");
    assert_eq!(b.peer().device_id, a.local_id(), "b.peer != a.local_id");

    // exporter: same on both ends, bound to label and context, differs per connection
    let ex = |c: &dyn Connection, l: &[u8], x: &[u8]| {
        let mut o = [0u8; 32];
        c.export_keying_material(l, x, &mut o).expect("exporter");
        o
    };
    assert_eq!(
        ex(a, b"l", b"c"),
        ex(b, b"l", b"c"),
        "exporter differs between ends"
    );
    assert_eq!(
        ex(a, b"l", b"c"),
        ex(a, b"l", b"c"),
        "exporter not deterministic"
    );
    assert_ne!(
        ex(a, b"l", b"c"),
        ex(a, b"l2", b"c"),
        "exporter ignores label"
    );
    assert_ne!(
        ex(a, b"l", b"c"),
        ex(a, b"l", b"c2"),
        "exporter ignores context"
    );
    assert_ne!(
        ex(a, b"l", b"c"),
        ex(other, b"l", b"c"),
        "exporter equal across connections"
    );

    // bi stream: data then FIN (shutdown) is a clean EOF, both directions
    let (mut s, mut r) = within(a.open_bi()).await.expect("open_bi");
    write_all(&mut *s, b"ping").await.expect("write");
    fin(&mut *s).await;
    let (mut bs, mut br) = within(b.accept_bi()).await.expect("accept_bi");
    assert_eq!(
        within(read_to_end(&mut *br)).await.expect("read FIN"),
        b"ping"
    );
    write_all(&mut *bs, b"pong").await.expect("write back");
    fin(&mut *bs).await;
    assert_eq!(
        within(read_to_end(&mut *r)).await.expect("read FIN"),
        b"pong"
    );

    // uni stream reset = read error, not EOF
    let mut u = within(a.open_uni()).await.expect("open_uni");
    write_all(&mut *u, b"abc").await.expect("write");
    u.reset(7);
    let mut ur = within(b.accept_uni()).await.expect("accept_uni");
    assert!(
        within(read_to_end(&mut *ur)).await.is_err(),
        "reset looked like clean EOF"
    );

    // close: peer's closed() reports the code, later opens fail
    a.close(5, b"bye");
    match within(b.closed()).await {
        NetError::Closed { code, .. } => assert_eq!(code, 5, "close code lost"),
        e => panic!("expected Closed, got {e:?}"),
    }
    assert!(b.open_uni().await.is_err(), "open_uni after close");
    assert!(b.accept_bi().await.is_err(), "accept_bi after close");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NetProfile, RecordingInjector, SyntheticCapturer, device, mem_pair};
    use rc_core::PixelFormat;

    #[test]
    fn conformance_capturer_synthetic() {
        let f: CapturerFactory = Box::new(|| {
            Ok(Box::new(SyntheticCapturer::new(
                1280,
                64,
                30,
                PixelFormat::I420,
            )))
        });
        capturer_conformance(&f);
    }

    #[test]
    fn conformance_injector_recording() {
        let mut r = RecordingInjector::default();
        let ev = r.events.clone();
        injector_conformance(&mut r, &mut || std::mem::take(&mut *ev.lock().unwrap()));
        assert!(r.pressed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn conformance_connection_mem() {
        let (a, b) = mem_pair(device(1), device(2), NetProfile::default());
        let (c, _d) = mem_pair(device(1), device(2), NetProfile::default());
        connection_conformance(&*a, &*b, &*c).await;
    }

    #[test]
    #[should_panic(expected = "still pressed")]
    fn conformance_injector_that_leaks_keys_is_caught() {
        struct Leaky(RecordingInjector);
        impl InputInjector for Leaky {
            fn set_layout(&mut self, d: &[DisplayInfo]) -> Result<(), rc_core::InputError> {
                self.0.set_layout(d)
            }
            fn inject(&mut self, e: &InputEvent) -> Result<(), rc_core::InputError> {
                self.0.inject(e)
            }
            fn release_all(&mut self) -> Result<(), rc_core::InputError> {
                Ok(())
            }
        }
        let r = RecordingInjector::default();
        let ev = r.events.clone();
        injector_conformance(&mut Leaky(r), &mut || ev.lock().unwrap().clone());
    }
}
