//! 4K performance bench on Xvfb: a scrolling text-like screen (or `PERF_SCENE=window`: a still
//! page with a sliding window), per-stage cost and a loopback session. Run (release or dev):
//! `env -u DISPLAY -u WAYLAND_DISPLAY RC_KEYSTORE=off xvfb-run -a -s "-screen 0 3840x2160x24" \
//!   cargo test [--release] -p rc --test perf_x11 -- --ignored --nocapture --test-threads 1`
//! `PERF_QUALITY=0..3` picks the viewer's Quality preset (Auto, Responsive, Balanced, Sharp).
//! Codec: VP9; with `--features h264` the session and `stages` use H.264 (the host prefers it).
#![cfg(target_os = "linux")]

use rc::{HostOpts, ViewOpts, local_media, start_host, view};
use rc_core::{
    CaptureEvent, CaptureOpts, ConsentDecision, EncoderConfig, Frame, Permissions, QualityPreset,
    VideoStart, ViewerCommand, ViewerEvent, viewer_channels,
};
use rc_store::Paths;
use rc_testkit::AutoConsent;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{
    ChangeGCAux, ConnectionExt as _, CreateGCAux, ImageFormat, Rectangle,
};
use x11rb::wrapper::ConnectionExt as _;
use zeroize::Zeroizing;

const MARK: u16 = 128; // white/black square at the top-left, toggled every TOGGLE
const TOGGLE: Duration = Duration::from_millis(500);
const DRAW: Duration = Duration::from_millis(10); // 100 Hz: the screen always has new damage
const SCROLL: i16 = 6; // px per draw

/// Marker state the drawer last made visible, and when.
type Mark = Arc<Mutex<(bool, Instant)>>;

fn hash(a: u32, b: u32) -> u32 {
    let mut h = a.wrapping_mul(0x9E37_79B1) ^ b.wrapping_mul(0x85EB_CA77);
    h ^= h >> 15;
    h = h.wrapping_mul(0xC2B2_AE3D);
    h ^ (h >> 13)
}

/// A page of 8x12 "glyphs" (64 shapes, so they repeat like a font) on white, with gradient "photos".
fn page(w: usize, h: usize) -> Vec<u8> {
    let mut v = vec![255u8; w * h * 4];
    for y in 0..h {
        for x in 0..w {
            let i = (y * w + x) * 4;
            if (x / 640 + y / 720) % 4 == 3 {
                v[i] = (x % 256) as u8;
                v[i + 1] = (y % 256) as u8;
                v[i + 2] = ((x + y) / 4 % 256) as u8;
                continue;
            }
            let (cx, cy, line) = (x / 8, y / 18, y % 18);
            let word = !hash(cx as u32 / 6, cy as u32).is_multiple_of(5);
            if word && line < 12 && cx % 6 != 5 {
                let glyph = hash(cx as u32, cy as u32) % 64;
                if hash(glyph, (line * 8 + x % 8) as u32).is_multiple_of(3) {
                    v[i..i + 3].copy_from_slice(&[24, 24, 24]);
                }
            }
        }
    }
    v
}

/// Scrolls a 2-screen page on the root window at 100 Hz until `stop`; toggles the marker.
fn drawer(stop: Arc<AtomicBool>, mark: Mark) -> (u32, u32) {
    let (c, screen) = x11rb::connect(None).expect("X display");
    let s = c.setup().roots[screen].clone();
    let (w, h) = (s.width_in_pixels, s.height_in_pixels);
    let pix = c.generate_id().unwrap();
    c.create_pixmap(s.root_depth, pix, s.root, w, h * 2)
        .unwrap();
    let gc = c.generate_id().unwrap();
    c.create_gc(gc, s.root, &CreateGCAux::new().graphics_exposures(0))
        .unwrap();
    let img = page(usize::from(w), usize::from(h) * 2);
    let row = usize::from(w) * 4;
    for (k, strip) in img.chunks(row * 16).enumerate() {
        let rows = (strip.len() / row) as u16;
        let y = (k * 16) as i16;
        c.put_image(
            ImageFormat::Z_PIXMAP,
            pix,
            gc,
            w,
            rows,
            0,
            y,
            0,
            s.root_depth,
            strip,
        )
        .unwrap();
    }
    c.sync().unwrap();
    std::thread::spawn(move || {
        // PERF_SCENE=window: a still page with a 1280x720 "window" sliding over it (typical work)
        let window = std::env::var("PERF_SCENE").is_ok_and(|v| v == "window");
        if window {
            c.copy_area(pix, s.root, gc, 0, 0, 0, 0, w, h).unwrap();
        }
        let (mut off, mut white, mut flipped) = (0i16, false, Instant::now());
        while !stop.load(Ordering::Relaxed) {
            let t = Instant::now();
            if window {
                let (ww, wh) = (1280u16, 720u16);
                let x = |o: i16| 200 + o % (w - ww - 400) as i16;
                c.copy_area(pix, s.root, gc, x(off), 600, x(off), 600, ww, wh)
                    .unwrap();
                off += SCROLL;
                c.copy_area(pix, s.root, gc, 0, h as i16, x(off), 600, ww, wh)
                    .unwrap();
            } else {
                c.copy_area(pix, s.root, gc, 0, off, 0, 0, w, h).unwrap();
                off = (off + SCROLL) % h as i16;
            }
            let toggle = flipped.elapsed() >= TOGGLE;
            if toggle {
                white = !white;
            }
            let fg = if white { 0xffffff } else { 0 };
            c.change_gc(gc, &ChangeGCAux::new().foreground(fg)).unwrap();
            let r = Rectangle {
                x: 0,
                y: 0,
                width: MARK,
                height: MARK,
            };
            c.poly_fill_rectangle(s.root, gc, &[r]).unwrap();
            c.sync().unwrap(); // drawn by the server from here on
            if toggle {
                flipped = Instant::now();
                *mark.lock().unwrap() = (white, flipped);
            }
            std::thread::sleep(DRAW.saturating_sub(t.elapsed()));
        }
    });
    (u32::from(w), u32::from(h))
}

fn stats(name: &str, v: &mut [f64]) {
    if v.is_empty() {
        println!("{name:>10}: -");
        return;
    }
    v.sort_by(f64::total_cmp);
    let mean = v.iter().sum::<f64>() / v.len() as f64;
    let p = |q: f64| v[((v.len() - 1) as f64 * q) as usize];
    println!(
        "{name:>10}: mean {mean:7.2}  p50 {:7.2}  p95 {:7.2}  max {:7.2}  (n={})",
        p(0.5),
        p(0.95),
        p(1.0),
        v.len()
    );
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn psnr_y(a: &Frame, b: &Frame) -> f64 {
    let (w, h) = (a.width as usize, a.height as usize);
    let (sa, sb) = (a.strides[0] as usize, b.strides[0] as usize);
    let se: f64 = (0..h)
        .flat_map(|y| a.data[y * sa..][..w].iter().zip(&b.data[y * sb..][..w]))
        .map(|(&p, &q)| (f64::from(p) - f64::from(q)).powi(2))
        .sum();
    10.0 * (255.0f64.powi(2) / (se / (w * h) as f64).max(1e-9)).log10()
}

/// White marker = bright Y at its centre (the frame may be scaled from the screen).
fn marker_white(f: &Frame, screen_w: u32) -> bool {
    let p = (u32::from(MARK) / 2 * f.width / screen_w) as usize;
    let y = f.data[f.offsets[0] as usize + p * f.strides[0] as usize + p];
    y > 128
}

/// PERF_QUALITY (default 0 = Auto) and the host's video settings for it.
fn quality() -> (QualityPreset, VideoStart) {
    use QualityPreset::*;
    let q = match std::env::var("PERF_QUALITY").as_deref() {
        Ok("1") => Responsive,
        Ok("2") => Balanced,
        Ok("3") => Sharp,
        _ => Auto,
    };
    let prefs = rc_proto::VideoPrefs {
        max_width: 3840,
        max_height: 2160,
        max_fps: 60,
        quality: q as u32,
    };
    let policy = rc::host_policy(String::new(), vec![]).video;
    (q, rc_host::quality_preset(&policy, &prefs))
}

/// capture → BGRA→I420 → encode → decode on the host's first encoder config, ms per frame.
#[test]
#[ignore = "needs a 4K X server (xvfb-run -s \"-screen 0 3840x2160x24\")"]
fn stages() {
    let stop = Arc::new(AtomicBool::new(false));
    let (w, h) = drawer(stop.clone(), Arc::new(Mutex::new((false, Instant::now()))));
    let mut cap = rc_capture::default_capturer().unwrap();
    let opts = CaptureOpts {
        max_fps: 1000, // no pacing: time the capture itself
        with_cursor: false,
    };
    cap.start(0, opts).unwrap();
    let (preset, policy) = quality();
    let mut enc = None;
    let codec = rc_codec::CODECS[0]; // VP9; H.264 with `--features h264`
    let mut dec = rc_codec::make_decoder(codec).unwrap();
    let (mut cv, mut sc, mut en, mut de, mut sz) = (vec![], vec![], vec![], vec![], vec![]);
    let mut q = vec![];
    let mut skipped = 0;
    let (mut size, n, warm) = ((0, 0), 120, 10);
    for i in 0..n + warm {
        let t = Instant::now();
        let f = loop {
            if let CaptureEvent::Frame(f) = cap.next(Duration::from_secs(1)).unwrap() {
                break f;
            }
        };
        let t1 = Instant::now();
        let i420 = rc_codec::bgra_to_i420_fit(&f, policy.max_width, policy.max_height).unwrap();
        let t2 = Instant::now();
        size = (i420.width, i420.height);
        let e = enc.get_or_insert_with(|| {
            let cfg = EncoderConfig {
                codec,
                width: policy.max_width,
                height: policy.max_height,
                fps: policy.fps,
                bitrate_bps: policy.bitrate_bps,
            };
            rc_codec::make_encoder(&cfg).unwrap()
        });
        let pkt = e.encode(&i420, false).unwrap();
        let t3 = Instant::now();
        let out = pkt.as_ref().and_then(|p| dec.decode(p).unwrap());
        let t4 = Instant::now();
        if i < warm {
            continue;
        }
        cv.push(ms(t1 - t));
        sc.push(ms(t2 - t1));
        en.push(ms(t3 - t2));
        match pkt {
            Some(p) => {
                de.push(ms(t4 - t3));
                sz.push(p.data.len() as f64 / 1024.0);
                if let Some(o) = out {
                    q.push(psnr_y(&i420, &o));
                }
            }
            None => skipped += 1,
        }
    }
    stop.store(true, Ordering::Relaxed);
    println!(
        "{preset:?} {codec:?}: screen {w}x{h} -> encoded {}x{} @ {} bps, {n} frames, {skipped} skipped by rate control",
        size.0, size.1, policy.bitrate_bps
    );
    stats("capture", &mut cv);
    stats("convert", &mut sc);
    stats("encode", &mut en);
    stats("decode", &mut de);
    stats("KiB/frame", &mut sz);
    stats("PSNR-Y dB", &mut q);
}

/// Real host (local_media on this X server) + viewer over 127.0.0.1. The dirs must outlive both.
async fn loopback(
    want: Permissions,
) -> (
    rc::RunningHost,
    rc_core::ViewerHandle,
    [tempfile::TempDir; 2],
) {
    let host_dir = tempfile::tempdir().unwrap();
    let consent = AutoConsent(ConsentDecision::Grant {
        permissions: Permissions::VIEW | Permissions::INPUT,
        remember: false,
    });
    let opts = HostOpts {
        quic_port: 0,
        probe_port: 0,
        bind_ips: vec!["127.0.0.1".parse().unwrap()],
        label: "perf host".into(),
        incoming: true,
        lan: false,
    };
    let host = start_host(
        &Paths::at(host_dir.path()),
        opts,
        local_media(),
        Arc::new(consent),
    )
    .await
    .unwrap();
    let mut st = host.handle.status.clone();
    let s = st.wait_for(|s| s.otp.is_some()).await.unwrap();
    let (addr, otp) = (
        s.listen_addrs[0].to_string(),
        s.otp.as_ref().unwrap().code.clone(),
    );
    drop(s);
    let vdir = tempfile::tempdir().unwrap();
    let (h, side) = viewer_channels();
    let vpaths = Paths::at(vdir.path());
    let vopts = ViewOpts {
        target: addr,
        expected_host: Some(host.endpoint.device_id()),
        want,
        label: "perf viewer".into(),
        unattended: false,
        tailnet_rule_only: false,
        desktop_sound: false,
        clip_send_off: false,
        clip_recv_off: false,
    };
    tokio::spawn(async move { view(&vpaths, vopts, Zeroizing::new(otp.to_string()), side).await });

    (host, h, [host_dir, vdir])
}

/// Real host + viewer over loopback for SECS: delivered fps and marker latency (drawn → decoded).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a 4K X server (xvfb-run -s \"-screen 0 3840x2160x24\")"]
async fn session() {
    const SECS: u64 = 15;
    let stop = Arc::new(AtomicBool::new(false));
    let mark: Mark = Arc::new(Mutex::new((false, Instant::now())));
    let (w, _) = drawer(stop.clone(), mark.clone());

    let (host, mut h, _dirs) = loopback(Permissions::VIEW).await;
    tokio::time::timeout(Duration::from_secs(30), h.frames.changed())
        .await
        .expect("first frame")
        .unwrap();
    let (q, _) = quality();
    if q != QualityPreset::Auto {
        h.commands.send(ViewerCommand::SetQuality(q)).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await; // restart + first keyframe
    }
    let first = h.frames.borrow_and_update().clone().unwrap();
    let t0 = Instant::now();
    let (mut frames, mut lat, mut seen) = (0u32, vec![], None);
    let (mut fps, mut dec_ms) = (vec![], vec![]);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    while t0.elapsed() < Duration::from_secs(SECS) {
        tokio::select! {
            r = h.frames.changed() => {
                r.unwrap();
                let Some(f) = h.frames.borrow_and_update().clone() else { continue };
                frames += 1;
                let white = marker_white(&f, w);
                let (want, at) = *mark.lock().unwrap();
                if white == want && seen != Some(white) {
                    seen = Some(white);
                    lat.push(ms(at.elapsed()));
                }
            }
            _ = tick.tick() => {
                let s = h.stats.borrow().clone();
                if t0.elapsed() > Duration::from_secs(2) { // after AIMD's first steps
                    fps.push(f64::from(s.fps));
                    dec_ms.push(f64::from(s.decode_us) / 1000.0);
                }
            }
        }
    }
    let secs = t0.elapsed().as_secs_f64();
    let s = h.stats.borrow().clone();
    stop.store(true, Ordering::Relaxed);
    println!(
        "{q:?} session: {}x{} frames, {frames} in {secs:.1} s = {:.1} fps delivered, {:.1} Mbps, dropped {}",
        first.width,
        first.height,
        f64::from(frames) / secs,
        f64::from(s.bitrate_bps) / 1e6,
        s.dropped
    );
    stats("toolbar fps", &mut fps);
    stats("decode ms", &mut dec_ms);
    stats("latency ms", &mut lat);
    h.commands.send(ViewerCommand::Close).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while !matches!(h.events.recv().await, Some(ViewerEvent::Closed(_)) | None) {}
    })
    .await;
    host.shutdown().await;
}

fn env_num(key: &str, default: f64) -> f64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// This process's resident set in MiB (host and viewer both run here).
fn rss_mb() -> f64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    let kb: f64 = s
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap();
    kb / 1024.0
}

fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

/// Least-squares slope of (seconds, MiB), in MiB per hour.
fn mb_per_hour(v: &[(f64, f64)]) -> f64 {
    let n = v.len() as f64;
    let (mx, my) = v
        .iter()
        .fold((0.0, 0.0), |a, p| (a.0 + p.0 / n, a.1 + p.1 / n));
    let cov: f64 = v.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
    let var: f64 = v.iter().map(|p| (p.0 - mx).powi(2)).sum();
    cov / var.max(1e-9) * 3600.0
}

/// B8-FUZZ soak: a real host + viewer over loopback for SOAK_SECS (default 60) with moving
/// content and pointer moves. Prints RSS / fds / tokio tasks / fps / marker latency every
/// SOAK_REPORT_SECS (default 300). Fails on RSS growth above SOAK_MAX_MB_PER_H (default 50,
/// least-squares slope after the warm-up: 1/5 of the run, at least 60 s), on fd or task growth
/// after the warm-up, or on a video stall over 5 s. Run:
/// `env -u DISPLAY -u WAYLAND_DISPLAY RC_KEYSTORE=off SOAK_SECS=1800 xvfb-run -a -s "-screen 0 1920x1080x24" \
///   cargo test --release -p rc --test perf_x11 soak -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "long; needs an X server (xvfb-run)"]
async fn soak() {
    let secs = env_num("SOAK_SECS", 60.0);
    let report = env_num("SOAK_REPORT_SECS", 300.0).max(1.0);
    let max_mb_h = env_num("SOAK_MAX_MB_PER_H", 50.0);
    let warm = (secs / 5.0).max(60.0).min(secs / 2.0);
    let stop = Arc::new(AtomicBool::new(false));
    let mark: Mark = Arc::new(Mutex::new((false, Instant::now())));
    let (w, _) = drawer(stop.clone(), mark.clone());
    let (host, mut h, _dirs) = loopback(Permissions::VIEW | Permissions::INPUT).await;
    tokio::time::timeout(Duration::from_secs(30), h.frames.changed())
        .await
        .expect("first frame")
        .unwrap();
    let metrics = tokio::runtime::Handle::current().metrics();
    let t0 = Instant::now();
    let (mut last_frame, mut seen) = (Instant::now(), None);
    let (mut frames, mut lat) = (0u32, vec![]);
    let (mut rss, mut after_warm) = (vec![], None); // after_warm = (fds, tasks)
    let (mut next_report, mut last_report) = (0.0, 0.0);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    println!(
        "{:>6} {:>8} {:>5} {:>6} {:>7} {:>8} {:>8} {:>8}",
        "t s", "RSS MiB", "fds", "tasks", "fps", "lat p50", "lat p95", "dropped"
    );
    loop {
        tokio::select! {
            r = h.frames.changed() => {
                r.expect("viewer ended");
                let Some(f) = h.frames.borrow_and_update().clone() else { continue };
                frames += 1;
                last_frame = Instant::now();
                let white = marker_white(&f, w);
                let (want, at) = *mark.lock().unwrap();
                if white == want && seen != Some(white) {
                    seen = Some(white);
                    lat.push(ms(at.elapsed()));
                }
            }
            _ = tick.tick() => {
                let t = t0.elapsed().as_secs_f64();
                assert!(last_frame.elapsed() < Duration::from_secs(5), "video stalled at {t:.0} s");
                // a slow circle: keeps input, the cursor stream and damage going
                let a = t * 0.5;
                let x = (32768.0 + 20000.0 * a.cos()) as u16;
                let y = (32768.0 + 20000.0 * a.sin()) as u16;
                let _ = h.input.try_send(rc_core::InputEvent::PointerAbs { display: 0, x, y });
                rss.push((t, rss_mb()));
                if t >= warm && after_warm.is_none() {
                    after_warm = Some((open_fds(), metrics.num_alive_tasks()));
                }
                if t >= next_report || t >= secs {
                    let win = t - last_report;
                    lat.sort_by(f64::total_cmp);
                    let p = |q: f64| lat.get(((lat.len().max(1) - 1) as f64 * q) as usize).copied().unwrap_or(f64::NAN);
                    println!(
                        "{t:>6.0} {:>8.1} {:>5} {:>6} {:>7.1} {:>8.1} {:>8.1} {:>8}",
                        rss_mb(), open_fds(), metrics.num_alive_tasks(),
                        f64::from(frames) / win.max(1.0), p(0.5), p(0.95), h.stats.borrow().dropped
                    );
                    (frames, next_report, last_report) = (0, next_report + report, t);
                    lat.clear();
                }
                if t >= secs {
                    break;
                }
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    let (fds0, tasks0) = after_warm.expect("warm-up ended");
    let (fds1, tasks1) = (open_fds(), metrics.num_alive_tasks());
    let tail: Vec<_> = rss.iter().copied().filter(|p| p.0 >= warm).collect();
    let slope = mb_per_hour(&tail);
    // a slope over a few minutes is allocator noise, not a trend
    let judged = tail[tail.len() - 1].0 - tail[0].0 >= 600.0;
    let note = if judged {
        ""
    } else {
        ", not judged: under 10 min"
    };
    let (start, warmed, end) = (rss[0].1, tail[0].1, rss[rss.len() - 1].1);
    println!(
        "RSS start {start:.1} MiB, after warm-up {warmed:.1}, end {end:.1}; slope after warm-up \
         {slope:.1} MiB/h (limit {max_mb_h}{note}); fds {fds0} -> {fds1}; tasks {tasks0} -> {tasks1}"
    );
    h.commands.send(ViewerCommand::Close).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while !matches!(h.events.recv().await, Some(ViewerEvent::Closed(_)) | None) {}
    })
    .await;
    host.shutdown().await;
    assert!(!judged || slope <= max_mb_h, "RSS grows {slope:.1} MiB/h");
    assert!(fds1 <= fds0 + 16, "fd leak: {fds0} -> {fds1}");
    assert!(tasks1 <= tasks0 + 16, "task leak: {tasks0} -> {tasks1}");
}

#[test]
fn slope_is_mib_per_hour() {
    let v: Vec<_> = (0..10)
        .map(|i| (f64::from(i) * 360.0, 100.0 + f64::from(i)))
        .collect();
    assert!((mb_per_hour(&v) - 10.0).abs() < 1e-9);
    assert_eq!(mb_per_hour(&[(0.0, 5.0), (60.0, 5.0)]), 0.0);
}
