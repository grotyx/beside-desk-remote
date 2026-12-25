//! G1 acceptance: FakeClock-driven motion at 0/80/160/300/450 ms, and the consent
//! contract on the real `consent_bridge` + `MainApp`: 3 s allow delay, Enter never
//! allows (only the confirm step does), Escape = deny, expiry belongs to the host, dropping the inbox / closing the UI = deny.

use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use eframe::egui::{Id, Key};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use egui_kittest::wgpu::{WgpuTestRenderer, create_render_state, default_wgpu_setup};
use rc_core::{Clock, ConsentDecision, ConsentPrompt, ConsentRequest, PathKind, Permissions};
use rc_testkit::{FakeClock, device};
use rc_ui::motion::{EASE_ENTER, EASE_EXIT, MotionDriver, MotionPref, SPRING_SOFT};
use rc_ui::{ConsentInbox, MainApp, UiPorts, consent_bridge};

const MARKS_MS: [u64; 5] = [0, 80, 160, 300, 450];

fn out_dir() -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("rc-ui-shell");
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Drive a driver at 60 Hz with a FakeClock and sample `f` at the marks.
fn timeline(
    pref: MotionPref,
    mut f: impl FnMut(&mut MotionDriver) -> f32,
) -> Vec<(u64, f32, bool)> {
    let clock = FakeClock::new();
    let t0 = clock.now();
    let mut m = MotionDriver::new(pref);
    let mut out = Vec::new();
    let mut ms = 0;
    while ms <= 450 {
        m.begin_frame(clock.now().duration_since(t0).as_secs_f64());
        let v = f(&mut m);
        if MARKS_MS.contains(&ms) {
            out.push((ms, v, m.is_animating()));
        }
        let step = MARKS_MS
            .iter()
            .find(|&&t| t > ms)
            .map_or(16, |&t| (t - ms).min(16));
        clock.advance(Duration::from_millis(step));
        ms += step;
    }
    out
}

#[test]
fn sheet_spring_and_fades_at_marks() {
    let pos = Id::unique("pos");
    let mut first = true;
    let spring = timeline(MotionPref::Full, |m| {
        if first {
            m.set(pos, 0.0);
            first = false;
        }
        m.spring(pos, 1.0, SPRING_SOFT)
    });
    let v: Vec<f32> = spring.iter().map(|s| s.1).collect();
    assert_eq!(v[0], 0.0, "0 ms: starts hidden");
    assert!((0.35..0.65).contains(&v[1]), "80 ms: {}", v[1]);
    assert!((0.80..0.95).contains(&v[2]), "160 ms: {}", v[2]);
    assert!(v[3] > 0.99 && v[3] < 1.02, "300 ms: {}", v[3]);
    assert_eq!(v[4], 1.0, "450 ms: pinned to target");
    assert!(!spring[4].2, "450 ms: no longer animating (repaint stops)");

    let fade = Id::unique("fade");
    let enter = timeline(MotionPref::Full, |m| {
        m.tween_from(fade, 0.0, 1.0, EASE_ENTER)
    });
    assert_eq!(enter[0].1, 0.0);
    assert!(enter[1].1 > 0.5, "ease-enter is ease-out: {}", enter[1].1);
    assert_eq!(enter[2].1, 1.0, "160 ms: done");
    assert!(!enter[3].2);

    let exit = timeline(MotionPref::Full, |m| {
        m.tween_from(fade, 1.0, 0.0, EASE_EXIT)
    });
    assert!(exit[1].1 > 0.0 && exit[1].1 < 1.0);
    assert_eq!(exit[2].1, 0.0, "120 ms exit done by 160 ms");
}

#[test]
fn reduced_and_off_at_marks() {
    let id = Id::unique("r");
    // Reduced: no movement (spring jumps), fades take 80 ms
    let sp = timeline(MotionPref::Reduced, |m| m.spring(id, 1.0, SPRING_SOFT));
    assert!(sp.iter().all(|s| s.1 == 1.0 && !s.2));
    let f = timeline(MotionPref::Reduced, |m| {
        m.tween_from(id, 0.0, 1.0, EASE_ENTER)
    });
    assert_eq!(f[0].1, 0.0);
    assert_eq!(f[1].1, 1.0, "80 ms fade done");
    // Off: everything is immediate
    let f = timeline(MotionPref::Off, |m| m.tween_from(id, 0.0, 1.0, EASE_ENTER));
    assert!(f.iter().all(|s| s.1 == 1.0));
}

// ---------------------------------------------------------------- consent contract

fn request(first_seen: bool) -> ConsentRequest {
    ConsentRequest {
        request_id: [7; 16],
        peer: device(2),
        fingerprint: device(2).fingerprint(),
        claimed_label: "지원 노트북".into(),
        rebind: false,
        first_seen,
        path: PathKind::Lan,
        tailnet: None,
        requested: Permissions::VIEW | Permissions::INPUT,
        suggested: Permissions::VIEW,
        expires_in: Duration::from_secs(60),
        current: Permissions::empty(),
    }
}

fn ask_in_background(
    prompt: Arc<dyn ConsentPrompt>,
    req: ConsentRequest,
) -> mpsc::Receiver<ConsentDecision> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let _ = tx.send(rt.block_on(prompt.ask(req)));
    });
    rx
}

struct Rig {
    h: Harness<'static, MainApp>,
    clock: Arc<FakeClock>,
    t0: Instant,
}

fn rig(name: &str, inbox: ConsentInbox) -> Rig {
    let p = rc_store::Paths::at(&out_dir().join("cfg").join(name));
    let cfg = rc_store::Config {
        language: "ko".into(),
        theme: rc_store::Theme::Light,
        ..Default::default()
    };
    rc_store::save_config(&p, &cfg).unwrap();
    let clock = FakeClock::new();
    let t0 = clock.now();
    let c: Arc<dyn Clock> = clock.clone();
    let ports = UiPorts {
        host: None,
        consent: Some(inbox),
        launch_viewer: Box::new(|_| Ok(())),
        paths: p,
        autostart: None,
        service: None,
        start_hidden: false,
        otp_needed: None,
        tailnet: None,
        update: None,
        lan_browse: None,
    };
    let h = Harness::builder()
        .with_size([920.0, 660.0])
        .renderer(WgpuTestRenderer::from_render_state(create_render_state(
            default_wgpu_setup(),
            Default::default(),
        )))
        .build_eframe(move |cc| MainApp::new(&cc.egui_ctx, ports, c));
    Rig { h, clock, t0 }
}

impl Rig {
    /// Wait (real time) for the background request to reach the UI. The sheet's clock
    /// starts at the frame that first shows it.
    fn wait_for_sheet(&mut self) {
        for _ in 0..400 {
            self.h.step();
            if self.h.query_by_label("거절").is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("consent sheet never appeared");
    }
    /// Advance the fake clock to `ms` after start in ≤ 16 ms frames.
    fn to(&mut self, ms: u64) {
        let target = self.t0 + Duration::from_millis(ms);
        while self.clock.now() < target {
            let d = (target - self.clock.now()).min(Duration::from_millis(16));
            self.clock.advance(d);
            self.h.step();
        }
        self.h.step();
    }
    fn click(&mut self, label: &str) {
        self.h.get_by_label(label).click();
        self.h.step();
        self.h.step();
    }
}

fn no_answer(rx: &mpsc::Receiver<ConsentDecision>) {
    assert_eq!(
        rx.recv_timeout(Duration::from_millis(200)),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
}

fn answer(rx: &mpsc::Receiver<ConsentDecision>) -> ConsentDecision {
    rx.recv_timeout(Duration::from_secs(5))
        .expect("prompt answered")
}

#[test]
fn consent_sheet_motion_frames() {
    let (prompt, inbox) = consent_bridge();
    let _rx = ask_in_background(prompt, request(true));
    let mut r = rig("motion", inbox);
    r.wait_for_sheet();
    for ms in MARKS_MS {
        r.to(ms);
        let img = r.h.render().expect("offscreen render");
        img.save(out_dir().join(format!("consent_motion_t{ms:03}.png")))
            .unwrap();
    }
}

#[test]
fn allow_waits_3s_then_grants_view_only_by_default() {
    let (prompt, inbox) = consent_bridge();
    let rx = ask_in_background(prompt, request(true));
    let mut r = rig("delay", inbox);
    r.wait_for_sheet();
    r.to(500);
    assert!(r.h.query_by_label("화면 공유 허용 · 3초").is_some());
    r.to(2_900);
    r.click("화면 공유 허용 · 1초");
    no_answer(&rx);
    r.to(3_000);
    r.click("화면 공유 허용");
    // decision #9: first-seen device ⇒ control stays off unless the user turns it on
    assert_eq!(
        answer(&rx),
        ConsentDecision::Grant {
            permissions: Permissions::VIEW,
            remember: false
        }
    );
}

#[test]
fn control_toggle_grants_input() {
    let (prompt, inbox) = consent_bridge();
    let rx = ask_in_background(prompt, request(true));
    let mut r = rig("toggle", inbox);
    r.wait_for_sheet();
    r.to(500);
    r.click("키보드·마우스 제어");
    r.to(3_500);
    r.click("화면 공유 허용");
    assert_eq!(
        answer(&rx),
        ConsentDecision::Grant {
            permissions: Permissions::VIEW | Permissions::INPUT,
            remember: false
        }
    );
}

#[test]
fn enter_never_allows_and_escape_denies() {
    let (prompt, inbox) = consent_bridge();
    let rx = ask_in_background(prompt, request(true));
    let mut r = rig("enter", inbox);
    r.wait_for_sheet();
    r.to(4_000);
    // keyboard focus on the Allow button: Enter / Space open the confirm step, never a grant
    r.h.get_by_label("화면 공유 허용").focus();
    r.h.step();
    assert!(r.h.get_by_label("화면 공유 허용").is_focused());
    r.h.key_press(Key::Enter);
    r.h.step();
    r.h.step();
    no_answer(&rx);
    assert!(r.h.query_by_label("허용 확인").is_some(), "confirm step");
    r.h.get_by_label("돌아가기").click();
    r.h.step();
    r.h.step();
    // F-UI: nor Space (egui clicks a focused button on it too: Tab Tab Space)
    r.h.get_by_label("화면 공유 허용").focus();
    r.h.step();
    r.h.key_press(Key::Space);
    r.h.step();
    r.h.step();
    no_answer(&rx);
    r.h.key_press(Key::Escape);
    r.h.step();
    assert_eq!(answer(&rx), ConsentDecision::Deny);
    r.to(4_500);
    assert!(
        r.h.query_by_label("거절").is_none(),
        "sheet gone after deny"
    );
}

/// F-UI: the keyboard-only path. Focus starts on Deny; Allow opens a confirm step whose focused
/// text names the device and every permission; its button grants by keyboard.
#[test]
fn keyboard_allow_goes_through_the_confirm_step() {
    let (prompt, inbox) = consent_bridge();
    let rx = ask_in_background(prompt, request(true));
    let mut r = rig("keyboard_allow", inbox);
    r.wait_for_sheet();
    r.to(4_000);
    assert!(
        r.h.get_by_label("거절").is_focused(),
        "default focus on Deny"
    );
    // a screen reader's click on Allow is not a grant either
    r.h.get_by_label("화면 공유 허용").click_accesskit();
    r.h.step();
    r.h.step();
    no_answer(&rx);
    let text =
        r.h.query_by_label_contains("맞으면 '허용 확인'")
            .expect("confirm text");
    let said = text.accesskit_node().label().unwrap_or_default();
    assert!(said.contains("지원 노트북"), "{said}");
    assert!(said.contains(&device(2).fingerprint()), "{said}");
    assert!(said.contains("화면 보기"), "{said}");
    assert!(
        !said.contains("키보드·마우스 제어"),
        "control was not switched on: {said}"
    );
    assert!(text.is_focused(), "focus moves to the confirm text");
    r.h.get_by_label("허용 확인").focus();
    r.h.step();
    r.h.key_press(Key::Enter);
    r.h.step();
    assert_eq!(
        answer(&rx),
        ConsentDecision::Grant {
            permissions: Permissions::VIEW,
            remember: false
        }
    );
}

#[test]
fn expiry_waits_for_host() {
    let (prompt, inbox) = consent_bridge();
    let mut r = rig("expiry", inbox);
    let rx = ask_in_background(prompt, request(true));
    r.wait_for_sheet();
    r.to(59_000);
    no_answer(&rx);
    r.to(60_100);
    no_answer(&rx);
}

#[test]
fn dropping_inbox_or_closing_ui_denies() {
    // inbox dropped before the UI ever ran
    let (prompt, inbox) = consent_bridge();
    let rx = ask_in_background(prompt.clone(), request(true));
    std::thread::sleep(Duration::from_millis(50)); // request queued in the inbox
    drop(inbox);
    assert_eq!(answer(&rx), ConsentDecision::Deny);
    // later requests on the same prompt are denied immediately
    assert_eq!(
        answer(&ask_in_background(prompt, request(true))),
        ConsentDecision::Deny
    );

    // sheet on screen, then the window closes (app dropped)
    let (prompt, inbox) = consent_bridge();
    let rx = ask_in_background(prompt, request(true));
    let mut r = rig("close", inbox);
    r.wait_for_sheet();
    r.to(1_000);
    drop(r);
    assert_eq!(answer(&rx), ConsentDecision::Deny);
}

/// F-UI: no scam delay for a pinned device, but every sheet (also a mid-session request) waits
/// 1 s so a click meant for something else never lands on Allow.
#[test]
fn pinned_device_waits_one_second() {
    let (prompt, inbox) = consent_bridge();
    let rx = ask_in_background(prompt, request(false));
    let mut r = rig("pinned", inbox);
    r.wait_for_sheet();
    r.to(300);
    r.click("화면 공유 허용 · 1초");
    no_answer(&rx);
    r.to(1_000);
    r.click("화면 공유 허용");
    assert_eq!(
        answer(&rx),
        ConsentDecision::Grant {
            permissions: Permissions::VIEW,
            remember: false
        }
    );
}

/// B5-UX: one click on a switch is enough to see it move. The app keeps asking for
/// immediate repaints until the knob arrives (no pointer move needed), and a logic-only pass
/// (eframe: redraw overdue) asks again instead of using the request up.
#[test]
fn switch_click_repaints_until_the_knob_arrives() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (prompt, inbox) = consent_bridge();
    let _rx = ask_in_background(prompt, request(true));
    let mut r = rig("switch_repaint", inbox);
    r.wait_for_sheet();
    r.to(4_000); // past the allow delay: idle, the window only ticks once a second
    let row = r.h.get_by_label("키보드·마우스 제어").rect();
    let ppp = r.h.ctx.pixels_per_point();
    // knob centre (white) when off / on; the track is the last 38 px of the row
    let (off, on) = (row.max.x - 38.0 + 11.0, row.max.x - 38.0 + 27.0);
    let y = (row.center().y * ppp) as u32;
    let white_at = |r: &mut Rig, x: f32| {
        let img = r.h.render().expect("offscreen render");
        img.get_pixel((x * ppp) as u32, y).0[..3]
            .iter()
            .all(|&c| c > 235)
    };
    assert!(white_at(&mut r, off) && !white_at(&mut r, on), "starts off");

    let asked = Arc::new(AtomicBool::new(false));
    let a = asked.clone();
    r.h.ctx.set_repaint_observer(move |info| {
        if info.delay == Duration::ZERO {
            a.store(true, Ordering::SeqCst);
        }
    });
    // an event loop with no further input: a frame only when the last one asked for it
    r.h.get_by_label("키보드·마우스 제어").click();
    let mut frames = 0;
    loop {
        asked.store(false, Ordering::SeqCst);
        r.clock.advance(Duration::from_millis(16));
        r.h.step();
        frames += 1;
        if !asked.load(Ordering::SeqCst) || frames > 60 {
            break;
        }
    }
    assert!(frames > 2, "the click frame asked for a follow-up frame");
    assert!(
        white_at(&mut r, on) && !white_at(&mut r, off),
        "knob arrived"
    );

    // switch back, then two overdue redraws in a row run `logic` alone: each asks again
    r.h.get_by_label("키보드·마우스 제어").click();
    r.clock.advance(Duration::from_millis(16));
    r.h.step();
    let ctx = r.h.ctx.clone();
    let mut frame = eframe::Frame::_new_kittest();
    for _ in 0..2 {
        asked.store(false, Ordering::SeqCst);
        let _ = ctx.run_logic(&eframe::egui::RawInput::default(), |c| {
            eframe::App::logic(r.h.state_mut(), c, &mut frame)
        });
        assert!(
            asked.load(Ordering::SeqCst),
            "logic-only pass renews the repaint"
        );
    }
}
