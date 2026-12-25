//! M2-PIN: the consent sheet's "이 기기 기억하기" switch returns `remember: true` (default off),
//! and is not offered for an already pinned device.

use std::sync::{Arc, mpsc};
use std::time::Duration;

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use egui_kittest::wgpu::{WgpuTestRenderer, create_render_state, default_wgpu_setup};
use rc_core::{Clock, ConsentDecision, ConsentPrompt, ConsentRequest, PathKind, Permissions};
use rc_testkit::{FakeClock, device};
use rc_ui::{MainApp, UiPorts, consent_bridge};

const REMEMBER: &str = "이 기기 기억하기";
const ALLOW: &str = "화면 공유 허용";

fn request(first_seen: bool) -> ConsentRequest {
    ConsentRequest {
        request_id: [7; 16],
        peer: device(2),
        fingerprint: device(2).fingerprint(),
        claimed_label: "노트북".into(),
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

/// Shows `req` in a real MainApp, runs `act` once the sheet is up (fake clock past the 3 s delay),
/// returns the decision.
fn decide(
    name: &str,
    req: ConsentRequest,
    act: impl FnOnce(&mut Harness<'static, MainApp>),
) -> ConsentDecision {
    let req_change = !req.current.is_empty();
    let (prompt, inbox) = consent_bridge();
    let (tx, rx) = mpsc::channel();
    let prompt: Arc<dyn ConsentPrompt> = prompt;
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let _ = tx.send(rt.block_on(prompt.ask(req)));
    });
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("rc-ui-remember")
        .join(name);
    let p = rc_store::Paths::at(&dir);
    let cfg = rc_store::Config {
        language: "ko".into(),
        ..Default::default()
    };
    rc_store::save_config(&p, &cfg).unwrap();
    let clock = FakeClock::new();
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
    let mut h = Harness::builder()
        .with_size([920.0, 660.0])
        .renderer(WgpuTestRenderer::from_render_state(create_render_state(
            default_wgpu_setup(),
            Default::default(),
        )))
        .build_eframe(move |cc| MainApp::new(&cc.egui_ctx, ports, c));
    let mut shown = false;
    for _ in 0..400 {
        h.step();
        if h.query_by_label("거절").is_some() {
            shown = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(shown, "consent sheet never appeared");
    let end = clock.now() + Duration::from_millis(3_500);
    while clock.now() < end {
        clock.advance(Duration::from_millis(16));
        h.step();
    }
    act(&mut h);
    let allow = if req_change { "허용" } else { ALLOW };
    h.get_by_label(allow).click();
    h.step();
    h.step();
    rx.recv_timeout(Duration::from_secs(5))
        .expect("prompt answered")
}

#[test]
fn remember_is_off_by_default_and_on_when_switched() {
    let off = decide("off", request(true), |h| {
        assert!(
            h.query_by_label(REMEMBER).is_some(),
            "offered for a new device"
        );
    });
    assert_eq!(
        off,
        ConsentDecision::Grant {
            permissions: Permissions::VIEW,
            remember: false
        }
    );
    let on = decide("on", request(true), |h| {
        h.get_by_label(REMEMBER).click();
        h.step();
        h.step();
    });
    assert_eq!(
        on,
        ConsentDecision::Grant {
            permissions: Permissions::VIEW,
            remember: true
        }
    );
}

#[test]
fn not_offered_for_a_pinned_device() {
    let d = decide("pinned", request(false), |h| {
        assert!(h.query_by_label(REMEMBER).is_none());
    });
    assert_eq!(
        d,
        ConsentDecision::Grant {
            permissions: Permissions::VIEW,
            remember: false
        }
    );
}

#[test]
fn a_running_session_asking_for_more_is_a_permission_request() {
    let mut req = request(false);
    req.current = Permissions::VIEW;
    let d = decide("change", req, |h| {
        assert!(h.query_by_label("권한 추가 요청").is_some(), "change title");
        assert!(h.query_by_label("화면 공유 요청").is_none());
    });
    assert!(matches!(d, ConsentDecision::Grant { .. }));
}
