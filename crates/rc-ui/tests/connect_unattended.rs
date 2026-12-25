//! B5-UNAT: the connect sheet offers the unattended password only for a host this viewer
//! remembers, and hands `launch_viewer` the flag, the remembered device ID and the password.

use std::sync::{Arc, Mutex};

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use egui_kittest::wgpu::{WgpuTestRenderer, create_render_state, default_wgpu_setup};
use rc_core::{Clock, ConnectRequest, DeviceId};
use rc_testkit::{FakeClock, device};
use rc_ui::{MainApp, UiPorts};

const TARGET: &str = "10.0.0.7:47810";
const USE: &str = "Use unattended password";

type Launched = Arc<Mutex<Vec<(bool, Option<DeviceId>, String)>>>;

fn app(name: &str, known: bool) -> (Harness<'static, MainApp>, Launched) {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("rc-ui-connect-unat")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    let p = rc_store::Paths::at(&dir);
    let cfg = rc_store::Config {
        motion: rc_store::MotionPref::Off,
        ..Default::default()
    };
    rc_store::save_config(&p, &cfg).unwrap();
    rc_store::book::update_book(&p, |b| {
        b.touch_recent(TARGET, 1);
        b.note_fingerprint(TARGET, &device(7).fingerprint());
    })
    .unwrap();
    if known {
        // stored under another spelling: found by the book's fingerprint
        rc_store::KnownHosts::new(&p)
            .record("10.0.0.7:47809", &device(7))
            .unwrap();
    }
    let launched: Launched = Arc::default();
    let rec = launched.clone();
    let c: Arc<dyn Clock> = FakeClock::new();
    let ports = UiPorts {
        host: None,
        consent: None,
        launch_viewer: Box::new(move |r: ConnectRequest| {
            rec.lock()
                .unwrap()
                .push((r.unattended, r.expect, r.otp.as_str().to_owned()));
            Ok(())
        }),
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
        .with_size([920.0, 900.0])
        .renderer(WgpuTestRenderer::from_render_state(create_render_state(
            default_wgpu_setup(),
            Default::default(),
        )))
        .build_eframe(move |cc| MainApp::new(&cc.egui_ctx, ports, c));
    h.step();
    h.get_by_label("Connect by: IP / LAN").click();
    steps(&mut h);
    h.get_by_label("Partner IP address or host name").focus();
    h.step();
    h.get_by_label("Partner IP address or host name")
        .type_text(TARGET);
    h.step();
    h.get_by_label("Connect").click();
    steps(&mut h);
    (h, launched)
}

fn steps(h: &mut Harness<'static, MainApp>) {
    for _ in 0..10 {
        h.step();
    }
}

#[test]
fn unattended_password_reaches_the_connect_request() {
    let (mut h, launched) = app("known", true);
    h.get_by_label(USE).click();
    steps(&mut h);
    h.get_by_label("Unattended password").focus();
    h.step();
    h.get_by_label("Unattended password")
        .type_text("long enough 1");
    h.step();
    h.get_by_label("Verify password").click();
    steps(&mut h);
    assert_eq!(
        launched.lock().unwrap().as_slice(),
        &[(true, Some(device(7)), "long enough 1".to_owned())]
    );
}

#[test]
fn otp_stays_the_default_and_unknown_hosts_get_no_offer() {
    let (mut h, launched) = app("otp", true);
    h.get_by_label("One-time password").focus();
    h.step();
    h.get_by_label("One-time password").type_text("0123 4567");
    h.step();
    h.get_by_label("Verify password").click();
    steps(&mut h);
    assert_eq!(
        launched.lock().unwrap().as_slice(),
        &[(false, None, "01234567".to_owned())]
    );

    let (h, _) = app("unknown", false);
    assert!(h.query_by_label(USE).is_none());
}
