//! B11-TAILACL: the connect sheet's OTP is optional (empty = try without: a remembered pin or
//! the host's Tailscale rule). A viewer that ended because the host needs an OTP sends the user
//! back to the sheet with that message.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use egui_kittest::wgpu::{WgpuTestRenderer, create_render_state, default_wgpu_setup};
use rc_core::{Clock, ConnectRequest};
use rc_testkit::{FakeClock, device};
use rc_ui::{MainApp, UiPorts};

const TARGET: &str = "100.64.0.2:47810";
const NEEDS_OTP: &str =
    "This computer needs a one-time password. Enter the 8-digit code shown on its screen.";

type Launched = Arc<Mutex<Vec<String>>>;

fn app(
    name: &str,
) -> (
    Harness<'static, MainApp>,
    Launched,
    mpsc::Sender<String>,
    rc_store::Paths,
) {
    app_with(name, None)
}

fn app_with(
    name: &str,
    lan_browse: Option<rc_ui::LanBrowse>,
) -> (
    Harness<'static, MainApp>,
    Launched,
    mpsc::Sender<String>,
    rc_store::Paths,
) {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("rc-ui-connect-otp")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    let p = rc_store::Paths::at(&dir);
    let cfg = rc_store::Config {
        motion: rc_store::MotionPref::Off,
        ..Default::default()
    };
    rc_store::save_config(&p, &cfg).unwrap();
    let launched: Launched = Arc::default();
    let rec = launched.clone();
    let (tx, rx) = mpsc::channel();
    let c: Arc<dyn Clock> = FakeClock::new();
    let ports = UiPorts {
        host: None,
        consent: None,
        launch_viewer: Box::new(move |r: ConnectRequest| {
            rec.lock().unwrap().push(r.otp.as_str().to_owned());
            Ok(())
        }),
        otp_needed: Some(rx),
        paths: p.clone(),
        autostart: None,
        service: None,
        start_hidden: false,
        tailnet: None,
        update: None,
        lan_browse,
    };
    let mut h = Harness::builder()
        .with_size([920.0, 900.0])
        .renderer(WgpuTestRenderer::from_render_state(create_render_state(
            default_wgpu_setup(),
            Default::default(),
        )))
        .build_eframe(move |cc| MainApp::new(&cc.egui_ctx, ports, c));
    h.step();
    (h, launched, tx, p)
}

fn steps(h: &mut Harness<'static, MainApp>) {
    for _ in 0..10 {
        h.step();
    }
}

fn open_sheet(h: &mut Harness<'static, MainApp>) {
    h.get_by_label("Connect by: IP / LAN").click();
    steps(h);
    h.get_by_label("Partner IP address or host name").focus();
    h.step();
    h.get_by_label("Partner IP address or host name")
        .type_text(TARGET);
    h.step();
    h.get_by_label("Connect").click();
    steps(h);
}

#[test]
fn empty_otp_tries_without_and_the_sheet_returns_when_one_is_needed() {
    let (mut h, launched, tx, p) = app("empty");
    // the viewer process noted the host after a first session, while this window was open: the
    // book read at start-up did not know it (the old sheet then refused an empty field)
    rc_store::book::update_book(&p, |b| {
        b.touch_recent(TARGET, 1);
        b.note_fingerprint(TARGET, &device(7).fingerprint());
    })
    .unwrap();
    open_sheet(&mut h);
    let pinned = "If this device remembered you, you can leave it empty. The other side still has to allow it.";
    assert!(h.query_by_label(pinned).is_some(), "the book is read again");
    h.get_by_label("Connect").click(); // nothing typed: it just connects
    steps(&mut h);
    assert_eq!(launched.lock().unwrap().as_slice(), &[String::new()]);
    assert!(h.query_by_label("One-time password").is_none(), "closed");

    // the viewer ended with "OTP required": the sheet comes back with the message
    tx.send(TARGET.into()).unwrap();
    steps(&mut h);
    assert!(h.query_by_label(NEEDS_OTP).is_some());
    h.get_by_label("One-time password").focus();
    h.step();
    h.get_by_label("One-time password").type_text("0123 4567");
    h.step();
    h.get_by_label("Verify password").click();
    steps(&mut h);
    assert_eq!(
        launched.lock().unwrap().as_slice(),
        &[String::new(), "01234567".to_owned()]
    );
}

#[test]
fn unknown_host_may_be_tried_without_an_otp() {
    let (mut h, launched, _tx, _p) = app("unknown");
    open_sheet(&mut h);
    let help = "Enter the 8-digit password shown on the other screen. Leave it blank if you can connect without a password.";
    assert!(h.query_by_label(help).is_some());
    h.get_by_label("Connect").click();
    steps(&mut h);
    assert_eq!(launched.lock().unwrap().as_slice(), &[String::new()]);
}

/// Home's IP / LAN tab lists what mDNS found; a row fills the field (no auto-connect).
#[test]
fn lan_list_fills_the_field() {
    let calls = Arc::new(Mutex::new(0));
    let n = calls.clone();
    let browse: rc_ui::LanBrowse = Arc::new(move || {
        *n.lock().unwrap() += 1;
        Ok(vec!["192.168.0.30:47809".parse().unwrap()])
    });
    let (mut h, launched, _tx, _p) = app_with("lan", Some(browse));
    h.get_by_label("Connect by: IP / LAN").click();
    let row = "Fill in 192.168.0.30:47809";
    for _ in 0..200 {
        h.step();
        if h.query_by_label(row).is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    h.get_by_label(row).click();
    steps(&mut h);
    h.get_by_label("Connect").click();
    steps(&mut h);
    assert!(h.query_by_label_contains("192.168.0.30:47809").is_some());
    assert!(launched.lock().unwrap().is_empty(), "the sheet asks first");
    assert_eq!(
        *calls.lock().unwrap(),
        1,
        "one browse, the next after a pause"
    );
}
