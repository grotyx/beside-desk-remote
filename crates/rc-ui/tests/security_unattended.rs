//! M4-UNAT: settings Security section. Unattended set-up needs the OS keystore, sends the
//! password only as `HostCommand::SetUnattended` to the local host, and revoke removes the pin and
//! tells the host (which ends that device's sessions).

use std::sync::Arc;
use std::time::Duration;

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use egui_kittest::wgpu::{WgpuTestRenderer, create_render_state, default_wgpu_setup};
use rc_core::{Clock, HostCommand, HostStatus};
use rc_testkit::{FakeClock, FakeHostCtl, device, fake_host_handle};
use rc_ui::{MainApp, UiPorts};

fn app(name: &str, keystore: bool) -> (Harness<'static, MainApp>, FakeHostCtl, rc_store::Paths) {
    app_with(name, keystore, |_| {})
}

fn app_with(
    name: &str,
    keystore: bool,
    setup: impl FnOnce(&rc_store::HostPins),
) -> (Harness<'static, MainApp>, FakeHostCtl, rc_store::Paths) {
    let (h, ctl, p, _) = app_full(name, keystore, setup, None);
    (h, ctl, p)
}

fn app_full(
    name: &str,
    keystore: bool,
    setup: impl FnOnce(&rc_store::HostPins),
    service: Option<Box<dyn rc_ui::ServicePort>>,
) -> (
    Harness<'static, MainApp>,
    FakeHostCtl,
    rc_store::Paths,
    Arc<FakeClock>,
) {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("rc-ui-security")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    let p = rc_store::Paths::at(&dir);
    let p = if keystore { p.with_keystore(name) } else { p };
    // motion off: the frozen test clock would otherwise hold the page fade at 0
    let cfg = rc_store::Config {
        motion: rc_store::MotionPref::Off,
        ..Default::default()
    };
    rc_store::save_config(&p, &cfg).unwrap();
    let pins = rc_store::HostPins::new(&p, Arc::new(rc_core::SystemClock));
    pins.remember(&device(5), "Office laptop").unwrap();
    setup(&pins);
    if keystore {
        // what rc-store writes once the device key moved into the OS keystore
        std::fs::write(p.data.join("device.keystore"), b"x").unwrap();
    }
    let (host, ctl) = fake_host_handle(HostStatus {
        device_id: device(1),
        short_id: None,
        listen_addrs: vec![],
        incoming_enabled: true,
        otp: None,
        sessions: vec![],
        last_error: None,
        clip_over_limit: 0,
    });
    let clock = FakeClock::new();
    let c: Arc<dyn Clock> = clock.clone();
    let ports = UiPorts {
        host: Some(host),
        consent: None,
        launch_viewer: Box::new(|_| Ok(())),
        paths: p.clone(),
        autostart: None,
        service,
        start_hidden: false,
        otp_needed: None,
        tailnet: None,
        update: None,
        lan_browse: None,
    };
    let mut h = Harness::builder()
        .with_size([920.0, 2400.0]) // the whole security pane without scrolling
        .renderer(WgpuTestRenderer::from_render_state(create_render_state(
            default_wgpu_setup(),
            Default::default(),
        )))
        .build_eframe(move |cc| MainApp::new(&cc.egui_ctx, ports, c));
    h.step();
    h.get_by_label("Settings").click();
    for _ in 0..30 {
        h.step();
    }
    h.get_by_label("Settings: Security").click();
    steps(&mut h);
    (h, ctl, p, clock)
}

fn steps(h: &mut Harness<'static, MainApp>) {
    for _ in 0..10 {
        h.step();
    }
}

#[test]
fn file_key_storage_cannot_set_up() {
    let (mut h, mut ctl, _p) = app("file", false);
    let status = "Unattended access: Needs the OS keystore (this device key is kept in a file)";
    assert!(h.query_by_label(status).is_some());
    h.get_by_label("Set up…").click();
    steps(&mut h);
    assert!(
        h.query_by_label("Unattended password").is_none(),
        "button is disabled"
    );
    assert!(ctl.commands.try_recv().is_err());
}

fn fill(h: &mut Harness<'static, MainApp>, a: &str, b: &str) {
    h.get_by_label("Set up…").click();
    steps(h);
    for (f, text) in ["Unattended password", "Confirm password"]
        .iter()
        .zip([a, b])
    {
        h.get_by_label(f).focus();
        h.step();
        h.get_by_label(f).type_text(text);
        h.step();
    }
    h.get_by_label("Turn on").click();
    steps(h);
}

#[test]
fn set_up_checks_the_form_locally() {
    let (mut h, mut ctl, _p) = app("mismatch", true);
    fill(&mut h, "long enough 1", "long enough 2");
    assert!(h.query_by_label("The passwords differ").is_some());
    assert!(ctl.commands.try_recv().is_err(), "nothing sent");
}

#[test]
fn set_up_sends_the_password_to_the_local_host() {
    let (mut h, mut ctl, _p) = app("keystore", true);
    fill(&mut h, "long enough 1", "long enough 1");
    match ctl.commands.try_recv() {
        Ok(HostCommand::SetUnattended {
            password: Some(pw),
            reply,
        }) => {
            assert_eq!(pw.as_str(), "long enough 1");
            reply.send(Ok(())).unwrap();
        }
        _ => panic!("no SetUnattended"),
    }
    std::thread::sleep(Duration::from_millis(20));
    steps(&mut h);
    assert!(
        h.query_by_label("Unattended password").is_none(),
        "form closed on success"
    );
}

#[test]
fn revoke_removes_the_pin_and_tells_the_host() {
    let (mut h, mut ctl, p) = app("revoke", false);
    let row = format!("Office laptop, {}", device(5).fingerprint());
    assert!(h.query_by_label(&row).is_some());
    h.get_by_label("Revoke").click();
    steps(&mut h);
    assert!(matches!(
        ctl.commands.try_recv(),
        Ok(HostCommand::RevokeDevice(id)) if id == device(5)
    ));
    let pins = rc_store::HostPins::new(&p, Arc::new(rc_core::SystemClock));
    assert!(pins.list().unwrap().is_empty());
    assert!(h.query_by_label("No remembered devices").is_some());
}

// ---- B6-PERMS

/// The next SetAccess the UI sent; answered Ok.
fn set_access(ctl: &mut FakeHostCtl) -> (rc_core::DeviceId, rc_core::DeviceAccess) {
    match ctl.commands.try_recv() {
        Ok(HostCommand::SetAccess {
            peer,
            access,
            reply,
        }) => {
            reply.send(Ok(())).unwrap();
            (peer, access)
        }
        _ => panic!("no SetAccess"),
    }
}

#[test]
fn access_preset_goes_to_the_host_and_custom_shows_switches() {
    use rc_core::Permissions as P;
    let (mut h, mut ctl, _p) = app("access", false);
    // the default profile of a pin is "View and control"
    assert!(
        h.query_by_label("Access without asking: View only")
            .is_some()
    );
    h.get_by_label("Access without asking: View only").click();
    steps(&mut h);
    let (peer, a) = set_access(&mut ctl);
    steps(&mut h);
    assert_eq!(peer, device(5));
    assert_eq!(a.permissions, P::VIEW);
    assert!(!a.secure_desktop);
    h.get_by_label("Access without asking: All except sound")
        .click();
    steps(&mut h);
    let (_, a) = set_access(&mut ctl);
    steps(&mut h);
    assert_eq!(a.permissions, P::ALL_EXCEPT_SOUND);
    assert!(!a.sound_allowed);
    h.get_by_label("Computer sound").click();
    steps(&mut h);
    let (_, a) = set_access(&mut ctl);
    steps(&mut h);
    assert!(a.sound_allowed);

    // "Custom…" only opens the switches
    h.get_by_label("Access without asking: Custom…").click();
    steps(&mut h);
    assert!(ctl.commands.try_recv().is_err(), "nothing changes yet");
    h.get_by_label("Control on the lock screen and admin prompts")
        .click();
    steps(&mut h);
    let (_, a) = set_access(&mut ctl);
    assert!(a.secure_desktop && a.permissions.contains(P::INPUT));
    // Tailscale: nothing seen yet = cannot be required
    h.get_by_label("Require Tailscale").click();
    steps(&mut h);
    assert!(ctl.commands.try_recv().is_err());
}

#[test]
fn tailscale_rules_bind_the_seen_login_and_warn_before_skipping_the_password() {
    let (mut h, mut ctl, _p) = app_with("tailscale", false, |pins| {
        pins.seen_tailnet(&device(5), "me@example.com").unwrap();
    });
    h.get_by_label("Require Tailscale").click();
    steps(&mut h);
    let (_, a) = set_access(&mut ctl);
    assert_eq!(a.tailnet_login.as_deref(), Some("me@example.com"));
    assert!(!a.tailnet_no_password);

    // bound already (as the host would have stored it): B asks for confirmation first
    let (mut h, mut ctl, _p) = app_with("tailscale-b", false, |pins| {
        pins.seen_tailnet(&device(5), "me@example.com").unwrap();
        let a = rc_core::DeviceAccess {
            tailnet_login: Some("me@example.com".into()),
            ..Default::default()
        };
        pins.set_access(&device(5), a).unwrap();
    });
    h.get_by_label("Tailscale login instead of password")
        .click();
    steps(&mut h);
    assert!(ctl.commands.try_recv().is_err(), "warning first");
    let warn = "If this device is stolen, its key and its Tailscale login are both on it, so it connects without a password. Turn this on only for a device you keep safe.";
    assert!(h.query_by_label(warn).is_some());
    h.get_by_label("Turn on anyway").click();
    steps(&mut h);
    let (_, a) = set_access(&mut ctl);
    assert!(a.tailnet_no_password);
    assert_eq!(a.tailnet_login.as_deref(), Some("me@example.com"));
}

/// B7-SECFIX: the Windows service row (state, commands run elevated).
#[derive(Clone, Default)]
struct FakeService(Arc<std::sync::Mutex<SvcState>>);
/// (state, commands run, not the installed copy)
type SvcState = (Option<bool>, Vec<&'static str>, bool);

impl rc_ui::ServicePort for FakeService {
    fn status(&self) -> Option<bool> {
        self.0.lock().unwrap().0
    }
    fn can_manage(&self) -> bool {
        !self.0.lock().unwrap().2
    }
    fn run_elevated(&self, cmd: &'static str) -> Result<(), String> {
        self.0.lock().unwrap().1.push(cmd);
        Ok(())
    }
}

#[test]
fn service_row_opens_the_administrator_window_and_follows_the_state() {
    let svc = FakeService::default();
    let (mut h, _ctl, _p, clock) = app_full("service", true, |_| {}, Some(Box::new(svc.clone())));
    assert!(
        h.query_by_label_contains("Lock screen and UAC service: Not installed")
            .is_some()
    );
    assert!(h.query_by_label("Uninstall…").is_none());
    h.get_by_label("Install…").click();
    steps(&mut h);
    assert_eq!(svc.0.lock().unwrap().1, ["install"]);
    assert!(
        h.query_by_label_contains("Continue in the administrator window")
            .is_some()
    );

    // the administrator finished in that window: the row reads the state again
    svc.0.lock().unwrap().0 = Some(true);
    clock.advance(Duration::from_secs(3));
    steps(&mut h);
    assert!(
        h.query_by_label_contains("Lock screen and UAC service: Installed, running")
            .is_some()
    );
    h.get_by_label("Uninstall…").click();
    steps(&mut h);
    h.get_by_label("Set up again…").click();
    steps(&mut h);
    assert_eq!(svc.0.lock().unwrap().1, ["install", "uninstall", "setup"]);
}

/// F-WIN: the service commands wait for the remote session to end (a viewer with control could
/// click them), and only the installed copy offers them.
#[test]
fn service_row_waits_for_the_session_and_needs_the_installed_copy() {
    let svc = FakeService::default();
    let (mut h, ctl, _p, clock) =
        app_full("service-gated", true, |_| {}, Some(Box::new(svc.clone())));
    ctl.status.send_modify(|s| {
        s.sessions.push(rc_core::SessionInfo {
            id: rc_core::SessionId([1; 16]),
            peer: device(2),
            label: "Support laptop".into(),
            fingerprint: device(2).fingerprint(),
            permissions: rc_core::Permissions::VIEW | rc_core::Permissions::INPUT,
            path: rc_core::PathKind::Lan,
            started_at: clock.now(),
            input_paused: false,
            transfers: Default::default(),
            no_display: false,
            sharing_sound: false,
        });
    });
    steps(&mut h);
    assert!(
        h.query_by_label_contains("the service is changed only on this computer")
            .is_some()
    );
    h.get_by_label("Install…").click();
    steps(&mut h);
    assert!(
        svc.0.lock().unwrap().1.is_empty(),
        "nothing runs during a session"
    );

    // a copy outside Program Files: no buttons, and the row says why
    ctl.status.send_modify(|s| s.sessions.clear());
    svc.0.lock().unwrap().2 = true;
    clock.advance(Duration::from_secs(3));
    steps(&mut h);
    assert!(
        h.query_by_label_contains("this copy runs from another folder")
            .is_some()
    );
    assert!(h.query_by_label("Install…").is_none());
}
