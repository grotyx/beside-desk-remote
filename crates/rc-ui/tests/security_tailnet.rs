//! B11-TAILACL: Settings → Security → "Tailscale access". The account rule and device rules
//! go to the local host as `HostCommand::SetTailnetRules`; "Allow without asking" shows its
//! warning first; device rules bind the login this host's Tailscale names for the node.

use std::sync::Arc;

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use egui_kittest::wgpu::{WgpuTestRenderer, create_render_state, default_wgpu_setup};
use rc_core::{
    Clock, HostCommand, HostStatus, Permissions, TailnetMode, TailnetPeer, TailnetRules,
    TailnetState, TailnetStatus,
};
use rc_testkit::{FakeClock, FakeHostCtl, device, fake_host_handle};
use rc_ui::{MainApp, UiPorts};

const ME: &str = "me@example.com";

fn status() -> TailnetStatus {
    let peer = |name: &str, id: &str, login: &str, online| TailnetPeer {
        name: name.into(),
        dns_name: String::new(),
        ips: vec!["100.64.0.2".parse().unwrap()],
        os: String::new(),
        online,
        id: id.into(),
        login: login.into(),
    };
    TailnetStatus {
        state: TailnetState::Running,
        self_name: "this-pc.tail1234.ts.net".into(),
        self_ips: vec!["100.101.102.103".parse().unwrap()],
        peers: vec![
            peer("Laptop", "nLAPTOP", ME, true),
            peer("Friend-PC", "nFRIEND", "friend@example.com", false),
        ],
        self_login: ME.into(),
    }
}

fn app(name: &str) -> (Harness<'static, MainApp>, FakeHostCtl) {
    app_with(name, None)
}

/// `rules`: the host's rules file before the UI starts.
fn app_with(name: &str, rules: Option<TailnetRules>) -> (Harness<'static, MainApp>, FakeHostCtl) {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("rc-ui-security-tailnet")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    let p = rc_store::Paths::at(&dir);
    let cfg = rc_store::Config {
        motion: rc_store::MotionPref::Off,
        ..Default::default()
    };
    rc_store::save_config(&p, &cfg).unwrap();
    if let Some(r) = rules {
        rc_store::HostTailnetRules::new(&p).save(&r).unwrap();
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
    let (_tx, rx) = tokio::sync::watch::channel(status());
    std::mem::forget(_tx); // the status stays as given
    let clock = FakeClock::new();
    let c: Arc<dyn Clock> = clock;
    let ports = UiPorts {
        host: Some(host),
        consent: None,
        launch_viewer: Box::new(|_| Ok(())),
        otp_needed: None,
        paths: p,
        autostart: None,
        service: None,
        start_hidden: false,
        tailnet: Some(rx),
        update: None,
        lan_browse: None,
    };
    let mut h = Harness::builder()
        .with_size([920.0, 3000.0]) // the whole security pane without scrolling
        .renderer(WgpuTestRenderer::from_render_state(create_render_state(
            default_wgpu_setup(),
            Default::default(),
        )))
        .build_eframe(move |cc| MainApp::new(&cc.egui_ctx, ports, c));
    h.step();
    h.get_by_label("Settings").click();
    steps(&mut h);
    h.get_by_label("Settings: Security").click();
    steps(&mut h);
    (h, ctl)
}

fn steps(h: &mut Harness<'static, MainApp>) {
    for _ in 0..30 {
        h.step();
    }
}

fn sent(ctl: &mut FakeHostCtl) -> TailnetRules {
    match ctl.commands.try_recv() {
        Ok(HostCommand::SetTailnetRules { rules, reply }) => {
            reply.send(Ok(())).unwrap();
            rules
        }
        _ => panic!("no SetTailnetRules"),
    }
}

#[test]
fn home_approval_copy_uses_the_loaded_account_rule() {
    let mut rules = TailnetRules::default();
    rules.account.mode = TailnetMode::Allow;
    let (mut h, _) = app_with("home-approval", Some(rules));
    h.get_by_label("Home").click();
    steps(&mut h);
    assert!(
        h.query_by_label(
            "Device and Tailscale rules determine whether you need to approve a session."
        )
        .is_some()
    );
    assert!(
        h.query_by_label("You approve every session before sharing starts.")
            .is_none()
    );
}

#[test]
fn account_allow_warns_first_then_goes_to_the_host() {
    let (mut h, mut ctl) = app("account");
    let account = "Devices signed in to my Tailscale account";
    let help = format!(
        "{account}: Your account here: {ME}. Other accounts and devices shared with you are never included."
    );
    assert!(h.query_by_label(&help).is_some());
    h.get_by_label(&format!("{account}: Allow without asking"))
        .click();
    steps(&mut h);
    assert!(ctl.commands.try_recv().is_err(), "warning first");
    let warn = "Anyone using a device signed in to your Tailscale account can then control this computer without a prompt. A stolen device keeps this access until you remove it from your tailnet. Everything running on the device counts as that device: other accounts on it, containers and virtual machines.";
    assert!(h.query_by_label(warn).is_some());
    h.get_by_label("Allow without asking").click();
    steps(&mut h);
    let r = sent(&mut ctl);
    assert_eq!(r.account.mode, TailnetMode::Allow);
    assert_eq!(
        r.account.permissions,
        Permissions::VIEW | Permissions::INPUT
    );
    assert!(r.devices.is_empty());
}

#[test]
fn device_rule_binds_the_login_tailscale_names_now() {
    let (mut h, mut ctl) = app("device");
    assert!(
        h.query_by_label("Friend-PC, friend@example.com · offline")
            .is_some()
    );
    // "Ask me" needs no warning
    h.get_by_label("Friend-PC").click();
    steps(&mut h);
    h.get_by_label("Ask me").click();
    steps(&mut h);
    let r = sent(&mut ctl);
    assert_eq!(
        r.account.mode,
        TailnetMode::Otp,
        "the account rule is unchanged"
    );
    let d = &r.devices[0];
    assert_eq!(
        (d.node_id.as_str(), d.login.as_str(), d.rule.mode),
        ("nFRIEND", "friend@example.com", TailnetMode::Ask)
    );
    steps(&mut h); // the host's answer arrives
    // "Allow" on a device: its own warning
    h.get_by_label("Laptop").click();
    steps(&mut h);
    h.get_by_label("Allow without asking").click();
    steps(&mut h);
    assert!(ctl.commands.try_recv().is_err(), "warning first");
    let warn = "Anyone using this device can then control this computer without a prompt. If it is stolen, it keeps this access until you remove it from your tailnet. Everything running on the device counts as that device: other accounts on it, containers and virtual machines.";
    assert!(h.query_by_label(warn).is_some());
}

/// Review fix: the app key an "Allow" admission bound to a device shows on its row (short
/// fingerprint) with "Forget fingerprint", which goes to the host as `ForgetTailnetKey`.
#[test]
fn bound_app_key_shows_and_is_forgotten_on_the_host() {
    let mut rules = TailnetRules::default();
    rules.bind_key("nLAPTOP", "Laptop", device(5));
    let (mut h, mut ctl) = app_with("forget", Some(rules));
    let fp: String = device(5).fingerprint().chars().take(9).collect();
    let label = format!(
        "Laptop: App fingerprint {fp}. Only the app with this fingerprint gets in without asking; any other one from that device is asked first."
    );
    assert!(h.query_by_label(&label).is_some(), "{label}");
    h.get_by_label("Forget fingerprint").click();
    steps(&mut h);
    match ctl.commands.try_recv() {
        Ok(HostCommand::ForgetTailnetKey { node_id, reply }) => {
            assert_eq!(node_id, "nLAPTOP");
            reply.send(Ok(())).unwrap();
        }
        _ => panic!("no ForgetTailnetKey"),
    }
}
