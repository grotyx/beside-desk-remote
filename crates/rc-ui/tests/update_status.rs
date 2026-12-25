//! B12-UPDATE: Settings → General shows the last check and the controls for each install mode.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use egui_kittest::wgpu::{WgpuTestRenderer, create_render_state, default_wgpu_setup};
use rc_core::Clock;
use rc_testkit::FakeClock;
use rc_ui::{MainApp, UiPorts, UpdateAction, UpdatePort, UpdateStatus, UpdateView};

const V: &str = env!("CARGO_PKG_VERSION");

fn settings(
    name: &str,
    status: UpdateStatus,
    automatic: Option<bool>,
) -> (
    Harness<'static, MainApp>,
    tokio::sync::mpsc::Receiver<UpdateAction>,
) {
    settings_with_update(
        name,
        UpdateView {
            status,
            automatic,
            ..Default::default()
        },
    )
}

fn settings_with_update(
    name: &str,
    update: UpdateView,
) -> (
    Harness<'static, MainApp>,
    tokio::sync::mpsc::Receiver<UpdateAction>,
) {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("rc-ui-update-status")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    let p = rc_store::Paths::at(&dir);
    let cfg = rc_store::Config {
        motion: rc_store::MotionPref::Off,
        ..Default::default()
    };
    rc_store::save_config(&p, &cfg).unwrap();
    let (tx, rx) = tokio::sync::watch::channel(update);
    let (actions, requests) = tokio::sync::mpsc::channel(1);
    std::mem::forget(tx); // the status stays as given
    let c: Arc<dyn Clock> = FakeClock::new();
    let ports = UiPorts {
        host: None,
        consent: None,
        launch_viewer: Box::new(|_| Ok(())),
        otp_needed: None,
        paths: p,
        autostart: None,
        service: None,
        start_hidden: false,
        tailnet: None,
        update: Some(UpdatePort {
            view: rx,
            actions,
            updated: false,
            hidden: Arc::new(AtomicBool::new(false)),
        }),
        lan_browse: None,
    };
    let mut h = Harness::builder()
        .with_size([920.0, 3000.0])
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
    (h, requests)
}

fn row(help: &str) -> String {
    format!("Version {V}. {help}")
}

#[test]
fn the_last_check_is_shown() {
    let (h, _) = settings("latest", UpdateStatus::Latest, Some(true));
    assert!(
        h.query_by_label(&row("You have the latest version"))
            .is_some()
    );
    assert!(h.query_by_label("Check now").is_some());
    assert!(h.query_by_label("Update now").is_none());
    drop(h);
    let (h, _) = settings(
        "pending",
        UpdateStatus::Pending {
            version: "9.9.9".into(),
        },
        Some(true),
    );
    let help = "New version 9.9.9: installs by itself when no one is connected";
    assert!(h.query_by_label(&row(help)).is_some());
    assert!(h.query_by_label("Automatic updates").is_some());
    assert!(h.query_by_label("Update now").is_some());
    drop(h);
    let (h, _) = settings(
        "installed",
        UpdateStatus::Installed {
            version: "9.9.9".into(),
            restart: false,
        },
        Some(true),
    );
    assert!(
        h.query_by_label(&row("9.9.9 installed, waiting to restart"))
            .is_some()
    );
}

#[test]
fn notify_only_shows_the_link_and_an_update_button() {
    let url = "https://updates.example/9.9.9/BesideDesk-9.9.9.dmg";
    let (h, _) = settings(
        "available",
        UpdateStatus::Available {
            version: "9.9.9".into(),
            url: Some(url.into()),
        },
        None,
    );
    let help = format!("Version 9.9.9 is available: {url}");
    assert!(h.query_by_label(&row(&help)).is_some());
    assert!(h.query_by_label("Update now").is_some());
}

#[test]
fn manual_controls_send_actions_with_automatic_updates_off() {
    let (mut h, mut requests) = settings(
        "automatic-off",
        UpdateStatus::Available {
            version: "9.9.9".into(),
            url: Some("https://updates.example/9.9.9/BesideDesk-9.9.9.deb".into()),
        },
        Some(false),
    );
    assert!(
        h.query_by_label(&row("Version 9.9.9 is available"))
            .is_some()
    );
    h.get_by_label("Check now").click();
    h.step();
    assert!(matches!(requests.try_recv(), Ok(UpdateAction::Check)));
    h.get_by_label("Update now").click();
    h.step();
    assert!(matches!(requests.try_recv(), Ok(UpdateAction::Install)));
    h.get_by_label("Automatic updates").click();
    h.step();
    assert!(matches!(
        requests.try_recv(),
        Ok(UpdateAction::SetAutomatic(true))
    ));
}

#[test]
fn the_update_status_includes_the_held_warning() {
    let (h, _) = settings_with_update(
        "held",
        UpdateView {
            status: UpdateStatus::Latest,
            automatic: Some(true),
            held_days: Some(8),
            ..Default::default()
        },
    );
    let label = row(
        "You have the latest version\nUpdates, including security fixes, have been delayed for 8 days by an open session, viewer window, or update lock.",
    );
    assert!(h.query_by_label(&label).is_some());
}
