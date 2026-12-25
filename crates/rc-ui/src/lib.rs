//! egui UI (plan §4.5, §7). Owners: G1 (lib.rs, app.rs, design/, motion.rs, i18n/, screens/), G2 (viewer/).

mod app;
mod design;
mod gpu;
mod i18n;
#[cfg(target_os = "macos")]
mod mac_reopen;
pub mod motion;
mod screens;
mod service_banner;
pub mod show_request;
mod tray;
/// Public only for integration tests (pure geometry, keymap, renderer).
#[doc(hidden)]
pub mod viewer;

pub use app::MainApp;

/// Files named after this in the profile's data folder: a second `besidedesk gui` writes it, the running one
/// shows its window and acknowledges it ([`show_request`]).
pub const SHOW_REQUEST: &str = "show-window";
pub use service_banner::run_service_banner;
pub use viewer::{Reconnect, run_viewer_window};

use eframe::egui;
use rc_core::{
    ConnectRequest, ConsentDecision, ConsentPrompt, ConsentRequest, HostHandle, SystemClock,
};
use std::sync::{Arc, OnceLock, mpsc};
use tokio::sync::oneshot;

/// One consent question waiting for the UI. Dropping it unanswered answers Deny.
pub(crate) struct Pending {
    pub req: ConsentRequest,
    pub reply: oneshot::Sender<ConsentDecision>,
    /// When the host asked: the sheet's 60 s count from here, not from when the UI picked it up.
    pub asked: std::time::Instant,
}

/// UI side of [`consent_bridge`]. The UI thread polls it every frame.
///
/// Fail closed: dropping the inbox (window closed, UI panic unwinding) answers Deny to
/// every queued and future request.
pub struct ConsentInbox {
    rx: mpsc::Receiver<Pending>,
    ctx: Arc<OnceLock<egui::Context>>,
}

impl ConsentInbox {
    /// Lets the host side wake the UI when a request arrives.
    pub(crate) fn attach(&self, ctx: &egui::Context) {
        let _ = self.ctx.set(ctx.clone());
    }
    pub(crate) fn try_next(&self) -> Option<Pending> {
        self.rx.try_recv().ok()
    }
}

struct BridgePrompt {
    tx: mpsc::Sender<Pending>,
    ctx: Arc<OnceLock<egui::Context>>,
}

#[async_trait::async_trait]
impl ConsentPrompt for BridgePrompt {
    async fn ask(&self, req: ConsentRequest) -> ConsentDecision {
        let (reply, answer) = oneshot::channel();
        let asked = std::time::Instant::now();
        if self.tx.send(Pending { req, reply, asked }).is_err() {
            return ConsentDecision::Deny; // inbox gone
        }
        if let Some(ctx) = self.ctx.get() {
            ctx.request_repaint();
        }
        // The host owns the deadline. Dropping the UI still refuses the request.
        answer.await.unwrap_or(ConsentDecision::Deny)
    }
}

pub struct UiPorts {
    pub host: Option<HostHandle>,
    pub consent: Option<ConsentInbox>,
    pub launch_viewer: Box<dyn Fn(ConnectRequest) -> Result<(), String> + Send>,
    /// B11-TAILACL: targets whose viewer ended because the host needs a one-time password (none
    /// was typed): the connect sheet opens again and asks for it. None = never.
    pub otp_needed: Option<std::sync::mpsc::Receiver<String>>,
    pub paths: rc_store::Paths,
    /// M4: the local Tailscale (Home Tailscale tab, settings). None = shown as not running.
    pub tailnet: Option<tokio::sync::watch::Receiver<rc_core::TailnetStatus>>,
    /// Start without a visible window (autostart): hidden in the tray on Windows/macOS,
    /// minimized where there is no tray.
    pub start_hidden: bool,
    /// M2.5 login autostart for this exe + profile. None = the settings row is hidden.
    pub autostart: Option<Box<dyn AutostartPort>>,
    /// B7-SECFIX: the Windows service (lock screen / UAC). None = the security row is hidden.
    pub service: Option<Box<dyn ServicePort>>,
    /// B12-UPDATE: Settings → General's version line, the toast after an update. None = hidden.
    pub update: Option<UpdatePort>,
    /// Home's "On this network" list (IP / LAN tab). None = not offered (tailnet_only, tests).
    pub lan_browse: Option<LanBrowse>,
}

/// One mDNS browse of a few seconds: the BesideDesk hosts' probe addresses. Blocks; Home calls
/// it on a thread of its own.
pub type LanBrowse = Arc<dyn Fn() -> Result<Vec<std::net::SocketAddr>, String> + Send + Sync>;

/// B12-UPDATE: what the app crate's update checker knows; see `rc::update`.
pub struct UpdatePort {
    pub view: tokio::sync::watch::Receiver<UpdateView>,
    pub actions: tokio::sync::mpsc::Sender<UpdateAction>,
    /// The first start of a newer version than this profile ran before: say so once.
    pub updated: bool,
    /// Set when the window closes for a restart: it was minimized (start the new one so too).
    pub hidden: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateView {
    pub status: UpdateStatus,
    /// None on platforms that offer downloads only.
    pub automatic: Option<bool>,
    pub activity: UpdateActivity,
    pub held_days: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub enum UpdateAction {
    SetAutomatic(bool),
    Check,
    Install,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum UpdateActivity {
    #[default]
    Idle,
    Checking,
    Installing,
    Changing,
    SessionBusy,
    Failed(String),
}

impl UpdateActivity {
    pub fn working(&self) -> bool {
        matches!(self, Self::Checking | Self::Installing | Self::Changing)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum UpdateStatus {
    /// Not checked yet, or the checks failed (they fail quietly and try again later).
    #[default]
    Unknown,
    Latest,
    /// A newer signed version this computer installs by itself (Windows service, .deb timer).
    Pending {
        version: String,
    },
    /// A newer signed version to install by hand (macOS, .rpm, a portable copy); `url` is from
    /// the signed manifest, None = it has no file for this computer.
    Available {
        version: String,
        url: Option<String>,
    },
    /// Installed; this process still runs the old binary (Linux). `restart`: nothing runs now
    /// (no session, no viewer window): close, and the app crate starts the new one.
    Installed {
        version: String,
        restart: bool,
    },
}

/// B7-SECFIX: the Windows service for lock screen / UAC access; the app crate implements it.
pub trait ServicePort: Send {
    /// None = not installed (or the service manager could not be asked), Some(running).
    fn status(&self) -> Option<bool>;
    /// F-WIN: false = this exe is not the installed copy (only that one may run elevated
    /// service commands): the row hides its buttons and says why.
    fn can_manage(&self) -> bool {
        true
    }
    /// After the UAC prompt, a console window runs `besidedesk service <cmd>` ("install",
    /// "setup" or "uninstall"); its question and password are answered there, not here.
    fn run_elevated(&self, cmd: &'static str) -> Result<(), String>;
    /// B9-AUTO Settings → Display: the installer's virtual display device exists.
    fn virtual_display(&self) -> bool {
        false
    }
}

/// The OS login entry (source of truth for `Config.autostart`); the app crate implements it.
pub trait AutostartPort: Send {
    /// true only if the entry exists and starts this exe with this profile.
    fn is_on(&self) -> Result<bool, String>;
    fn set(&self, on: bool) -> Result<(), String>;
}

pub fn consent_bridge() -> (Arc<dyn ConsentPrompt>, ConsentInbox) {
    let (tx, rx) = mpsc::channel();
    let ctx = Arc::new(OnceLock::new());
    (
        Arc::new(BridgePrompt {
            tx,
            ctx: ctx.clone(),
        }),
        ConsentInbox { rx, ctx },
    )
}

/// Title bar / taskbar icon: the app mark, 64 px.
pub fn app_icon() -> egui::IconData {
    egui::IconData {
        rgba: app_icon_rgba(64),
        width: 64,
        height: 64,
    }
}

/// The app mark as `n`×`n` RGBA. B8-PKG: `examples/app_icons.rs` makes packaging/icons from it.
pub fn app_icon_rgba(n: usize) -> Vec<u8> {
    tray::mark_rgba(n, design::LIGHT.accent, egui::Color32::WHITE, false, false)
}

/// Home + 동의 창 + 배너. `minimized` requests a tray-hidden or minimized start.
pub fn run_main(ports: UiPorts, minimized: bool) -> eframe::Result<()> {
    run_main_with(ports, minimized, None, None)
}

/// `run_main` + the host's connection code and router port mapping state (M2.5), and the
/// config the host started with (Settings' restart notice).
pub fn run_main_with(
    ports: UiPorts,
    minimized: bool,
    reach: Option<tokio::sync::watch::Receiver<rc_core::HostReach>>,
    boot: Option<rc_store::Config>,
) -> eframe::Result<()> {
    run_main_with_signin_check(ports, minimized, reach, boot, None)
}

pub type SignInCheck = screens::signin_check::Check;

pub fn run_main_with_signin_check(
    mut ports: UiPorts,
    minimized: bool,
    reach: Option<tokio::sync::watch::Receiver<rc_core::HostReach>>,
    boot: Option<rc_store::Config>,
    check: Option<SignInCheck>,
) -> eframe::Result<()> {
    ports.start_hidden |= minimized;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([920.0, 660.0])
            .with_min_inner_size([480.0, 480.0])
            .with_title("BesideDesk")
            .with_icon(std::sync::Arc::new(app_icon())),
        ..Default::default()
    };
    let data = ports.paths.data.clone();
    let mut inputs = Some((ports, reach, boot));
    let created = std::cell::Cell::new(false);
    let mut run =
        |options, #[cfg(windows)] failed: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>| {
            eframe::run_native(
                "besidedesk",
                options,
                Box::new(|cc| {
                    #[cfg(windows)]
                    if let Some(failed) = &failed {
                        gpu::check_surface(failed)?;
                    }
                    let (ports, reach, boot) = inputs.take().expect("app created once");
                    created.set(true);
                    if let Some(rs) = &cc.wgpu_render_state {
                        let (width, height) = cc.winit_window().map_or((0, 0), |w| {
                            let size = w.inner_size();
                            (size.width, size.height)
                        });
                        gpu::selected(rs, &data, "gui", width, height);
                    }
                    if let Some(h) = &ports.host {
                        watch_status(h.status.clone(), cc.egui_ctx.clone());
                    }
                    if let Some(ts) = &ports.tailnet {
                        watch_status(ts.clone(), cc.egui_ctx.clone());
                    }
                    if let Some(u) = &ports.update {
                        watch_status(u.view.clone(), cc.egui_ctx.clone());
                    }
                    let mut app = MainApp::new(&cc.egui_ctx, ports, Arc::new(SystemClock))
                        .with_reach(reach)
                        .with_boot(boot)
                        .with_signin_check(check.clone());
                    #[cfg(target_os = "macos")]
                    app.attach_reopen(&cc.egui_ctx);
                    #[cfg(any(windows, target_os = "linux"))]
                    app.watch_show_requests(&cc.egui_ctx);
                    app.attach_tray(&cc.egui_ctx);
                    Ok(Box::new(app))
                }),
            )
        };
    #[cfg(not(windows))]
    {
        run(options)
    }
    #[cfg(windows)]
    {
        gpu::with_fallback(
            pollster::block_on(gpu::dx12(None, &data)),
            |preferred| {
                let mut options = options.clone();
                let failed = preferred.map(|dx12| {
                    options.wgpu_options.wgpu_setup = dx12.setup;
                    dx12.failed
                });
                run(options, failed)
            },
            || {
                gpu::diagnostic(
                    &data,
                    format_args!("role=gui DX12 surface initialization failed; retrying"),
                )
            },
            &created,
        )
    }
}

/// Repaint as soon as host status changes (new session ⇒ banner now, not on the next tick).
fn watch_status<T: Send + Sync + 'static>(
    mut rx: tokio::sync::watch::Receiver<T>,
    ctx: egui::Context,
) {
    // If the thread cannot start, the 1 s repaint tick still picks changes up.
    let _ = std::thread::Builder::new()
        .name("rc-ui-status".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread().build() else {
                return;
            };
            rt.block_on(async {
                while rx.changed().await.is_ok() {
                    ctx.request_repaint();
                }
            });
        });
}
