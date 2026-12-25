//! B6-SECDESK `besidedesk service …` and `besidedesk agent` (Windows; owner decision 2026-11-16,
//! PLAN §12 #12). A LocalSystem service runs a host of its own (profile `Paths::service`, own
//! device key, ports 47812/47811) that only takes unattended sessions: remembered device +
//! unattended password (or its Tailscale rule) + enabled here by an administrator, and only of
//! devices whose access profile has "secure desktop" (B7-SECFIX: its input runs as SYSTEM, which
//! UIPI does not keep from elevated windows). Those see and use the sign-in screen, the lock screen
//! and UAC prompts, and may send Ctrl+Alt+Del. Capture and input run in `besidedesk agent`, a SYSTEM
//! process the service starts in the console session while a session needs it; it shows the
//! session banner on the user's desktop.
//!
//! B9-AUTO: the MSI installs the service (`service install --no-setup`) and the virtual display
//! driver (`display-driver install`). Until an administrator runs `service setup` (an unattended
//! password and at least one sign-in-screen device), the service listens on no port and has no
//! firewall rule; it only keeps the virtual display on while no monitor is connected.
//!
//! Nothing here is compiled on the build machine (Windows only); rc-platform holds the Win32 parts
//! and is cross-checked.

use crate::update::{self, Feed, Round};
use crate::{HostOpts, NetOpts, lock_host, start_host_retry};
use rc_core::{
    AuditEvent, AuditSink, ConsentDecision, ConsentPrompt, ConsentRequest, HostCommand,
    MediaBackend, SystemClock,
};
use rc_platform::ipc::{AdminRequest, AdminUpdate};
use rc_platform::policy::VddState;
use rc_platform::{AgentLink, agent, vdd, win};
use rc_store::{AuditLog, HostPins, Paths};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use zeroize::Zeroizing;

/// Not the app's 47810/47809: the user's own `besidedesk gui` keeps running beside the service.
pub const QUIC_PORT: u16 = crate::signin_check::QUIC_PORT;
pub const PROBE_PORT: u16 = crate::SERVICE_PROBE_PORT;
const EXE_NAME: &str = "besidedesk-service.exe";
/// Written by the running service: its device id (the CLI cannot read SYSTEM's keystore).
const ID_FILE: &str = "service-id.txt";
const LOG_FILE: &str = "service.log";
/// B9-AUTO: how often the service re-checks whether the virtual display should be on.
const VDD_CHECK: Duration = Duration::from_secs(10);
/// The MSI's folder for the driver package, inside the install folder.
const VDD_DIR: &str = "vdd";
/// B10: restarts of a failed virtual display (problem code 10, 43, ...) before the service gives
/// up, until it switches the device on or off again or the service restarts.
const VDD_RESTARTS: u32 = 3;

pub fn svc_paths() -> Result<Paths, String> {
    win::windows_dir()
        .map(|w| Paths::service(&w))
        .map_err(|e| format!("service profile: {e}"))
}

fn log(paths: &Paths, line: &str) {
    let _ = std::fs::create_dir_all(&paths.data);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(paths.data.join(LOG_FILE))
    {
        let _ = writeln!(f, "{line}");
    }
}

/// Nobody sits at the service to answer: attended connections go to the user's app instead.
struct NoConsent;

#[async_trait::async_trait]
impl ConsentPrompt for NoConsent {
    async fn ask(&self, _req: ConsentRequest) -> ConsentDecision {
        ConsentDecision::Deny
    }
}

/// `besidedesk service run` (started by the SCM only). A body error reports a failed stop, so
/// the SCM restarts the service.
pub fn run() -> Result<(), String> {
    win::run_service(|ctl| {
        let paths = svc_paths();
        let r = body(ctl);
        if let Err(e) = &r
            && let Ok(p) = paths
        {
            log(&p, &format!("service stopped: {e}"));
        }
        r
    })
}

/// B9-AUTO: set up = an administrator gave it an unattended password and at least one device
/// that may use the sign-in screen (`service setup`). Before that the service listens nowhere.
fn set_up(paths: &Paths) -> bool {
    let pinned = rc_store::Unattended::is_on(paths)
        && HostPins::new(paths, Arc::new(SystemClock))
            .list()
            .is_ok_and(|p| p.iter().any(|p| p.access.secure_desktop));
    // or Tailscale "Allow" rules `service setup` copied (they need no password), each with the
    // viewer key bound to its node (the service binds none, so a rule without one admits nobody)
    pinned
        || rc_store::HostTailnetRules::new(paths)
            .load()
            .is_ok_and(|r| {
                r.devices.iter().any(|d| {
                    d.rule.mode == rc_core::TailnetMode::Allow && r.key(&d.node_id).is_some()
                })
            })
}

fn body(ctl: win::ServiceCtl) -> Result<(), String> {
    let paths = svc_paths()?;
    let log_paths = paths.clone();
    crate::diagnostics::set_log("service", move |line| log(&log_paths, line));
    // a `service setup` cut off by a crash or power loss: finished or undone before anything is
    // read (a setup holding the lock now does that itself)
    if let Ok(_lock) = lock_host(&paths) {
        crate::service_setup::recover(&paths)
            .map_err(|e| format!("unfinished service setup: {e}"))?;
    }
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let result = rt.block_on(async move {
        let (atx, mut calls) = mpsc::channel::<win::AdminCall>(4);
        let (host_tx, mut arx) = mpsc::channel(4);
        let (install_tx, install_rx) = mpsc::channel(1);
        let settings = Arc::new(Mutex::new(()));
        let wake = Arc::new(Notify::new());
        let (update_settings, update_wake) = (settings.clone(), wake.clone());
        let dispatch = tokio::spawn(async move {
            while let Some((req, reply)) = calls.recv().await {
                if req.update == AdminUpdate::Unspecified as i32 {
                    if let Err(e) = host_tx.try_send((req, reply)) {
                        let _ = e.into_inner().1.send(Err("service is busy or stopping".into()));
                    }
                    continue;
                }
                if req.off || !req.password.is_empty() {
                    let _ = reply.send(Err("bad request".into()));
                    continue;
                }
                match AdminUpdate::try_from(req.update) {
                    Ok(AdminUpdate::Install) => {
                        if let Err(e) = install_tx.try_send(reply) {
                            let _ = e.into_inner().send(Err("the updater is busy or unavailable".into()));
                        }
                    }
                    Ok(op @ (AdminUpdate::AutomaticOn | AdminUpdate::AutomaticOff)) => {
                        let _settings = settings.lock().unwrap_or_else(|e| e.into_inner());
                        let enabled = op == AdminUpdate::AutomaticOn;
                        let turned_on = enabled && !update::automatic_enabled();
                        let result = update::write_automatic(enabled);
                        if turned_on && result.is_ok() {
                            wake.notify_one();
                        }
                        let _ = reply.send(result);
                    }
                    _ => { let _ = reply.send(Err("bad request".into())); }
                }
            }
        });
        let p2 = paths.clone();
        let admin = tokio::spawn(async move {
            let mut failures = 0;
            // a process that took the name while the service was stopped only delays this: the
            // elevated CLI refuses its pipe, and the name is ours once it lets go
            while let Err(e) = win::serve_admin(atx.clone()).await {
                if failures == 0 {
                    log(
                        &p2,
                        &format!("ADMIN PIPE TAKEN: {e}; another process owns it. `besidedesk service setup` cannot reach this service until it is gone (retrying)."),
                    );
                }
                failures += 1;
                tokio::time::sleep(rc_platform::link::backoff(failures + 1)).await;
            }
        });
        let (session_tx, session) = watch::channel(false);
        let display = tokio::spawn(vdd_watch(paths.clone(), session));
        let updater = tokio::spawn(update_watch(
            paths.clone(),
            update_settings,
            update_wake,
            install_rx,
        ));
        let r = async {
            loop {
                while !set_up(&paths) {
                    if !idle(&paths, &ctl, &mut arx).await? {
                        return Ok(()); // stopped
                    }
                }
                let cfg = rc_store::load_config(&paths).map_err(|e| e.to_string())?;
                loop {
                    if !serve(&paths, &ctl, &mut arx, &session_tx, &cfg).await? {
                        return Ok(()); // stopped
                    }
                    session_tx.send_replace(false);
                    if !set_up(&paths) {
                        break;
                    }
                }
                // B10: unattended access turned off: no port, no firewall rule, as before setup
                if let Err(e) = firewall(false) {
                    log(&paths, &format!("firewall rule not removed: {e}"));
                }
            }
        }
        .await;
        admin.abort();
        dispatch.abort();
        display.abort();
        updater.abort();
        r
    });
    crate::shutdown_host_runtime(rt);
    result
}

/// Not set up: no endpoint, so no port. Writes the device id (setup prints it) and takes only
/// setup's password over the admin pipe. -> true = set up now, false = stop.
async fn idle(
    paths: &Paths,
    ctl: &win::ServiceCtl,
    arx: &mut mpsc::Receiver<win::AdminCall>,
) -> Result<bool, String> {
    let key = rc_store::load_or_create_device_key(paths).map_err(|e| e.to_string())?;
    let id = rc_transport::device_id_for(&key);
    std::fs::write(paths.data.join(ID_FILE), format!("{id}\n"))
        .map_err(|e| format!("{ID_FILE}: {e}"))?;
    log(
        paths,
        "not set up: listening on no port until an administrator runs `besidedesk service setup`",
    );
    let mut stop = ctl.stop.clone();
    loop {
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return Ok(false),
            Some((req, reply)) = arx.recv() => {
                if reply.is_closed() {
                    continue;
                }
                let p = paths.clone();
                // no host runs: set it directly (stored + audited, like `besidedesk unattended`)
                let r = tokio::task::spawn_blocking(move || {
                    request_password(req).and_then(|pw| crate::set_unattended(&p, pw))
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
                let done = r.is_ok() && set_up(paths);
                let _ = reply.send(r);
                if done {
                    return Ok(true);
                }
            }
        }
    }
}

fn reject_while_starting((_, reply): win::AdminCall) {
    let _ = reply.send(Err(
        "the service listener is starting; try again when it is ready".into(),
    ));
}

async fn while_starting<T>(
    start: impl Future<Output = Result<T, String>>,
    stop: &mut watch::Receiver<bool>,
    arx: &mut mpsc::Receiver<win::AdminCall>,
) -> Result<Option<T>, String> {
    tokio::pin!(start);
    let result = loop {
        tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => break Ok(None),
            result = &mut start => break result.map(Some),
            Some(call) = arx.recv() => reject_while_starting(call),
        }
    };
    // A request queued for the previous listener must never modify the new one.
    while let Ok(call) = arx.try_recv() {
        reject_while_starting(call);
    }
    result
}

/// Set up: the service's host (ports 47812/47811) until stop (-> false) or until it is no longer
/// set up or needs to rebind (-> true: re-evaluate setup and start again if enabled).
async fn serve(
    paths: &Paths,
    ctl: &win::ServiceCtl,
    arx: &mut mpsc::Receiver<win::AdminCall>,
    session: &watch::Sender<bool>,
    cfg: &rc_store::Config,
) -> Result<bool, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let launcher = win::AgentLauncher::new(exe, cfg.language.clone());
    let link = Arc::new(AgentLink::new(
        Box::new(launcher),
        Box::new(|p| {
            rc_core::platform_status().send_replace(p);
        }),
        Some(Box::new(win::send_sas)),
    ));
    let opts = HostOpts {
        quic_port: cfg.quic_port,
        probe_port: cfg.probe_port,
        bind_ips: vec![],
        label: cfg.host_label.clone(),
        incoming: cfg.incoming_enabled,
        lan: cfg.lan_discovery,
    };
    let media: Arc<dyn MediaBackend> = link.clone();
    let net = NetOpts::from_config(cfg, false);
    let mut stop = ctl.stop.clone();
    let tailnet_only = net.tailnet_only;
    let start = start_host_retry(paths, opts, net, media, Arc::new(NoConsent), |line| {
        log(paths, line)
    });
    let Some(h) = while_starting(start, &mut stop, arx).await? else {
        return Ok(false);
    };
    let id = h.endpoint.device_id();
    if let Err(e) = std::fs::write(paths.data.join(ID_FILE), format!("{id}\n")) {
        h.shutdown().await;
        link.stop().await;
        return Err(format!("{ID_FILE}: {e}"));
    }
    // the user's app reads it and tells its viewers which key to expect at the service's port
    if let Err(e) = public_id_file().and_then(|f| {
        std::fs::write(&f, format!("{id}\n")).map_err(|e| format!("{}: {e}", f.display()))
    }) {
        log(paths, &format!("device id not published for the app: {e}"));
    }
    tokio::spawn(update::hold_busy(h.handle.status.clone()));
    let recovery_host = h.handle.clone();
    let recovery_paths = paths.clone();
    link.on_timeout(move |why| {
        log(
            &recovery_paths,
            &format!("{why}: recycling agent and ending affected sessions"),
        );
        let affected = recovery_host
            .status
            .borrow()
            .sessions
            .iter()
            .map(|s| s.id)
            .collect::<Vec<_>>();
        let commands = recovery_host.commands.clone();
        tokio::spawn(async move {
            for id in affected {
                let _ = commands.send(HostCommand::MediaTimeout(id)).await;
            }
        });
    });
    link.set_commands(h.handle.commands.clone());
    let agent = tokio::spawn(
        link.clone()
            .supervise(h.handle.status.clone(), ctl.session_change.clone()),
    );
    // the virtual display is never taken away while a session runs
    let mut st = h.handle.status.clone();
    let session = session.clone();
    let session_watch = tokio::spawn(async move {
        loop {
            let on = !st.borrow_and_update().sessions.is_empty();
            session.send_if_modified(|s| std::mem::replace(s, on) != on);
            if st.changed().await.is_err() {
                break;
            }
        }
    });
    let diag_link = Arc::downgrade(&link);
    let commands = h.handle.commands.downgrade();
    let diagnostics = tokio::spawn(crate::diagnostics::watch_sessions(
        h.handle.status.clone(),
        |status| !status.sessions.is_empty(),
        move || {
            let mut depths = format!("command_queue={}", crate::diagnostics::depth(&commands));
            if let Some((queued, pending)) =
                diag_link.upgrade().and_then(|link| link.queue_depths())
            {
                use std::fmt::Write as _;
                let _ = write!(depths, " agent_queue={queued} agent_pending={pending}");
            }
            depths
        },
    ));
    let mut addresses = crate::tailnet::AddressChange::new(
        h.endpoint.local_addrs().iter().map(|a| a.ip()).collect(),
    );
    let mut poll = tokio::time::interval(crate::tailnet::POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let again = loop {
        tokio::select! {
            _ = stop.wait_for(|s| *s) => break false,
            _ = poll.tick(), if tailnet_only => {
                if addresses.stable(crate::tailnet::status().await.ok(), tokio::time::Instant::now())
                    && h.handle.status.borrow().sessions.is_empty()
                {
                    let (reply, idle) = tokio::sync::oneshot::channel();
                    if h.handle.commands.send(HostCommand::ShutdownIfIdle(reply)).await.is_ok()
                        && idle.await == Ok(true)
                    {
                        log(paths, "Tailscale addresses changed: restarting listeners");
                        break true;
                    }
                }
            }
            Some((req, reply)) = arx.recv() => {
                if reply.is_closed() {
                    continue;
                }
                let _ = reply.send(admin_call(&h.handle.commands, req).await);
                if !set_up(paths) {
                    log(paths, "unattended access off: the host stops listening");
                    break true;
                }
            }
        }
    };
    agent.abort();
    session_watch.abort();
    diagnostics.abort();
    let _ = agent.await;
    let _ = session_watch.await;
    h.shutdown().await;
    link.stop().await;
    Ok(again)
}

/// B9-AUTO: the virtual display on while no real monitor is connected, off when one is and no
/// session runs (rc_platform::policy::vdd_target). At the start, when a session starts or ends,
/// and every `VDD_CHECK`. Local display state only: nothing from the network decides it. A
/// failed device is restarted up to `VDD_RESTARTS` times.
/// shortcut: only the service's own sessions count; a session of the user's app on a PC whose
/// monitor comes back can lose the virtual screen (the app re-checks its screens every 2 s).
async fn vdd_watch(paths: Paths, mut session: watch::Receiver<bool>) {
    let mut last_err = None;
    let mut restarts = 0;
    loop {
        let s = *session.borrow_and_update();
        let retry = restarts < VDD_RESTARTS;
        match tokio::task::spawn_blocking(move || vdd::step(s, retry)).await {
            Ok(Ok(Some((on, was)))) => {
                last_err = None;
                let why = match (on, was) {
                    (true, VddState::Failed(c)) => {
                        restarts += 1;
                        format!(
                            "failed (device problem code {c}): restarted ({restarts}/{VDD_RESTARTS})"
                        )
                    }
                    (true, _) => "on: no monitor is connected".into(),
                    (false, _) => "off: a monitor is connected".into(),
                };
                if !matches!(was, VddState::Failed(_)) {
                    restarts = 0;
                }
                log(&paths, &format!("virtual display {why}"));
            }
            Ok(Ok(None)) => last_err = None,
            Ok(Err(e)) => {
                let e = e.to_string();
                if last_err.as_ref() != Some(&e) {
                    log(&paths, &format!("virtual display check failed: {e}"));
                }
                last_err = Some(e);
            }
            Err(_) => {}
        }
        tokio::select! {
            _ = tokio::time::sleep(VDD_CHECK) => {}
            r = session.changed() => {
                if r.is_err() {
                    tokio::time::sleep(VDD_CHECK).await; // no sessions to follow: timer only
                }
            }
        }
    }
}

/// B12-UPDATE: the service profile is under System32\config\systemprofile (SYSTEM and
/// administrators only), so nothing a user can write sits between the verified MSI and msiexec.
const UPDATES: &str = "updates";
/// The sessions whose BesideDesk windows an install closed (policy::relaunch_marker).
const RELAUNCH: &str = "relaunch.txt";

fn update_dir() -> Result<PathBuf, String> {
    let d = svc_paths()?.data.join(UPDATES);
    std::fs::create_dir_all(&d)
        .map_err(|e| format!("{}: {e} (run this as an administrator)", d.display()))?;
    Ok(d)
}

/// The installed besidedesk.exe (the service runs a copy of it).
fn app_exe() -> Result<PathBuf, String> {
    win::install_dir()
        .map(|d| d.join("besidedesk.exe"))
        .map_err(|e| e.to_string())
}

/// Closes the BesideDesk windows (noted for the next service start) and starts the MSI.
fn install_msi(msi: &Path) -> Result<std::process::Child, String> {
    if msi
        .extension()
        .is_none_or(|x| !x.eq_ignore_ascii_case("msi"))
    {
        return Err(format!("{}: not an .msi", msi.display()));
    }
    win::start_install(msi, &app_exe()?, &update_dir()?.join(RELAUNCH))
}

/// `besidedesk update apply` (administrator terminal, the installed exe). It does not wait for
/// the installer: this process runs besidedesk.exe too. Windows it closed come back when the
/// installer restarts the service.
pub fn update_apply() -> Result<Round, String> {
    win::installed_exe()?;
    let dir = update_dir()?;
    // written when an installer starts, removed once it is done (or the new service opened the
    // windows again): a second install never starts on top of a running one
    if dir.join(RELAUNCH).exists() {
        return Err("an update is being installed now; try again in a few minutes".into());
    }
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(Feed::real().install_round(&dir, &win::anyone_busy, &|m| install_msi(m).map(drop)))
}

/// B12-UPDATE: the service is the Windows updater (the window has no rights to install). It
/// opens the windows the last install closed, then checks 30 s after start and every 6 h; while
/// a session or a viewer window is open, again after 5 min. Logs only changes and also
/// handles signed update requests from the existing administrator pipe.
async fn update_watch(
    paths: Paths,
    settings: Arc<Mutex<()>>,
    wake: Arc<Notify>,
    mut requests: mpsc::Receiver<oneshot::Sender<Result<(), String>>>,
) {
    let (dir, exe) = match (update_dir(), app_exe()) {
        (Ok(d), Ok(e)) => (d, e),
        (Err(e), _) | (_, Err(e)) => return log(&paths, &format!("update: {e}")),
    };
    let marker = dir.join(RELAUNCH);
    for e in win::relaunch(&marker, &exe) {
        log(&paths, &format!("update: window not reopened: {e}"));
    }
    // left by the install that replaced this service (its log stays)
    for f in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        let p = f.path();
        if p.extension().is_some_and(|x| x == "msi" || x == "part") {
            let _ = std::fs::remove_file(p);
        }
    }
    let mut last = String::new();
    let mut due = tokio::time::Instant::now() + update::FIRST_CHECK;
    let mut retry = update::CheckRetry::default();
    loop {
        let reply = tokio::select! {
            _ = tokio::time::sleep_until(due) => None,
            _ = wake.notified() => None,
            reply = requests.recv() => {
                let Some(reply) = reply else { return };
                Some(reply)
            }
        };
        let automatic = reply.is_none();
        if automatic && !update::automatic_enabled() {
            due = tokio::time::Instant::now() + update::next_check(false, update::jitter());
            continue;
        }
        let start = |msi: &Path| -> Result<(), String> {
            // Serialize the final automatic decision and installer launch with the setting write.
            let _settings = settings.lock().unwrap_or_else(|e| e.into_inner());
            if automatic && !update::automatic_enabled() {
                return Err("automatic updates are off".into());
            }
            let mut child = match install_msi(msi) {
                Ok(child) => child,
                Err(e) => {
                    for e in win::relaunch(&marker, &exe) {
                        log(&paths, &format!("update: window not reopened: {e}"));
                    }
                    return Err(e);
                }
            };
            let (p, m, x) = (paths.clone(), marker.clone(), exe.clone());
            std::thread::spawn(move || {
                let st = child.wait();
                // still running: the installer failed, or it did not restart this service
                log(&p, &format!("update: the installer ended ({st:?})"));
                for e in win::relaunch(&m, &x) {
                    log(&p, &format!("update: window not reopened: {e}"));
                }
            });
            Ok(())
        };
        let r = if marker.exists() {
            Err("another update is being applied now".into())
        } else if !automatic && win::anyone_busy() {
            let _ = reply
                .expect("manual request")
                .send(Err(update::SESSION_BUSY_REPLY.into()));
            continue;
        } else {
            Feed::real()
                .install_round_tracking(&dir, &win::anyone_busy, &start, Some(&mut retry))
                .await
        };
        let retry_delay = retry.take_delay();
        if let Some(delay) = retry_delay {
            due = tokio::time::Instant::now() + delay;
        } else if automatic {
            due = tokio::time::Instant::now()
                + update::next_check(matches!(r, Ok(Round::Busy(_))), update::jitter());
        }
        if let Some(reply) = reply {
            let result = match &r {
                Ok(Round::Busy(_)) => Err(update::SESSION_BUSY_REPLY.into()),
                Ok(_) => Ok(()),
                Err(e) => Err(e.clone()),
            };
            let _ = reply.send(result);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let held = {
            let _settings = settings.lock().unwrap_or_else(|e| e.into_inner());
            if update::automatic_enabled() {
                update::held_file().and_then(|f| update::note_held(&f, &r, now))
            } else {
                None
            }
        };
        let line = r.map_or_else(|e| format!("check failed: {e}"), |r| r.line());
        // the day count changes the line: logged again once a day
        let line = match held {
            Some(w) => format!("{line}. {w}"),
            None => line,
        };
        if line != last {
            log(&paths, &format!("update: {line}"));
            last = line;
        }
    }
}

fn request_password(mut req: AdminRequest) -> Result<Option<Zeroizing<String>>, String> {
    match (req.off, req.password.is_empty()) {
        (true, true) => Ok(None),
        (false, false) => Ok(Some(Zeroizing::new(std::mem::take(&mut req.password)))),
        _ => Err("bad request".into()),
    }
}

/// Unattended password on (or changed) / off, through the host (it audits and stores it).
async fn admin_call(cmds: &mpsc::Sender<HostCommand>, req: AdminRequest) -> Result<(), String> {
    let password = request_password(req)?;
    let (reply, rx) = oneshot::channel();
    let gone = |_| "the service host stopped".to_string();
    cmds.send(HostCommand::SetUnattended { password, reply })
        .await
        .map_err(gone)?;
    rx.await
        .map_err(|_| "the service host stopped".to_string())?
}

/// Copies this exe (the installed one, F-WIN) to besidedesk-service.exe beside it (only
/// administrators may change that folder: the service runs it as SYSTEM), registers the service
/// and lets services send Ctrl+Alt+Del. No firewall rule: `setup` adds it (B9-AUTO).
pub fn install() -> Result<PathBuf, String> {
    let dst = copy_exe()?;
    win::install_service(&dst)?;
    win::allow_sas()?;
    Ok(dst)
}

/// B9-AUTO: the service's inbound rule only once setup gave it devices to take (it listens only
/// then); removed otherwise.
pub fn firewall(open: bool) -> Result<(), String> {
    let dir = win::install_dir().map_err(|e| e.to_string())?;
    win::firewall(open, &dir.join(EXE_NAME))
}

/// Stops the service (it holds its copy open) and replaces its copy with this installed exe,
/// whole or not at all. -> the copy
fn copy_exe() -> Result<PathBuf, String> {
    let (src, dir) = win::installed_exe()?;
    let dst = dir.join(EXE_NAME);
    win::stop_service()?;
    let tmp = dir.join(format!("{EXE_NAME}.new"));
    std::fs::copy(&src, &tmp)
        .and_then(|_| std::fs::rename(&tmp, &dst))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("{}: {e}", dst.display())
        })?;
    Ok(dst)
}

/// F-WIN `besidedesk service refresh` (the MSI runs it after an install or upgrade): the service,
/// if installed, runs the newly installed exe. No question: its devices, settings and password
/// stay, and so does a stopped service. A failed copy restarts the old one.
pub fn refresh() -> Result<(), String> {
    let Some(running) = win::service_running() else {
        return Ok(()); // not installed
    };
    match copy_exe() {
        Ok(_) if running => start().map(drop),
        Ok(_) => Ok(()),
        Err(e) => {
            if running {
                let _ = win::start_service();
            }
            Err(e)
        }
    }
}

/// F-WIN: whose remembered devices `service setup` reads. From the app, the user who clicked
/// (`--user-appdata`: their %APPDATA%; this elevated process may run as another administrator):
/// only `<Users>\<name>\AppData\Roaming`. Its files are read once here, each through a handle
/// that is no link and not reached through one (`win::read_unlinked`), into a copy in the
/// service's profile (administrators only) that setup reads instead: a fresh folder for each
/// call, removed when the returned guard drops. From an administrator terminal, its own profile
/// (`own`). -> (the profile to read, the folder it came from, the copy's guard)
pub fn user_profile(
    appdata: Option<&str>,
    profile: &str,
) -> Result<(Paths, PathBuf, Option<tempfile::TempDir>), String> {
    Paths::validate_profile(profile).map_err(|e| e.to_string())?;
    let Some(appdata) = appdata else {
        let root = win::roaming_appdata().map_err(|e| e.to_string())?;
        let own = Paths::for_roaming_root(profile, root).map_err(|e| e.to_string())?;
        let from = own.data.parent().unwrap_or(&own.data).into();
        return Ok((own, from, None));
    };
    let users = win::users_dir().map_err(|e| e.to_string())?;
    let users_s = users.to_string_lossy();
    if !rc_platform::policy::user_appdata_ok(appdata, &users_s) {
        return Err(format!("not a user's AppData\\Roaming folder: {appdata:?}"));
    }
    // Paths::default_for's Windows layout
    let dir = PathBuf::from(appdata).join("BesideDesk").join(profile);
    // opened from the Users folder (administrators only) resolved once, name by name below it
    let root = std::fs::canonicalize(&users).map_err(|e| format!("{}: {e}", users.display()))?;
    let rel = Path::new(&appdata[users_s.len() + 1..]) // after `<Users>\` (user_appdata_ok)
        .join("BesideDesk")
        .join(profile);
    let data = svc_paths()?.data;
    // a fresh folder per call: two setups at once never share (or clear) one copy
    let tmp = std::fs::create_dir_all(&data)
        .and_then(|()| {
            tempfile::Builder::new()
                .prefix("setup.user.")
                .tempdir_in(&data)
        })
        .map_err(|e| format!("{}: {e}", data.display()))?;
    let copy = Paths::at(tmp.path());
    let files = crate::service_setup::set_files;
    for (f, t) in files(&Paths::at(&rel)).iter().zip(&files(&copy)) {
        if let Some(b) = win::read_unlinked(&root, f, USER_FILE_CAP)? {
            std::fs::create_dir_all(t.parent().expect("file in a dir"))
                .and_then(|()| std::fs::write(t, b))
                .map_err(|e| format!("{}: {e}", t.display()))?;
        }
    }
    Ok((copy, dir, Some(tmp)))
}

/// Most a user's config, rules or devices file may hold (it is read by an elevated process).
const USER_FILE_CAP: u64 = 1 << 20;

/// Stops the service, writes its config and makes its remembered devices exactly `snap`, with
/// its Tailscale rules exactly `rules`, with the user's settings `ucfg` (all read once and confirmed by the administrator; see
/// service_setup). All three or none (`replace_set`); on failure the service runs again if it
/// ran before. -> devices copied
pub fn sync(
    ucfg: &rc_store::Config,
    snap: &[rc_store::Pin],
    rules: &rc_core::TailnetRules,
) -> Result<usize, String> {
    use crate::service_setup::{audit_log, copy, copy_rules, copy_settings, replace_set};
    let svc = svc_paths()?;
    let running = win::service_running() == Some(true);
    win::stop_service()?;
    let r = (|| {
        let _lock = lock_host(&svc)?; // no service host, no second setup
        let log = audit_log(&svc)?;
        replace_set(&svc, &log, |stage, events| {
            let mut c = rc_store::load_config(stage).unwrap_or_default();
            c.quic_port = QUIC_PORT;
            c.probe_port = PROBE_PORT;
            c.incoming_enabled = true;
            copy_settings(ucfg, &mut c);
            c.lan_discovery = false;
            c.port_mapping = false;
            c.autostart = false;
            rc_store::save_config(stage, &c).map_err(|e| e.to_string())?;
            copy_rules(stage, events, rules)?;
            copy(stage, events, snap)
        })
    })();
    if r.is_err() && running {
        let _ = win::start_service();
    }
    r
}

/// The service's device id for the user's app: in the install folder, which users read and only
/// administrators and SYSTEM write (the service's profile is closed to users; ProgramData lets
/// users create files first).
pub fn public_id_file() -> Result<PathBuf, String> {
    win::install_dir()
        .map(|d| d.join(ID_FILE))
        .map_err(|e| e.to_string())
}

/// Starts the service and waits for its device id.
pub fn start() -> Result<String, String> {
    let svc = svc_paths()?;
    let file = svc.data.join(ID_FILE);
    let _ = std::fs::remove_file(&file);
    win::start_service()?;
    for _ in 0..60 {
        if let Ok(s) = std::fs::read_to_string(&file) {
            return Ok(s.trim().to_owned());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(format!(
        "the service did not start its host; see {}",
        svc.data.join(LOG_FILE).display()
    ))
}

/// Unattended password of the running service (None = off), over the admin pipe.
pub fn set_password(password: Option<Zeroizing<String>>) -> Result<(), String> {
    let req = match &password {
        Some(p) => AdminRequest {
            password: p.to_string(),
            off: false,
            update: 0,
        },
        None => AdminRequest {
            password: String::new(),
            off: true,
            update: 0,
        },
    };
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(win::admin_request(&req)) // `req` wipes its copy when dropped
}

pub fn unattended_on() -> bool {
    svc_paths().is_ok_and(|p| rc_store::Unattended::is_on(&p))
}

/// Stops and removes the service, turns its unattended access off, restores the Ctrl+Alt+Del
/// policy and removes the firewall rule and the installed exe. Its profile (audit log) stays.
pub fn uninstall() -> Result<PathBuf, String> {
    let svc = svc_paths()?;
    if rc_store::Unattended::is_on(&svc) {
        // F-WIN: the record is in SYSTEM's keystore; only the service itself can delete it
        let off = match win::service_running() {
            Some(true) => Ok(()),
            _ => start().map(drop),
        }
        .and_then(|()| set_password(None));
        if let Err(e) = off {
            eprintln!("warning: the service could not turn its unattended access off: {e}");
        }
    }
    win::stop_service()?;
    if rc_store::Unattended::is_on(&svc)
        && let Err(e) = crate::set_unattended(&svc, None)
    {
        // off but not audited (a damaged audit log) must not stop the uninstall (F-WIN)
        if rc_store::Unattended::is_on(&svc) {
            return Err(e);
        }
        eprintln!("warning: unattended access is off, but: {e}");
    }
    win::uninstall_service()?;
    win::restore_sas()?;
    if let Ok(dir) = win::install_dir() {
        let _ = win::firewall(false, &dir.join(EXE_NAME));
        let _ = std::fs::remove_file(dir.join(EXE_NAME));
        let _ = std::fs::remove_file(dir.join(ID_FILE));
        let _ = std::fs::remove_file(dir.join("auto-update-off"));
        let _ = std::fs::remove_file(dir.join("update-held-since.txt"));
        let _ = std::fs::remove_dir(dir);
    }
    Ok(svc.data)
}

pub fn status() -> Vec<String> {
    let state = match win::service_state() {
        None => "not installed".to_string(),
        Some(s) => format!("{s:?}"),
    };
    let display = match vdd::state() {
        None => "not installed".to_string(),
        Some(VddState::On) => "on".to_string(),
        Some(VddState::Off) => "off (a monitor is connected)".to_string(),
        Some(VddState::Failed(c)) => format!("FAILED (device problem code {c})"),
    };
    let mut out = vec![
        format!("service:      {state}"),
        format!("virtual display: {display}"),
    ];
    if let Ok(svc) = svc_paths() {
        out.push(format!(
            "listening:    {}",
            if set_up(&svc) {
                "yes, when running"
            } else {
                "no (not set up: run `besidedesk service setup`)"
            }
        ));
        out.push(format!(
            "unattended:   {}",
            if rc_store::Unattended::is_on(&svc) {
                "on"
            } else {
                "off"
            }
        ));
        if let Ok(id) = std::fs::read_to_string(svc.data.join(ID_FILE)) {
            out.push(format!("device id:    {}", id.trim()));
        }
        if let Ok(pins) = HostPins::new(&svc, Arc::new(SystemClock)).list() {
            let secure = pins.iter().filter(|p| p.access.secure_desktop).count();
            out.push(format!(
                "devices:      {} remembered, {secure} with sign-in screen access",
                pins.len()
            ));
        }
        out.push(format!("profile:      {}", svc.data.display()));
    }
    out
}

/// B7-SECFIX Settings → Security row of `besidedesk gui`: the state from the service manager;
/// install / set up / uninstall in an administrator window for this profile (F-WIN: only from
/// the installed exe; the setup reads this user's devices through `--user-appdata`).
pub struct Port(pub String);

impl rc_ui::ServicePort for Port {
    fn status(&self) -> Option<bool> {
        win::service_running()
    }
    fn can_manage(&self) -> bool {
        win::installed_exe().is_ok()
    }
    fn virtual_display(&self) -> bool {
        vdd::state().is_some()
    }
    fn run_elevated(&self, cmd: &'static str) -> Result<(), String> {
        let (exe, _) = win::installed_exe()?;
        // the same folder `Paths::default_for` used for this profile
        let appdata = std::env::var("APPDATA").map_err(|_| "APPDATA is not set")?;
        let params = rc_platform::policy::service_params(cmd, &self.0, &appdata)
            .ok_or("this profile cannot be passed to the administrator window")?;
        win::run_elevated(&exe, &params)
    }
}

/// B9-AUTO `besidedesk display-driver install` (the MSI runs it as SYSTEM after copying files; an
/// administrator terminal works too): the bundled virtual display from `<install dir>\vdd`.
pub fn driver_install() -> Result<String, String> {
    let (_, dir) = win::installed_exe()?;
    let windows = win::windows_dir().map_err(|e| e.to_string())?;
    let r = vdd::install(&dir.join(VDD_DIR), &windows);
    audit_driver(true, &r);
    r
}

/// `besidedesk display-driver uninstall` (the MSI, before it removes its files).
pub fn driver_uninstall() -> Result<String, String> {
    let windows = win::windows_dir().map_err(|e| e.to_string())?;
    let r = vdd::uninstall(&windows).map(|(d, p)| {
        format!("removed {d} device(s) and {p} driver package(s); C:\\VirtualDisplayDriver stays")
    });
    audit_driver(false, &r);
    r
}

/// The service's log always; its audit log too when no service host holds it (the hash chain
/// has one writer: on an upgrade the running service keeps it).
fn audit_driver(install: bool, r: &Result<String, String>) {
    let Ok(svc) = svc_paths() else { return };
    let what = if install { "install" } else { "uninstall" };
    match r {
        Ok(s) => log(&svc, &format!("display-driver {what}: {s}")),
        Err(e) => log(&svc, &format!("display-driver {what} FAILED: {e}")),
    }
    if r.is_ok()
        && let Ok(_lock) = lock_host(&svc)
        && let Ok(a) = AuditLog::open(&svc.data.join("audit.jsonl"), Arc::new(SystemClock))
        && let Err(e) = a.append(AuditEvent::VirtualDisplay { install })
    {
        log(&svc, &format!("audit log: {e}"));
    }
}

/// `besidedesk agent` (started by the service only): serves its pipe from the local DXGI capture
/// and SendInput, follows the secure desktop when the service says so, shows the banner.
pub fn agent(pipe: &str, server_pid: u32, lang: &str) -> Result<(), String> {
    let paths = svc_paths()?;
    let log_paths = paths.clone();
    crate::diagnostics::set_log("service-agent", move |line| log(&log_paths, line));
    display_for_session();
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let conn = {
        let _g = rt.enter();
        win::agent_connect(pipe, server_pid).map_err(|e| e.to_string())?
    };
    let (rows_tx, rows) = watch::channel(vec![]);
    let (cmd_tx, cmds) = mpsc::channel(8);
    let media = Arc::new(rc_host::LocalMedia::new(
        Box::new(rc_capture::default_capturer),
        Box::new(rc_codec::make_encoder),
        Box::new(following_injector),
    ));
    let hooks = agent::Hooks {
        clipboard: Some(Arc::new(ConsoleDropClipboard {
            base: paths.data.join("clip"),
        })),
        follow: Box::new(rc_capture::set_follow_input_desktop),
        sessions: Box::new(move |v| {
            rows_tx.send_replace(v);
        }),
    };
    let diag_media = media.clone();
    let commands = cmd_tx.downgrade();
    rt.spawn(crate::diagnostics::watch_sessions(
        rows.clone(),
        |rows| !rows.is_empty(),
        move || {
            format!(
                "banner_queue={} {}",
                crate::diagnostics::depth(&commands),
                crate::diagnostics::local_media_depths(&diag_media)
            )
        },
    ));
    std::thread::spawn(move || {
        let platform = rc_core::platform_status().subscribe();
        rt.block_on(agent::serve(conn, media, platform, hooks, cmds));
        std::process::exit(0); // pipe closed: the session is over, the banner goes too
    });
    rc_ui::run_service_banner(rows, cmd_tx, lang).map_err(|e| e.to_string())?;
    std::process::exit(0)
}

/// B10: the service counts a monitor that shows nothing (laptop lid closed, "disconnect this
/// display") as connected: session 0 cannot ask QueryDisplayConfig. The agent runs in the console
/// session, where it can: no active display path = turn the virtual display on for this session
/// and give it a few seconds to appear (the service turns it off after the session when a monitor
/// is there). Errors change nothing.
fn display_for_session() {
    if vdd::active_paths().is_ok_and(|n| n == 0) && vdd::switch_on().unwrap_or(false) {
        for _ in 0..16 {
            std::thread::sleep(Duration::from_millis(250));
            if vdd::active_paths().is_ok_and(|n| n > 0) {
                break;
            }
        }
    }
}

/// The agent publishes only generated stage roots. Session 0 never reads the console clipboard.
struct ConsoleDropClipboard {
    base: PathBuf,
}

#[async_trait::async_trait]
impl rc_core::DropClipboard for ConsoleDropClipboard {
    async fn snapshot(&self) -> Option<rc_core::DropClipboardStamp> {
        tokio::task::spawn_blocking(|| {
            use rc_core::Clipboard;
            if !rc_capture::on_user_input_desktop() {
                return None;
            }
            let logon = win::agent_logon()?;
            let sequence = crate::shared_os_clipboard()
                .change_count()?
                .try_into()
                .ok()?;
            Some(rc_core::DropClipboardStamp {
                connection: 0,
                logon,
                sequence,
            })
        })
        .await
        .ok()
        .flatten()
    }

    async fn publish(
        &self,
        expected: rc_core::DropClipboardStamp,
        paths: Vec<PathBuf>,
    ) -> Option<rc_core::DropClipboardStamp> {
        let base = self.base.clone();
        tokio::task::spawn_blocking(move || {
            if !crate::service_setup::stage_roots(&base, &paths) {
                return None;
            }
            let sequence =
                rc_transfer::OsClipboard::publish_console_drop(&paths, expected.sequence, || {
                    rc_capture::on_user_input_desktop()
                        && win::agent_logon() == Some(expected.logon)
                })?;
            Some(rc_core::DropClipboardStamp {
                sequence,
                ..expected
            })
        })
        .await
        .ok()
        .flatten()
    }
    fn grant_stage_read(&self, _: &Path, _: u64) -> bool {
        false
    } // only the service creates stages
}

/// SendInput reaches only the desktop the calling thread is on: move there first (the secure
/// desktop only while the service allows it). Paused (a secure desktop this session may not
/// use): the event is dropped, never sent to whatever desktop the thread is still on (F-WIN).
struct Following(Box<dyn rc_core::InputInjector>);

impl rc_core::InputInjector for Following {
    fn supports_guarded_drop(&self) -> bool {
        self.0.supports_guarded_drop()
    }
    fn activity_stamp(&self) -> Option<u64> {
        self.0.activity_stamp()
    }
    fn cancel_drop(&mut self, target: u64, activity: rc_core::PointerActivity) {
        self.0.cancel_drop(target, activity);
    }
    fn drop_target(&mut self, at: rc_core::DropPoint) -> Option<u64> {
        if !rc_capture::follow_input_desktop() || !rc_capture::on_user_input_desktop() {
            return None;
        }
        self.0.drop_target(at)
    }
    fn click_drop(
        &mut self,
        at: rc_core::DropPoint,
        target: u64,
        activity: rc_core::PointerActivity,
    ) -> bool {
        rc_capture::follow_input_desktop()
            && rc_capture::on_user_input_desktop()
            && self.0.click_drop(at, target, activity)
    }
    fn paste_drop(&mut self, target: u64, activity: rc_core::PointerActivity) -> bool {
        rc_capture::follow_input_desktop()
            && rc_capture::on_user_input_desktop()
            && self.0.paste_drop(target, activity)
    }
    fn set_layout(&mut self, d: &[rc_core::DisplayInfo]) -> Result<(), rc_core::InputError> {
        self.0.set_layout(d)
    }
    fn inject(&mut self, ev: &rc_core::InputEvent) -> Result<(), rc_core::InputError> {
        if !rc_capture::follow_input_desktop() {
            return Ok(());
        }
        self.0.inject(ev)
    }
    fn release_all(&mut self) -> Result<(), rc_core::InputError> {
        // key-ups only: released also when paused, where the keys went down
        let _ = rc_capture::follow_input_desktop();
        self.0.release_all()
    }
}

fn following_injector() -> Result<Box<dyn rc_core::InputInjector>, rc_core::InputError> {
    Ok(Box::new(Following(rc_input::default_injector()?)))
}

#[cfg(test)]
#[tokio::test]
async fn host_start_rejects_admin_requests_before_and_at_readiness() {
    let (tx, mut rx) = mpsc::channel::<win::AdminCall>(4);
    let (_stop, mut stop) = watch::channel(false);
    let (ready, start) = oneshot::channel();
    let driver = async {
        let (reply, result) = oneshot::channel();
        tx.send((AdminRequest::default(), reply)).await.unwrap();
        assert!(result.await.unwrap().is_err());
        let (reply, result) = oneshot::channel();
        tx.send((AdminRequest::default(), reply)).await.unwrap();
        ready.send(()).unwrap();
        assert!(result.await.unwrap().is_err());
    };
    let startup = async { start.await.map_err(|e| e.to_string()) };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(while_starting(startup, &mut stop, &mut rx), driver)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap(), Some(()));
    assert!(rx.is_empty());
}
