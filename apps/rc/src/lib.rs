//! Composition root (plan §3 apps/rc). main.rs and the e2e tests share these functions.

pub mod autostart;
pub mod diagnostics;
/// B6-SECDESK: `besidedesk service` / `besidedesk agent` (sign-in screen, lock screen, UAC).
#[cfg(windows)]
pub mod service;
pub mod service_setup;
mod signin_check;
pub use signin_check::check_signin;
pub mod tailnet;
pub mod tty;
/// B12-UPDATE: signed automatic updates.
pub mod update;

use rc_auth::{OtpPolicy, RatePolicy};
use rc_core::{
    AuditEvent, AuditSink, CloseReason, ConnectCode, ConnectPhase, ConsentPrompt, DeviceId,
    HostCommand, HostHandle, HostReach, MediaBackend, NetError, PathKind, Permissions,
    PortMapState, ShortId, SystemClock, VideoStart, ViewerCommand, ViewerEvent, ViewerSide,
};
use rc_host::{HostDeps, HostPolicy, LocalMedia, spawn_host};
use rc_store::{AuditLog, HostPins, KnownHosts, Paths};
use rc_transport::{DialTarget, Endpoint, NetMode, TransportConfig, parse_target};
use rc_viewer::{ViewerConfig, run_viewer, run_viewer_silent};
use std::fs::{File, OpenOptions};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct HostOpts {
    pub quic_port: u16,
    pub probe_port: u16,
    pub bind_ips: Vec<IpAddr>, // empty = 0.0.0.0 + ::
    pub label: String,
    /// Initial `HostStatus.incoming_enabled` (`Config.incoming_enabled` or `--allow-incoming`).
    pub incoming: bool,
    /// Advertise on mDNS while incoming is on (`Config.lan_discovery` or `--lan`).
    pub lan: bool,
}

/// Relay / ID settings from config.toml. Default = DirectOnly (no relay, no directory).
#[derive(Clone, Debug, Default)]
pub struct NetOpts {
    /// Self-hosted iroh relays; empty = DirectOnly.
    pub relay_urls: Vec<String>,
    /// Hide this device's IP: relay only, ID connections only.
    pub relay_only: bool,
    pub directory_url: Option<String>,
    /// M2.5 host only: open the router port (UPnP / NAT-PMP / PCP) while incoming is on.
    pub port_mapping: bool,
    /// M4: tailnet IPs only; no relay, directory, mDNS (wins over the rest).
    pub tailnet_only: bool,
}

impl NetOpts {
    /// `relay_urls` count only while `relay_enabled` is on.
    pub fn from_config(cfg: &rc_store::Config, relay_only: bool) -> Self {
        Self {
            relay_urls: if cfg.relay_enabled {
                cfg.relay_urls.clone()
            } else {
                vec![]
            },
            relay_only,
            directory_url: cfg.directory_url.clone(),
            port_mapping: cfg.port_mapping && !cfg.tailnet_only, // tailnet-only never opens a router port
            tailnet_only: cfg.tailnet_only,
        }
    }

    /// RelayOnly without relays fails at bind instead of silently going direct.
    fn mode(&self) -> NetMode {
        if self.tailnet_only {
            return NetMode::TailnetOnly;
        }
        match (self.relay_only, self.relay_urls.is_empty()) {
            (true, _) => NetMode::RelayOnly,
            (false, true) => NetMode::DirectOnly,
            (false, false) => NetMode::Full,
        }
    }

    fn transport(&self, secret_key: Zeroizing<[u8; 32]>, quic_port: u16) -> TransportConfig {
        TransportConfig {
            secret_key,
            mode: self.mode(),
            quic_port,
            probe_port: None,
            bind_ips: vec![],
            relay_urls: self.relay_urls.clone(),
            directory_url: self.directory_url.clone(),
        }
    }
}

/// This exe. Linux: once a package upgrade replaced it, `/proc/self/exe` reads "<path> (deleted)"
/// and the new binary is at <path>: viewers and the login entry start that one (B12-UPDATE),
/// but only the package's own (`update::trusted_exe`); any other path stays as it is.
pub fn current_exe() -> std::io::Result<std::path::PathBuf> {
    let p = std::env::current_exe()?;
    Ok(update::replaced_exe(&p).unwrap_or(p))
}

/// What the UI shows for a path (plan §5): a relayed path is never called direct.
pub fn path_label(p: PathKind) -> &'static str {
    match p {
        PathKind::Lan => "LAN",
        PathKind::Direct => "인터넷 직접 연결",
        PathKind::Relay => "중계 서버 경유",
        PathKind::Tailnet => "Tailscale",
        PathKind::Memory => "memory",
    }
}

pub struct RunningHost {
    pub endpoint: Arc<Endpoint>,
    pub handle: HostHandle,
    pub task: tokio::task::JoinHandle<()>,
    _lock: File,
    /// Set once the directory accepted this device (relay + directory_url configured).
    pub short_id: watch::Receiver<Option<ShortId>>,
    registration: Option<tokio::task::JoinHandle<()>>,
    /// M2.5: connection code (while incoming is on) + router port mapping state.
    pub reach: watch::Receiver<HostReach>,
}

impl RunningHost {
    pub async fn shutdown(self) {
        if let Some(r) = &self.registration {
            r.abort();
        }
        let mut task = self.task;
        if tokio::time::timeout(std::time::Duration::from_secs(6), async {
            let _ = self.handle.commands.send(HostCommand::Shutdown).await;
            let _ = (&mut task).await;
            self.endpoint.close().await;
        })
        .await
        .is_err()
        {
            task.abort();
        }
    }
}

pub fn shutdown_host_runtime(rt: tokio::runtime::Runtime) {
    // Runtime::drop otherwise waits indefinitely for blocking I/O.
    rt.shutdown_timeout(std::time::Duration::from_secs(2));
}

/// Process-wide OS clipboard handle shared across host and viewer sessions so X11 selection
/// ownership (including staged `text/uri-list` files) survives viewer disconnect.
fn shared_os_clipboard() -> Arc<rc_transfer::OsClipboard> {
    static CLIP: std::sync::OnceLock<Arc<rc_transfer::OsClipboard>> = std::sync::OnceLock::new();
    CLIP.get_or_init(|| Arc::new(rc_transfer::OsClipboard::new()))
        .clone()
}

/// M4: the OS clipboard (opened only once a clipboard permission is granted) and the receive
/// folder from config.toml (a broken file falls back to the default folder).
pub fn transfer_config(paths: &Paths) -> rc_transfer::TransferConfig {
    let cfg = rc_store::load_config(paths).unwrap_or_default();
    rc_transfer::TransferConfig {
        clipboard: Some(shared_os_clipboard()),
        receive_dir: rc_store::receive_dir(&cfg),
        clip_dir: Some(paths.data.join("clip")),
        ..Default::default()
    }
}

/// Real capture/encode/inject for this OS (X11 or Wayland portal on Linux, DXGI + SendInput on
/// Windows, ScreenCaptureKit + CGEvent on macOS).
pub fn local_media() -> Arc<LocalMedia> {
    local_media_inner(None)
}

pub fn local_media_for(paths: &Paths) -> Arc<LocalMedia> {
    local_media_inner(Some(paths))
}

fn local_media_inner(_paths: Option<&Paths>) -> Arc<LocalMedia> {
    // B9-MAC: say now what macOS still has to allow (Home shows it too); prompts come only when
    // a viewer is actually being shared to.
    #[cfg(target_os = "macos")]
    for (ok, what) in [
        (rc_capture::screen_recording_allowed(), "Screen Recording"),
        (rc_input::accessibility_allowed(), "Accessibility"),
    ] {
        if !ok {
            eprintln!(
                "besidedesk: {what} is not allowed yet; to share this Mac, allow BesideDesk (or this \
                 terminal) in System Settings > Privacy & Security > {what}"
            );
        }
    }
    let media = LocalMedia::new(
        Box::new(rc_capture::default_capturer),
        Box::new(rc_codec::make_encoder),
        Box::new(injector),
    );
    #[cfg(all(target_os = "linux", feature = "wayland"))]
    let media = media.with_view_factory(wayland_media::authorized_view);
    #[cfg(target_os = "macos")]
    let media = {
        let paths = _paths.cloned();
        media.with_view_factory(move || macos_media::authorized_view(paths.clone()))
    };
    Arc::new(media)
}

#[cfg(target_os = "macos")]
mod macos_media;

#[cfg(all(target_os = "linux", feature = "wayland"))]
mod wayland_media;

/// Wayland input comes from the capture crate's portal session (one dialog for screen and input).
fn injector() -> Result<Box<dyn rc_core::InputInjector>, rc_core::InputError> {
    #[cfg(all(target_os = "linux", feature = "wayland"))]
    if rc_capture::wayland_session() {
        let eis = rc_capture::wayland_eis()
            .map_err(|e| rc_core::InputError::Unavailable(e.to_string()))?;
        return rc_input::eis_injector(eis);
    }
    rc_input::default_injector()
}

/// M1 policy: decision #6 (OTP), #22 (backoff), H2 video cap.
/// `listen_addrs` = addresses a viewer types (probe sockets, unspecified IP replaced by the LAN IP).
pub fn host_policy(label: String, listen_addrs: Vec<SocketAddr>) -> HostPolicy {
    HostPolicy {
        max_sessions: 1,
        otp: OtpPolicy {
            digits: 8,
            ttl: std::time::Duration::from_secs(300),
            max_failures: 3,
        },
        rate: RatePolicy {
            base: std::time::Duration::from_secs(1),
            max: std::time::Duration::from_secs(900),
        },
        video: VideoStart {
            codec: rc_codec::CODECS[0], // per session: the negotiated one
            display: 0,
            max_width: 1920,
            max_height: 1080,
            fps: 30,
            bitrate_bps: 4_000_000,
        },
        codecs: rc_codec::CODECS.to_vec(),
        host_label: label,
        service_host: || None,
        listen_addrs,
    }
}

/// Device key + audit log from `paths`, DirectOnly endpoint, host loop, first OTP.
/// Connections reach the host loop only after `opts.incoming` is in effect.
pub async fn start_host(
    paths: &Paths,
    opts: HostOpts,
    media: Arc<dyn MediaBackend>,
    consent: Arc<dyn ConsentPrompt>,
) -> Result<RunningHost, String> {
    start_host_with(paths, opts, NetOpts::default(), media, consent).await
}

/// `start_host` with relay/ID settings. With relays + `directory_url` it registers and heartbeats.
pub async fn start_host_with(
    paths: &Paths,
    opts: HostOpts,
    net: NetOpts,
    media: Arc<dyn MediaBackend>,
    consent: Arc<dyn ConsentPrompt>,
) -> Result<RunningHost, String> {
    try_start_host(paths, opts, net, media, consent)
        .await
        .map_err(|e| e.message)
}

struct StartError {
    message: String,
    retry: bool,
}

impl From<String> for StartError {
    fn from(message: String) -> Self {
        Self {
            message,
            retry: false,
        }
    }
}

impl From<NetError> for StartError {
    fn from(e: NetError) -> Self {
        use std::io::ErrorKind::{AddrInUse, AddrNotAvailable};
        Self {
            retry: matches!(&e, NetError::Io(e) if matches!(e.kind(), AddrInUse | AddrNotAvailable)),
            message: e.to_string(),
        }
    }
}

#[cfg(test)]
#[test]
fn retries_only_transient_host_start_errors() {
    use std::io::ErrorKind;
    for kind in [ErrorKind::AddrInUse, ErrorKind::AddrNotAvailable] {
        assert!(StartError::from(NetError::Io(kind.into())).retry);
    }
    assert!(!StartError::from(NetError::Io(ErrorKind::PermissionDenied.into())).retry);
    assert!(!StartError::from(NetError::Bind("invalid relay".into())).retry);
    assert!(!StartError::from(HOST_LOCKED.to_string()).retry);
}

pub async fn start_host_retry(
    paths: &Paths,
    opts: HostOpts,
    net: NetOpts,
    media: Arc<dyn MediaBackend>,
    consent: Arc<dyn ConsentPrompt>,
    log: impl Fn(&str),
) -> Result<RunningHost, String> {
    let mut delay = 5;
    loop {
        match try_start_host(
            paths,
            opts.clone(),
            net.clone(),
            media.clone(),
            consent.clone(),
        )
        .await
        {
            Err(e) if e.retry => {
                log(&format!(
                    "host start failed, retrying in {delay}s: {}",
                    e.message
                ));
                tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
                delay = (delay * 2).min(60);
            }
            result => return result.map_err(|e| e.message),
        }
    }
}

async fn try_start_host(
    paths: &Paths,
    opts: HostOpts,
    net: NetOpts,
    media: Arc<dyn MediaBackend>,
    consent: Arc<dyn ConsentPrompt>,
) -> Result<RunningHost, StartError> {
    // the lock first: a second launch must not wait on the keystore (an unlock prompt) to learn
    // that this profile already runs
    let lock = lock_host(paths)?;
    if net.tailnet_only && opts.bind_ips.iter().any(|ip| !rc_core::is_tailnet_ip(*ip)) {
        return Err("bind: TailnetOnly binds tailnet addresses only"
            .to_string()
            .into());
    }
    let key = rc_store::load_or_create_device_key(paths).map_err(|e| e.to_string())?;
    let audit = AuditLog::open(&paths.data.join("audit.jsonl"), Arc::new(SystemClock))
        .map_err(|e| format!("audit log: {e}"))?;
    let bind_ips = if net.tailnet_only {
        async { tailnet::bind_ips(&tailnet::status().await?, &opts.bind_ips) }
            .await
            .map_err(|message| StartError {
                message,
                retry: true,
            })?
    } else {
        opts.bind_ips
    };
    let endpoint = Arc::new(
        Endpoint::bind_incoming(
            TransportConfig {
                probe_port: Some(opts.probe_port),
                bind_ips,
                ..net.transport(key, opts.quic_port)
            },
            opts.incoming,
        )
        .await?,
    );
    endpoint.set_port_mapping(net.port_mapping && !net.tailnet_only);
    let (tx, conns) = mpsc::channel(rc_proto::limits::MAX_PREAUTH_CONNS);
    let (handle, task) = spawn_host(
        HostDeps {
            device_id: endpoint.device_id(),
            conns,
            media: media.clone(),
            consent,
            audit: Arc::new(audit),
            pins: Arc::new(HostPins::new(paths, Arc::new(SystemClock))),
            clock: Arc::new(SystemClock),
            // The service only stages explicit screen drops for the interactive agent.
            transfer: if media.secure_sessions_only() {
                rc_transfer::TransferConfig {
                    clipboard: media.clone().service_clipboard(),
                    clip_dir: Some(paths.data.join("clip")),
                    ..Default::default()
                }
            } else {
                transfer_config(paths)
            },
            unattended: Arc::new(rc_store::Unattended::new(paths)),
            // B11-TAILACL: the SYSTEM service has its own rules, copied by `service setup`
            tailnet_rules: Arc::new(rc_store::HostTailnetRules::new(paths)),
        },
        HostPolicy {
            // the app tells its viewers the sign-in service's key (never the service itself)
            service_host: if media.secure_sessions_only() {
                || None
            } else {
                service_host_id
            },
            ..host_policy(opts.label, display_addrs(&endpoint.probe_addrs()))
        },
    );
    let cmds = &handle.commands;
    let _ = cmds.send(HostCommand::SetIncoming(opts.incoming)).await;
    let otp_enabled = !media.secure_sessions_only();
    if otp_enabled {
        let _ = cmds.send(HostCommand::InitializeOtp).await;
    }
    let mut st = handle.status.clone();
    let _ = st
        .wait_for(|s| s.incoming_enabled == opts.incoming && (!otp_enabled || s.otp.is_some()))
        .await;
    let (id_tx, short_id) = watch::channel(None);
    let registration = (net.directory_url.is_some()
        && matches!(net.mode(), NetMode::Full | NetMode::RelayOnly))
    .then(|| {
        tokio::spawn(register(
            endpoint.clone(),
            st.clone(),
            handle.commands.downgrade(),
            id_tx,
        ))
    });
    let (reach_tx, reach) = watch::channel(HostReach::default());
    tokio::spawn(follow_reach(endpoint.clone(), st.clone(), reach_tx));
    tokio::spawn(follow_incoming(
        endpoint.clone(),
        st,
        opts.lan && !net.tailnet_only,
    ));
    let ep = endpoint.clone();
    let require_tailnet = net.tailnet_only;
    tokio::spawn(async move {
        // whois takes up to 2 s: a few run at once, so one hung tailscaled call stalls no one else
        let slots = Arc::new(tokio::sync::Semaphore::new(
            rc_proto::limits::MAX_PREAUTH_CONNS,
        ));
        while let Some(c) = ep.accept().await {
            let Ok(slot) = slots.clone().acquire_owned().await else {
                break;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                // whois on the observed address: Tailscale path + identity only when tailscaled
                // confirms it; TailnetOnly refuses anything else before authentication (fail closed)
                let ts = rc_tailnet::Client::system();
                match rc_tailnet::confirm(c, &ts, require_tailnet).await {
                    Ok(c) => {
                        let _ = tx.send(c).await;
                    }
                    Err(c) => c.close(rc_proto::close_code::POLICY, b"tailnet only"),
                }
                drop(slot);
            });
        }
    });
    Ok(RunningHost {
        endpoint,
        handle,
        task,
        _lock: lock,
        short_id,
        registration,
        reach,
    })
}

/// Connection code + mapping state for the UI / CLI. The code exists only while incoming is on;
/// addresses are re-read every 30 s (DHCP, Wi-Fi change). Ends with the host loop.
async fn follow_reach(
    ep: Arc<Endpoint>,
    mut st: watch::Receiver<rc_core::HostStatus>,
    tx: watch::Sender<HostReach>,
) {
    let mut map = ep.port_mapping();
    loop {
        let mapping = map.borrow_and_update().clone();
        let on = st.borrow_and_update().incoming_enabled;
        let code = on.then(|| ConnectCode {
            device_id: ep.device_id(),
            addrs: code_addrs(&mapping, &display_addrs(&ep.local_addrs())),
        });
        tx.send_if_modified(|r| {
            let new = HostReach { code, mapping };
            std::mem::replace(r, new.clone()) != new
        });
        tokio::select! {
            r = st.changed() => if r.is_err() { return },
            r = map.changed() => if r.is_err() { return },
            () = tokio::time::sleep(std::time::Duration::from_secs(30)) => {}
        }
    }
}

/// Code addresses, most useful first: the router-mapped public address, then this PC's own
/// routable addresses (public v4, global v6, LAN). Loopback is useless to anyone else.
pub fn code_addrs(mapping: &PortMapState, local: &[SocketAddr]) -> Vec<SocketAddr> {
    let mapped = match mapping {
        PortMapState::Mapped(a) => Some(*a),
        _ => None,
    };
    let mut out: Vec<SocketAddr> = vec![];
    for a in mapped.into_iter().chain(local.iter().copied()) {
        if ConnectCode::addr_ok(&a) && !a.ip().is_loopback() && !out.contains(&a) {
            out.push(a);
        }
    }
    out.sort_by_key(|a| match rc_transport::classify_path(a) {
        PathKind::Direct => 0,
        _ => 1,
    });
    out.truncate(ConnectCode::MAX_ADDRS);
    out
}

/// One line for `besidedesk host` (the GUI has its own translated text).
pub fn mapping_line(m: &PortMapState) -> String {
    match m {
        PortMapState::Off => "off (port_mapping = false, or not sharing)".into(),
        PortMapState::Pending => "asking the router…".into(),
        PortMapState::Mapped(a) => format!("router port open: {a}"),
        PortMapState::Cgnat(a) => format!(
            "the router's outside address {} is not public (CGNAT / double NAT): \
             not reachable from the internet, use Tailscale",
            a.ip()
        ),
        PortMapState::NoGateway => "no UPnP / NAT-PMP / PCP on the router: use Tailscale".into(),
        PortMapState::Failed(e) => format!("failed: {e}"),
    }
}

/// Directory registration + heartbeat while incoming is on: an off host stops announcing itself
/// and its ShortId is cleared (the directory drops it after `ONLINE_TTL`). Ends with the host loop.
async fn register(
    ep: Arc<Endpoint>,
    mut st: watch::Receiver<rc_core::HostStatus>,
    cmds: mpsc::WeakSender<HostCommand>,
    id_tx: watch::Sender<Option<ShortId>>,
) {
    let set = |id: Option<ShortId>| {
        id_tx.send_replace(id);
        let cmds = cmds.upgrade();
        async move {
            if let Some(c) = cmds {
                let _ = c.send(HostCommand::SetShortId(id)).await;
            }
        }
    };
    loop {
        if st.wait_for(|s| s.incoming_enabled).await.is_err() {
            return;
        }
        let wait = match ep.register().await {
            Ok(id) => {
                set(Some(id)).await;
                rc_core::directory::HEARTBEAT
            }
            Err(e) => {
                eprintln!("besidedesk: directory registration failed: {e}");
                std::time::Duration::from_secs(10)
            }
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            ok = async { st.wait_for(|s| !s.incoming_enabled).await.is_ok() } => {
                if !ok {
                    return;
                }
                set(None).await;
            }
        }
    }
}

/// Probe replies and the LAN advert exist only while incoming is on: a host that takes no
/// connections does not hand out its DeviceId. Ends with the host loop.
async fn follow_incoming(
    ep: Arc<Endpoint>,
    mut st: tokio::sync::watch::Receiver<rc_core::HostStatus>,
    lan: bool,
) {
    let mut advert = None;
    loop {
        let on = st.borrow_and_update().incoming_enabled;
        ep.set_incoming_enabled(on);
        if !(on && lan) {
            advert = None;
        } else if advert.is_none() {
            advert = rc_transport::mdns::advertise(&ep.device_id(), &ep.probe_addrs())
                .map_err(|e| eprintln!("besidedesk: lan discovery: {e}"))
                .ok();
        }
        if st.changed().await.is_err() {
            return;
        }
    }
}

/// One host per profile: the audit chain and the pin file get a single writer.
/// Held for the life of the host; `unpin` takes it too.
fn lock_host(paths: &Paths) -> Result<File, String> {
    let f = lock_file(paths, "host.lock")?;
    f.try_lock().map_err(|_| HOST_LOCKED.to_string())?;
    Ok(f)
}

/// Another host holds this profile's lock now (checked before anything slower, such as the
/// device key from the OS keystore).
pub fn host_running(paths: &Paths) -> bool {
    lock_host(paths).is_err_and(|e| e == HOST_LOCKED)
}

/// `start_host*` error when another host holds this profile's lock.
pub const HOST_LOCKED: &str = "another BesideDesk host is running with this profile";

fn lock_file(paths: &Paths, name: &str) -> Result<File, String> {
    // the first file of a new profile: private from the start (0700 / 0600 on Unix)
    rc_store::create_private_dir(&paths.data).map_err(|e| e.to_string())?;
    rc_store::private_open(OpenOptions::new().create(true).truncate(false).write(true))
        .open(paths.data.join(name))
        .map_err(|e| format!("{name}: {e}"))
}

/// Revoke a host-side pin (audited first). Only while no host runs on this profile: a running host
/// owns the audit log. -> false if `id` was not pinned.
pub fn unpin(paths: &Paths, id: &DeviceId) -> Result<bool, String> {
    let _lock = lock_host(paths).map_err(|e| {
        format!("{e}; stop it first (the running host keeps writing the audit log)")
    })?;
    let pins = HostPins::new(paths, Arc::new(SystemClock));
    if pins.get(id).map_err(|e| e.to_string())?.is_none() {
        return Ok(false);
    }
    AuditLog::open(&paths.data.join("audit.jsonl"), Arc::new(SystemClock))
        .map_err(|e| format!("audit log: {e}"))?
        .append(AuditEvent::PinRemoved { peer: *id })
        .map_err(|e| e.to_string())?;
    pins.remove(id).map_err(|e| e.to_string())
}

/// `besidedesk unattended on|off` (M4): Some = turn on with this password (or change it), None = off.
/// Only while no host runs on this profile (a running host owns the audit log, and with no host
/// there is no remote session that could be typing this). The record goes to the OS keystore;
/// a profile whose device key is in the 0600 file is refused.
pub fn set_unattended(paths: &Paths, password: Option<Zeroizing<String>>) -> Result<(), String> {
    use rc_core::UnattendedStore;
    let _lock = lock_host(paths)
        .map_err(|e| format!("{e}; change unattended access in its settings or stop it first"))?;
    let on = password.is_some();
    let store = rc_store::Unattended::new(paths);
    if on && rc_store::device_key_storage(paths) != rc_store::KeyStorage::Keystore {
        return Err(rc_store::KEYSTORE_REQUIRED.into()); // before the Argon2 run
    }
    let record = match password {
        Some(pw) => Some(rc_auth::unattended_record(&pw).map_err(|_| {
            format!(
                "the password needs {}–{} characters",
                rc_auth::MIN_PASSWORD_CHARS,
                rc_auth::MAX_PASSWORD_BYTES
            )
        })?),
        None => None,
    };
    store.set_record(record.as_deref().map(|r| &r[..]))?;
    let audit = AuditLog::open(&paths.data.join("audit.jsonl"), Arc::new(SystemClock))
        .map_err(|e| format!("audit log: {e}"))
        .and_then(|a| {
            a.append(AuditEvent::UnattendedChanged { enabled: on })
                .map_err(|e| e.to_string())
        });
    if let Err(e) = audit {
        if on {
            let _ = store.set_record(None); // no unrecorded way in
        }
        return Err(e);
    }
    Ok(())
}

/// Known-hosts key: one spelling per dial target, so `10.0.0.5`, `10.0.0.5:47809`, `HOST.` and
/// `host:47809` share one entry (a second spelling must not start a fresh trust-on-first-use).
pub fn known_key(t: &DialTarget) -> String {
    match t {
        DialTarget::Addr(a) => rc_transport::canonical_addr(*a).to_string(),
        DialTarget::Host(h) => {
            let (host, port) = match h.rsplit_once(':') {
                Some((host, p)) => (host, p.parse().unwrap_or(rc_transport::DEFAULT_PROBE_PORT)),
                None => (h.as_str(), rc_transport::DEFAULT_PROBE_PORT),
            };
            format!("{}:{port}", host.trim_end_matches('.').to_ascii_lowercase())
        }
        DialTarget::Short(id) => format!("id:{id}"),
        DialTarget::Device { id, .. } => format!("device:{id}"), // connection codes, any addresses
    }
}

/// Viewer side: forget the host key remembered for `target` (after the user verified a
/// legitimately changed key). -> the forgotten id.
pub fn forget(paths: &Paths, target: &str) -> Result<Option<DeviceId>, String> {
    let key = parse_target(target).map_or_else(|| target.trim().to_owned(), |t| known_key(&t));
    let removed = KnownHosts::new(paths)
        .remove_with_audit(&key, target.trim(), |id| {
            viewer_audit(paths, AuditEvent::PinRemoved { peer: id })
                .map_err(|e| std::io::Error::other(e).into())
        })
        .map_err(|e| e.to_string())?;
    for &id in &removed {
        let _ = rc_store::view_preferences::forget(paths, id);
    }
    Ok(removed.first().copied())
}

/// Viewer audit log (`data/viewer-audit.jsonl`), separate from the host's: viewer processes run
/// beside a host on the same profile. Opened per event under a lock (viewers may run in parallel).
fn viewer_audit(paths: &Paths, ev: AuditEvent) -> Result<(), String> {
    let lock = lock_file(paths, "viewer-audit.lock")?;
    lock.lock().map_err(|e| e.to_string())?;
    AuditLog::open(
        &paths.data.join("viewer-audit.jsonl"),
        Arc::new(SystemClock),
    )
    .map_err(|e| format!("viewer audit log: {e}"))?
    .append(ev)
    .map_err(|e| e.to_string())
}

fn key_changed_notice(target: &str, expected: &DeviceId, audit: Result<(), String>) -> String {
    let mut s = format!(
        "host key changed: the device at {target} is not the one you connected to before \
         (expected fingerprint {}). Connection blocked. If the host was reinstalled, confirm its \
         new fingerprint with its owner, then run `besidedesk forget {target}`.",
        expected.fingerprint()
    );
    if let Err(e) = audit {
        s.push_str(&format!(" (audit failed: {e})"));
    }
    s
}

/// `0.0.0.0` / `::` is not dialable: show the IP the default route uses instead (no packet is sent).
fn display_addrs(probe: &[SocketAddr]) -> Vec<SocketAddr> {
    let route_ip = |v6: bool| -> Option<IpAddr> {
        let (bind, dst) = if v6 {
            ("[::]:0", "[2001:db8::1]:9")
        } else {
            ("0.0.0.0:0", "192.0.2.1:9")
        };
        let s = UdpSocket::bind(bind).ok()?;
        s.connect(dst).ok()?;
        Some(s.local_addr().ok()?.ip())
    };
    // no route for that family (e.g. no IPv6): nothing a viewer could type, so it is left out
    let mut out: Vec<SocketAddr> = probe
        .iter()
        .filter_map(|a| match a.ip().is_unspecified() {
            true => route_ip(a.is_ipv6()).map(|ip| SocketAddr::new(ip, a.port())),
            false => Some(*a),
        })
        .collect();
    out.dedup();
    out
}

/// The Windows service's probe port (its host serves the sign-in screen beside the app's).
pub const SERVICE_PROBE_PORT: u16 = 47811;

#[derive(Clone)]
pub struct ViewOpts {
    pub target: String,
    pub expected_host: Option<DeviceId>,
    pub want: Permissions,
    pub label: String,
    /// M4: the secret is the host's unattended password (needs a remembered host key).
    pub unattended: bool,
    /// B11-TAILACL: offer the host's Tailscale rule only (never Pinned). The dial still checks
    /// the remembered host key.
    pub tailnet_rule_only: bool,
    /// The window's clipboard switches turned off before this session (a reconnect).
    pub desktop_sound: bool,
    pub clip_send_off: bool,
    pub clip_recv_off: bool,
}

/// One viewer session: Dialing → dial (probe + iroh DirectOnly) → rc_viewer::run_viewer.
/// The host key is pinned per target after the first granted session (known_hosts.json); a later
/// dial to that target must present the same key or is blocked with `HostKeyMismatch`.
/// Always ends with `ViewerEvent::Closed` on `side.events`.
pub async fn view(paths: &Paths, opts: ViewOpts, otp: Zeroizing<String>, side: ViewerSide) {
    view_with(paths, opts, NetOpts::default(), otp, side).await
}

/// `view` with relay/ID settings: a ShortId target is looked up in the directory.
pub async fn view_with(
    paths: &Paths,
    opts: ViewOpts,
    net: NetOpts,
    otp: Zeroizing<String>,
    side: ViewerSide,
) {
    view_with_return_policy(paths, opts, net, otp, side, WindowReturns::default()).await;
}

/// The window keeps this policy when it replaces a failed connection with a new viewer session.
pub async fn view_with_return_policy(
    paths: &Paths,
    opts: ViewOpts,
    net: NetOpts,
    otp: Zeroizing<String>,
    mut side: ViewerSide,
    returns: WindowReturns,
) {
    let mut route = ViewRoute {
        opts,
        return_app: None,
        retry_service: None,
    };
    let mut otp = otp;
    loop {
        let mut next = None;
        if let Some(trial) = &route.retry_service {
            // Keep the old target in the window until the pinned app actually grants. A
            // refusal or timeout during this trial goes back to the service, with backoff.
            let (tx, mut rx) = mpsc::channel(64);
            let outer = std::mem::replace(&mut side.events, tx);
            let mut granted = false;
            let mut closed = None;
            let mut notice = None;
            {
                let attempt = view_once(paths, &route, &net, otp, &mut side, &mut next, &returns);
                let mut attempt = std::pin::pin!(attempt);
                loop {
                    tokio::select! {
                        () = &mut attempt => break,
                        Some(ev) = rx.recv() => {
                            return_event(&outer, ev, &mut granted, &mut closed, &mut notice, !trial.silent).await;
                        }
                    }
                }
            }
            side.events = outer;
            while let Some(ev) = rx.recv().await {
                return_event(
                    &side.events,
                    ev,
                    &mut granted,
                    &mut closed,
                    &mut notice,
                    !trial.silent,
                )
                .await;
            }
            if granted {
                returns.update(|policy| policy.granted());
            } else if let Some(reason) = closed.filter(|r| *r != CloseReason::LocalClose) {
                returns.update(|policy| policy.failed(reason, Instant::now()));
                let _ = side
                    .events
                    .send(ViewerEvent::SignInService {
                        target: trial.service.target.clone(),
                        locked: false,
                    })
                    .await;
                if !trial.silent || reason == CloseReason::HostKeyMismatch {
                    let _ = side
                        .events
                        .send(ViewerEvent::ReturnToAppFailed {
                            reason,
                            detail: notice,
                        })
                        .await;
                }
                next = Some(ViewRoute {
                    opts: trial.service.clone(),
                    return_app: (reason != CloseReason::HostKeyMismatch).then_some(route.opts),
                    retry_service: None,
                });
            }
        } else {
            view_once(paths, &route, &net, otp, &mut side, &mut next, &returns).await;
        }
        let Some(new_route) = next else { return };
        while side.input.try_recv().is_ok() {}
        route = new_route;
        otp = Zeroizing::default();
    }
}

struct ViewRoute {
    opts: ViewOpts,
    /// Only automatically selected service sessions carry an app to return to.
    return_app: Option<ViewOpts>,
    /// An app trial can fall back to the service after a refusal.
    retry_service: Option<AppTrial>,
}

/// Return limits persist for the lifetime of a viewer window, including reconnects.
#[derive(Clone, Default)]
pub struct WindowReturns(Arc<std::sync::Mutex<ReturnPolicy>>);

impl WindowReturns {
    fn update<T>(&self, f: impl FnOnce(&mut ReturnPolicy) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(|err| err.into_inner()))
    }
}

#[derive(Default)]
struct ReturnPolicy {
    refusals: u8,
    needs_cycle: bool,
    saw_secure: bool,
    network_failures: u8,
    backoff_until: Option<Instant>,
}

impl ReturnPolicy {
    fn failed(&mut self, reason: CloseReason, now: Instant) {
        if matches!(reason, CloseReason::Network | CloseReason::Timeout) {
            let seconds = (60 << self.network_failures).min(600);
            self.network_failures = (self.network_failures + 1).min(4);
            self.backoff_until = Some(now + Duration::from_secs(seconds));
        } else {
            self.refusals = (self.refusals + 1).min(2);
            self.needs_cycle = true;
            self.saw_secure = false;
        }
    }

    fn granted(&mut self) {
        self.network_failures = 0;
        self.backoff_until = None;
    }

    fn desktop(&mut self, normal: bool) {
        if self.needs_cycle {
            if !normal {
                self.saw_secure = true;
            } else if self.saw_secure {
                self.needs_cycle = false;
            }
        }
    }

    fn automatic_stopped(&self) -> bool {
        self.needs_cycle || self.refusals >= 2
    }
}

struct AppTrial {
    service: ViewOpts,
    node: ReturnNode,
    silent: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct ReturnNode {
    ip: IpAddr,
    id: String,
}

async fn checked_node(at: SocketAddr) -> Option<ReturnNode> {
    let status = tailnet::status().await.ok()?;
    tailnet::checked_dial(&status, &DialTarget::Addr(at))?;
    let ip = at.ip().to_canonical();
    let peer = status
        .peers
        .iter()
        .find(|p| p.ips.contains(&ip) && !p.id.is_empty())?;
    Some(ReturnNode {
        ip,
        id: peer.id.clone(),
    })
}

async fn return_event(
    outer: &mpsc::Sender<ViewerEvent>,
    ev: ViewerEvent,
    granted: &mut bool,
    closed: &mut Option<CloseReason>,
    notice: &mut Option<String>,
    manual: bool,
) {
    if !*granted && matches!(ev, ViewerEvent::Granted { .. }) {
        *granted = true;
        let _ = outer.send(ViewerEvent::ReturnedToApp).await;
    }
    let local_close = matches!(ev, ViewerEvent::Closed(CloseReason::LocalClose));
    if local_close {
        *closed = Some(CloseReason::LocalClose);
    }
    if *granted || local_close || (manual && matches!(ev, ViewerEvent::Phase(_))) {
        let _ = outer.send(ev).await;
    } else {
        match ev {
            ViewerEvent::Closed(reason) => *closed = Some(reason),
            ViewerEvent::Notice(text) => *notice = Some(text),
            _ => {}
        }
    }
}

async fn view_once(
    paths: &Paths,
    route: &ViewRoute,
    net: &NetOpts,
    otp: Zeroizing<String>,
    side: &mut ViewerSide,
    next: &mut Option<ViewRoute>,
    returns: &WindowReturns,
) {
    let opts = &route.opts;
    let events = side.events.clone();
    let fail = |notice: String, reason: CloseReason| send_fail(events.clone(), notice, reason);
    let Some(target) = parse_target(&opts.target) else {
        return fail("invalid address".into(), CloseReason::Network).await;
    };
    // TOFU (plan §6): the host key seen at this target before is required; a corrupt file refuses.
    let key = known_key(&target);
    let name = key.as_str();
    // entries written before keys were canonical used the target as typed: honour those too
    let known = KnownHosts::new(paths);
    let pinned = match known.get_with_alias(name, opts.target.trim()) {
        Ok(pin) => pin,
        Err(rc_store::StoreError::HostKeyConflict) => {
            let typed = opts.target.trim();
            return fail(
                format!(
                    "two different host keys remembered for {name}; run `besidedesk forget {typed}`"
                ),
                CloseReason::HostKeyMismatch,
            )
            .await;
        }
        Err(e) => return fail(format!("known hosts: {e}"), CloseReason::LocalClose).await,
    };
    let explicit = opts.expected_host;
    let expected = match (explicit, pinned) {
        (Some(e), Some(p)) if e != p => {
            let audit = viewer_audit(
                paths,
                AuditEvent::HostKeyMismatch {
                    target: name.into(),
                    expected: p,
                },
            );
            let notice = key_changed_notice(name, &p, audit);
            return fail(notice, CloseReason::HostKeyMismatch).await;
        }
        // a connection code names its key: that key is the pin, whatever addresses it carries
        (e, p) => e.or(p).or(match &target {
            DialTarget::Device { id, .. } => Some(*id),
            _ => None,
        }),
    };
    // the sign-in service takes no secret, so nothing typed proves its key: only a key already
    // remembered at its address (named by the app there, SessionGrant.service_host) is trusted,
    // never the first one that answers (a local process could hold that port first)
    if opts.tailnet_rule_only
        && expected.is_none()
        && name.ends_with(&format!(":{SERVICE_PROBE_PORT}"))
    {
        let _ = events.send(ViewerEvent::ServiceKeyUnknown).await;
        let _ = events
            .send(ViewerEvent::Closed(CloseReason::HostKeyMismatch))
            .await;
        return;
    }
    let key = match rc_store::load_or_create_device_key(paths) {
        Ok(k) => k,
        Err(e) => return fail(e.to_string(), CloseReason::LocalClose).await,
    };
    // TailnetOnly: tailnet sockets only, MagicDNS names resolved by tailscaled.
    // B11-TAILACL: `checked` = a tailnet dial this viewer vouches for (`tailnet::checked_dial`):
    // only then may a host it does not know be offered the Tailscale rule (no OTP typed).
    let (bind_ips, target, checked) = if net.tailnet_only {
        let r = tailnet::status().await.and_then(|st| {
            let ips = tailnet::bind_ips(&st, &[])?;
            let t = tailnet::resolve(&st, target)?;
            let checked = tailnet::checked_dial(&st, &t).is_some();
            Ok((ips, t, checked))
        });
        match r {
            Ok(v) => v,
            Err(e) => return fail(e, CloseReason::Network).await,
        }
    } else if tailnet::is_tailnet_target(&target) {
        // a tailnet address stays on the tailnet: bound to 0.0.0.0, QUIC path discovery moved
        // such sessions onto a LAN path the host then logged as `Lan`
        let st = tailnet::status().await.ok();
        match st.and_then(|st| tailnet::checked_dial(&st, &target)) {
            Some(ips) => (ips, target, true),
            // not Tailscale here, or no tailnet device holds the address (carrier-grade NAT,
            // another VPN): an ordinary dial, and a host this viewer does not know needs the OTP
            None => (vec![], target, false),
        }
    } else if matches!(target, DialTarget::Host(_)) {
        // a MagicDNS name of a peer in this tailnet: dialled (and vouched for) like its address;
        // any other name is an ordinary dial
        let st = tailnet::status().await.ok();
        let found = st.and_then(|st| {
            let t = tailnet::resolve(&st, target.clone()).ok()?;
            tailnet::checked_dial(&st, &t).map(|ips| (ips, t))
        });
        match found {
            Some((ips, t)) => (ips, t, true),
            None => (vec![], target, false),
        }
    } else {
        (vec![], target, false)
    };
    if let Some(trial) = &route.retry_service {
        if pinned.is_none() || pinned != expected {
            return fail(
                "The app's remembered key changed.".into(),
                CloseReason::HostKeyMismatch,
            )
            .await;
        }
        if !checked
            || !matches!(target, DialTarget::Addr(at) if checked_node(at).await.as_ref() == Some(&trial.node))
        {
            return fail(
                "The app is no longer on the same checked Tailscale node.".into(),
                CloseReason::Network,
            )
            .await;
        }
    }
    // one of this user's own computers (same Tailscale login): asked for everything, as unattended
    let own = checked
        && tailnet::status()
            .await
            .is_ok_and(|st| tailnet::own_device(&st, &target));
    let tcfg = TransportConfig {
        bind_ips,
        ..net.transport(key, 0)
    };
    let ep = match Endpoint::bind_dialer(tcfg).await {
        Ok(ep) => ep,
        Err(e) => return fail(e.to_string(), CloseReason::Network).await,
    };
    let _ = events.send(ViewerEvent::Phase(ConnectPhase::Dialing)).await;
    // a bare IPv6 address (Tailscale's fd7a:…) has colons but no port
    let t = opts.target.trim();
    let default_port = (!t.contains(':') || t.parse::<std::net::Ipv6Addr>().is_ok())
        && matches!(target, DialTarget::Addr(_) | DialTarget::Host(_));
    let fallback = (default_port && checked && route.retry_service.is_none())
        .then(|| automatic_service(paths, opts))
        .flatten();
    let confirmed_ips = match &target {
        DialTarget::Addr(a) if checked => vec![a.ip().to_canonical()],
        DialTarget::Device { addrs, .. } if checked => {
            addrs.iter().map(|a| a.ip().to_canonical()).collect()
        }
        _ => vec![],
    };
    let dialed = tokio::select! {
        biased;
        () = until_close(&mut side.commands) => None,
        r = ep.dial(target, expected) => Some(r),
    };
    match dialed {
        None => {
            let _ = events
                .send(ViewerEvent::Closed(CloseReason::LocalClose))
                .await;
        }
        Some(Err(NetError::HostKeyMismatch)) if let Some(exp) = expected => {
            // refused before any handshake message: no OTP attempt is spent
            let audit = viewer_audit(
                paths,
                AuditEvent::HostKeyMismatch {
                    target: name.into(),
                    expected: exp,
                },
            );
            fail(
                key_changed_notice(name, &exp, audit),
                CloseReason::HostKeyMismatch,
            )
            .await;
        }
        // nothing answers at the default port (nobody signed in, so no app runs): try the
        // Windows service's port, which serves the sign-in screen (its own host key and pin)
        // (only a dial tailscaled vouches for: that node, no fresh trust in a stranger's key)
        Some(Err(NetError::Timeout | NetError::Dial(_))) if let Some(service) = fallback => {
            let return_app = pinned_return(paths, opts);
            let ev = ViewerEvent::SignInService {
                target: service.target.clone(),
                locked: false,
            };
            let _ = events.send(ev).await;
            *next = Some(ViewRoute {
                opts: service,
                return_app,
                retry_service: None,
            });
        }
        Some(Err(e)) => {
            let reason = match e {
                NetError::HostKeyMismatch => CloseReason::HostKeyMismatch,
                NetError::Timeout => CloseReason::Timeout,
                _ => CloseReason::Network,
            };
            fail(e.to_string(), reason).await;
        }
        Some(Ok(conn)) => {
            let conn = rc_tailnet::dial_path(conn, confirmed_ips);
            let host = conn.peer().device_id;
            // §12 #10: an unattended connection (a host its owner set up for this device) asks for
            // everything; the host grants only its profile for this viewer. Attended sessions ask
            // only for what the user picked: known_hosts also holds strangers' PCs, and asking them
            // for clipboard/files would share this computer's clipboard unasked. --view-only stays.
            // The user's own tailnet computers count as unattended here (a Tailscale "Allow" rule
            // grants its preset without a prompt, so clipboard works when the rule includes it).
            let silent = route
                .retry_service
                .as_ref()
                .is_some_and(|trial| trial.silent);
            let unattended = opts.unattended
                && !opts.tailnet_rule_only
                && (route.retry_service.is_none() || silent || !otp.is_empty());
            let full_access = (unattended || own) && opts.want.contains(Permissions::INPUT);
            let want = if full_access {
                Permissions::ALL_EXCEPT_SOUND | (opts.want & Permissions::AUDIO)
            } else {
                opts.want
            };
            let mut cfg = ViewerConfig {
                preferences: Default::default(),
                preferences_key: None,
                want,
                label: opts.label.clone(),
                // the transport already checked `expected`; hidden here only so the viewer
                // offers no Pinned (and with it no consent prompt on a remembered host)
                expected_host: expected.filter(|_| !opts.tailnet_rule_only || silent),
                transfer: rc_transfer::TransferConfig {
                    clip_send_off: opts.clip_send_off,
                    clip_recv_off: opts.clip_recv_off,
                    ..transfer_config(paths)
                },
                unattended,
                tailnet_checked: checked,
            };
            // the sign-in service (no secret typed there): its key is remembered at its own
            // address on the first grant, so a later process on that port cannot pose as it
            let service = opts.tailnet_rule_only
                && checked
                // the dialled address: the service's probe port (its QUIC port is the next one,
                // so the connection's own port says nothing); the pin is kept under this name
                && name.ends_with(&format!(":{SERVICE_PROBE_PORT}"));
            // a key the app on the default port named for its service (SessionGrant.service_host)
            // arrives as `expected` (an unknown service key was refused before the dial)
            let remember =
                remember_on_grant(pinned, expected, &otp) || (service && pinned.is_none());
            cfg.preferences_key = if service {
                route.return_app.as_ref().and_then(|app| app.expected_host)
            } else {
                (expected == Some(host) || remember).then_some(host)
            };
            if let Some(key) = cfg.preferences_key {
                cfg.preferences = rc_store::view_preferences::load(paths, key);
            }
            if full_access && opts.desktop_sound && !cfg.preferences.sound.muted && !service {
                cfg.want.insert(Permissions::AUDIO);
            }
            // B9-SIGNIN: the app on a plain address cannot show the Windows sign-in screen (PIN,
            // Ctrl+Alt+Del, UAC); when it says so, this session moves to the service, which can
            // (only on a dial tailscaled vouches for, as the fallback above)
            let handoff = (default_port && checked).then(|| service_opts(opts));
            // the service's probe port on the node this session reached
            let service_at = conn
                .peer()
                .remote_addr
                .map(|a| SocketAddr::new(a.ip(), SERVICE_PROBE_PORT))
                .filter(|_| handoff.is_some());
            // where a service key this host (its own key proven or remembered) names is kept, so
            // a later fallback to the service (no app answering) checks it instead of trusting
            // the first key there
            let remote = conn.peer().remote_addr;
            let return_node = if service && route.return_app.is_some() {
                if let Some(at) = remote {
                    checked_node(at).await
                } else {
                    None
                }
            } else {
                None
            };
            let app_at = return_node
                .as_ref()
                .zip(route.return_app.as_ref())
                .and_then(|(node, app)| {
                    Some((
                        SocketAddr::new(node.ip, rc_transport::DEFAULT_PROBE_PORT),
                        app.expected_host?,
                    ))
                });
            let service_pin = handoff
                .as_ref()
                .and_then(|o| parse_target(&o.target))
                .map(|t| known_key(&t));
            // watch the events for the grant: only an authenticated, granted host is remembered
            let (tx, mut rx) = mpsc::channel(64);
            let outer = side.events.clone();
            // the session gets its own input and command channels, relayed from the window's,
            // so the window stays with this call when the session moves
            let (in_tx, in_rx) = mpsc::channel(1024);
            let (cmd_tx, cmd_rx) = mpsc::channel(33);
            // its own frame channel too: once the session ends (a handoff), a frame its decoder
            // still finishes never reaches the window
            let (frames_tx, mut frames_rx) = tokio::sync::watch::channel(None);
            let inner = ViewerSide {
                frames: frames_tx,
                input: in_rx,
                commands: cmd_rx,
                clipboard_sync: side.clipboard_sync.clone(),
                cancel_rejected: side.cancel_rejected.clone(),
                events: tx,
                stats: side.stats.clone(),
                cursor: side.cursor.clone(),
            };
            let manual_return = tokio::sync::Notify::new();
            let relay = relay_session(side, &in_tx, &cmd_tx, &mut frames_rx, &manual_return);
            let decoders = Box::new(rc_codec::make_decoder);
            let viewer = async {
                if silent {
                    run_viewer_silent(conn, cfg, decoders, inner).await;
                } else {
                    run_viewer(conn, otp, cfg, decoders, inner).await;
                }
            };
            let mut viewer = std::pin::pin!(viewer);
            let mut viewer_done = false;
            let mut finish_viewer = async || {
                if !viewer_done {
                    viewer.as_mut().await;
                    viewer_done = true;
                }
            };
            let ended = {
                // -> Mismatch = another process pinned a different key here: end the session
                let probe_node = return_node.clone();
                let forward = forward_session(
                    paths,
                    name,
                    host,
                    remember,
                    service_pin.as_deref(),
                    async move {
                        verified_app_key(pinned, explicit, host)
                            || trusted_tailnet_host(paths, remote, host).await
                    },
                    service_at,
                    app_at.map(|(at, key)| ReturnProbe::new(at, key, returns.clone())),
                    &manual_return,
                    &mut rx,
                    &outer,
                    move |at, key: Option<DeviceId>| {
                        let node = probe_node.clone();
                        async move {
                            if key.is_some() && checked_node(at).await != node {
                                return false;
                            }
                            rc_transport::probe_host(at)
                                .await
                                .is_ok_and(|host| key.is_none_or(|k| k == host))
                        }
                    },
                );
                let mut forward = std::pin::pin!(forward);
                let session = async {
                    tokio::select! {
                        // the rest of the events, Closed included
                        () = finish_viewer() => forward.await,
                        e = &mut forward => {
                            if matches!(e, Ended::Done) {
                                finish_viewer().await;
                            }
                            e
                        }
                    }
                };
                let mut session = std::pin::pin!(session);
                tokio::select! {
                    biased;
                    closed = relay => {
                        if closed { None } else { Some(session.await) }
                    }
                    e = &mut session => Some(e),
                }
            };
            if matches!(
                ended,
                None | Some(Ended::Handoff(_) | Ended::ReturnToApp { .. })
            ) {
                close_viewer(&cmd_tx, &mut rx, finish_viewer()).await;
            }
            match ended {
                None => {
                    let _ = outer
                        .send(ViewerEvent::Closed(CloseReason::LocalClose))
                        .await;
                }
                Some(Ended::Done) => {}
                // dropping the session closes the connection (ep.close below)
                Some(Ended::Mismatch(n)) => {
                    send_fail(outer.clone(), n, CloseReason::HostKeyMismatch).await
                }
                Some(Ended::Handoff(expected_host)) => {
                    let mut service = handoff.expect("checked above");
                    service.expected_host = Some(expected_host);
                    let return_app = pinned_return(paths, opts);
                    side.frames.send_replace(None);
                    side.cursor.send_replace(None);
                    let _ = outer
                        .send(ViewerEvent::SignInService {
                            target: service.target.clone(),
                            locked: true,
                        })
                        .await;
                    *next = Some(ViewRoute {
                        opts: service,
                        return_app,
                        retry_service: None,
                    });
                }
                Some(Ended::ReturnToApp { manual }) => {
                    side.frames.send_replace(None);
                    side.cursor.send_replace(None);
                    let _ = outer
                        .send(ViewerEvent::SignInService {
                            target: opts.target.clone(),
                            locked: false,
                        })
                        .await;
                    let app = route
                        .return_app
                        .clone()
                        .expect("return probe requires an app");
                    *next = Some(ViewRoute {
                        opts: app,
                        return_app: None,
                        retry_service: Some(AppTrial {
                            service: opts.clone(),
                            node: return_node.clone().expect("return requires a checked node"),
                            silent: !manual,
                        }),
                    });
                }
            }
        }
    }
    ep.close().await;
}

/// The device id of this machine's Windows sign-in service, from the file it writes where only
/// administrators and SYSTEM write (`service::public_id_file`). None: no service set up.
/// Read for every grant (a few bytes): a service set up or re-keyed meanwhile is named right.
#[cfg(windows)]
fn service_host_id() -> Option<DeviceId> {
    let s = std::fs::read_to_string(service::public_id_file().ok()?).ok()?;
    s.trim().parse().ok()
}

#[cfg(not(windows))]
fn service_host_id() -> Option<DeviceId> {
    None
}

/// The Windows service on the same node (B9-SIGNIN): its own port and host key (pinned at that
/// address), admitted by its Tailscale rule only, so no secret typed for the app goes there.
fn service_opts(opts: &ViewOpts) -> ViewOpts {
    ViewOpts {
        target: match opts.target.trim() {
            t if t.parse::<std::net::Ipv6Addr>().is_ok() => format!("[{t}]:{SERVICE_PROBE_PORT}"),
            t => format!("{t}:{SERVICE_PROBE_PORT}"),
        },
        expected_host: None,
        want: opts.want - Permissions::AUDIO,
        desktop_sound: false,
        label: opts.label.clone(),
        unattended: false,
        tailnet_rule_only: true,
        clip_send_off: opts.clip_send_off,
        clip_recv_off: opts.clip_recv_off,
    }
}

fn automatic_service(paths: &Paths, opts: &ViewOpts) -> Option<ViewOpts> {
    pinned_return(paths, &service_opts(opts))
}

fn pinned_return(paths: &Paths, opts: &ViewOpts) -> Option<ViewOpts> {
    let target = parse_target(&opts.target)?;
    let known = KnownHosts::new(paths);
    let canonical = known.get(&known_key(&target)).ok()?;
    let typed = known.get(opts.target.trim()).ok()?;
    let key = canonical.or(typed)?;
    if typed.is_some_and(|k| k != key) || opts.expected_host.is_some_and(|k| k != key) {
        return None;
    }
    Some(ViewOpts {
        expected_host: Some(key),
        ..opts.clone()
    })
}

async fn close_viewer(
    commands: &mpsc::Sender<ViewerCommand>,
    events: &mut mpsc::Receiver<ViewerEvent>,
    finish: impl Future<Output = ()>,
) {
    let _ = commands.try_send(ViewerCommand::Close);
    // Drain the inner queue even if the window's event queue is full.
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        tokio::join!(finish, async { while events.recv().await.is_some() {} });
    })
    .await;
}

async fn relay_session(
    side: &mut ViewerSide,
    input: &mpsc::Sender<rc_core::InputEvent>,
    commands: &mpsc::Sender<ViewerCommand>,
    frames: &mut watch::Receiver<Option<Arc<rc_core::Frame>>>,
    manual_return: &tokio::sync::Notify,
) -> bool {
    // Reserve a slot for Close even if the normal command queue fills.
    let Ok(_close) = commands.try_reserve() else {
        return false;
    };
    loop {
        tokio::select! {
            Some((permit, event)) = async {
                let permit = input.reserve().await.ok()?;
                Some((permit, side.input.recv().await?))
            } => permit.send(event),
            command = side.commands.recv() => match command {
                None | Some(ViewerCommand::Close) => return true,
                Some(ViewerCommand::ReturnToApp) => manual_return.notify_one(),
                Some(command) => {
                    match commands.try_send(command) {
                        Ok(()) => {}
                        Err(err) => {
                            let closed = matches!(&err, mpsc::error::TrySendError::Closed(_));
                            if matches!(err.into_inner(),
                                ViewerCommand::CancelTransfer(_) | ViewerCommand::CancelClipboardFiles { .. })
                            {
                                side.cancel_rejected.send_modify(|count| *count = count.wrapping_add(1));
                            } else if !closed {
                                let _ = side.events.try_send(ViewerEvent::Notice("The command queue is full.".into()));
                            }
                            if closed {
                                return false;
                            }
                        }
                    }
                }
            },
            Ok(()) = frames.changed() => {
                side.frames.send_replace(frames.borrow_and_update().clone());
            }
        }
    }
}

struct ReturnProbe {
    at: SocketAddr,
    key: DeviceId,
    next: Instant,
    normal_since: Option<Instant>,
    reported: bool,
    manual: bool,
    manual_next: Instant,
    returns: WindowReturns,
}

impl ReturnProbe {
    fn new(at: SocketAddr, key: DeviceId, returns: WindowReturns) -> Self {
        Self {
            at,
            key,
            next: Instant::now() + Duration::from_secs(15),
            normal_since: None,
            reported: false,
            manual: false,
            manual_next: Instant::now(),
            returns,
        }
    }

    fn desktop(&mut self, normal: bool, now: Instant) {
        self.reported = true;
        self.returns.update(|policy| policy.desktop(normal));
        if normal {
            self.normal_since.get_or_insert(now);
        } else {
            self.normal_since = None;
            self.manual = false;
        }
    }

    fn manual_available(&self) -> bool {
        !self.reported
            || (self.normal_since.is_some()
                && self.returns.update(|policy| policy.automatic_stopped()))
    }

    fn deadline(&self) -> Option<Instant> {
        if self.manual {
            return Some(self.manual_next);
        }
        let normal_since = self.normal_since?;
        self.returns.update(|policy| {
            if policy.automatic_stopped() {
                return None;
            }
            let ready = self.next.max(normal_since + Duration::from_secs(10));
            Some(ready.max(policy.backoff_until.unwrap_or(ready)))
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_session<Fut: Future<Output = bool> + Send>(
    paths: &Paths,
    name: &str,
    host: DeviceId,
    remember: bool,
    service_pin: Option<&str>,
    trusted: impl Future<Output = bool> + Send,
    service_at: Option<SocketAddr>,
    mut app: Option<ReturnProbe>,
    manual_return: &tokio::sync::Notify,
    rx: &mut mpsc::Receiver<ViewerEvent>,
    outer: &mpsc::Sender<ViewerEvent>,
    probe: impl Fn(SocketAddr, Option<DeviceId>) -> Fut + Sync,
) -> Ended {
    let mut trust_lookup = Some(trusted);
    let mut trusted = false;
    let mut svc = None;
    let mut credential_verified = false;
    let mut can_control = false;
    let mut warned = false;
    let mut check = None;
    loop {
        if check.is_none()
            && let Some(app) = &app
            && let Some(deadline) = app.deadline()
        {
            let (addr, key, probe) = (app.at, app.key, &probe);
            check = Some(Box::pin(async move {
                tokio::time::sleep_until(deadline).await;
                probe(addr, Some(key)).await
            }));
        }
        let ev = tokio::select! {
            ev = rx.recv() => ev,
            () = manual_return.notified() => {
                if let Some(app) = &mut app
                    && app.manual_available() && !app.manual && Instant::now() >= app.manual_next
                {
                    app.manual = true;
                    check = None;
                }
                continue;
            }
            ready = async { check.as_mut().expect("probe scheduled").await }, if check.is_some() => {
                check = None;
                let app = app.as_mut().expect("probe scheduled");
                if ready {
                    return Ended::ReturnToApp { manual: app.manual };
                }
                let next = Instant::now() + Duration::from_secs(10);
                if std::mem::take(&mut app.manual) {
                    app.manual_next = next;
                    let _ = outer.send(ViewerEvent::Notice("The remembered app is unavailable.".into())).await;
                } else {
                    app.next = next;
                }
                continue;
            }
        };
        let Some(mut ev) = ev else { return Ended::Done };
        if let ViewerEvent::ServiceDesktop { normal } = &ev {
            if let Some(app) = &mut app {
                app.desktop(*normal, Instant::now());
                if !normal {
                    check = None;
                }
                let _ = outer
                    .send(ViewerEvent::ReturnToAppAvailable(app.manual_available()))
                    .await;
            }
            continue;
        }
        if let ViewerEvent::Granted {
            service_host,
            credential_verified: verified,
            permissions,
            ..
        } = &ev
        {
            svc = *service_host;
            credential_verified = *verified;
            can_control = permissions.contains(Permissions::INPUT);
        } else if let ViewerEvent::PermissionsChanged(permissions) = &ev {
            can_control = permissions.contains(Permissions::INPUT);
        }
        if remember && matches!(ev, ViewerEvent::Granted { .. }) {
            match pin_first(paths, name, &host) {
                Ok(None) => {}
                Ok(Some(stored)) => {
                    let ev = AuditEvent::HostKeyMismatch {
                        target: name.into(),
                        expected: stored,
                    };
                    let audit = viewer_audit(paths, ev);
                    return Ended::Mismatch(key_changed_notice(name, &stored, audit));
                }
                Err(e) => {
                    let n = format!("host key not remembered: {e}");
                    let _ = outer.send(ViewerEvent::Notice(n)).await;
                }
            }
        }
        // Record the first monitor before a handoff can dial the service.
        if let ViewerEvent::Granted {
            preferences: Some((key, prefs)),
            permissions,
            displays,
            active,
            capture_preferences,
            ..
        } = &mut ev
            && permissions.contains(Permissions::VIEW)
            && prefs.display.is_none()
            && let Some(display) = if *capture_preferences {
                displays.iter().find(|d| d.id == *active)
            } else {
                rc_core::choose_display(displays, None)
            }
        {
            let geometry = display.geometry();
            prefs.display = Some(geometry);
            let (paths, key) = (paths.clone(), *key);
            let _ = tokio::task::spawn_blocking(move || {
                rc_store::view_preferences::update(&paths, key, |stored| {
                    stored.display.get_or_insert(geometry);
                })
            })
            .await;
        }
        // after the app's own key passed its check above
        if let (
            Some(at),
            ViewerEvent::Granted {
                service_host: Some(k),
                ..
            },
        ) = (service_pin, &ev)
        {
            if let Some(lookup) = trust_lookup.take() {
                trusted = lookup.await;
            }
            if (credential_verified || trusted)
                && let Some(n) = remember_service(paths, at, k)
            {
                let _ = outer.send(ViewerEvent::Notice(n)).await;
            }
        }
        // only when the service answers there: otherwise the session stays, paused
        if can_control
            && let Some(at) = service_at
            && let ViewerEvent::HostNotice { code, text } = &ev
            && *code == rc_proto::notice_code::CAPTURE_PAUSED
            && text.starts_with(SECURE_SCREEN_NOTICE)
            && probe(at, None).await
        {
            if service_pin.is_some()
                && let Some(lookup) = trust_lookup.take()
            {
                trusted = lookup.await;
            }
            if let Some(key) = service_pin
                .and_then(|at| service_key(paths, at, svc, credential_verified || trusted))
            {
                return Ended::Handoff(key);
            }
            let _ = outer.send(ev).await;
            if !warned {
                warned = true;
                let _ = outer.send(ViewerEvent::ServiceKeyUnknown).await;
            }
            continue;
        }
        let manual = matches!(ev, ViewerEvent::Granted { .. })
            && app.as_ref().is_some_and(ReturnProbe::manual_available);
        let _ = outer.send(ev).await;
        if manual {
            let _ = outer.send(ViewerEvent::ReturnToAppAvailable(true)).await;
        }
    }
}

// Only an explicit expectation or a stored pin can independently vouch for the app's key.
fn verified_app_key(pinned: Option<DeviceId>, explicit: Option<DeviceId>, host: DeviceId) -> bool {
    pinned == Some(host) || explicit == Some(host)
}

async fn trusted_tailnet_host(paths: &Paths, remote: Option<SocketAddr>, key: DeviceId) -> bool {
    let Some(addr) = remote else { return false };
    let ts = rc_tailnet::Client::system();
    let Ok(status) = ts.status().await else {
        return false;
    };
    trusted_tailnet(
        &status,
        remote,
        ts.whois(addr).await.ok(),
        rc_store::HostTailnetRules::new(paths).load().ok().as_ref(),
        &key,
    )
}

fn trusted_tailnet(
    status: &rc_core::TailnetStatus,
    remote: Option<SocketAddr>,
    identity: Option<rc_core::TailnetIdentity>,
    rules: Option<&rc_core::TailnetRules>,
    key: &DeviceId,
) -> bool {
    let (Some(addr), Some(mut id), Some(rules)) = (remote, identity, rules) else {
        return false;
    };
    id.host_login = Some(status.self_login.clone());
    rc_tailnet::is_tailnet_ip(addr.ip())
        && !status.self_ips.contains(&addr.ip().to_canonical())
        && tailnet::checked_dial(status, &DialTarget::Addr(addr)).is_some()
        && rules.decide_key(&id, key).is_some_and(|(grant, check)| {
            grant.mode == rc_core::TailnetMode::Allow && check == rc_core::KeyCheck::Keep
        })
}

/// The key the granted app named for its sign-in service at `target`, unless a key is remembered
/// at that address already (or the file is unreadable): a remembered key always wins.
fn service_key(
    paths: &Paths,
    target: &str,
    named: Option<DeviceId>,
    proven: bool,
) -> Option<DeviceId> {
    match KnownHosts::new(paths).get(target) {
        Ok(Some(key)) => Some(key),
        Ok(None) if proven => named,
        _ => None,
    }
}

/// How a viewer session's event watch ended.
enum Ended {
    Done,
    Mismatch(String),
    Handoff(DeviceId),
    ReturnToApp { manual: bool },
}

/// The start of the host's "secure screen" notice (rc-host router.rs SECURE_DESKTOP_TEXT).
const SECURE_SCREEN_NOTICE: &str = "Paused: the remote PC shows a secure screen";

/// Notice + Closed. The notice may carry peer text (a QUIC close reason, a directory error):
/// control and bidi characters go, length is capped.
async fn send_fail(events: mpsc::Sender<ViewerEvent>, notice: String, reason: CloseReason) {
    let notice = rc_proto::sanitize_text(&notice, rc_proto::limits::NOTICE_CHARS);
    let _ = events.send(ViewerEvent::Notice(notice)).await;
    let _ = events.send(ViewerEvent::Closed(reason)).await;
}

/// First grant from an unpinned target: pin `host` and audit it. -> Ok(Some(stored)) when another
/// process pinned a different key for `name` meanwhile (a mismatch: nothing is audited as added).
/// TOFU: a host not remembered yet is remembered after a grant only when its key was proven:
/// given (`expected`: --expect, a connection code; the transport checked it) or by the OTP (an
/// unknown host with an OTP typed is offered the OTP only). Not after a Tailscale rule admission
/// with no OTP: nothing proved who the host is.
fn remember_on_grant(pinned: Option<DeviceId>, expected: Option<DeviceId>, otp: &str) -> bool {
    pinned.is_none() && (expected.is_some() || !otp.trim().is_empty())
}

fn pin_first(paths: &Paths, name: &str, host: &DeviceId) -> Result<Option<DeviceId>, String> {
    let known = KnownHosts::new(paths);
    if !known.record(name, host).map_err(|e| e.to_string())? {
        let stored = known.get(name).map_err(|e| e.to_string())?;
        return Ok(stored.filter(|s| s != host));
    }
    viewer_audit(
        paths,
        AuditEvent::PinAdded {
            peer: *host,
            label: name.into(),
        },
    )
    .map(|()| None)
}

/// Pins the service key a granted app named at the service's address `name`, unless one is
/// remembered there. -> a notice when it is not remembered: a different key already pinned there
/// (audited as a mismatch; the pin stays) or the store failed.
fn remember_service(paths: &Paths, name: &str, key: &DeviceId) -> Option<String> {
    match pin_first(paths, name, key) {
        Ok(None) => None,
        Ok(Some(stored)) => {
            let ev = AuditEvent::HostKeyMismatch {
                target: name.into(),
                expected: stored,
            };
            let mut n = format!(
                "this PC names a sign-in service key other than the one remembered for {name} \
                 (fingerprint {}); connections there stay blocked until `besidedesk forget {name}`.",
                stored.fingerprint()
            );
            if let Err(e) = viewer_audit(paths, ev) {
                n.push_str(&format!(" (audit failed: {e})"));
            }
            Some(n)
        }
        Err(e) => Some(format!("sign-in service key not remembered: {e}")),
    }
}

/// `Close` or the UI dropping its handle.
async fn until_close(cmds: &mut mpsc::Receiver<ViewerCommand>) {
    while let Some(c) = cmds.recv().await {
        if matches!(c, ViewerCommand::Close) {
            return;
        }
    }
}

#[cfg(test)]
mod known_key_tests {
    use super::*;

    /// Another process pinned this target first: a different key is a mismatch, never PinAdded.
    #[test]
    fn only_a_proven_host_key_is_remembered() {
        let k = Some(DeviceId([1; 32]));
        assert!(remember_on_grant(None, None, "12345678"), "OTP proved it");
        assert!(remember_on_grant(None, k, ""), "key given and checked");
        assert!(!remember_on_grant(None, None, ""), "Tailscale rule only");
        assert!(!remember_on_grant(None, None, "  "));
        assert!(!remember_on_grant(k, k, "12345678"), "already remembered");
    }

    #[test]
    fn pin_first_respects_a_pin_written_meanwhile() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::at(d.path());
        let (a, b) = (DeviceId([1; 32]), DeviceId([2; 32]));
        assert_eq!(pin_first(&paths, "h:1", &a), Ok(None));
        assert_eq!(pin_first(&paths, "h:1", &a), Ok(None), "same key: fine");
        assert_eq!(pin_first(&paths, "h:1", &b), Ok(Some(a)));
        assert_eq!(KnownHosts::new(&paths).get("h:1").unwrap(), Some(a));
        let log = std::fs::read_to_string(paths.data.join("viewer-audit.jsonl")).unwrap();
        assert_eq!(log.lines().count(), 1, "one PinAdded: {log}");
    }

    /// The app's word for its service key counts only where no key is remembered.
    #[test]
    fn service_key_never_overrides_a_pin() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::at(d.path());
        let (a, b) = (DeviceId([1; 32]), DeviceId([2; 32]));
        let t = "100.64.0.1:47811";
        assert_eq!(
            service_key(&paths, t, Some(a), true),
            Some(a),
            "first contact"
        );
        assert_eq!(service_key(&paths, t, None, true), None, "older host");
        assert_eq!(service_key(&paths, t, Some(a), false), None);
        let name = known_key(&parse_target(t).unwrap());
        assert_eq!(KnownHosts::new(&paths).get(&name).unwrap(), None);
        assert_eq!(pin_first(&paths, &name, &b), Ok(None));
        assert_eq!(
            service_key(&paths, t, Some(a), true),
            Some(b),
            "the pin decides"
        );
    }

    /// A key announced in an app session is pinned at the service's address: a later
    /// service-only dial there (`view_with` reads this pin as `expected`) is checked against it,
    /// and a different key announced later never replaces it.
    #[test]
    fn announced_service_key_is_remembered_at_its_address() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::at(d.path());
        let (a, b) = (DeviceId([1; 32]), DeviceId([2; 32]));
        let svc = service_opts(&ViewOpts {
            target: "100.64.0.1".into(),
            expected_host: None,
            want: Permissions::empty(),
            label: String::new(),
            unattended: false,
            tailnet_rule_only: false,
            desktop_sound: false,
            clip_send_off: false,
            clip_recv_off: false,
        });
        let name = known_key(&parse_target(&svc.target).unwrap());
        assert_eq!(remember_service(&paths, &name, &a), None);
        assert_eq!(KnownHosts::new(&paths).get(&name).unwrap(), Some(a));
        assert_eq!(remember_service(&paths, &name, &a), None, "same key: quiet");
        let n = remember_service(&paths, &name, &b).expect("mismatch reported");
        assert!(n.contains(&a.fingerprint()), "{n}");
        assert_eq!(
            KnownHosts::new(&paths).get(&name).unwrap(),
            Some(a),
            "pin kept"
        );
        let log = std::fs::read_to_string(paths.data.join("viewer-audit.jsonl")).unwrap();
        assert_eq!(log.lines().count(), 2, "PinAdded + HostKeyMismatch: {log}");
        assert_eq!(
            service_key(&paths, &svc.target, Some(b), true),
            Some(a),
            "the pin decides"
        );
    }

    fn trust_status() -> rc_core::TailnetStatus {
        rc_core::TailnetStatus {
            state: rc_core::TailnetState::Running,
            self_login: "owner".into(),
            self_ips: vec!["100.64.0.1".parse().unwrap()],
            peers: vec![rc_core::TailnetPeer {
                name: "pc".into(),
                dns_name: String::new(),
                os: String::new(),
                online: true,
                id: "node".into(),
                login: "owner".into(),
                ips: ["100.64.0.1", "100.64.0.2", "192.168.1.2"]
                    .map(|ip| ip.parse().unwrap())
                    .to_vec(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn tailnet_handoff_trust() {
        use rc_core::TailnetMode::{Allow, Ask, Otp};
        let host = DeviceId([1; 32]);
        let peer = Some("100.64.0.2:1");
        for (case, addr, login, tagged, mode, binding, expected) in [
            (
                "allowed",
                peer,
                Some("owner"),
                false,
                Allow,
                Some(host),
                true,
            ),
            ("unbound", peer, Some("owner"), false, Allow, None, false),
            ("no rule", peer, Some("owner"), false, Otp, None, false),
            ("ask", peer, Some("owner"), false, Ask, None, false),
            (
                "other login",
                peer,
                Some("other"),
                false,
                Allow,
                None,
                false,
            ),
            ("tagged", peer, Some("owner"), true, Allow, None, false),
            ("relay", None, Some("owner"), false, Allow, None, false),
            (
                "LAN",
                Some("192.168.1.2:1"),
                Some("owner"),
                false,
                Allow,
                None,
                false,
            ),
            (
                "self",
                Some("100.64.0.1:1"),
                Some("owner"),
                false,
                Allow,
                None,
                false,
            ),
            (
                "unknown address",
                Some("100.64.0.3:1"),
                Some("owner"),
                false,
                Allow,
                None,
                false,
            ),
            ("whois error", peer, None, false, Allow, None, false),
            (
                "key mismatch",
                peer,
                Some("owner"),
                false,
                Allow,
                Some(DeviceId([2; 32])),
                false,
            ),
        ] {
            let mut rules = rc_core::TailnetRules::default();
            rules.account.mode = mode;
            if let Some(key) = binding {
                rules.bind_key("node", "pc", key);
            }
            let id = login.map(|login| rc_core::TailnetIdentity {
                node_id: "node".into(),
                node_name: "pc".into(),
                login_name: login.into(),
                host_login: Some(login.into()),
                tags: if tagged {
                    vec!["tag:pc".into()]
                } else {
                    vec![]
                },
            });
            assert_eq!(
                trusted_tailnet(
                    &trust_status(),
                    addr.map(|a| a.parse().unwrap()),
                    id,
                    Some(&rules),
                    &host
                ),
                expected,
                "{case}"
            );
        }
    }

    #[test]
    fn automatic_fallback_requires_a_service_pin_separate_from_the_app_pin() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        let opts = ViewOpts {
            target: "100.64.0.2".into(),
            expected_host: None,
            want: Permissions::VIEW,
            label: String::new(),
            unattended: false,
            tailnet_rule_only: false,
            desktop_sound: false,
            clip_send_off: false,
            clip_recv_off: false,
        };
        let known = KnownHosts::new(&paths);
        known
            .record(
                &known_key(&parse_target(&opts.target).unwrap()),
                &DeviceId([1; 32]),
            )
            .unwrap();
        assert!(automatic_service(&paths, &opts).is_none());
        let service = service_opts(&opts);
        let service_key = DeviceId([2; 32]);
        known
            .record(
                &known_key(&parse_target(&service.target).unwrap()),
                &service_key,
            )
            .unwrap();
        assert_eq!(
            automatic_service(&paths, &opts).unwrap().expected_host,
            Some(service_key)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_return_requires_a_new_cycle_and_the_second_stops_automatic_return() {
        let returns = WindowReturns::default();
        let addr = "100.64.0.2:47809".parse().unwrap();
        let key = DeviceId([1; 32]);
        returns.update(|policy| policy.failed(CloseReason::Policy, Instant::now()));
        let mut probe = ReturnProbe::new(addr, key, returns.clone());
        probe.desktop(true, Instant::now());
        tokio::time::advance(Duration::from_secs(600)).await;
        assert_eq!(probe.deadline(), None);
        assert!(probe.manual_available());

        probe.desktop(false, Instant::now());
        assert_eq!(probe.deadline(), None);
        probe.desktop(true, Instant::now());
        assert_eq!(
            probe.deadline(),
            Some(Instant::now() + Duration::from_secs(10))
        );
        assert!(!probe.manual_available());

        tokio::time::advance(Duration::from_secs(10)).await;
        returns.update(|policy| policy.failed(CloseReason::Busy, Instant::now()));
        let mut probe = ReturnProbe::new(addr, key, returns.clone());
        probe.desktop(false, Instant::now());
        probe.desktop(true, Instant::now());
        tokio::time::advance(Duration::from_secs(600)).await;
        assert_eq!(probe.deadline(), None);
        assert!(probe.manual_available());
    }

    #[tokio::test(start_paused = true)]
    async fn network_return_backoff_doubles_to_ten_minutes_and_resets_after_grant() {
        let returns = WindowReturns::default();
        let addr = "100.64.0.2:47809".parse().unwrap();
        let key = DeviceId([1; 32]);
        for (i, seconds) in [60, 120, 240, 480, 600, 600].into_iter().enumerate() {
            let now = Instant::now();
            let reason = if i % 2 == 0 {
                CloseReason::Network
            } else {
                CloseReason::Timeout
            };
            returns.update(|policy| policy.failed(reason, now));
            let mut probe = ReturnProbe::new(addr, key, returns.clone());
            probe.desktop(true, now);
            let wait = Duration::from_secs(seconds);
            tokio::time::advance(wait - Duration::from_secs(1)).await;
            assert!(!probe.manual_available());
            assert_eq!(
                probe.deadline(),
                Some(Instant::now() + Duration::from_secs(1))
            );
            tokio::time::advance(Duration::from_secs(1)).await;
            assert_eq!(probe.deadline(), Some(Instant::now()));
        }
        returns.update(|policy| policy.granted());
        returns.update(|policy| policy.failed(CloseReason::Network, Instant::now()));
        assert_eq!(
            returns.update(|policy| policy.backoff_until),
            Some(Instant::now() + Duration::from_secs(60))
        );
    }

    #[tokio::test]
    async fn auto_return_waits_for_a_stable_normal_desktop_and_checks_the_app_key() {
        let key = DeviceId([1; 32]);
        let addr = "100.64.0.2:47809".parse().unwrap();
        let mut app = ReturnProbe::new(addr, key, WindowReturns::default());
        let start = app.next - Duration::from_secs(15);
        assert_eq!(app.deadline(), None);
        app.desktop(true, start);
        assert_eq!(app.deadline(), Some(start + Duration::from_secs(15)));
        app.desktop(false, start + Duration::from_secs(13));
        assert_eq!(app.deadline(), None);
        app.desktop(true, start + Duration::from_secs(14));
        assert_eq!(app.deadline(), Some(start + Duration::from_secs(24)));

        // Eligible for its first check now. The injected probe requires the app's key.
        app.normal_since = Some(Instant::now() - Duration::from_secs(10));
        app.next = Instant::now();
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        let (_tx, mut rx) = mpsc::channel(1);
        let (out, _out_rx) = mpsc::channel(1);
        let ended = forward_session(
            &paths,
            "service",
            DeviceId([2; 32]),
            false,
            None,
            async { false },
            None,
            Some(app),
            &tokio::sync::Notify::new(),
            &mut rx,
            &out,
            |a, k| async move { a == addr && k == Some(key) },
        )
        .await;
        assert!(matches!(ended, Ended::ReturnToApp { manual: false }));
    }

    #[tokio::test]
    async fn relay_keeps_close_and_frames_live_when_input_stalls() {
        let (mut window, mut side) = rc_core::viewer_channels();
        let (input, _input_rx) = mpsc::channel(1);
        let (commands, mut command_rx) = mpsc::channel(2);
        let (frame_tx, mut frames) = watch::channel(None);
        input.try_send(rc_core::InputEvent::ReleaseAll).unwrap();
        window
            .input
            .try_send(rc_core::InputEvent::ReleaseAll)
            .unwrap();
        let exercise = async {
            let frame = Arc::new(rc_core::Frame {
                width: 1,
                height: 1,
                display: 0,
                format: rc_core::PixelFormat::Bgra8,
                data: vec![0; 4].into(),
                offsets: [0; 3],
                strides: [4, 0, 0],
                capture_ts_us: 0,
            });
            frame_tx.send_replace(Some(frame));
            window.frames.changed().await.unwrap();
            window
                .commands
                .send(ViewerCommand::SelectDisplay(1))
                .await
                .unwrap();
            window
                .commands
                .send(ViewerCommand::CancelTransfer(77))
                .await
                .unwrap();
            window.cancel_rejected.changed().await.unwrap();
            window.commands.send(ViewerCommand::Close).await.unwrap();
        };
        let manual = tokio::sync::Notify::new();
        tokio::time::timeout(Duration::from_secs(1), async {
            let (closed, ()) = tokio::join!(
                relay_session(&mut side, &input, &commands, &mut frames, &manual),
                exercise,
            );
            assert!(closed);
        })
        .await
        .unwrap();
        let (event_tx, mut events) = mpsc::channel(1);
        drop(event_tx);
        close_viewer(&commands, &mut events, async {}).await;
        assert!(matches!(
            command_rx.try_recv().unwrap(),
            ViewerCommand::SelectDisplay(1)
        ));
        assert!(matches!(
            command_rx.try_recv().unwrap(),
            ViewerCommand::Close
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn closing_viewer_drains_backlogged_events_before_waiting_for_close() {
        let (events, mut rx) = mpsc::channel(1);
        let (commands, mut cmd_rx) = mpsc::channel(1);
        events
            .try_send(ViewerEvent::Notice("queued".into()))
            .unwrap();
        let viewer = async move {
            events
                .send(ViewerEvent::Notice("blocked".into()))
                .await
                .unwrap();
            assert!(matches!(cmd_rx.recv().await, Some(ViewerCommand::Close)));
        };
        let start = tokio::time::Instant::now();
        close_viewer(&commands, &mut rx, viewer).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(rx.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn manual_return_survives_a_busy_event_forwarder() {
        let addr = "100.64.0.2:47809".parse().unwrap();
        let app = ReturnProbe::new(addr, DeviceId([1; 32]), WindowReturns::default());
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(ViewerEvent::Notice("forwarded".into()))
            .unwrap();
        let (out, mut events) = mpsc::channel(1);
        out.try_send(ViewerEvent::Notice("queued".into())).unwrap();
        let (window, mut side) = rc_core::viewer_channels();
        let (input, _input_rx) = mpsc::channel(1);
        let (commands, mut command_rx) = mpsc::channel(2);
        let (_frame_tx, mut frames) = watch::channel(None);
        let click = tokio::sync::Notify::new();
        let (ended, (), closed) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(
                forward_session(
                    &paths,
                    "service",
                    DeviceId([2; 32]),
                    false,
                    None,
                    async { false },
                    None,
                    Some(app),
                    &click,
                    &mut rx,
                    &out,
                    |_, _| async { true },
                ),
                async {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    window
                        .commands
                        .send(ViewerCommand::ReturnToApp)
                        .await
                        .unwrap();
                    window
                        .commands
                        .send(ViewerCommand::SelectDisplay(0))
                        .await
                        .unwrap();
                    assert!(matches!(
                        command_rx.recv().await,
                        Some(ViewerCommand::SelectDisplay(0))
                    ));
                    events.recv().await.unwrap();
                    events.recv().await.unwrap();
                    window.commands.send(ViewerCommand::Close).await.unwrap();
                },
                relay_session(&mut side, &input, &commands, &mut frames, &click),
            )
        })
        .await
        .expect("manual return waits only for the probe");
        assert!(closed);
        assert!(matches!(ended, Ended::ReturnToApp { manual: true }));
    }

    #[tokio::test(start_paused = true)]
    async fn return_probe_completes_and_backs_off_amid_viewer_events() {
        let addr = "100.64.0.2:47809".parse().unwrap();
        let mut app = ReturnProbe::new(addr, DeviceId([1; 32]), WindowReturns::default());
        app.normal_since = Some(Instant::now() - Duration::from_secs(10));
        app.next = Instant::now();
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        let (tx, mut rx) = mpsc::channel(1);
        let (out, mut events) = mpsc::channel(1);
        let busy = tokio::spawn(async move {
            loop {
                if tx.send(ViewerEvent::Notice("busy".into())).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let drain = tokio::spawn(async move { while events.recv().await.is_some() {} });
        let starts = std::sync::Mutex::new(Vec::new());
        let ended = tokio::time::timeout(
            Duration::from_secs(20),
            forward_session(
                &paths,
                "service",
                DeviceId([2; 32]),
                false,
                None,
                async { false },
                None,
                Some(app),
                &tokio::sync::Notify::new(),
                &mut rx,
                &out,
                |_, _| async {
                    let attempt = {
                        let mut starts = starts.lock().unwrap();
                        starts.push(Instant::now());
                        starts.len()
                    };
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    attempt == 2
                },
            ),
        )
        .await
        .expect("busy events must not cancel the probe");
        busy.abort();
        drain.abort();
        assert!(matches!(ended, Ended::ReturnToApp { manual: false }));
        let starts = starts.into_inner().unwrap();
        assert_eq!(starts.len(), 2);
        assert_eq!(starts[1] - starts[0], Duration::from_secs(13));
    }

    #[tokio::test]
    async fn tailnet_grant_and_secure_screen_handoff_respect_the_bound_key() {
        let host = DeviceId([1; 32]);
        let service = DeviceId([2; 32]);
        let addr: SocketAddr = "100.64.0.2:47811".parse().unwrap();
        let id = rc_core::TailnetIdentity {
            node_id: "node".into(),
            login_name: "owner".into(),
            host_login: Some("owner".into()),
            node_name: "pc".into(),
            tags: vec![],
        };
        for (binding, pinned_before, verified, can_control, explicit) in [
            (None, false, false, true, None),
            (Some(host), false, false, true, None),
            (Some(service), false, false, true, None),
            (None, true, false, true, None),
            (None, true, false, false, None),
            (None, false, true, true, None),
            (None, false, false, true, Some(host)),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::at(dir.path());
            let mut rules = rc_core::TailnetRules::default();
            rules.account.mode = rc_core::TailnetMode::Allow;
            if let Some(key) = binding {
                rules.bind_key("node", "pc", key);
            }
            rc_store::HostTailnetRules::new(&paths)
                .save(&rules)
                .unwrap();
            let allowed = trusted_tailnet(
                &trust_status(),
                Some(addr),
                Some(id.clone()),
                Some(&rules),
                &host,
            );
            let target = addr.to_string();
            let name = known_key(&parse_target(&target).unwrap());
            if pinned_before {
                KnownHosts::new(&paths).record(&name, &service).unwrap();
            }
            let (tx, mut rx) = mpsc::channel(2);
            let (outer, mut events) = mpsc::channel(4);
            tx.send(ViewerEvent::Granted {
                host_keyboard: None,
                preferences: None,
                capture_preferences: false,
                sound_supported: false,
                session: rc_core::SessionId([0; 16]),
                permissions: if can_control {
                    Permissions::VIEW | Permissions::INPUT
                } else {
                    Permissions::VIEW
                },
                host_label: String::new(),
                host_fingerprint: String::new(),
                displays: vec![],
                active: 0,
                service_host: Some(service),
                credential_verified: verified,
                screen_drop: false,
            })
            .await
            .unwrap();
            tx.send(ViewerEvent::HostNotice {
                code: rc_proto::notice_code::CAPTURE_PAUSED,
                text: SECURE_SCREEN_NOTICE.into(),
            })
            .await
            .unwrap();
            drop(tx);
            let ended = forward_session(
                &paths,
                "app",
                host,
                false,
                Some(&name),
                async { verified_app_key(None, explicit, host) || allowed },
                Some(addr),
                None,
                &tokio::sync::Notify::new(),
                &mut rx,
                &outer,
                |a, _| async move {
                    assert!(can_control, "view-only sessions must not probe the service");
                    a == addr
                },
            )
            .await;
            let pinned = KnownHosts::new(&paths).get(&name).unwrap();
            if !can_control {
                assert!(matches!(ended, Ended::Done));
                assert!(matches!(
                    events.recv().await,
                    Some(ViewerEvent::Granted { .. })
                ));
                assert!(matches!(
                    events.recv().await,
                    Some(ViewerEvent::HostNotice { .. })
                ));
                assert!(events.try_recv().is_err());
            } else if binding == Some(host) || pinned_before || verified || explicit.is_some() {
                assert!(matches!(ended, Ended::Handoff(k) if k == service));
                assert_eq!(pinned, Some(service));
            } else {
                assert!(matches!(ended, Ended::Done));
                assert_eq!(pinned, None);
                assert!(matches!(
                    events.recv().await,
                    Some(ViewerEvent::Granted { .. })
                ));
                assert!(matches!(
                    events.recv().await,
                    Some(ViewerEvent::HostNotice { .. })
                ));
                assert!(matches!(
                    events.recv().await,
                    Some(ViewerEvent::ServiceKeyUnknown)
                ));
            }
        }
    }

    /// Peer-supplied notice text (QUIC close reason) reaches the UI cleaned and capped.
    #[tokio::test]
    async fn failure_notice_is_sanitized() {
        let (tx, mut rx) = mpsc::channel(4);
        let raw = format!("a\u{202E}b\x1b[31m{}", "x".repeat(1000));
        send_fail(tx, raw, CloseReason::Network).await;
        let Some(ViewerEvent::Notice(n)) = rx.recv().await else {
            panic!("notice first")
        };
        assert!(n.starts_with("ab[31m"), "{n}");
        assert_eq!(n.chars().count(), rc_proto::limits::NOTICE_CHARS);
        assert!(matches!(
            rx.recv().await,
            Some(ViewerEvent::Closed(CloseReason::Network))
        ));
    }

    #[test]
    fn display_addrs_never_shows_an_unspecified_ip() {
        let lo: SocketAddr = "127.0.0.1:47809".parse().unwrap();
        let any4: SocketAddr = "0.0.0.0:47809".parse().unwrap();
        let any6: SocketAddr = "[::]:47809".parse().unwrap();
        let addrs = display_addrs(&[any4, any6, lo]);
        assert!(addrs.iter().all(|a| !a.ip().is_unspecified()), "{addrs:?}");
        assert!(addrs.contains(&lo));
    }

    #[test]
    fn spellings_share_one_key() {
        let k = |s: &str| known_key(&parse_target(s).unwrap());
        assert_eq!(k("10.0.0.5"), k("10.0.0.5:47809"));
        assert_eq!(k(" 10.0.0.5 "), k("10.0.0.5:47809"));
        assert_eq!(k("::1"), k("[::1]:47809"));
        assert_ne!(k("[fe80::1%7]:47809"), k("[fe80::1%8]:47809"));
        assert_eq!(k("[fe80::1%7]:47809"), "[fe80::1%7]:47809");
        assert_eq!(k("Host.LAN."), k("host.lan:47809"));
        assert_ne!(k("10.0.0.5"), k("10.0.0.5:47900"));
        assert_eq!(k("123 456 789"), k("123456789"));
        // a code's key is its DeviceId, whatever addresses it carries
        let code = |a: &str| ConnectCode {
            device_id: DeviceId([3; 32]),
            addrs: vec![a.parse().unwrap()],
        };
        let kc = |a: &str| k(&code(a).encode());
        assert_eq!(kc("1.2.3.4:5"), kc("10.0.0.1:6"));
        assert_eq!(kc("1.2.3.4:5"), format!("device:{}", DeviceId([3; 32])));
    }

    #[test]
    fn code_addresses() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let local = [
            a("192.168.0.4:47810"),
            a("127.0.0.1:47810"),
            a("[2001:db8::4]:47810"),
            a("0.0.0.0:47810"),
        ];
        let mapped = PortMapState::Mapped(a("8.8.4.4:40000"));
        assert_eq!(
            code_addrs(&mapped, &local),
            [
                a("8.8.4.4:40000"),
                a("[2001:db8::4]:47810"),
                a("192.168.0.4:47810")
            ]
        );
        // CGNAT / off: the router's address is not reachable, only this PC's own addresses go in
        let cgnat = PortMapState::Cgnat(a("100.64.1.1:40000"));
        assert_eq!(
            code_addrs(&cgnat, &local),
            [a("[2001:db8::4]:47810"), a("192.168.0.4:47810")]
        );
        let many: Vec<_> = (1..9).map(|i| a(&format!("10.0.0.{i}:1"))).collect();
        assert_eq!(
            code_addrs(&PortMapState::Off, &many).len(),
            ConnectCode::MAX_ADDRS
        );
    }
}

#[cfg(test)]
#[test]
fn host_runtime_shutdown_returns_while_an_append_is_blocked() {
    use rc_core::{AuditError, AuditEvent, AuditSink};
    use std::sync::mpsc;

    struct StalledAppend(mpsc::Sender<()>, std::sync::Mutex<mpsc::Receiver<()>>);
    impl AuditSink for StalledAppend {
        fn append(&self, _: AuditEvent) -> Result<(), AuditError> {
            self.0.send(()).unwrap();
            self.1.lock().unwrap().recv().unwrap();
            Ok(())
        }
    }

    let (entered, started) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    let (done, returned) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let audit = StalledAppend(entered, std::sync::Mutex::new(wait));
        rt.spawn_blocking(move || audit.append(AuditEvent::OtpRotated { generation: 1 }));
        shutdown_host_runtime(rt);
        done.send(()).unwrap();
    });
    started
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let result = returned.recv_timeout(std::time::Duration::from_secs(5));
    release.send(()).unwrap();
    thread.join().unwrap();
    result.expect("runtime shutdown waited for the stalled append");
}
