//! `besidedesk host` | `besidedesk view <addr>` | `besidedesk gui` | `besidedesk pins` | `besidedesk unpin` | `besidedesk forget` | `besidedesk autostart`
//! | `besidedesk unattended` (plan §2.1, decision #16, §8 M2.5, M4).

use rc::{
    HostOpts, NetOpts, RunningHost, ViewOpts, WindowReturns, local_media_for, mapping_line,
    path_label, start_host_with, tty, view_with_return_policy,
};
use rc_core::SystemClock;
use rc_core::{
    CloseReason, ConnectRequest, DeviceId, HostCommand, Permissions, ViewerCommand, ViewerEvent,
};
use rc_store::Paths;
use rc_transport::mdns::{browse, device_hash, hash_hex};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::net::IpAddr;
use std::process::{ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use zeroize::Zeroizing;

mod crash_log;

const USAGE: &str = "usage:
  besidedesk host [--profile NAME] [--port QUIC] [--probe-port PORT] [--bind IP]... [--allow-incoming] [--lan] [--port-mapping] [--relay-only]
  besidedesk gui  [--profile NAME] [--port QUIC] [--probe-port PORT] [--bind IP]... [--allow-incoming] [--lan] [--port-mapping] [--relay-only]
          [--autostart]
  besidedesk discover
  besidedesk view <ID | rc1-CODE | ip[:probe-port] | host[:probe-port]> [--expect DEVICE_ID] [--view-only] [--label NAME]
          [--profile NAME] [--headless] [--relay-only] [--unattended] [--tailnet-rule]
  besidedesk key to-file [--profile NAME]          keep the existing device key in a private file (Linux and macOS)
  besidedesk pins   [--profile NAME]               list remembered viewers (host) and host keys (viewer)
  besidedesk unpin  <DEVICE_ID> [--profile NAME]   forget a remembered viewer (host must be stopped)
  besidedesk forget <TARGET> [--profile NAME]      forget the host key remembered for a dial target
  besidedesk autostart on|off|status [--profile NAME]   start `besidedesk gui` minimized when you log in
  besidedesk unattended on|off|status [--profile NAME]  unattended access: remembered viewers + this password
                                                (on = set or change it; host must be stopped)
  besidedesk tailscale status                      what the local Tailscale reports (this device, tailnet devices)
  besidedesk service install|setup|uninstall|refresh|status [--profile NAME]   Windows, administrator terminal,
                                                the installed exe (C:\\Program Files\\BesideDesk) only:
                                                a service for unattended access to the sign-in screen,
                                                lock screen and UAC prompts. Setup copies remembered devices
                                                with \"secure desktop\" and bound Tailscale \"Allow\" devices with
                                                control permission. It asks for the service's password;
                                                refresh (after an upgrade) gives the service the installed exe;
                                                install --no-setup (the installer): registered, but it
                                                listens on no port until setup
  besidedesk display-driver install|uninstall      Windows, administrator, the installed exe only (the installer
                                                runs these): the bundled virtual display, on only while no
                                                monitor is connected
  besidedesk update check                          this version, the latest release, and what happens next
  besidedesk update apply                          install a newer release now (Windows: administrator, the
                                                installed exe, not while a session runs; Linux .deb: root)
  besidedesk update verify <latest.json> <latest.json.sig>   check a manifest before publishing it
  besidedesk --version
`besidedesk view` reads the one-time password from stdin (first line), never from argv. An empty line
tries a host that remembered this viewer (remembered host key or --expect; consent is still asked).
--unattended: the line is the host's unattended password instead (remembered host key or --expect
needed; the host must have remembered this viewer and turned unattended access on). No consent.
An empty line with --unattended uses the Tailscale login instead, if the host allows that for this viewer.
A remembered host is asked for every permission; it grants what it allows this viewer (or its user picks).
--headless prints events instead of opening a window and ends at stdin EOF.
Incoming connections follow `incoming_enabled` in config.toml; --allow-incoming turns them on for this run.
--lan (or lan_discovery = true) advertises the host on the LAN while incoming is on; `besidedesk discover` lists them.
ID connections (`besidedesk view 123 456 789`) need relay_enabled, relay_urls and directory_url in config.toml.
--port-mapping (or port_mapping = true) asks the router (UPnP / NAT-PMP / PCP) to open the QUIC port
while incoming is on; `besidedesk host` prints a connection code (rc1-...) for `besidedesk view`. OTP + consent still apply.
--relay-only never opens a UDP socket of its own: only the relay sees this device's IP, ID targets only.
--autostart (set by the login entry) starts minimized and exits quietly if this profile's host already runs.
Tailscale: `besidedesk view <MagicDNS name | 100.x.y.z>`. tailnet_only = true in config.toml binds the tailnet
addresses only (no relay, ID server, LAN discovery or router port) and needs Tailscale running.";

#[derive(Default)]
struct Args {
    profile: Option<String>,
    quic_port: Option<u16>,
    probe_port: Option<u16>,
    bind: Vec<IpAddr>,
    target: Option<String>,
    expect: Option<DeviceId>,
    view_only: bool,
    label: Option<String>,
    headless: bool,
    sound: bool,
    desktop_sound: bool,
    allow_incoming: bool,
    lan: bool,
    relay_only: bool,
    autostart: bool,
    retry_startup: bool,
    skip_update_restart: bool,
    port_mapping: bool,
    unattended: bool,
    tailnet_rule_only: bool,
    /// B6-SECDESK `besidedesk agent` (started by the service): its pipe, the service PID, UI language.
    pipe: Option<String>,
    server_pid: Option<u32>,
    lang: Option<String>,
    /// F-WIN `service install|setup` from the app: the clicking user's %APPDATA% (checked).
    user_appdata: Option<String>,
    /// B9-AUTO `service install --no-setup` (the MSI): no devices, no password, no port yet.
    no_setup: bool,
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut a = Args::default();
    while let Some(arg) = it.next() {
        let mut val = || it.next().ok_or(format!("{arg} needs a value"));
        let bad = |v: &str| format!("bad value for {arg}: {v}");
        match arg.as_str() {
            "--profile" => a.profile = Some(val()?),
            "--port" => a.quic_port = Some(val()?.parse().map_err(|_| bad("port"))?),
            "--probe-port" => a.probe_port = Some(val()?.parse().map_err(|_| bad("port"))?),
            "--bind" => a.bind.push(val()?.parse().map_err(|_| bad("ip"))?),
            "--expect" => a.expect = Some(val()?.parse().map_err(|_| bad("device id"))?),
            "--label" => a.label = Some(val()?),
            "--view-only" => a.view_only = true,
            "--headless" => a.headless = true,
            "--sound" => a.sound = true,
            "--desktop-sound" => a.desktop_sound = true,
            "--allow-incoming" => a.allow_incoming = true,
            "--lan" => a.lan = true,
            "--relay-only" => a.relay_only = true,
            "--autostart" => a.autostart = true,
            "--retry-startup" => a.retry_startup = true,
            "--skip-update-restart" => a.skip_update_restart = true,
            "--port-mapping" => a.port_mapping = true,
            "--unattended" => a.unattended = true,
            "--tailnet-rule" => a.tailnet_rule_only = true,
            "--pipe" => a.pipe = Some(val()?),
            "--server-pid" => a.server_pid = Some(val()?.parse().map_err(|_| bad("pid"))?),
            "--lang" => a.lang = Some(val()?),
            "--user-appdata" => a.user_appdata = Some(val()?),
            "--no-setup" => a.no_setup = true,
            s if !s.starts_with('-') && a.target.is_none() => a.target = Some(s.to_owned()),
            s => return Err(format!("unknown argument {s}")),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    crash_log::install();
    // diagnostics only: RUST_LOG set = log to stderr (nothing is logged otherwise)
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .try_init();
    }
    let mut it = std::env::args().skip(1);
    let cmd = it.next().unwrap_or_default();
    let r = match cmd.as_str() {
        // before any profile folder: `update apply` runs as root or SYSTEM (B12-UPDATE)
        "--version" | "version" => {
            // publish-update.sh reads the "(h264)": such builds never go to the public feed
            let h264 = if cfg!(feature = "h264") {
                " (h264)"
            } else {
                ""
            };
            println!("besidedesk {}{h264}", rc::update::VERSION);
            Ok(ExitCode::SUCCESS)
        }
        "update" => rc::update::cli(&it.collect::<Vec<_>>()),
        "display-driver" => parse_args(it).and_then(|a| display_driver(&a)),
        "service" => parse_args(it).and_then(|a| {
            #[cfg(windows)]
            if let Ok(paths) = rc::service::svc_paths() {
                crash_log::destination(&paths, "service");
            }
            service_cmd(&a)
        }),
        "agent" => parse_args(it).and_then(|a| {
            #[cfg(windows)]
            if let Ok(paths) = rc::service::svc_paths() {
                crash_log::destination(&paths, "agent");
            }
            agent_cmd(&a)
        }),
        _ => parse_args(it).and_then(|a| {
            let profile = a.profile.as_deref().unwrap_or("default");
            let paths = Paths::default_for(profile);
            let paths = paths.map_err(|e| e.to_string())?;
            crash_log::destination(
                &paths,
                match cmd.as_str() {
                    "view" => "view",
                    "host" => "host",
                    _ => "gui",
                },
            );
            #[cfg(target_os = "linux")] // Wayland portal restore token, per profile (M3-WAY)
            rc_capture::set_portal_token_file(paths.data.join("portal-restore-token"));
            match cmd.as_str() {
                "host" => host(a, paths),
                // no command (double-click, macOS .app, Start menu) opens the window
                "gui" | "" => gui(a, paths),
                "view" => view_cmd(a, paths),
                "discover" if net_opts(&a, &paths)?.tailnet_only => {
                    Err("tailnet_only is on: LAN discovery is off".into())
                }
                "discover" => discover(),
                "autostart" => autostart(&a),
                "unattended" => unattended(&a, &paths),
                "tailscale" if a.target.as_deref() == Some("status") => tailscale_status(),
                #[cfg(windows)]
                "key" if a.target.as_deref() == Some("to-file") => {
                    Err("key to-file is supported on Linux and macOS only".into())
                }
                #[cfg(unix)]
                "key" if a.target.as_deref() == Some("to-file") => {
                    let change = rc_store::device_key_to_file(&paths).map_err(|e| e.to_string())?;
                    println!(
                        "before: {}",
                        rc_transport::device_id_for(&change.before).fingerprint()
                    );
                    println!(
                        "{}",
                        if change.already_in_file {
                            "already in file"
                        } else {
                            "device key saved to file"
                        }
                    );
                    println!(
                        "after:  {}",
                        rc_transport::device_id_for(&change.after).fingerprint()
                    );
                    Ok(ExitCode::SUCCESS)
                }
                "pins" => pins(&paths),
                "unpin" => {
                    let id = a.target.ok_or(USAGE)?;
                    let id = id.parse().map_err(|_| format!("bad device id: {id}"))?;
                    let removed = rc::unpin(&paths, &id)?;
                    println!("{}", if removed { "unpinned" } else { "not pinned" });
                    Ok(ExitCode::SUCCESS)
                }
                "forget" => {
                    let target = a.target.ok_or(USAGE)?;
                    match rc::forget(&paths, target.trim())? {
                        Some(id) => println!("forgot {} for {target}", id.fingerprint()),
                        None => println!("no host key remembered for {target}"),
                    }
                    Ok(ExitCode::SUCCESS)
                }
                _ => Err(USAGE.into()),
            }
        }),
    };
    match r {
        Ok(code) => code,
        Err(e) => {
            eprintln!("besidedesk: {e}");
            ExitCode::FAILURE
        }
    }
}

fn pins(paths: &Paths) -> Result<ExitCode, String> {
    let e = |e: rc_store::StoreError| e.to_string();
    println!("remembered viewers (this host):");
    for p in rc_store::HostPins::new(paths, Arc::new(SystemClock))
        .list()
        .map_err(e)?
    {
        println!(
            "  {}  {}  label {:?}  first {}  last {} (unix ms)",
            p.device_id,
            p.device_id.fingerprint(),
            p.label,
            p.first_seen_ms,
            p.last_seen_ms
        );
        let a = p.access.normalize();
        println!(
            "      access {:?}  secure desktop {}  tailscale login {:?}  without password {}",
            a.permissions, a.secure_desktop, a.tailnet_login, a.tailnet_no_password
        );
    }
    println!("remembered hosts (this viewer):");
    for k in rc_store::KnownHosts::new(paths).list().map_err(e)? {
        println!(
            "  {}  {}  {}",
            k.target,
            k.device_id.fingerprint(),
            k.device_id
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Runtime::new().map_err(|e| e.to_string())
}

fn net_opts(a: &Args, paths: &Paths) -> Result<NetOpts, String> {
    let cfg = rc_store::load_config(paths).map_err(|e| e.to_string())?;
    Ok(NetOpts::from_config(&cfg, a.relay_only))
}

/// Also the config read (the GUI's restart notice compares with what the host started with).
fn host_opts(a: &Args, paths: &Paths) -> Result<(HostOpts, NetOpts, rc_store::Config), String> {
    let cfg = rc_store::load_config(paths).map_err(|e| e.to_string())?;
    let mut net = NetOpts::from_config(&cfg, a.relay_only);
    net.port_mapping |= a.port_mapping;
    let opts = HostOpts {
        quic_port: a.quic_port.unwrap_or(cfg.quic_port),
        probe_port: a.probe_port.unwrap_or(cfg.probe_port),
        bind_ips: a.bind.clone(),
        label: cfg.host_label.clone(),
        incoming: cfg.incoming_enabled || a.allow_incoming,
        lan: cfg.lan_discovery || a.lan,
    };
    Ok((opts, net, cfg))
}

fn key_storage_label(storage: rc_store::KeyStorage) -> &'static str {
    match storage {
        rc_store::KeyStorage::Keystore => "OS keystore",
        rc_store::KeyStorage::File => "file (0600): unattended access needs the OS keystore",
    }
}

fn run_host_future<F: std::future::Future + Send>(
    rt: &tokio::runtime::Runtime,
    future: F,
) -> F::Output
where
    F::Output: Send,
{
    #[cfg(target_os = "macos")]
    {
        rc_input::run_with_main_loop(|| rt.block_on(future))
    }
    #[cfg(not(target_os = "macos"))]
    {
        rt.block_on(future)
    }
}

fn host(a: Args, paths: Paths) -> Result<ExitCode, String> {
    let (opts, net, _) = host_opts(&a, &paths)?;
    if !opts.incoming {
        return Err(format!(
            "incoming connections are off: set incoming_enabled = true in {} or pass --allow-incoming",
            paths.config.join("config.toml").display()
        ));
    }
    let (consent, mut lines) = tty::open_terminal().map_err(|e| {
        format!("besidedesk host needs a terminal for consent prompts ({e}); use `besidedesk gui`")
    })?;
    let consent = Arc::new(consent);
    let lan = opts.lan;
    let net_map = net.port_mapping;
    let rt = runtime()?;
    let result = run_host_future(&rt, async {
        let h =
            start_host_with(&paths, opts, net, local_media_for(&paths), consent.clone()).await?;
        tokio::spawn(rc::update::hold_busy(h.handle.status.clone())); // B12-UPDATE
        let id = h.endpoint.device_id();
        println!("device id:   {id}\nfingerprint: {}", id.fingerprint());
        println!(
            "device key:  {}",
            key_storage_label(rc_store::device_key_storage(&paths))
        );
        if lan {
            println!("lan hash:    {}", hash_hex(&device_hash(&id)));
        }
        let mut status = h.handle.status.clone();
        let mut short_id = h.short_id.clone();
        let mut reach = h.reach.clone();
        let mut last_reach = rc_core::HostReach::default();
        let mut print_reach = |r: &rc_core::HostReach| {
            if r.code != last_reach.code
                && let Some(c) = &r.code
            {
                println!("connection code: {}", c.encode());
            }
            if r.mapping != last_reach.mapping
                && (r.mapping != rc_core::PortMapState::Off || net_map)
            {
                println!("port mapping: {}", mapping_line(&r.mapping));
            }
            last_reach = r.clone();
        };
        for a in &status.borrow().listen_addrs {
            println!("connect to:  {a}");
        }
        println!("type n + Enter for a new one-time password, Ctrl-C to quit");
        let mut last = (None, vec![]);
        // a session's path changes when hole punching leaves the relay: print it again
        let print = |s: &rc_core::HostStatus, last: &mut (Option<u64>, Vec<rc_core::PathKind>)| {
            let paths = s.sessions.iter().map(|i| i.path).collect();
            let now = (s.otp.as_ref().map(|o| o.generation), paths);
            if now == *last {
                return;
            }
            match &s.otp {
                Some(o) => println!(
                    "one-time password: {} {} (valid 5 min, single use)",
                    &o.code[..4],
                    &o.code[4..]
                ),
                None if last.0.is_some() => {
                    println!("one-time password used or expired; type n + Enter for a new one")
                }
                None => {}
            }
            for se in &s.sessions {
                println!(
                    "session: {} ({}) permissions {:?} path {}",
                    se.fingerprint,
                    se.label,
                    se.permissions,
                    path_label(se.path)
                );
            }
            if now.1.len() < last.1.len() {
                println!("session ended");
            }
            *last = now;
        };
        print(&status.borrow_and_update(), &mut last);
        print_reach(&reach.borrow_and_update());
        let mut lines_open = true;
        loop {
            tokio::select! {
                r = status.changed() => if r.is_err() { break },
                Ok(()) = short_id.changed() => if let Some(id) = *short_id.borrow_and_update() {
                    println!("ID:          {id}");
                },
                Ok(()) = reach.changed() => print_reach(&reach.borrow_and_update()),
                l = lines.recv(), if lines_open => match l.map(|l| consent.offer(l)) {
                    None => lines_open = false,
                    Some(None) => {} // answered a consent prompt
                    Some(Some(cmd)) => match cmd.trim() {
                        // decision #6: no automatic re-issue; the user asks for each new OTP
                        "n" => { let _ = h.handle.commands.send(HostCommand::RotateOtp).await; }
                        "" => {}
                        _ => println!("commands: n = new one-time password, Ctrl-C = quit"),
                    },
                },
                _ = tokio::signal::ctrl_c() => break,
            }
            print(&status.borrow_and_update(), &mut last);
        }
        h.shutdown().await;
        Ok(ExitCode::SUCCESS)
    });
    rc::shutdown_host_runtime(rt);
    result
}

/// `besidedesk autostart on|off|status`: the OS login entry for this exe + profile.
fn autostart(a: &Args) -> Result<ExitCode, String> {
    let e = rc::autostart::Entry::current(a.profile.as_deref())?;
    match a.target.as_deref() {
        Some("on") => {
            e.enable()?;
            println!("on: `{}` starts when you log in", e.args.join(" "));
        }
        Some("off") => println!(
            "{}",
            if e.disable()? {
                "off"
            } else {
                "off (there was no entry)"
            }
        ),
        Some("status") => println!(
            "{}",
            match e.status()? {
                rc::autostart::State::On => "on",
                rc::autostart::State::Off => "off",
                rc::autostart::State::Stale =>
                    "off (the login entry starts another program; `besidedesk autostart on` rewrites it)",
            }
        ),
        _ => return Err(USAGE.into()),
    }
    Ok(ExitCode::SUCCESS)
}

/// `besidedesk unattended on|off|status`. The password is typed twice with echo off, never in argv.
fn unattended(a: &Args, paths: &Paths) -> Result<ExitCode, String> {
    match a.target.as_deref() {
        Some("on") => {
            if !std::io::stdin().is_terminal() {
                return Err(
                    "besidedesk unattended on needs a terminal to type the password".into(),
                );
            }
            let pw = read_secret("unattended password: ")?;
            if *pw != *read_secret("again: ")? {
                return Err("the passwords differ".into());
            }
            rc::set_unattended(paths, Some(pw))?;
            println!(
                "on: remembered viewers can connect with this password (`besidedesk view --unattended`), without consent"
            );
        }
        Some("off") => {
            rc::set_unattended(paths, None)?;
            println!("off");
        }
        Some("status") => {
            let on = rc_store::Unattended::is_on(paths);
            let ks = rc_store::device_key_storage(paths) == rc_store::KeyStorage::Keystore;
            println!(
                "{}",
                match (on, ks) {
                    (true, _) => "on",
                    (false, true) => "off",
                    (false, false) => "off (needs the OS keystore: the device key is in a file)",
                }
            );
        }
        _ => return Err(USAGE.into()),
    }
    Ok(ExitCode::SUCCESS)
}

/// B6-SECDESK `besidedesk service install|setup|uninstall|refresh|status|run` (Windows).
/// Started from the app's Settings, it has a console of its own: that stays until Enter.
#[cfg(windows)]
fn service_cmd(a: &Args) -> Result<ExitCode, String> {
    let r = service_steps(a);
    if a.target.as_deref() != Some("run") && own_console() {
        if let Err(e) = &r {
            eprintln!("besidedesk: {e}");
        }
        eprint!("press Enter to close this window ");
        let _ = std::io::stdin()
            .lock()
            .take(256)
            .read_line(&mut String::new());
    }
    r
}

#[cfg(windows)]
fn service_steps(a: &Args) -> Result<ExitCode, String> {
    use rc::service;
    if matches!(
        a.target.as_deref(),
        Some("install" | "setup" | "uninstall" | "refresh")
    ) {
        rc_platform::win::installed_exe()?; // F-WIN: never from a copy users can write to
    }
    let user = || {
        let profile = a.profile.as_deref().unwrap_or("default");
        service::user_profile(a.user_appdata.as_deref(), profile)
    };
    match a.target.as_deref() {
        Some("install") => {
            let user = (!a.no_setup).then(user).transpose()?; // checked before anything changes
            let exe = service::install()?;
            println!("installed {} as the BesideDesk service", exe.display());
            match user {
                Some((user, from, _copy)) => service_setup(&user, &from)?,
                None => {
                    // B9-AUTO: running for the virtual display, listening nowhere until setup
                    let id = service::start()?;
                    println!(
                        "service device id: {id}\nit listens on no port until an administrator \
                         runs `besidedesk service setup`"
                    );
                }
            }
        }
        Some("setup") => {
            let (user, from, _copy) = user()?; // the copy stays until setup is done
            service_setup(&user, &from)?
        }
        Some("refresh") => {
            service::refresh()?;
            println!("the service runs the installed exe");
        }
        Some("uninstall") => {
            let kept = service::uninstall()?;
            println!(
                "removed the service, its firewall rule and its Ctrl+Alt+Del permission; \
                 its audit log stays in {}",
                kept.display()
            );
        }
        Some("status") => service::status().iter().for_each(|l| println!("{l}")),
        Some("run") => service::run()?,
        _ => return Err(USAGE.into()),
    }
    Ok(ExitCode::SUCCESS)
}

/// The administrator decides here, in an elevated terminal, which remembered devices may reach
/// the sign-in screen (local enablement); the service never takes that from the network.
#[cfg(windows)]
fn service_setup(paths: &Paths, from: &std::path::Path) -> Result<(), String> {
    use rc::service;
    use rc::service_setup::{describe, describe_rule, removed, rules_snapshot, settings, snapshot};
    if !std::io::stdin().is_terminal() {
        return Err("besidedesk service setup needs a terminal".into());
    }
    // read once: what the administrator confirms is what is copied (B7-SECFIX, F-WIN)
    println!("from {}:", from.display());
    let snap = snapshot(paths)?;
    // whose nodes an account-wide "Allow" covers: this host's own Tailscale login
    let st = runtime()?
        .block_on(rc::tailnet::status())
        .unwrap_or_default();
    if st.self_login.is_empty() {
        println!("Tailscale is not signed in here: an account-wide Tailscale rule is not copied");
    }
    // shortcut: the live snapshot can include a tentative desktop binding, use a
    // committed-only snapshot when setup can coordinate with desktop admission.
    let rules = rules_snapshot(paths, &st)?;
    let ucfg = rc_store::load_config(paths).map_err(|e| e.to_string())?;
    let gone = service::svc_paths().and_then(|svc| removed(&svc, &snap))?;
    if snap.is_empty() && rules.devices.is_empty() {
        println!(
            "no remembered device has \"secure desktop\" access (Settings > Security) and no \
             Tailscale device is allowed; the service will refuse every connection"
        );
    } else if snap.is_empty() {
        println!("no remembered device has \"secure desktop\" access (Settings > Security)");
    } else {
        println!("the service will take ONLY these remembered devices; they may see and use this");
        println!("PC's sign-in screen, lock screen and UAC prompts (and send Ctrl+Alt+Del):");
        snap.iter().for_each(|p| println!("  {}", describe(p)));
    }
    if rules.devices.is_empty() {
        println!("no Tailscale \"Allow without asking\" rule to copy");
    } else {
        println!("and ONLY these Tailscale devices, WITHOUT any password (replacing its rules):");
        rules
            .devices
            .iter()
            .for_each(|d| println!("  {}", describe_rule(d, rules.key(&d.node_id).as_ref())));
    }
    if !gone.is_empty() {
        println!("the service will FORGET these devices it has now:");
        gone.iter().for_each(|p| println!("  {}", describe(p)));
    }
    println!("and use these settings of this profile:");
    settings(&ucfg).iter().for_each(|l| println!("  {l}"));
    eprint!("allow that? [y/N] ");
    let mut l = String::new();
    std::io::stdin()
        .lock()
        .take(16)
        .read_line(&mut l)
        .map_err(|e| e.to_string())?;
    if !matches!(l.trim(), "y" | "Y" | "yes") {
        return Err("cancelled; the service's devices and settings were not changed".into());
    }
    // asked before anything changes: a failed or mistyped password leaves the service as it was
    let keep = service::unattended_on();
    let prompt = if keep {
        "service unattended password (Enter = keep the current one): "
    } else {
        "service unattended password (for the remembered devices; Enter = none): "
    };
    let pw = read_secret(prompt)?;
    // Tailscale "Allow" devices need none; remembered devices sign in with it
    if pw.is_empty() && !keep && !snap.is_empty() {
        return Err("the service needs an unattended password; run setup again".into());
    }
    // the service's own rule, before any change: a too short one never commits a half setup
    if !pw.is_empty() && !rc_auth::password_ok(&pw) {
        return Err(format!(
            "the password needs {}–{} characters; the service was not changed",
            rc_auth::MIN_PASSWORD_CHARS,
            rc_auth::MAX_PASSWORD_BYTES
        ));
    }
    if !pw.is_empty() && *pw != *read_secret("again: ")? {
        return Err("the passwords differ; the service was not changed".into());
    }
    let n = service::sync(&ucfg, &snap, &rules)?;
    println!("copied {n} remembered device(s) to the service");
    let id = service::start()?;
    println!(
        "service device id: {id}\nviewers connect with: besidedesk view <this PC>:{} --unattended --expect {id}",
        service::PROBE_PORT
    );
    if !pw.is_empty() {
        service::set_password(Some(pw))?;
    }
    // B9-AUTO: the inbound rule only now, and only with devices to take (it listens only then)
    let any = !snap.is_empty() || !rules.devices.is_empty();
    service::firewall(any)?;
    if !any {
        println!("the service listens on no port: no device may use the sign-in screen");
    } else {
        println!("on: the service takes sessions from the devices above");
    }
    Ok(())
}

/// B9-AUTO `besidedesk display-driver install|uninstall` (Windows; the MSI runs them as SYSTEM).
#[cfg(windows)]
fn display_driver(a: &Args) -> Result<ExitCode, String> {
    rc_platform::win::installed_exe()?; // F-WIN: never from a copy users can write to
    let r = match a.target.as_deref() {
        Some("install") => rc::service::driver_install()?,
        Some("uninstall") => rc::service::driver_uninstall()?,
        _ => return Err(USAGE.into()),
    };
    println!("virtual display: {r}");
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(windows))]
fn display_driver(_a: &Args) -> Result<ExitCode, String> {
    Err("besidedesk display-driver is Windows only (docs/headless.md)".into())
}

#[cfg(windows)]
fn agent_cmd(a: &Args) -> Result<ExitCode, String> {
    let (Some(pipe), Some(pid)) = (a.pipe.as_deref(), a.server_pid) else {
        return Err("besidedesk agent is started by the BesideDesk service".into());
    };
    rc::service::agent(pipe, pid, a.lang.as_deref().unwrap_or("en"))?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(windows))]
fn service_cmd(_a: &Args) -> Result<ExitCode, String> {
    Err("besidedesk service is Windows only (sign-in screen access, PLAN §12 #12)".into())
}

#[cfg(not(windows))]
fn agent_cmd(_a: &Args) -> Result<ExitCode, String> {
    Err("besidedesk agent is Windows only".into())
}

/// One line from the terminal with echo off (zeroized; only the line ending removed).
fn read_secret(prompt: &str) -> Result<Zeroizing<String>, String> {
    eprint!("{prompt}");
    let echo = tty::EchoOff::stdin().map_err(|e| format!("cannot turn terminal echo off: {e}"))?;
    let mut s = Zeroizing::new(String::with_capacity(rc_auth::MAX_PASSWORD_BYTES + 2));
    let r = std::io::stdin()
        .lock()
        .take(rc_auth::MAX_PASSWORD_BYTES as u64 + 2)
        .read_line(&mut s);
    drop(echo);
    eprintln!();
    r.map_err(|e| e.to_string())?;
    strip_eol(&mut s); // same as the `besidedesk view` stdin line
    Ok(s)
}

/// Drop "\n" / "\r\n" only: the GUI stores a password as typed, so trailing spaces are part of
/// it. In place: no copy of the secret is left behind. (OTP spaces are ignored by normalize_otp.)
fn strip_eol(s: &mut String) {
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
}

/// Installed copies start at login by default (owner request 2026-11-22), once per profile, so a
/// later "off" stays off. Dev and portable builds never register themselves.
fn default_autostart(paths: &Paths, profile: Option<&str>) {
    let mark = paths.data.join("autostart-default");
    #[cfg(windows)]
    let installed = rc_platform::win::installed_exe().is_ok();
    #[cfg(target_os = "linux")]
    let installed =
        rc::current_exe().is_ok_and(|e| e == std::path::Path::new(rc::update::SYSTEM_EXE));
    #[cfg(target_os = "macos")]
    let installed = rc::current_exe().is_ok_and(|e| e.starts_with("/Applications"));
    if !installed || mark.exists() {
        return;
    }
    if let Ok(e) = rc::autostart::Entry::current(profile)
        && e.enable().is_ok()
    {
        let _ = std::fs::write(&mark, b"");
    }
}

fn gui(a: Args, paths: Paths) -> Result<ExitCode, String> {
    let (opts, net, boot) = host_opts(&a, &paths)?;
    // Hand foreground eligibility to the running GUI before hiding our console.
    if !a.autostart && rc::host_running(&paths) {
        return ask_to_show(&paths).map_err(|w| format!("{} ({w})", rc::HOST_LOCKED));
    }
    hide_own_console();
    let check_signin = !net.relay_only || net.tailnet_only;
    // a show request older than this start was for an earlier lock holder (one without a
    // window); cleared once this GUI holds the lock, so a launch that asks meanwhile is answered
    let started = std::time::SystemTime::now();
    let rt = runtime()?;
    // Home's "On this network" list; tailnet_only means no mDNS at all
    let lan_browse = (!net.tailnet_only).then(|| {
        let rt = rt.handle().clone();
        Arc::new(move || {
            rt.block_on(browse(std::time::Duration::from_secs(3)))
                .map(|hosts| hosts.into_iter().map(|h| h.addr).collect())
                .map_err(|e| e.to_string())
        }) as rc_ui::LanBrowse
    });
    let (consent, inbox) = rc_ui::consent_bridge();
    let media = local_media_for(&paths);
    let h = if a.autostart || a.retry_startup {
        rt.block_on(rc::start_host_retry(
            &paths,
            opts,
            net,
            media.clone(),
            consent,
            |line| {
                eprintln!("{line}");
            },
        ))
    } else {
        rt.block_on(start_host_with(&paths, opts, net, media.clone(), consent))
    };
    let h: RunningHost = match h {
        // a login autostart while this profile already runs: nothing to do
        Err(e) if a.autostart && e == rc::HOST_LOCKED => return Ok(ExitCode::SUCCESS),
        // started again from the app menu: bring the running one (maybe in the tray) forward
        Err(e) if e == rc::HOST_LOCKED => {
            return ask_to_show(&paths).map_err(|w| format!("{e} ({w})"));
        }
        r => r?,
    };
    rc::diagnostics::set_gui_log(&paths.data);
    let commands = h.handle.commands.downgrade();
    rt.spawn(rc::diagnostics::watch_sessions(
        h.handle.status.clone(),
        |status| !status.sessions.is_empty(),
        move || {
            format!(
                "command_queue={} {}",
                rc::diagnostics::depth(&commands),
                rc::diagnostics::local_media_depths(&media)
            )
        },
    ));
    rc_ui::show_request::own(&paths.data, started);
    default_autostart(&paths, a.profile.as_deref());
    // the entry is optional: without a usable exe path the settings row is hidden
    let autostart = rc::autostart::Entry::current(a.profile.as_deref())
        .ok()
        .map(|e| Box::new(e) as Box<dyn rc_ui::AutostartPort>);
    let profile = a.profile.unwrap_or_else(|| "default".into());
    #[cfg(windows)]
    let service = Some(Box::new(rc::service::Port(profile.clone())) as Box<dyn rc_ui::ServicePort>);
    #[cfg(not(windows))]
    let service = None;
    let (otp_tx, otp_rx) = std::sync::mpsc::channel();
    // B12-UPDATE: viewer windows started from here (Linux restarts only without one)
    let viewers = Arc::new(AtomicUsize::new(0));
    rt.spawn(rc::update::hold_busy(h.handle.status.clone()));
    let update = rc::update::watch_gui(
        rt.handle(),
        h.handle.status.clone(),
        viewers.clone(),
        rc::update::just_updated(&paths),
        !a.skip_update_restart,
    );
    #[cfg(target_os = "linux")]
    let (status, hidden) = (update.view.clone(), update.hidden.clone());
    let ports = rc_ui::UiPorts {
        host: Some(h.handle.clone()),
        consent: Some(inbox),
        launch_viewer: Box::new(move |req| {
            launch_viewer(&profile, req, otp_tx.clone(), viewers.clone())
        }),
        otp_needed: Some(otp_rx),
        paths,
        autostart,
        service,
        start_hidden: a.autostart,
        tailnet: Some(rc::tailnet::watch_status(rt.handle())),
        update: Some(update),
        lan_browse,
    };
    let data = ports.paths.data.clone();
    let check = check_signin.then(|| {
        let handle = rt.handle().clone();
        let paths = ports.paths.clone();
        Arc::new(move |target: &str| handle.block_on(rc::check_signin(&paths, target)))
            as rc_ui::SignInCheck
    });
    let r = rc_ui::run_main_with_signin_check(
        ports,
        a.autostart,
        Some(h.reach.clone()),
        Some(boot),
        check,
    )
    .map_err(|e| e.to_string());
    rc_ui::show_request::disown(&data);
    #[cfg(target_os = "linux")]
    if r.is_ok()
        && let rc::update::UpdateStatus::Installed { restart: true, .. } = status.borrow().status
    {
        // Keep the profile lock and listeners until exec succeeds. The OS closes them on
        // exec, and the replacement waits if the ports are still busy.
        let error = restart(hidden.load(Ordering::SeqCst));
        // Even exec of the saved image failed. Leave the host serving in this process.
        eprintln!("{error}");
        let _ = rt.block_on(tokio::signal::ctrl_c());
    }
    run_host_future(&rt, h.shutdown());
    rc::shutdown_host_runtime(rt);
    r.map(|()| ExitCode::SUCCESS)
}

#[cfg(target_os = "linux")]
fn restart_args(
    args: impl IntoIterator<Item = std::ffi::OsString>,
    minimized: bool,
) -> Vec<std::ffi::OsString> {
    let mut args: Vec<_> = args
        .into_iter()
        .filter(|a| a != "--autostart" && a != "--retry-startup" && a != "--skip-update-restart")
        .collect();
    if args.is_empty() {
        args.push("gui".into());
    }
    args.push("--retry-startup".into());
    if minimized {
        args.push("--autostart".into());
    }
    args
}

#[cfg(target_os = "linux")]
fn restart(minimized: bool) -> String {
    use std::os::unix::process::CommandExt;
    let args = restart_args(std::env::args_os().skip(1), minimized);
    let exe = std::env::current_exe()
        .ok()
        .and_then(|exe| rc::update::replaced_exe(&exe));
    exec_update(exe.as_deref(), args, |path, args| {
        std::process::Command::new(path).args(args).exec()
    })
}

#[cfg(target_os = "linux")]
fn exec_update(
    replacement: Option<&std::path::Path>,
    mut args: Vec<std::ffi::OsString>,
    mut exec: impl FnMut(&std::path::Path, &[std::ffi::OsString]) -> std::io::Error,
) -> String {
    if let Some(exe) = replacement {
        let error = exec(exe, &args);
        eprintln!("restarting after the update: {error}");
    }
    // Linux retains the original running inode after a package replaces its name.
    // Suppress retrying the same failed executable on this fallback run.
    args.push("--skip-update-restart".into());
    let error = exec(std::path::Path::new("/proc/self/exe"), &args);
    format!("reopening the previous executable after the update: {error}")
}

/// Windows: `besidedesk gui` from Explorer or the login entry gets a console window of its own
/// (one binary for CLI and GUI). Let it go when no other process shares it, i.e. not a terminal.
#[cfg(windows)]
#[allow(unsafe_code)] // Win32 console FFI
fn hide_own_console() {
    use windows_sys::Win32::System::Console::{
        FreeConsole, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
    };
    if own_console() {
        // SAFETY: plain Win32 calls; a null std handle is valid (Rust's stdio then discards).
        // FreeConsole closes the console handles but leaves their numbers as the std handles;
        // a later handle (GPU, media) can get the same number, and then the first eprintln!
        // fails, panics and takes the app down mid-session. Null them instead.
        unsafe {
            FreeConsole();
            for h in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                SetStdHandle(h, std::ptr::null_mut());
            }
        }
    }
}

/// Asks the GUI that holds this profile to show its window ([`rc_ui::show_request`]) and waits
/// for its answer. Err when none comes: the holder is still starting
/// (it shows the window once it runs, the request stays) or has no window (`besidedesk host`).
fn ask_to_show(paths: &Paths) -> Result<ExitCode, String> {
    use rc_ui::show_request as show;
    let id = show::new_id();
    if let Some(pid) = show::owner_pid(&paths.data) {
        allow_foreground(pid);
    }
    hide_own_console();
    show::ask(&paths.data, &id).map_err(|e| e.to_string())?;
    if show::wait_ack(&paths.data, &id, std::time::Duration::from_secs(5)) {
        return Ok(ExitCode::SUCCESS);
    }
    Err(
        "the running app has not responded yet; its window opens once it does \
         (unless it runs without one: `besidedesk host`)"
            .into(),
    )
}

/// An eligible Windows launcher can pass foreground permission to the running GUI.
#[cfg(windows)]
#[allow(unsafe_code)] // Win32 FFI
fn allow_foreground(pid: u32) {
    use windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;
    if pid == 0 || pid == u32::MAX {
        return;
    }
    // SAFETY: a plain Win32 call without pointers, with a specific PID.
    unsafe {
        AllowSetForegroundWindow(pid);
    }
}

#[cfg(not(windows))]
fn allow_foreground(_pid: u32) {}

/// No other process shares this console: it was opened for this process (Explorer, runas).
#[cfg(windows)]
#[allow(unsafe_code)] // Win32 console FFI
fn own_console() -> bool {
    use windows_sys::Win32::System::Console::GetConsoleProcessList;
    let mut ids = [0u32; 2];
    // SAFETY: the buffer outlives the call and its length is passed.
    unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) == 1 }
}

#[cfg(not(windows))]
fn hide_own_console() {}

/// Decision #16: each session is its own `besidedesk view` process; the OTP goes over stdin, never argv.
/// `otp_needed` gets the target back when the viewer ended because the host needs an OTP.
fn launch_viewer(
    profile: &str,
    req: ConnectRequest,
    otp_needed: std::sync::mpsc::Sender<String>,
    viewers: Arc<AtomicUsize>,
) -> Result<(), String> {
    let exe = rc::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(viewer_args(profile, &req)?);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000; // the viewer is a window; no console beside it
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut stdin = child.stdin.take().ok_or("no stdin pipe")?;
    let mut line = Zeroizing::new(String::with_capacity(req.otp.len() + 1));
    line.push_str(&req.otp);
    line.push('\n');
    let w = stdin.write_all(line.as_bytes());
    drop(stdin);
    // reap the child so it does not linger as a zombie
    let target = req.target.clone();
    viewers.fetch_add(1, Ordering::SeqCst);
    std::thread::spawn(move || {
        let st = child.wait();
        viewers.fetch_sub(1, Ordering::SeqCst);
        if st.is_ok_and(|st| st.code() == Some(EXIT_OTP_REQUIRED.into())) {
            let _ = otp_needed.send(target);
        }
    });
    w.map_err(|e| e.to_string())
}

/// `besidedesk view` arguments. A target that looks like an option would be parsed as one
/// (`--label` swallowing `--profile`: another profile's keys), so it is refused.
fn viewer_args(profile: &str, req: &ConnectRequest) -> Result<Vec<String>, String> {
    if req.target.starts_with('-') {
        return Err(format!("invalid address: {}", req.target));
    }
    let mut v: Vec<String> = [
        "view",
        &req.target,
        "--profile",
        profile,
        "--label",
        &req.label,
    ]
    .map(String::from)
    .into();
    if !req.want.contains(Permissions::INPUT) {
        v.push("--view-only".into());
    }
    v.push("--desktop-sound".into());
    if req.want.contains(Permissions::AUDIO) {
        v.push("--sound".into());
    }
    if req.unattended {
        v.push("--unattended".into()); // the stdin line is then the unattended password
    }
    if let Some(id) = req.expect {
        v.extend(["--expect".into(), id.to_string()]);
    }
    if req.tailnet_rule_only {
        v.push("--tailnet-rule".into());
    }
    Ok(v)
}

/// What the local Tailscale reports (read-only LocalAPI `status`).
fn tailscale_status() -> Result<ExitCode, String> {
    use rc_core::TailnetState;
    let st = match runtime()?.block_on(rc::tailnet::status()) {
        Ok(st) if st.state == TailnetState::Running => st,
        Ok(_) => {
            println!("Tailscale: not connected (sign in to Tailscale)");
            return Ok(ExitCode::FAILURE);
        }
        Err(e) => {
            println!("{e} (install it from tailscale.com/download)");
            return Ok(ExitCode::FAILURE);
        }
    };
    let ips = |v: &[IpAddr]| {
        v.iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!("Tailscale: running");
    println!("this device: {}  {}", st.self_name, ips(&st.self_ips));
    println!("devices ({}):", st.peers.len());
    for p in &st.peers {
        let on = if p.online { "online" } else { "offline" };
        println!("  {}  {}  {}  {on}", p.name, p.dns_name, ips(&p.ips));
    }
    Ok(ExitCode::SUCCESS)
}

/// mDNS browse for 3 s. The hash is a hint only: `besidedesk view <addr>` learns the DeviceId by probe.
fn discover() -> Result<ExitCode, String> {
    let hosts = runtime()?
        .block_on(browse(std::time::Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    if hosts.is_empty() {
        println!(
            "no BesideDesk hosts found (a host advertises only with --lan or lan_discovery = true)"
        );
    }
    for h in hosts {
        println!("{}  lan hash {}", h.addr, hash_hex(&h.hash));
    }
    Ok(ExitCode::SUCCESS)
}

fn read_otp(unattended: bool) -> Result<Zeroizing<String>, String> {
    let on_tty = std::io::stdin().is_terminal();
    let echo_off = if on_tty {
        eprint!(
            "{}",
            if unattended {
                "unattended password (empty = Tailscale login, if the host allows it): "
            } else {
                "one-time password (empty = try without: remembered host or Tailscale rule): "
            }
        );
        Some(tty::EchoOff::stdin().map_err(|e| format!("cannot turn terminal echo off: {e}"))?)
    } else {
        None
    };
    // capacity up front so read_line does not reallocate and leave copies behind
    let mut s = Zeroizing::new(String::with_capacity(256));
    let r = std::io::stdin().lock().take(255).read_line(&mut s);
    drop(echo_off);
    if on_tty {
        eprintln!(); // the Enter was not echoed
    }
    r.map_err(|e| e.to_string())?;
    strip_eol(&mut s);
    Ok(s)
}

fn view_cmd(a: Args, paths: Paths) -> Result<ExitCode, String> {
    // B12-UPDATE: this process runs besidedesk; the updater does not install under it
    let _busy = rc::update::Busy::hold();
    let target = a.target.clone().ok_or(USAGE)?;
    let net = net_opts(&a, &paths)?;
    let otp = read_otp(a.unattended)?;
    let opts = ViewOpts {
        target: target.clone(),
        expected_host: a.expect,
        want: if a.view_only {
            Permissions::VIEW
        } else {
            let mut want = Permissions::VIEW | Permissions::INPUT;
            want.set(Permissions::AUDIO, a.sound && !a.headless);
            want
        },
        desktop_sound: !a.headless && a.desktop_sound,
        label: a.label.unwrap_or_else(|| "BesideDesk viewer".into()),
        unattended: a.unattended,
        tailnet_rule_only: a.tailnet_rule_only,
        clip_send_off: false,
        clip_recv_off: false,
    };
    let rt = runtime()?;
    let sessions = Arc::new(std::sync::Mutex::new(Vec::new()));
    // one session per call; the window's [Reconnect] calls it again
    let connect = {
        let (rt, sessions, paths) = (rt.handle().clone(), sessions.clone(), paths.clone());
        let returns = WindowReturns::default();
        move |otp: Zeroizing<String>, (send, recv): (bool, bool)| {
            let (handle, side) = rc_core::viewer_channels();
            let (paths, net) = (paths.clone(), net.clone());
            let opts = ViewOpts {
                clip_send_off: !send,
                clip_recv_off: !recv,
                ..opts.clone()
            };
            let returns = returns.clone();
            let s = rt.spawn(async move {
                view_with_return_policy(&paths, opts, net, otp, side, returns).await
            });
            let mut ss = sessions.lock().unwrap_or_else(|e| e.into_inner());
            ss.retain(|s: &tokio::task::JoinHandle<_>| !s.is_finished());
            ss.push(s);
            handle
        }
    };
    let handle = connect(otp.clone(), (true, true));
    let r = if a.headless {
        Ok(rt.block_on(headless(handle)))
    } else {
        // a one-time password the host already checked is spent: the next try goes without
        // (remembered host or Tailscale rule; else the GUI asks for a new one). An unattended
        // password stays.
        let unattended = a.unattended;
        let reconnect: rc_ui::Reconnect = Box::new(move |spent, clip| {
            let otp = if spent && !unattended {
                Zeroizing::default()
            } else {
                otp.clone()
            };
            connect(otp, clip)
        });
        rc_ui::run_viewer_window(handle, target, paths, a.unattended, Some(reconnect))
            .map(|closed| match closed {
                Some(CloseReason::OtpRequired) => otp_required(),
                _ => ExitCode::SUCCESS,
            })
            .map_err(|e| e.to_string())
    };
    // the handle is gone: the session sends ReleaseAll, closes and shuts its endpoint down
    let sessions = std::mem::take(&mut *sessions.lock().unwrap_or_else(|e| e.into_inner()));
    // they all run already: one deadline for all of them
    rt.block_on(async {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            for s in sessions {
                let _ = s.await;
            }
        })
        .await;
    });
    r
}

/// B11-TAILACL: the viewer exit code when the host needs a one-time password (none was given
/// and no Tailscale rule or remembered pin let it in). The GUI then asks for one.
const EXIT_OTP_REQUIRED: u8 = 3;

fn otp_required() -> ExitCode {
    eprintln!(
        "this computer needs a one-time password: run again and type the code the host shows"
    );
    ExitCode::from(EXIT_OTP_REQUIRED)
}

/// Prints one line per event; ends at `Closed` (exit 0 only for a local close) or stdin EOF.
async fn headless(mut h: rc_core::ViewerHandle) -> ExitCode {
    let (eof_tx, mut eof) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
        let _ = eof_tx.send(());
    });
    let mut frames = 0u64;
    let mut tick = (std::time::Instant::now(), 0u64);
    let (mut frames_open, mut stdin_open, mut stats_open) = (true, true, true);
    let mut path = None;
    let mut granted = false;
    loop {
        tokio::select! {
            ev = h.events.recv() => match ev {
                Some(ViewerEvent::Closed(CloseReason::OtpRequired)) => {
                    println!("closed OtpRequired");
                    return otp_required();
                }
                Some(ViewerEvent::ServiceKeyUnknown) => eprintln!("The sign-in service key is unknown. Connect once with the one-time password, then try again."),
                Some(ViewerEvent::Closed(reason)) => {
                    let s = h.stats.borrow().clone();
                    println!("closed {reason:?} frames={frames} fps={:.1} rtt={:?} path={}", s.fps, s.rtt, s.path.map_or("-", path_label));
                    return if reason == CloseReason::LocalClose { ExitCode::SUCCESS } else { ExitCode::FAILURE };
                }
                Some(ViewerEvent::Granted { permissions, host_label, host_fingerprint, displays, .. }) => {
                    granted = true;
                    println!(
                        "granted {permissions:?} host={host_label:?} fingerprint={host_fingerprint} displays={}",
                        displays.len()
                    );
                }
                Some(ev) => println!("event {ev:?}"),
                None => return ExitCode::FAILURE,
            },
            r = h.frames.changed(), if frames_open && granted => match r {
                Ok(()) => {
                    frames += 1;
                    // one line a second: frames decoded in that second (load tests read this)
                    if tick.0.elapsed() >= std::time::Duration::from_secs(1) {
                        println!("frames {} in {:?}", frames - tick.1, tick.0.elapsed());
                        tick = (std::time::Instant::now(), frames);
                    }
                    if frames == 1
                        && let Some(f) = h.frames.borrow().as_ref()
                    {
                        println!("first frame {}x{}", f.width, f.height);
                    }
                }
                Err(_) => frames_open = false,
            },
            r = h.stats.changed(), if stats_open => match r {
                Ok(()) => {
                    let now = h.stats.borrow().path;
                    if now != path {
                        path = now;
                        println!("path {}", path.map_or("-", path_label));
                    }
                }
                Err(_) => stats_open = false,
            },
            _ = &mut eof, if stdin_open => {
                stdin_open = false;
                let _ = h.commands.send(ViewerCommand::Close).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_storage_explains_unattended_requirement() {
        assert_eq!(
            key_storage_label(rc_store::KeyStorage::File),
            "file (0600): unattended access needs the OS keystore"
        );
    }

    #[test]
    fn only_the_line_ending_is_stripped() {
        for (raw, want) in [
            ("pw \n", "pw "),
            ("pw \r\n", "pw "),
            ("pw", "pw"),
            (" \t\n", " \t"),
        ] {
            let mut s = raw.to_owned();
            strip_eol(&mut s);
            assert_eq!(s, want);
        }
    }

    #[test]
    fn viewer_args_keep_the_profile() {
        let req = |target: &str| ConnectRequest {
            target: target.into(),
            otp: Zeroizing::new(String::new()),
            want: Permissions::VIEW,
            label: "-l".into(),
            unattended: true,
            expect: None,
            tailnet_rule_only: false,
        };
        assert!(viewer_args("work", &req("--label")).is_err());
        assert!(viewer_args("work", &req("-x")).is_err());
        let v = viewer_args("work", &req("10.0.0.5")).unwrap();
        let a = parse_args(v.into_iter().skip(1)).unwrap();
        assert_eq!(a.target.as_deref(), Some("10.0.0.5"));
        assert_eq!(a.profile.as_deref(), Some("work"));
        assert_eq!(a.label.as_deref(), Some("-l"));
        assert!(a.view_only && a.unattended && !a.tailnet_rule_only);
        let one_click = ConnectRequest {
            tailnet_rule_only: true,
            ..req("100.64.0.2")
        };
        let v = viewer_args("work", &one_click).unwrap();
        assert!(parse_args(v.into_iter().skip(1)).unwrap().tailnet_rule_only);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn update_restart_retries_startup_and_falls_back_to_the_running_image() {
    use std::path::Path;

    for minimized in [false, true] {
        for replacement in [None, Some(Path::new("/usr/bin/besidedesk"))] {
            let args = restart_args(
                ["gui", "--autostart", "--profile", "work"].map(Into::into),
                minimized,
            );
            let mut calls = vec![];
            exec_update(replacement, args, |path, args| {
                calls.push((path.to_owned(), args.to_vec()));
                std::io::Error::other("exec failed")
            });
            assert_eq!(calls.len(), 1 + usize::from(replacement.is_some()));
            assert_eq!(calls.last().unwrap().0, Path::new("/proc/self/exe"));
            for (path, args) in calls {
                assert_eq!(args[0], "gui");
                let args = parse_args(
                    args.into_iter()
                        .skip(1)
                        .map(|arg| arg.into_string().unwrap()),
                )
                .unwrap();
                assert!(args.retry_startup);
                assert_eq!(args.autostart, minimized);
                assert_eq!(args.profile.as_deref(), Some("work"));
                assert_eq!(
                    args.skip_update_restart,
                    path == Path::new("/proc/self/exe")
                );
            }
        }
    }
}
