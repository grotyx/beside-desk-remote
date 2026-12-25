//! B7-SECFIX `besidedesk service setup`: the user's remembered devices are read once, the
//! administrator sees every device that will be copied with its whole access profile, and exactly
//! that snapshot is copied to the service. The user's store is never read again between the
//! question and the copy (the user can write it; the service runs as SYSTEM).
//! Platform independent, so it is tested on every OS; the service itself is Windows only.

use rc_core::{AuditEvent, AuditSink, DeviceAccess, Permissions, SystemClock};
use rc_core::{TailnetDeviceRule, TailnetMode, TailnetRule, TailnetRules, TailnetStatus};
use rc_store::{AuditLog, Config, HostPins, HostTailnetRules, Paths, Pin};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Ordinary service sessions can view and control the desktop.
pub const SERVICE_PERMS: Permissions = Permissions::VIEW.union(Permissions::INPUT);

/// Preserve inbound grants only as a pair alongside input. The service accepts them exclusively
/// for screen drops and never exports console clipboard contents or files.
fn service_permissions(allowed: Permissions) -> Permissions {
    let drop = SERVICE_PERMS | Permissions::CLIP_VIEWER_TO_HOST | Permissions::FILE_VIEWER_TO_HOST;
    if allowed.contains(drop) {
        drop
    } else {
        allowed & SERVICE_PERMS
    }
}

/// Every published path is a declared root of the same service-owned stage.
#[cfg(any(windows, test))]
pub(crate) fn stage_roots(base: &Path, paths: &[PathBuf]) -> bool {
    if paths.is_empty() || paths.len() > rc_proto::limits::CLIP_FILES_MAX_ROOTS {
        return false;
    }
    let stage = paths[0].parent();
    let hex = |s: &str, n| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    paths.iter().all(|path| {
        let Ok(rel) = path.strip_prefix(base) else {
            return false;
        };
        let mut parts = rel.components().map(|c| match c {
            std::path::Component::Normal(n) => n.to_str(),
            _ => None,
        });
        let (Some(Some(proc)), Some(Some(dir)), Some(Some(root)), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let valid_proc = proc
            .strip_prefix("p-")
            .and_then(|p| p.split_once('-'))
            .is_some_and(|(pid, random)| pid.parse::<u32>().is_ok() && hex(random, 16));
        valid_proc
            && hex(dir, 32)
            && rc_transfer::sanitize_file_name(root).as_deref() == Some(root)
            && path.parent() == stage
    })
}

/// The user's remembered devices with "secure desktop" access, as the service will store them
/// (the service takes no other device, B7-SECFIX). Labels and logins are shown and copied
/// without control or bidi characters, so the terminal shows what is copied.
pub fn snapshot(user: &Paths) -> Result<Vec<Pin>, String> {
    let pins = HostPins::new(user, Arc::new(SystemClock));
    let mut out = Vec::new();
    for mut p in pins.list().map_err(|e| e.to_string())? {
        let a = p.access.clone().normalize();
        if !a.secure_desktop {
            continue;
        }
        p.access = DeviceAccess {
            permissions: service_permissions(a.permissions),
            sound_allowed: false,
            tailnet_login: a.tailnet_login.map(|l| rc_proto::sanitize_label(&l)),
            ..a
        }
        .normalize();
        p.label = rc_proto::sanitize_label(&p.label);
        out.push(p);
    }
    Ok(out)
}

/// One line per device for the administrator: fingerprint, label and the whole access profile.
pub fn describe(p: &Pin) -> String {
    let a = &p.access;
    let perms: Vec<_> = a
        .permissions
        .iter_names()
        .map(|(n, _)| n.to_lowercase())
        .collect();
    let tailnet = match (&a.tailnet_login, a.tailnet_no_password) {
        (None, _) => "any network".to_string(),
        (Some(l), false) => format!("Tailscale login {l} only, password"),
        (Some(l), true) => format!("Tailscale login {l} only, NO password"),
    };
    format!(
        "{} ({}): {}; sign-in screen/UAC: {}; {}",
        p.device_id.fingerprint(),
        p.label,
        perms.join(" + "),
        if a.secure_desktop { "yes" } else { "no" },
        tailnet,
    )
}

/// F-WIN: the service's remembered devices that `copy` would remove (not in `snap`).
pub fn removed(svc: &Paths, snap: &[Pin]) -> Result<Vec<Pin>, String> {
    let to = HostPins::new(svc, Arc::new(SystemClock));
    let mut gone = to.list().map_err(|e| e.to_string())?;
    gone.retain(|p| !snap.iter().any(|f| f.device_id == p.device_id));
    for p in &mut gone {
        p.label = rc_proto::sanitize_label(&p.label);
    }
    Ok(gone)
}

/// F-WIN: the user's settings the service takes, one line each for the administrator (quoted:
/// control characters show as escapes). `copy_settings` copies exactly these.
pub fn settings(u: &Config) -> Vec<String> {
    let on = |b: bool| if b { "on" } else { "off" };
    vec![
        format!("name shown to viewers: {:?}", u.host_label),
        format!("language: {:?}", u.language),
        format!("relay: {}, {:?}", on(u.relay_enabled), u.relay_urls),
        format!("ID server: {:?}", u.directory_url),
        format!("Tailscale only: {}", on(u.tailnet_only)),
    ]
}

pub fn copy_settings(u: &Config, c: &mut Config) {
    c.host_label.clone_from(&u.host_label);
    c.language.clone_from(&u.language);
    c.relay_enabled = u.relay_enabled;
    c.relay_urls.clone_from(&u.relay_urls);
    c.directory_url.clone_from(&u.directory_url);
    c.tailnet_only = u.tailnet_only;
}

/// The service's audit log.
pub fn audit_log(svc: &Paths) -> Result<AuditLog, String> {
    AuditLog::open(&audit_path(svc), Arc::new(SystemClock)).map_err(|e| format!("audit log: {e}"))
}

/// Makes the remembered devices in `svc` (`replace_set`'s staged copy) exactly `snap` (the
/// service must not be running). Every change is in `events` (`replace_set` writes them to the
/// audit log once the change is made). -> devices copied
pub fn copy(svc: &Paths, events: &mut Vec<AuditEvent>, snap: &[Pin]) -> Result<usize, String> {
    let to = HostPins::new(svc, Arc::new(SystemClock));
    for p in to.list().map_err(|e| e.to_string())? {
        if !snap.iter().any(|f| f.device_id == p.device_id) {
            events.push(AuditEvent::PinRemoved { peer: p.device_id });
            to.remove(&p.device_id).map_err(|e| e.to_string())?;
        }
    }
    for p in snap {
        let a = p.access.clone();
        let old = to.get(&p.device_id).map_err(|e| e.to_string())?;
        if old.is_none() {
            events.push(AuditEvent::PinAdded {
                peer: p.device_id,
                label: p.label.clone(),
            });
        }
        to.remember(&p.device_id, &p.label)
            .map_err(|e| e.to_string())?;
        if old.is_none_or(|o| o.access != a) {
            events.push(AuditEvent::AccessChanged {
                peer: p.device_id,
                permissions: a.permissions,
                secure_desktop: a.secure_desktop,
                tailnet_login: a.tailnet_login.clone(),
                tailnet_no_password: a.tailnet_no_password,
            });
            if let Some(l) = &a.tailnet_login {
                // the service never saw it itself: the administrator confirmed it in the list
                to.seen_tailnet(&p.device_id, l)
                    .map_err(|e| e.to_string())?;
            }
            to.set_access(&p.device_id, a).map_err(|e| e.to_string())?;
        }
    }
    Ok(snap.len())
}

/// The user's Tailscale "Allow without asking" device rules as the service will store them: view
/// and control required, the account rule off (nobody at the sign-in screen answers a one-time
/// password or a prompt), and only nodes whose viewer key the user's app has bound (the service
/// lets in only that key and binds none itself: a node not yet connected once is left out).
/// An account-wide "Allow" becomes one device rule per bound node that `st` (this host's
/// tailscaled) shows signed in with this host's own login and that has no rule of its own.
pub fn rules_snapshot(user: &Paths, st: &TailnetStatus) -> Result<TailnetRules, String> {
    let r = HostTailnetRules::new(user)
        .load()
        .map_err(|e| e.to_string())?;
    let keyed = |n: &str| r.keys.iter().any(|k| k.node_id == n);
    let mut devices: Vec<_> = r
        .devices
        .iter()
        .filter(|d| d.rule.mode == TailnetMode::Allow && keyed(&d.node_id))
        .cloned()
        .collect();
    let me = st.self_login.as_str();
    if r.account.mode == TailnetMode::Allow && !me.is_empty() && me != "tagged-devices" {
        for k in &r.keys {
            let own = r.devices.iter().find(|d| d.node_id == k.node_id);
            // its own rule decides; a rule bound to another login lets nothing in (`decide`)
            if own.is_some_and(|d| d.rule.mode != TailnetMode::Account || d.login != me) {
                continue;
            }
            // not this host's login, or not known to tailscaled now: left out
            let Some(p) = st
                .peers
                .iter()
                .find(|p| !p.id.is_empty() && p.id == k.node_id && p.login == me)
            else {
                continue;
            };
            devices.push(TailnetDeviceRule {
                node_id: k.node_id.clone(),
                login: p.login.clone(),
                name: p.name.clone(),
                rule: TailnetRule {
                    sound_allowed: false,
                    mode: TailnetMode::Allow,
                    permissions: r.account.permissions,
                },
            });
        }
    }
    let devices: Vec<_> = devices
        .into_iter()
        .filter(|d| d.rule.permissions.contains(Permissions::INPUT))
        .map(|mut d| {
            d.rule.permissions = service_permissions(d.rule.permissions).normalize();
            d.rule.sound_allowed = false;
            d.name = rc_proto::sanitize_label(&d.name);
            d.login = rc_proto::sanitize_label(&d.login);
            d
        })
        .filter(|d| !d.rule.permissions.is_empty())
        .collect();
    let keys = r
        .keys
        .into_iter()
        .filter(|k| devices.iter().any(|d| d.node_id == k.node_id))
        .collect();
    Ok(TailnetRules {
        account: TailnetRule::default(),
        devices,
        keys,
    })
}

/// One line per rule for the administrator.
pub fn describe_rule(d: &TailnetDeviceRule, key: Option<&rc_core::DeviceId>) -> String {
    let perms: Vec<_> = d
        .rule
        .permissions
        .iter_names()
        .map(|(n, _)| n.to_lowercase())
        .collect();
    format!(
        "Tailscale node {} ({}, login {}): {}; sign-in screen/UAC: yes, NO password (its bound \
         viewer key only: {})",
        // read from a file the administrator is asked to approve: no control or bidi characters
        // that could redraw or hide a line of this confirmation
        rc_proto::sanitize_label(&d.node_id),
        rc_proto::sanitize_label(&d.name),
        rc_proto::sanitize_label(&d.login),
        perms.join(" + "),
        key.map(|id| id.fingerprint())
            .unwrap_or_else(|| "unbound".into())
    )
}

/// Makes the Tailscale rules in `svc` (`replace_set`'s staged copy) exactly `rules` (the service
/// must not be running), the change in `events`.
pub fn copy_rules(
    svc: &Paths,
    events: &mut Vec<AuditEvent>,
    rules: &TailnetRules,
) -> Result<(), String> {
    let store = HostTailnetRules::new(svc);
    if store.load().ok().as_ref() == Some(rules) {
        return Ok(());
    }
    events.push(AuditEvent::TailnetRulesChanged {
        rules: rules.clone(),
    });
    store.save(rules).map_err(|e| e.to_string())
}

/// The service files `service setup` replaces together (and reads from the user's profile):
/// config, Tailscale rules, devices.
pub fn set_files(p: &Paths) -> [PathBuf; 3] {
    [
        p.config.join("config.toml"),
        p.data.join("tailnet_rules.json"),
        p.data.join("pins.json"),
    ]
}

/// `replace_set`'s staged copy, beside the live files; complete once it holds `COMMITTED`.
const STAGE: &str = "setup.new";
const COMMITTED: &str = "committed";
/// The stage's audit records: `{"base": <records in the log before them>, "events": [...]}`.
const EVENTS: &str = "events.json";

/// Codex review: the service's config, Tailscale rules and remembered devices change all or not
/// at all, also across a crash or power loss (the service must not be running). `write` changes a
/// staged copy of the three files and lists its audit records, which are kept in the stage too;
/// the synced stage is then marked committed (one file created: the switch). Only then are the
/// records written and each staged file renamed over its live one; `recover` finishes both when
/// cut off (each record once), and drops an unmarked stage. A failure before the switch writes
/// ServiceSetupFailed instead of the records. `log`: the service's audit log (`audit_log`).
/// -> what `write` returned
pub fn replace_set<T>(
    svc: &Paths,
    log: &AuditLog,
    write: impl FnOnce(&Paths, &mut Vec<AuditEvent>) -> Result<T, String>,
) -> Result<T, String> {
    recover_with(svc, Some(log))?; // an earlier setup cut off: finished or dropped, never overwritten
    let root = svc.data.join(STAGE);
    let stage = Paths::at(&root);
    let (live, new) = (set_files(svc), set_files(&stage));
    let io = |e: std::io::Error| format!("{}: {e}", root.display());
    let mut events = Vec::new();
    let staged = (|| {
        for (l, n) in live.iter().zip(&new) {
            std::fs::create_dir_all(n.parent().expect("file in a dir")).map_err(io)?;
            match std::fs::copy(l, n) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                r => drop(r.map_err(io)?),
            }
        }
        let v = write(&stage, &mut events)?;
        // the records go with the stage: a crash after the mark still writes them
        let base = AuditLog::verify(&audit_path(svc))
            .map_err(|e| format!("audit log: {e}"))?
            .records;
        let recs = serde_json::json!({ "base": base, "events": events });
        let f = std::fs::File::create(root.join(EVENTS));
        f.and_then(|mut f| {
            std::io::Write::write_all(&mut f, recs.to_string().as_bytes())?;
            f.sync_all()
        })
        .map_err(io)?;
        // on disk before the mark: a committed stage is always whole
        for n in &new {
            if !present(n)? {
                continue;
            }
            let f = std::fs::OpenOptions::new().write(true).open(n);
            f.and_then(|f| f.sync_all()).map_err(io)?;
        }
        let mark = std::fs::File::create(root.join(COMMITTED));
        mark.and_then(|f| f.sync_all()).map_err(io)?;
        Ok(v)
    })();
    let v = staged.map_err(|e| fail(log, &root, e))?;
    // switched: from here on only forward (a failed record or rename is retried, never undone)
    finish(svc, &root, log).map_err(|e| {
        format!("{e}; the change is committed: the service completes it when it starts")
    })?;
    Ok(v)
}

fn audit_path(svc: &Paths) -> PathBuf {
    svc.data.join("audit.jsonl")
}

/// Whether `p` is there. Any error but NotFound (access denied, …) is an error, never "absent":
/// a staged file that cannot be seen must not count as moved in.
fn present(p: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

/// Undoes a stage the live files never saw and records the failure. -> the error to report
fn fail(log: &AuditLog, root: &Path, e: String) -> String {
    let mark = root.join(COMMITTED);
    match std::fs::remove_file(&mark) {
        // still marked: `recover` would apply it, so it is not reported as unchanged
        Err(m) if m.kind() != std::io::ErrorKind::NotFound => {
            return format!("{e}; {}: {m}", mark.display());
        }
        _ => {}
    }
    let _ = std::fs::remove_dir_all(root); // unmarked: `recover` drops what is left
    match log.append(AuditEvent::ServiceSetupFailed { error: e.clone() }) {
        Ok(()) => e,
        Err(a) => format!("{e}; audit log: {a}"),
    }
}

/// Writes a committed stage's records the log does not have yet, then moves each file it still
/// holds over its live one (a rename: whole or not at all), then drops the stage. Repeatable
/// after a crash at any point.
fn finish(svc: &Paths, root: &Path, log: &AuditLog) -> Result<(), String> {
    write_records(svc, root, log)?; // before any live file changes
    for (l, n) in set_files(svc).iter().zip(&set_files(&Paths::at(root))) {
        if !present(n)? {
            continue; // moved in already, or neither staged nor live
        }
        std::fs::create_dir_all(l.parent().expect("file in a dir"))
            .and_then(|()| std::fs::rename(n, l))
            .map_err(|e| format!("{}: {e}", l.display()))?;
    }
    drop_stage(root)
}

/// The stage's records once each: those already in the log since `base` (in order; a record of
/// another writer in between is passed over) are skipped, the rest appended.
fn write_records(svc: &Paths, root: &Path, log: &AuditLog) -> Result<(), String> {
    let file = root.join(EVENTS);
    let bad = |e: &dyn std::fmt::Display| format!("{}: {e}", file.display());
    let recs: serde_json::Value = match std::fs::read(&file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()), // all written
        r => serde_json::from_slice(&r.map_err(|e| bad(&e))?).map_err(|e| bad(&e))?,
    };
    let (Some(base), Some(events)) = (recs["base"].as_u64(), recs["events"].as_array()) else {
        return Err(bad(&"not a list of records"));
    };
    let path = audit_path(svc);
    let audit = |e: rc_store::StoreError| format!("audit log: {e}");
    let since = AuditLog::verify(&path)
        .map_err(audit)?
        .records
        .checked_sub(base);
    let since = since.ok_or_else(|| bad(&"the audit log is shorter than at the switch"))?;
    let mut pending = events.iter().peekable();
    for r in AuditLog::read_recent(&path, since as usize).map_err(audit)? {
        if pending.peek() == Some(&&r.event) {
            pending.next();
        }
    }
    for ev in pending {
        log.append_value(ev)
            .map_err(|e| format!("audit log: {e}"))?;
    }
    Ok(())
}

fn drop_stage(root: &Path) -> Result<(), String> {
    match std::fs::remove_dir_all(root) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{}: {e}", root.display()))
        }
        _ => Ok(()),
    }
}

/// Codex review: a `replace_set` cut off by a crash or power loss: a committed stage is moved in
/// (finished, its records written), an unmarked one dropped (the live files were not touched).
/// Run before the service reads its files.
pub fn recover(svc: &Paths) -> Result<(), String> {
    recover_with(svc, None)
}

/// `log`: the service's audit log when the caller holds it open (a second handle on the same
/// file would append out of step with it).
fn recover_with(svc: &Paths, log: Option<&AuditLog>) -> Result<(), String> {
    let root = svc.data.join(STAGE);
    if !present(&root.join(COMMITTED))? {
        return drop_stage(&root);
    }
    match log {
        Some(log) => finish(svc, &root, log),
        None => finish(svc, &root, &audit_log(svc)?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::DeviceId;

    fn id(n: u8) -> DeviceId {
        DeviceId([n; 32])
    }

    const LOGIN: &str = "me@example.com\u{1b}[2K";

    fn pin(store: &HostPins, n: u8, label: &str, p: Permissions, secure: bool) {
        store.remember(&id(n), label).unwrap();
        store.seen_tailnet(&id(n), LOGIN).unwrap();
        let a = DeviceAccess {
            sound_allowed: false,
            permissions: p,
            secure_desktop: secure,
            tailnet_login: Some(LOGIN.into()),
            tailnet_no_password: true,
        };
        store.set_access(&id(n), a).unwrap();
    }

    #[test]
    fn drops_require_the_whole_grant_and_roots_from_one_stage() {
        let need =
            SERVICE_PERMS | Permissions::CLIP_VIEWER_TO_HOST | Permissions::FILE_VIEWER_TO_HOST;
        assert_eq!(service_permissions(Permissions::all()), need);
        assert_eq!(
            service_permissions(need - Permissions::FILE_VIEWER_TO_HOST),
            SERVICE_PERMS
        );
        assert_eq!(
            service_permissions(need - Permissions::INPUT),
            Permissions::VIEW
        );
        let base = Path::new("clip");
        let stage = base.join("p-42-0123456789abcdef/0123456789abcdef0123456789abcdef");
        assert!(stage_roots(
            base,
            &[stage.join("folder"), stage.join("notes.txt")]
        ));
        assert!(!stage_roots(base, &[stage.join("folder/notes.txt")]));
        assert!(!stage_roots(base, &[stage.join("../secret")]));
        assert!(!stage_roots(
            base,
            &[
                stage.join("file"),
                base.join("p-42-0123456789abcdef/11111111111111111111111111111111/other")
            ]
        ));
    }

    #[test]
    fn setup_copies_exactly_the_snapshot_it_showed() {
        let dir = tempfile::tempdir().unwrap();
        let (user, svc) = (
            Paths::at(&dir.path().join("u")),
            Paths::at(&dir.path().join("s")),
        );
        let up = HostPins::new(&user, Arc::new(SystemClock));
        let all = Permissions::VIEW | Permissions::INPUT | Permissions::CLIP_HOST_TO_VIEWER;
        pin(&up, 1, "allowed\u{1b}[1A", all, true);
        pin(&up, 2, "no secure desktop", all, false);
        // already in the service, gone from the snapshot: removed
        let sp = HostPins::new(&svc, Arc::new(SystemClock));
        sp.remember(&id(3), "old").unwrap();

        let snap = snapshot(&user).unwrap();
        assert_eq!(snap.len(), 1, "only devices allowed on the secure desktop");
        let line = describe(&snap[0]);
        assert!(!line.contains('\u{1b}'), "{line}");
        assert!(
            line.contains("view + input") && line.contains("NO password"),
            "{line}"
        );

        // F-WIN: the administrator is shown what goes too
        let gone = removed(&svc, &snap).unwrap();
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].device_id, id(3));

        // the user's store changes after the question: the copy does not see it
        pin(&up, 2, "no secure desktop", all, true);
        pin(&up, 4, "added later", all, true);

        let mut events = Vec::new();
        assert_eq!(copy(&svc, &mut events, &snap).unwrap(), 1);
        assert!(removed(&svc, &snap).unwrap().is_empty());
        let got = sp.list().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].device_id, id(1));
        assert_eq!(got[0].label, snap[0].label);
        assert_eq!(got[0].access, snap[0].access);
        assert_eq!(
            got[0].access.permissions, SERVICE_PERMS,
            "no clipboard or files"
        );
        assert!(got[0].access.secure_desktop);

        assert_eq!(events.len(), 3, "removed, added, access: {events:?}");
    }

    #[test]
    fn setup_shows_every_setting_it_copies() {
        let u = Config {
            host_label: "desk\u{1b}[2K".into(),
            language: "ko".into(),
            relay_enabled: true,
            relay_urls: vec!["https://relay.example".into()],
            directory_url: Some("https://id.example".into()),
            tailnet_only: true,
            ..Default::default()
        };
        let shown = settings(&u).join("\n");
        assert!(!shown.contains('\u{1b}'), "{shown}");
        for v in [
            "desk\\u{1b}[2K",
            "\"ko\"",
            "relay.example",
            "id.example",
            "only: on",
        ] {
            assert!(shown.contains(v), "{v} in {shown}");
        }
        let mut c = Config {
            quic_port: 1,
            ..Default::default()
        };
        copy_settings(&u, &mut c);
        assert_eq!(settings(&c), settings(&u), "copied exactly what was shown");
        assert_eq!(c.quic_port, 1, "nothing else");
    }

    #[test]
    fn setup_copies_only_allow_rules_view_and_control_and_their_keys() {
        use rc_core::{TailnetDeviceRule, TailnetKey};
        let dir = tempfile::tempdir().unwrap();
        let (user, svc) = (
            Paths::at(&dir.path().join("u")),
            Paths::at(&dir.path().join("s")),
        );
        let dev = |n: &str, mode, permissions| TailnetDeviceRule {
            node_id: n.into(),
            login: LOGIN.into(),
            name: n.into(),
            rule: TailnetRule {
                mode,
                permissions,
                sound_allowed: false,
            },
        };
        let key = |n: &str, k| TailnetKey {
            node_id: n.into(),
            name: n.into(),
            key: id(k),
        };
        let all = Permissions::all().normalize();
        HostTailnetRules::new(&user)
            .save(&TailnetRules {
                account: TailnetRule {
                    sound_allowed: false,
                    mode: TailnetMode::Allow,
                    permissions: all,
                },
                devices: vec![
                    dev("allow", TailnetMode::Allow, all),
                    dev("allow-unbound", TailnetMode::Allow, all),
                    dev("view-only", TailnetMode::Allow, Permissions::VIEW),
                    dev("ask", TailnetMode::Ask, all),
                    dev("otp", TailnetMode::Otp, all),
                ],
                keys: vec![key("allow", 1), key("ask", 2), key("view-only", 3)],
            })
            .unwrap();
        let r = rules_snapshot(&user, &TailnetStatus::default()).unwrap();
        assert_eq!(r.account, TailnetRule::default(), "no account-wide way in");
        assert_eq!(r.devices.len(), 1);
        assert_eq!(r.devices[0].node_id, "allow");
        assert_eq!(r.devices[0].rule.permissions, service_permissions(all));
        assert!(
            !r.devices[0].login.contains('\u{1b}'),
            "shown and stored sanitized"
        );
        assert_eq!(r.keys, vec![key("allow", 1)]);
        let mut events = Vec::new();
        copy_rules(&svc, &mut events, &r).unwrap();
        assert_eq!(HostTailnetRules::new(&svc).load().unwrap(), r);
        assert!(matches!(
            &events[..],
            [AuditEvent::TailnetRulesChanged { .. }]
        ));
    }

    #[test]
    fn account_allow_becomes_rules_for_my_bound_nodes() {
        use rc_core::{TailnetDeviceRule, TailnetKey, TailnetPeer};
        let dir = tempfile::tempdir().unwrap();
        let user = Paths::at(dir.path());
        let me = "me@example.com";
        let dev = |n: &str, login: &str, mode| TailnetDeviceRule {
            node_id: n.into(),
            login: login.into(),
            name: n.into(),
            rule: TailnetRule {
                sound_allowed: false,
                mode,
                permissions: Permissions::all().normalize(),
            },
        };
        let key = |n: &str, k| TailnetKey {
            node_id: n.into(),
            name: n.into(),
            key: id(k),
        };
        let peer = |n: &str, login: &str| TailnetPeer {
            name: format!("{n}\u{1b}[2K"),
            dns_name: String::new(),
            ips: vec![],
            os: String::new(),
            online: true,
            id: n.into(),
            login: login.into(),
        };
        HostTailnetRules::new(&user)
            .save(&TailnetRules {
                account: TailnetRule {
                    sound_allowed: false,
                    mode: TailnetMode::Allow,
                    permissions: Permissions::all().normalize(),
                },
                devices: vec![
                    dev("on-account", me, TailnetMode::Account),
                    dev("otp", me, TailnetMode::Otp),
                    dev("moved", "other@example.com", TailnetMode::Account),
                ],
                keys: [
                    "mine",
                    "on-account",
                    "otp",
                    "moved",
                    "theirs",
                    "tagged",
                    "gone",
                ]
                .iter()
                .zip(1..)
                .map(|(n, k)| key(n, k))
                .collect(),
            })
            .unwrap();
        let st = TailnetStatus {
            self_login: me.into(),
            peers: vec![
                peer("mine", me),
                peer("on-account", me),
                peer("otp", me),
                peer("moved", me),
                peer("theirs", "other@example.com"),
                peer("tagged", "tagged-devices"),
                peer("unbound", me),
            ],
            ..Default::default()
        };
        let r = rules_snapshot(&user, &st).unwrap();
        let ids: Vec<_> = r.devices.iter().map(|d| d.node_id.as_str()).collect();
        assert_eq!(ids, ["mine", "on-account"], "bound, my login, no own rule");
        for d in &r.devices {
            assert_eq!(d.rule.mode, TailnetMode::Allow);
            assert_eq!(d.rule.permissions, service_permissions(Permissions::all()));
            assert_eq!(d.login, me);
            assert!(!d.name.contains('\u{1b}'), "{}", d.name);
            let key = r.key(&d.node_id).unwrap();
            let line = describe_rule(d, Some(&key));
            assert!(line.contains("NO password"));
            assert!(line.contains(&key.fingerprint()));
            // a node id read from the rules file cannot redraw the confirmation lines
            let mut bad = d.clone();
            bad.node_id = "\u{1b}[1A\u{1b}[2K\rTailscale node x".into();
            assert!(!describe_rule(&bad, None).chars().any(char::is_control));
        }
        assert_eq!(r.keys, vec![key("mine", 1), key("on-account", 2)]);
        assert_eq!(r.account, TailnetRule::default());

        // the host's own login unknown (Tailscale not running): nothing account-wide
        let r = rules_snapshot(&user, &TailnetStatus::default()).unwrap();
        assert!(r.devices.is_empty());
    }

    /// The service's files with `old` in the first two (no pins yet) and its audit log.
    fn live_set(dir: &Path) -> (Paths, [PathBuf; 3], AuditLog) {
        let svc = Paths::at(dir);
        let files = set_files(&svc);
        for f in &files[..2] {
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, b"old").unwrap();
        }
        let log = audit_log(&svc).unwrap();
        (svc, files, log)
    }

    fn read(files: &[PathBuf]) -> Vec<Option<Vec<u8>>> {
        files.iter().map(|f| std::fs::read(f).ok()).collect()
    }

    fn audit_types(svc: &Paths) -> Vec<String> {
        AuditLog::read_recent(&svc.data.join("audit.jsonl"), 100)
            .unwrap()
            .iter()
            .map(|r| r.event["type"].as_str().unwrap().to_owned())
            .collect()
    }

    fn write_all(p: &Paths, events: &mut Vec<AuditEvent>) -> Result<(), String> {
        for f in set_files(p) {
            std::fs::write(f, b"new").map_err(|e| e.to_string())?;
        }
        events.push(AuditEvent::PinRemoved { peer: id(9) });
        Ok(())
    }

    fn all_new(files: &[PathBuf]) -> bool {
        read(files)
            .iter()
            .all(|f| f.as_deref() == Some(b"new".as_slice()))
    }

    #[test]
    fn replace_set_is_all_or_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, files, log) = live_set(dir.path());
        let before = read(&files);
        assert_eq!(before[2], None, "no pins yet");

        // `write` fails half way: the live files were never touched, its records never written
        let r = replace_set(&svc, &log, |p, ev| {
            std::fs::write(&set_files(p)[0], b"new").unwrap();
            ev.push(AuditEvent::PinRemoved { peer: id(9) });
            Err::<(), _>("disk full".into())
        });
        assert!(r.is_err());
        assert_eq!(read(&files), before);
        assert!(!svc.data.join(STAGE).exists(), "stage dropped");
        assert_eq!(audit_types(&svc), ["ServiceSetupFailed"]);

        replace_set(&svc, &log, write_all).unwrap();
        assert!(all_new(&files));
        assert!(!svc.data.join(STAGE).exists(), "stage removed");
        assert_eq!(
            audit_types(&svc)[1..],
            ["PinRemoved"],
            "written once the change is decided"
        );
    }

    #[test]
    fn replace_set_failing_after_the_switch_is_finished_later() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, files, log) = live_set(dir.path());
        // the last file cannot be replaced (its target became a directory): committed, so the
        // records stay and the rest follows once it can
        let e = replace_set(&svc, &log, |p, ev| {
            std::fs::create_dir_all(files[2].join("x")).unwrap();
            write_all(p, ev)
        })
        .unwrap_err();
        assert!(e.contains("committed"), "{e}");
        assert_eq!(audit_types(&svc), ["PinRemoved"]);
        std::fs::remove_dir_all(&files[2]).unwrap();
        // a retry finishes it first instead of dropping the stage
        let r = replace_set(&svc, &log, |_, _| Err::<(), _>("cancelled".into()));
        assert!(r.is_err());
        assert!(all_new(&files));
    }

    #[test]
    fn records_cut_off_after_the_mark_are_written_once() {
        // power loss right after the mark: none written yet; or between the two appends
        for written in 0..2 {
            let dir = tempfile::tempdir().unwrap();
            let (svc, files, _) = live_set(dir.path());
            cut_off(&svc, 1);
            let log = audit_log(&svc).unwrap();
            log.append(AuditEvent::VirtualDisplay { install: true })
                .unwrap(); // another writer
            if written == 1 {
                log.append(AuditEvent::PinRemoved { peer: id(9) }).unwrap();
            }
            drop(log);
            recover(&svc).unwrap();
            assert!(all_new(&files));
            let want = ["VirtualDisplay", "PinRemoved", "PinAdded"];
            assert_eq!(audit_types(&svc), want, "{written} written before");
            recover(&svc).unwrap();
            assert_eq!(audit_types(&svc), want, "never twice");
        }
    }

    #[test]
    fn a_failed_record_after_the_mark_keeps_the_change() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, files, _) = live_set(dir.path());
        let before = read(&files);
        cut_off(&svc, 1);
        let log = svc.data.join("audit.jsonl");
        std::fs::write(&log, b"not a log\n").unwrap(); // refused: no record, no file moved
        assert!(recover(&svc).is_err());
        assert_eq!(read(&files), before);
        assert!(
            svc.data.join(STAGE).join(COMMITTED).exists(),
            "still committed"
        );
        std::fs::write(&log, b"").unwrap();
        std::fs::remove_file(svc.data.join("audit.jsonl.head")).ok();
        recover(&svc).unwrap();
        assert!(all_new(&files));
        assert_eq!(audit_types(&svc), ["PinRemoved", "PinAdded"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_staged_file_that_cannot_be_seen_is_not_taken_as_moved() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (svc, files, _) = live_set(dir.path());
        let before = read(&files);
        cut_off(&svc, 1);
        let data = Paths::at(&svc.data.join(STAGE)).data;
        let mode = |m| std::fs::set_permissions(&data, std::fs::Permissions::from_mode(m));
        mode(0o000).unwrap(); // access denied, not "gone"
        let r = recover(&svc);
        mode(0o700).unwrap();
        assert!(r.is_err(), "{r:?}");
        assert!(svc.data.join(STAGE).join(COMMITTED).exists(), "stage kept");
        assert_eq!(read(&files)[1..], before[1..], "the data files stayed");
        recover(&svc).unwrap();
        assert!(all_new(&files));
    }

    /// A setup cut off by a crash or power loss after `step` of: staging (0), the commit mark (1),
    /// moving in the 1st/2nd/3rd file (2..=4), dropping the stage (5). From step 2 its records
    /// are in the log.
    fn cut_off(svc: &Paths, step: usize) {
        let root = svc.data.join(STAGE);
        let stage = Paths::at(&root);
        let new = set_files(&stage);
        std::fs::create_dir_all(&stage.config).unwrap();
        std::fs::create_dir_all(&stage.data).unwrap();
        // staging stopped after the first file
        std::fs::write(&new[0], b"new").unwrap();
        if step == 0 {
            return;
        }
        let mut events = Vec::new();
        write_all(&stage, &mut events).unwrap();
        events.push(AuditEvent::PinAdded {
            peer: id(8),
            label: "x".into(),
        });
        let base = AuditLog::verify(&audit_path(svc)).unwrap().records;
        let recs = serde_json::json!({ "base": base, "events": events });
        std::fs::write(root.join(EVENTS), recs.to_string()).unwrap();
        std::fs::File::create(root.join(COMMITTED)).unwrap();
        if step >= 2 {
            let log = audit_log(svc).unwrap();
            events.into_iter().for_each(|e| log.append(e).unwrap());
        }
        for (l, n) in set_files(svc).iter().zip(&new).take(step - 1) {
            std::fs::rename(n, l).unwrap();
        }
        if step == 5 {
            std::fs::remove_dir_all(&stage.config).unwrap(); // partly removed
        }
    }

    #[test]
    fn a_setup_cut_off_at_any_step_is_finished_or_undone() {
        for step in 0..=5 {
            let dir = tempfile::tempdir().unwrap();
            let (svc, files, _) = live_set(dir.path());
            let before = read(&files);
            cut_off(&svc, step);
            recover(&svc).unwrap();
            if step == 0 {
                assert_eq!(read(&files), before, "unmarked: undone");
                assert!(audit_types(&svc).is_empty());
            } else {
                assert!(all_new(&files), "marked at step {step}: finished");
                assert_eq!(audit_types(&svc), ["PinRemoved", "PinAdded"], "step {step}");
            }
            assert!(!svc.data.join(STAGE).exists(), "step {step}");
            recover(&svc).unwrap(); // nothing left to do
            assert_eq!(audit_types(&svc).len(), if step == 0 { 0 } else { 2 });
        }
    }
}
