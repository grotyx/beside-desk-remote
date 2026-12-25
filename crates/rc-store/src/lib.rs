//! Paths, config TOML, device key, audit log (plan §4.5). Owner: ST1.
//!
//! Device key: OS keystore when available (keystore.rs, M2-KEY), else `data/device.key`.
//! Windows gap: the file fallback has no explicit ACL. It lives under `%APPDATA%`, which is
//! per-user by default.

use rc_core::{AuditError, AuditEvent, AuditSink, Clock};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

mod pins;
pub use pins::{HostPins, HostTailnetRules, KnownHost, KnownHosts, Pin};
pub mod book;
mod keystore;
pub mod view_preferences;
#[cfg(unix)]
pub use keystore::{FileKeyChange, device_key_to_file};
pub use keystore::{KeyStorage, device_key_storage, load_device_key};
mod receive;
pub use receive::receive_dir;
mod unattended;
pub use unattended::{KEYSTORE_REQUIRED, Unattended};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("config: {0}")]
    Config(String),
    #[error("conflicting host keys")]
    HostKeyConflict,
    #[error("invalid profile name")]
    BadProfile,
    #[error("no home/config directory in the environment")]
    NoHome,
    #[error("device key invalid: {0}")]
    BadKey(&'static str),
    #[error("audit log corrupt at line {line}: {why}")]
    AuditCorrupt { line: u64, why: &'static str },
    /// M2-KEY: the OS keystore holds (or must hold) the key and cannot give it.
    #[error("device key: {0}")]
    Keystore(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub config: PathBuf,
    pub data: PathBuf,
    /// Profile name = OS keystore entry for the device key. `None` (`Paths::at`) = file only.
    keystore: Option<String>,
}

impl Paths {
    pub fn validate_profile(profile: &str) -> Result<(), StoreError> {
        if profile.is_empty()
            || !profile
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(StoreError::BadProfile);
        }
        Ok(())
    }

    /// Locate an elevated setup source without migrating user-owned directories.
    #[cfg(windows)]
    pub fn for_roaming_root(profile: &str, root: PathBuf) -> Result<Self, StoreError> {
        Self::validate_profile(profile)?;
        let current = root.join(APP_DIR).join(profile);
        let legacy = root.join(OLD_APP_DIR).join(profile);
        let source = if !current.exists() && legacy.exists() {
            legacy
        } else {
            current
        };
        Ok(Self::at(&source))
    }

    /// Per-OS user directories; `profile` separates instances (e.g. two apps on one PC).
    pub fn default_for(profile: &str) -> Result<Self, StoreError> {
        Self::validate_profile(profile)?;
        let env = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        // the app was `rc` before it became BesideDesk: an old profile folder moves once
        let at = |root: PathBuf| {
            migrate_dir(
                &root.join(OLD_APP_DIR).join(profile),
                &root.join(APP_DIR).join(profile),
            )
        };
        let (config, data) = if cfg!(any(windows, target_os = "macos")) {
            let root = if cfg!(windows) {
                env("APPDATA").ok_or(StoreError::NoHome)?
            } else {
                env("HOME")
                    .ok_or(StoreError::NoHome)?
                    .join("Library/Application Support")
            };
            let b = at(root);
            (b.join("config"), b.join("data"))
        } else {
            let home = env("HOME");
            let xdg = |k: &str, rel: &str| match env(k).filter(|p| p.is_absolute()) {
                Some(p) => Ok(p),
                None => home.clone().map(|h| h.join(rel)).ok_or(StoreError::NoHome),
            };
            (
                at(xdg("XDG_CONFIG_HOME", ".config")?),
                at(xdg("XDG_DATA_HOME", ".local/share")?),
            )
        };
        // RC_KEYSTORE=off keeps the key in the file (tests that run the binary, portable use)
        let keystore = (std::env::var_os("RC_KEYSTORE").is_none_or(|v| v != "off"))
            .then(|| profile.to_owned());
        Ok(Self {
            config,
            data,
            keystore,
        })
    }

    /// B6-SECDESK: the Windows service's own profile, in LocalSystem's AppData (SYSTEM and
    /// administrators only; never a folder a standard user could create first). The service
    /// (SYSTEM) runs its host here; the elevated `besidedesk service setup` writes its config
    /// and pins. The device key is in LocalSystem's keystore, which only SYSTEM reads.
    /// `windows`: the Windows folder from the shell (F-WIN: not `%SystemRoot%`, which a user
    /// can set for the processes they start, also elevated ones).
    pub fn service(windows: &Path) -> Self {
        let b = windows
            .join(r"System32\config\systemprofile\AppData\Roaming")
            .join(APP_DIR)
            .join("service");
        let keystore =
            (std::env::var_os("RC_KEYSTORE").is_none_or(|v| v != "off")).then(|| "service".into());
        Self {
            config: b.join("config"),
            data: b.join("data"),
            keystore,
        }
    }

    #[doc(hidden)]
    pub fn with_keystore(mut self, profile: &str) -> Self {
        self.keystore = Some(profile.to_owned());
        self
    }

    /// Never uses the OS keystore (tests, portable dirs).
    pub fn at(root: &Path) -> Self {
        Self {
            config: root.join("config"),
            data: root.join("data"),
            keystore: None,
        }
    }
}

const APP_DIR: &str = if cfg!(target_os = "linux") {
    "besidedesk"
} else {
    "BesideDesk"
};
const OLD_APP_DIR: &str = "rc";

/// The app was renamed (rc -> BesideDesk): move `old` to `new` once and return the folder to
/// use. Both exist: `new` wins and `old` is left alone. A move that fails (e.g. Windows: an old
/// process still has a file open) keeps using `old`, so the identity never splits.
fn migrate_dir(old: &Path, new: &Path) -> PathBuf {
    if new.exists() || !old.exists() {
        return new.to_owned();
    }
    let moved =
        new.parent().is_none_or(|p| fs::create_dir_all(p).is_ok()) && fs::rename(old, new).is_ok();
    if moved && let Some(parent) = old.parent() {
        let _ = fs::remove_dir(parent); // the emptied `rc` folder; fails (kept) if other profiles remain
    }
    // a second process that lost the race finds `new` already there
    if moved || new.exists() {
        new.to_owned()
    } else {
        old.to_owned()
    }
}

fn sync_dir(dir: &Path) {
    // Directory fsync is unsupported on Windows; best effort elsewhere.
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn private_open(o: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

fn lock_data_file(paths: &Paths, name: &str) -> io::Result<File> {
    use std::fs::TryLockError;
    use std::time::{Duration, Instant};

    create_private_dir(&paths.data)?;
    let lock = private_open(OpenOptions::new().create(true).truncate(false).write(true))
        .open(paths.data.join(name))?;
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(lock),
            Err(TryLockError::Error(e)) => return Err(e),
            Err(TryLockError::WouldBlock) if Instant::now() >= deadline => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{name} is busy"),
                ));
            }
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn file_nonce() -> io::Result<u128> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(u128::from_ne_bytes(bytes))
}

/// Write temp (0600 on unix) + fsync + rename over `dest`.
fn atomic_write(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = dest.with_extension(format!("{:032x}.tmp", file_nonce()?));
    let mut f = private_open(OpenOptions::new().write(true).create_new(true)).open(&tmp)?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(err) = written.and_then(|()| fs::rename(&tmp, dest)) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Some(d) = dest.parent() {
        sync_dir(d);
    }
    Ok(())
}

/// OS keystore (per profile) when available, else data/device.key, 0600 / 사용자 전용 ACL.
/// See [`load_device_key`] for where it ended up.
pub fn load_or_create_device_key(p: &Paths) -> Result<Zeroizing<[u8; 32]>, StoreError> {
    load_device_key(p).map(|(k, _)| k)
}

/// data/device.key, 0600 / 사용자 전용 ACL
fn file_key(p: &Paths) -> Result<Zeroizing<[u8; 32]>, StoreError> {
    let path = p.data.join("device.key");
    match read_key(&path) {
        Err(StoreError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
        other => return other,
    }
    create_private_dir(&p.data)?;
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(key.as_mut()).map_err(|e| io::Error::other(e.to_string()))?;
    let tmp = p
        .data
        .join(format!("device.key.{}.tmp", std::process::id()));
    let mut f =
        private_open(OpenOptions::new().write(true).create(true).truncate(true)).open(&tmp)?;
    f.write_all(key.as_ref())?;
    f.sync_all()?;
    drop(f);
    // hard_link fails if the key already exists, so a racing creator never overwrites a published key.
    let linked = fs::hard_link(&tmp, &path);
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => {
            sync_dir(&p.data);
            Ok(key)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => read_key(&path),
        Err(e) => Err(e.into()),
    }
}

fn read_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, StoreError> {
    let mut f = File::open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if f.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err(StoreError::BadKey("group/other accessible"));
        }
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(33));
    (&mut f).take(33).read_to_end(&mut buf)?;
    if buf.len() != 32 {
        return Err(StoreError::BadKey("wrong length"));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&buf);
    Ok(key)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Theme {
    System,
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum MotionPref {
    System,
    Reduced,
    Off,
}

/// serde, TOML. Fields added after M1 carry `#[serde(default)]` so older files still load.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Config {
    pub quic_port: u16,
    pub probe_port: u16,
    pub host_label: String,
    pub incoming_enabled: bool,
    pub theme: Theme,
    pub motion: MotionPref,
    pub language: String,
    /// M2: self-hosted rc-directory base URL (ShortId lookup/registration). None = ID mode off.
    #[serde(default)]
    pub directory_url: Option<String>,
    /// M2: self-hosted iroh relay URLs, used only when no direct path works. Empty = no relay.
    #[serde(default)]
    pub relay_urls: Vec<String>,
    /// M2: allow relayed paths at all (false = DirectOnly; never fall back silently).
    #[serde(default)]
    pub relay_enabled: bool,
    /// M2: LAN discovery via mDNS (opt-in, plan §5).
    #[serde(default)]
    pub lan_discovery: bool,
    /// M2.5: start `rc gui --autostart` at login. A mirror only: the OS login entry is the truth.
    #[serde(default)]
    pub autostart: bool,
    /// M2.5: ask the router (UPnP / NAT-PMP / PCP) to open the QUIC port while sharing (opt-in).
    #[serde(default)]
    pub port_mapping: bool,
    /// M4: connect only over Tailscale (bind tailnet IPs only; no relay, directory, mDNS, port mapping).
    #[serde(default)]
    pub tailnet_only: bool,
    /// M4: folder for received files. None = `<home>/Downloads/BesideDesk`.
    #[serde(default)]
    pub receive_dir: Option<std::path::PathBuf>,
    /// macOS: provision a temporary display for an authorized headless view.
    #[serde(
        default = "default_mac_virtual_display",
        skip_serializing_if = "is_enabled"
    )]
    pub mac_virtual_display: bool,
}

fn default_mac_virtual_display() -> bool {
    true
}

fn is_enabled(value: &bool) -> bool {
    *value
}

impl Default for Config {
    fn default() -> Self {
        Self {
            quic_port: 47810,
            probe_port: 47809,
            host_label: "besidedesk-host".into(),
            incoming_enabled: false, // fail closed: nothing listens until the user opts in
            theme: Theme::System,
            motion: MotionPref::System,
            language: "en".into(),
            directory_url: None,
            relay_urls: Vec::new(),
            relay_enabled: false,
            lan_discovery: false,
            autostart: false,
            port_mapping: false,
            tailnet_only: false,
            receive_dir: None,
            mac_virtual_display: default_mac_virtual_display(),
        }
    }
}

/// A missing file yields the defaults; a corrupt one is an error (never silently reset).
pub fn load_config(p: &Paths) -> Result<Config, StoreError> {
    match fs::read_to_string(p.config.join("config.toml")) {
        Ok(s) => toml::from_str(&s).map_err(|e| StoreError::Config(e.to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(e.into()),
    }
}

/// atomic rename
pub fn save_config(p: &Paths, c: &Config) -> Result<(), StoreError> {
    let s = toml::to_string_pretty(c).map_err(|e| StoreError::Config(e.to_string()))?;
    create_private_dir(&p.config)?;
    Ok(atomic_write(&p.config.join("config.toml"), s.as_bytes())?)
}

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn hash_hex(prev: &str, body: &str) -> String {
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(body.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    /// Number of records.
    pub records: u64,
    /// Hash of the last record (GENESIS when empty).
    pub head: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditRecord {
    pub seq: u64,
    pub ts_ms: u64,
    pub event: Value,
}

fn head_path(log: &Path) -> PathBuf {
    let mut s = log.as_os_str().to_owned();
    s.push(".head");
    PathBuf::from(s)
}

/// Parse one line, check seq/prev/hash against the expectation.
fn check_line(line: &str, n: u64, prev: &str) -> Result<(AuditRecord, String), StoreError> {
    let bad = |why| StoreError::AuditCorrupt { line: n + 1, why };
    let mut v: Value = serde_json::from_str(line).map_err(|_| bad("not json"))?;
    let o = v.as_object_mut().ok_or(bad("not an object"))?;
    let hash = o
        .remove("hash")
        .and_then(|h| h.as_str().map(str::to_owned))
        .ok_or(bad("no hash"))?;
    if o.get("seq").and_then(Value::as_u64) != Some(n) {
        return Err(bad("seq out of order"));
    }
    if o.get("prev").and_then(Value::as_str) != Some(prev) {
        return Err(bad("prev mismatch"));
    }
    let (Some(ts_ms), Some(event)) = (
        o.get("ts_ms").and_then(Value::as_u64),
        o.get("event").cloned(),
    ) else {
        return Err(bad("missing field"));
    };
    // Value maps are key-sorted, so re-serialization is byte-identical to what append hashed.
    if hash_hex(prev, &v.to_string()) != hash {
        return Err(bad("hash mismatch"));
    }
    Ok((
        AuditRecord {
            seq: n,
            ts_ms,
            event,
        },
        hash,
    ))
}

fn scan(
    path: &Path,
    recover: bool,
    mut f: impl FnMut(AuditRecord),
) -> Result<(VerifyReport, Option<serde_json::Value>), StoreError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let end = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let (complete, partial) = bytes.split_at(end);
    let text = std::str::from_utf8(complete).map_err(|_| StoreError::AuditCorrupt {
        line: 0,
        why: "invalid UTF-8",
    })?;
    if !recover && !partial.is_empty() {
        return Err(StoreError::AuditCorrupt {
            line: text.lines().count() as u64 + 1,
            why: "partial last line",
        });
    }
    let (mut prev, mut prev_prev, mut n) = (GENESIS.to_string(), GENESIS.to_string(), 0u64);
    for line in text.lines() {
        let (rec, hash) = check_line(line, n, &prev)?;
        f(rec);
        prev_prev = std::mem::replace(&mut prev, hash);
        n += 1;
    }

    let head = match fs::read_to_string(head_path(path)) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => format!("0 {GENESIS}"),
        Err(e) => return Err(e.into()),
    };
    let expected = format!("{n} {prev}");
    let previous = n.checked_sub(1).map(|seq| format!("{seq} {prev_prev}"));
    if head != expected && previous.as_deref() != Some(head.as_str()) {
        return Err(StoreError::AuditCorrupt {
            line: n,
            why: "head mismatch (truncated or rewritten)",
        });
    }

    let recovery = if !partial.is_empty() {
        // Preserve the raw bytes, including an interrupted UTF-8 sequence, before cutting.
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let sidecar = path.with_extension(format!("partial-{n}-{stamp}-{:032x}", file_nonce()?));
        let mut out =
            private_open(OpenOptions::new().write(true).create_new(true)).open(&sidecar)?;
        out.write_all(partial)?;
        out.sync_all()?;
        let journal = path.with_extension("recovery.log");
        let mut warning =
            private_open(OpenOptions::new().create(true).append(true)).open(journal)?;
        writeln!(
            warning,
            "Recovery {stamp}: quarantined {} bytes of unterminated audit record {n} before truncation",
            partial.len(),
        )?;
        warning.sync_all()?;
        #[cfg(unix)]
        if let Some(dir) = sidecar.parent() {
            File::open(if dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir
            })?
            .sync_all()?;
        }
        let log = OpenOptions::new().write(true).open(path)?;
        log.set_len(end as u64)?;
        log.sync_all()?;
        Some(json!({"type": "audit_recovery", "partial_bytes": partial.len()}))
    } else {
        None
    };
    if recover && head != expected {
        atomic_write(&head_path(path), expected.as_bytes())?;
    }
    Ok((
        VerifyReport {
            records: n,
            head: prev,
        },
        recovery,
    ))
}

/// JSONL 한 줄 {"seq":n,"ts_ms":t,"prev":"<hex>","event":{…},"hash":"<hex>"},
/// hash = SHA-256(prev ‖ hash 필드를 뺀 그 줄의 JSON)
pub struct AuditLog {
    path: PathBuf,
    clock: Arc<dyn Clock>,
    // (file, next seq, last hash); the lock serializes appends. File None = a failed write
    // could not be taken back: no more appends (a later record after a partial line would
    // only make the next start refuse the log).
    state: Mutex<(Option<File>, u64, String)>,
}

impl AuditLog {
    /// Refuses to open a log that fails verification (fail closed).
    pub fn open(path: &Path, clock: Arc<dyn Clock>) -> Result<Self, StoreError> {
        if let Some(d) = path.parent() {
            create_private_dir(d)?;
        }
        let (rep, recovery) = scan(path, true, |_| {})?;
        let f = private_open(OpenOptions::new().create(true).append(true)).open(path)?;
        let log = Self {
            path: path.into(),
            clock,
            state: Mutex::new((Some(f), rep.records, rep.head)),
        };
        if let Some(event) = recovery {
            log.append_value(&event).map_err(io::Error::other)?;
        }
        Ok(log)
    }

    pub fn verify(path: &Path) -> Result<VerifyReport, StoreError> {
        scan(path, false, |_| {}).map(|(report, _)| report)
    }

    /// Verifies the whole log first, then returns the last `limit` records, oldest first.
    pub fn read_recent(path: &Path, limit: usize) -> Result<Vec<AuditRecord>, StoreError> {
        let mut all = Vec::new();
        scan(path, false, |r| {
            all.push(r);
            if all.len() > limit {
                all.remove(0);
            }
        })?;
        Ok(all)
    }
}

impl AuditSink for AuditLog {
    fn append(&self, ev: AuditEvent) -> Result<(), AuditError> {
        self.append_with(ev, |f, line| {
            f.write_all(line)?;
            f.sync_all()
        })
    }
}

impl AuditLog {
    /// An event serialized earlier (`service setup` keeps its records in its stage until written).
    pub fn append_value(&self, event: &Value) -> Result<(), AuditError> {
        self.append_with(event, |f, line| {
            f.write_all(line)?;
            f.sync_all()
        })
    }

    /// `write` puts `line` into the file and syncs it (a test can make it fail half way).
    fn append_with(
        &self,
        ev: impl serde::Serialize,
        write: impl FnOnce(&mut File, &[u8]) -> io::Result<()>,
    ) -> Result<(), AuditError> {
        let err = |e: &dyn std::fmt::Display| AuditError(e.to_string());
        let mut st = self
            .state
            .lock()
            .map_err(|_| AuditError("audit lock poisoned".into()))?;
        let (seq, prev) = (st.1, st.2.clone());
        let event = serde_json::to_value(&ev).map_err(|e| err(&e))?;
        let mut v =
            json!({"seq": seq, "ts_ms": self.clock.unix_ms(), "prev": prev, "event": event});
        let hash = hash_hex(&prev, &v.to_string());
        v["hash"] = hash.clone().into();
        let line = format!("{v}\n");
        let f =
            st.0.as_mut()
                .ok_or_else(|| AuditError("audit log write failed earlier; restart".into()))?;
        let len = f.metadata().map_err(|e| err(&e))?.len();
        if let Err(e) = write(f, line.as_bytes()) {
            // a partial line would fail verify() at the next start: cut it off. A fresh handle,
            // since an append-only handle cannot truncate on Windows.
            let cut = OpenOptions::new()
                .write(true)
                .open(&self.path)
                .and_then(|t| t.set_len(len));
            if cut.is_err() {
                st.0 = None;
            }
            return Err(err(&e));
        }
        st.1 = seq + 1;
        st.2 = hash.clone();
        if let Err(e) = atomic_write(
            &head_path(&self.path),
            format!("{} {hash}", seq + 1).as_bytes(),
        ) {
            // Keep at most one durable record past the head. Open can reconcile this gap.
            st.0 = None;
            return Err(err(&e));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::{CloseReason, SessionId};

    struct Fixed;
    impl Clock for Fixed {
        fn now(&self) -> std::time::Instant {
            std::time::Instant::now()
        }
        fn unix_ms(&self) -> u64 {
            1234
        }
    }

    #[test]
    fn renamed_app_dir_moves_once() {
        let d = tempfile::tempdir().unwrap();
        let (old, new) = (
            d.path().join("rc/default"),
            d.path().join("besidedesk/default"),
        );
        // fresh install: the new folder, nothing created
        assert_eq!(migrate_dir(&old, &new), new);
        assert!(!new.exists());
        // old install: moved with its contents, then stays put
        fs::create_dir_all(old.join("data")).unwrap();
        fs::write(old.join("data/device.key"), b"k").unwrap();
        assert_eq!(migrate_dir(&old, &new), new);
        assert_eq!(fs::read(new.join("data/device.key")).unwrap(), b"k");
        assert!(!old.exists());
        assert!(
            !old.parent().unwrap().exists(),
            "the emptied old app folder is gone"
        );
        // both exist: the new one wins, the old one is left alone
        fs::create_dir_all(old.join("data")).unwrap();
        fs::write(old.join("data/device.key"), b"old").unwrap();
        assert_eq!(migrate_dir(&old, &new), new);
        assert_eq!(fs::read(new.join("data/device.key")).unwrap(), b"k");
        assert_eq!(fs::read(old.join("data/device.key")).unwrap(), b"old");
        // the move fails (new parent is a file): keep using the old folder
        let blocked = d.path().join("file/default");
        fs::write(d.path().join("file"), b"").unwrap();
        assert_eq!(migrate_dir(&old, &blocked), old);
        assert!(old.join("data/device.key").exists());
    }

    fn ev(n: u64) -> AuditEvent {
        AuditEvent::OtpRotated { generation: n }
    }

    fn log_with(n: u64) -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("audit.jsonl");
        let l = AuditLog::open(&p, Arc::new(Fixed)).unwrap();
        for i in 0..n {
            l.append(ev(i)).unwrap();
        }
        (d, p)
    }

    fn lines(p: &Path) -> Vec<String> {
        fs::read_to_string(p)
            .unwrap()
            .lines()
            .map(String::from)
            .collect()
    }
    fn put(p: &Path, l: &[String]) {
        fs::write(p, l.iter().map(|x| format!("{x}\n")).collect::<String>()).unwrap();
    }

    #[test]
    fn chain_verifies_and_reopens() {
        let (_d, p) = log_with(3);
        assert_eq!(AuditLog::verify(&p).unwrap().records, 3);
        let l = AuditLog::open(&p, Arc::new(Fixed)).unwrap();
        l.append(ev(3)).unwrap();
        l.append(AuditEvent::SessionEnd {
            session: SessionId([7; 16]),
            reason: CloseReason::Busy,
        })
        .unwrap();
        assert_eq!(AuditLog::verify(&p).unwrap().records, 5);
        let r = AuditLog::read_recent(&p, 2).unwrap();
        assert_eq!(r.iter().map(|r| r.seq).collect::<Vec<_>>(), [3, 4]);
        assert_eq!(r[0].ts_ms, 1234);
    }

    #[test]
    fn empty_log_ok() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(AuditLog::verify(&d.path().join("none")).unwrap().records, 0);
    }

    #[test]
    fn detects_edit_delete_reorder_truncate() {
        let (_d, p) = log_with(4);
        let mut l = lines(&p);
        l[1] = l[1].replace("\"generation\":1", "\"generation\":9");
        assert_ne!(l[1], lines(&p)[1], "edit must change the line");
        put(&p, &l);
        assert!(AuditLog::verify(&p).is_err(), "edit");

        let (_d, p) = log_with(4);
        let mut l = lines(&p);
        l.remove(1);
        put(&p, &l);
        assert!(AuditLog::verify(&p).is_err(), "delete");

        let (_d, p) = log_with(4);
        let mut l = lines(&p);
        l.swap(1, 2);
        put(&p, &l);
        assert!(AuditLog::verify(&p).is_err(), "reorder");

        // tail truncation: the chain is still valid, only the head file disagrees
        let (_d, p) = log_with(4);
        let mut l = lines(&p);
        l.truncate(2);
        put(&p, &l);
        assert!(AuditLog::verify(&p).is_err(), "truncate");
        assert!(AuditLog::open(&p, Arc::new(Fixed)).is_err());
        fs::write(&p, "").unwrap();
        assert!(AuditLog::verify(&p).is_err(), "truncate to empty");

        let (_d, p) = log_with(2);
        let s = fs::read_to_string(&p).unwrap();
        fs::write(&p, &s[..s.len() - 10]).unwrap();
        assert!(AuditLog::verify(&p).is_err(), "partial line");
    }

    #[test]
    fn log_may_lead_head_by_one() {
        let (_d, p) = log_with(3);
        let l = AuditLog::open(&p, Arc::new(Fixed)).unwrap();
        let saved = fs::read(head_path(&p)).unwrap();
        l.append(ev(3)).unwrap();
        // simulate a crash after the log write but before the head update
        fs::write(head_path(&p), saved).unwrap();
        assert_eq!(AuditLog::verify(&p).unwrap().records, 4);
    }

    #[test]
    fn open_preserves_partial_bytes_and_records_recovery() {
        let (dir, p) = log_with(2);
        let partial = b"{\"seq\":2,\"value\":\"\xff";
        OpenOptions::new()
            .append(true)
            .open(&p)
            .unwrap()
            .write_all(partial)
            .unwrap();
        assert!(AuditLog::verify(&p).is_err());
        AuditLog::open(&p, Arc::new(Fixed)).unwrap();
        let sidecar = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .find(|e| e.file_name().to_string_lossy().contains(".partial-2-"))
            .unwrap();
        assert_eq!(fs::read(sidecar.path()).unwrap(), partial);
        assert_eq!(
            AuditLog::read_recent(&p, 1).unwrap()[0].event["partial_bytes"],
            partial.len()
        );
    }

    #[test]
    fn recovery_never_cuts_a_tail_before_the_warning_is_persisted() {
        let (_d, p) = log_with(2);
        let mut bytes = fs::read(&p).unwrap();
        bytes.extend_from_slice(b"{");
        fs::write(&p, &bytes).unwrap();

        let journal = p.with_extension("recovery.log");
        fs::create_dir(&journal).unwrap(); // prevent opening the warning file
        assert!(AuditLog::open(&p, Arc::new(Fixed)).is_err());
        assert_eq!(fs::read(&p).unwrap(), bytes);

        fs::remove_dir(&journal).unwrap();
        AuditLog::open(&p, Arc::new(Fixed)).unwrap();
        assert!(
            fs::read_to_string(journal)
                .unwrap()
                .contains("unterminated audit record 2")
        );
    }

    #[test]
    fn missing_head_is_accepted_only_at_the_first_write() {
        let (_d, p) = log_with(1);
        fs::remove_file(head_path(&p)).unwrap();
        let log = AuditLog::open(&p, Arc::new(Fixed)).unwrap();
        log.append(ev(1)).unwrap();
        fs::remove_file(head_path(&p)).unwrap();
        assert!(AuditLog::open(&p, Arc::new(Fixed)).is_err());
    }

    #[test]
    fn open_refuses_empty_and_truncated_heads() {
        for len in [0, 1, 14] {
            let (_d, p) = log_with(4);
            let head = fs::read(head_path(&p)).unwrap();
            fs::write(head_path(&p), &head[..len]).unwrap();
            assert!(AuditLog::verify(&p).is_err());
            assert!(AuditLog::open(&p, Arc::new(Fixed)).is_err());
        }
    }

    #[test]
    fn open_refuses_damage_beyond_a_torn_write() {
        let (_d, p) = log_with(4);
        let mut records = lines(&p);
        let head = fs::read(head_path(&p)).unwrap();
        for bad in [b"2".as_slice(), b"5", b"4 abcdxyz", b"0", b" "] {
            fs::write(head_path(&p), bad).unwrap();
            assert!(AuditLog::open(&p, Arc::new(Fixed)).is_err());
        }
        fs::write(head_path(&p), head).unwrap();
        records.remove(1);
        put(&p, &records);
        assert!(AuditLog::open(&p, Arc::new(Fixed)).is_err());

        let (_d, p) = log_with(2);
        let mut records = lines(&p);
        records[0] = records[0].replace("\"generation\":0", "\"generation\":9");
        put(&p, &records);
        assert!(AuditLog::open(&p, Arc::new(Fixed)).is_err());

        let (_d, p) = log_with(2);
        fs::write(head_path(&p), "").unwrap();
        fs::remove_file(&p).unwrap();
        assert!(AuditLog::open(&p, Arc::new(Fixed)).is_err());

        let (_d, p) = log_with(2);
        let bytes = fs::read(&p).unwrap();
        fs::write(&p, &bytes[..bytes.len() - 8]).unwrap();
        assert!(AuditLog::open(&p, Arc::new(Fixed)).is_err());
    }

    #[test]
    fn an_intact_head_two_records_behind_is_refused() {
        let (_d, p) = log_with(2);
        let log = AuditLog::open(&p, Arc::new(Fixed)).unwrap();
        let stale = fs::read(head_path(&p)).unwrap();
        log.append(ev(2)).unwrap();
        log.append(ev(3)).unwrap();
        fs::write(head_path(&p), stale).unwrap();
        assert!(AuditLog::open(&p, Arc::new(Fixed)).is_err());
    }

    #[test]
    fn failed_write_is_taken_back_or_stops_the_log() {
        let (_d, p) = log_with(2);
        let l = AuditLog::open(&p, Arc::new(Fixed)).unwrap();
        let half = |f: &mut File, b: &[u8]| {
            f.write_all(&b[..b.len() / 2])?;
            Err(io::Error::other("disk full"))
        };
        assert!(l.append_with(ev(2), half).is_err());
        assert_eq!(
            AuditLog::verify(&p).unwrap().records,
            2,
            "partial line cut off"
        );
        l.append(ev(2)).unwrap();
        assert_eq!(AuditLog::verify(&p).unwrap().records, 3);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // cannot cut it off (read-only now): no further appends
            fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
            let root = OpenOptions::new().write(true).open(&p).is_ok(); // ignores the mode
            assert!(l.append_with(ev(3), half).is_err());
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
            if !root {
                assert!(l.append(ev(3)).is_err(), "poisoned");
            }
        }
    }

    #[test]
    fn atomic_write_removes_its_temp_file_on_failed_rename() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("book.json");
        fs::create_dir(&dest).unwrap();
        assert!(atomic_write(&dest, b"new").is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(dest.is_dir());
    }

    #[test]
    fn atomic_config_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        assert_eq!(load_config(&p).unwrap(), Config::default());
        save_config(&p, &Config::default()).unwrap();
        let legacy = fs::read_to_string(p.config.join("config.toml")).unwrap();
        assert!(!legacy.contains("mac_virtual_display"));
        assert!(load_config(&p).unwrap().mac_virtual_display);
        let c = Config {
            quic_port: 1,
            host_label: "x".into(),
            mac_virtual_display: false,
            theme: Theme::Dark,
            ..Config::default()
        };
        save_config(&p, &c).unwrap();
        assert_eq!(load_config(&p).unwrap(), c);
        assert!(!p.config.join("config.tmp").exists());
        fs::write(p.config.join("config.toml"), "quic_port = \"x\"").unwrap();
        assert!(load_config(&p).is_err());
    }

    #[test]
    fn device_key_stable_and_private() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        let a = load_or_create_device_key(&p).unwrap();
        assert_eq!(*a, *load_or_create_device_key(&p).unwrap());
        assert_ne!(*a, [0u8; 32]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key = p.data.join("device.key");
            let m = |x: &Path| fs::metadata(x).unwrap().permissions().mode() & 0o777;
            assert_eq!(m(&key), 0o600);
            assert_eq!(m(&p.data), 0o700);
            // SEC-LOCAL: the config folder too
            save_config(&p, &Config::default()).unwrap();
            assert_eq!(m(&p.config), 0o700);
            fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                load_or_create_device_key(&p),
                Err(StoreError::BadKey(_))
            ));
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&key, b"short").unwrap();
            assert!(matches!(
                load_or_create_device_key(&p),
                Err(StoreError::BadKey(_))
            ));
        }
    }

    #[test]
    fn profile_validated() {
        assert!(Paths::default_for("../x").is_err());
        assert!(Paths::default_for("").is_err());
    }
}
