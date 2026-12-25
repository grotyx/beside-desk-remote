//! B12-UPDATE: signed automatic updates (PLAN §12 #17). The feed is `latest.json` plus
//! `latest.json.sig`, a raw Ed25519 signature over its exact bytes by a key only the release PC
//! holds; the app pins the public half. Newer feeds also serve `latest.signed` (signature, then
//! the same bytes) as one object, read first. The signature is checked before the JSON is parsed;
//! a manifest past its signed `expires` is refused; only a newer `x.y.z` counts (never a
//! downgrade); a file only over https from the feed's own host, at most 300 MB, its size and
//! SHA-256 checked before it is used.
//!
//! Who installs: Windows, the BesideDesk service (SYSTEM, `rc::service`); Linux .deb, the root
//! `besidedesk-update.timer` running `besidedesk update apply`. Both wait while a session runs.
//! The window only checks (Settings → General) and, on Linux, starts the new binary once nothing
//! runs. macOS, .rpm and portable copies only show the new version and its download link.

use rc_core::HostStatus;
use rc_core::directory::from_hex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use tokio::sync::watch;

pub use rc_ui::UpdateStatus;
use rc_ui::{UpdateAction, UpdateActivity, UpdatePort, UpdateView};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Public builds' feed: Cloudflare R2, readable by anyone.
pub const PUBLIC_FEED: &str = "https://pub-d3f6b781913e40e0bf4cb5dcf281095b.r2.dev/stable/";
const PRIVATE_FEED: Option<&str> = option_env!("BESIDEDESK_PRIVATE_FEED");
/// A build with `BESIDEDESK_PRIVATE_FEED` set reads only that feed: the owner's own computers.
/// `h264` builds are private (H.264 is patent-pooled, PLAN §12 #15), so without it they have no
/// updates and never read the public feed.
/// `BESIDEDESK_UPDATE_URL` replaces either in debug and `test-feed` builds (still https, still
/// signed; see `TEST_FEED`).
pub const FEED: &str = match (PRIVATE_FEED, cfg!(feature = "h264")) {
    (Some(f), _) => f,
    (None, true) => "",
    (None, false) => PUBLIC_FEED,
};
/// Ed25519 public key `ge2aJHEV5wDvwCrQ/yjMboTVW0rXanAQ586REABg9YQ=` (base64).
pub const PUBLIC_KEY: [u8; 32] = [
    0x81, 0xed, 0x9a, 0x24, 0x71, 0x15, 0xe7, 0x00, 0xef, 0xc0, 0x2a, 0xd0, 0xff, 0x28, 0xcc, 0x6e,
    0x84, 0xd5, 0x5b, 0x4a, 0xd7, 0x6a, 0x70, 0x10, 0xe7, 0xce, 0x91, 0x10, 0x00, 0x60, 0xf5, 0x84,
];
const MAX_MANIFEST: u64 = 64 * 1024;
pub const MAX_FILE: u64 = 300 * 1024 * 1024;
pub const FIRST_CHECK: Duration = Duration::from_secs(30);
const EVERY: Duration = Duration::from_secs(6 * 3600);
const JITTER: Duration = Duration::from_secs(30 * 60);
/// An install waits for a session to end: look again this soon.
const BUSY_RETRY: Duration = Duration::from_secs(5 * 60);
/// How often the window looks at its own binary (Linux) and whether a check is due.
const TICK: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
pub struct Manifest {
    pub version: String,
    #[serde(default)]
    pub notes: String,
    pub files: BTreeMap<String, FileEntry>,
    /// Unix seconds after which the (signed) manifest is refused, so a mirror cannot keep
    /// serving an old one forever. Manifests from before 0.1.12 have none: this client refuses
    /// them (they stay for older clients, which read `latest.json`).
    #[serde(default)]
    pub expires: Option<u64>,
}

/// Refuses a manifest past its `expires`, or without one (`now`: Unix seconds): an old signed
/// manifest replayed by a mirror must not freeze this client on an old version.
pub fn fresh(m: &Manifest, now: u64) -> Result<(), String> {
    match m.expires {
        None => Err("the update manifest has no expiry (an old feed, or replayed)".into()),
        Some(e) if now >= e => Err(format!(
            "the update manifest expired {} h ago (the feed is stale or replayed)",
            (now - e) / 3600
        )),
        Some(_) => Ok(()),
    }
}

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

/// `x.y.z` only: no pre-release or build part.
pub fn parse_version(s: &str) -> Option<[u64; 3]> {
    let mut it = s.split('.').map(|p| {
        (!p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse().ok())
            .flatten()
    });
    let v = [it.next()??, it.next()??, it.next()??];
    it.next().is_none().then_some(v)
}

/// The signature over the exact bytes first, then the JSON.
pub fn verify(json: &[u8], sig: &[u8], key: &[u8; 32]) -> Result<Manifest, String> {
    let sig: &[u8; 64] = sig
        .try_into()
        .map_err(|_| "the signature is not 64 bytes")?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|e| e.to_string())?;
    key.verify_strict(json, &ed25519_dalek::Signature::from_bytes(sig))
        .map_err(|_| "the update manifest's signature does not verify".to_string())?;
    serde_json::from_slice(json).map_err(|e| format!("update manifest: {e}"))
}

/// The host (and port) of an https URL with nothing odd in it (no user part, no spaces).
fn https_host(url: &str) -> Option<&str> {
    let host = url
        .strip_prefix("https://")?
        .split(['/', '?', '#'])
        .next()?;
    let ok = !host.is_empty()
        && !host.contains(['@', '\\'])
        && !url.chars().any(|c| c.is_whitespace() || c.is_control());
    ok.then_some(host)
}

/// A file entry the app may download: https on the feed's host, 1 byte to 300 MB, a SHA-256.
pub fn file_ok(f: &FileEntry, feed: &str) -> Result<(), String> {
    let host = https_host(feed).ok_or_else(|| format!("{feed}: the feed is not https"))?;
    if https_host(&f.url).is_none_or(|h| !h.eq_ignore_ascii_case(host)) {
        return Err(format!("{}: not https on {host}", f.url));
    }
    if f.url.rsplit('/').next().is_none_or(|n| !file_name_ok(n)) {
        return Err(format!("{}: bad file name", f.url));
    }
    if f.size == 0 || f.size > MAX_FILE {
        return Err(format!("{}: size {} out of range", f.url, f.size));
    }
    if from_hex::<32>(&f.sha256).is_none() {
        return Err(format!("{}: bad sha256", f.url));
    }
    Ok(())
}

pub struct Offer {
    pub version: String,
    pub notes: String,
    /// None = this release has no file for this platform.
    pub file: Option<FileEntry>,
    /// The signed manifest's expiry, checked again right before installing.
    pub expires: Option<u64>,
}

/// A newer version than `current`, with this platform's file if it has one; None = not newer.
pub fn offer(
    m: Manifest,
    current: &str,
    feed: &str,
    platform: &str,
) -> Result<Option<Offer>, String> {
    let new = parse_version(&m.version).ok_or_else(|| format!("bad version {:?}", m.version))?;
    let cur = parse_version(current).ok_or_else(|| format!("bad version {current:?}"))?;
    if new <= cur {
        return Ok(None);
    }
    let file = m.files.get(platform).cloned();
    if let Some(f) = &file {
        file_ok(f, feed)?;
    }
    Ok(Some(Offer {
        version: m.version,
        notes: m.notes,
        file,
        expires: m.expires,
    }))
}

#[async_trait::async_trait]
pub trait Fetch: Send + Sync {
    /// The body of `url` into `out`; Err past `max` bytes.
    async fn get(&self, url: &str, max: u64, out: &mut (dyn Write + Send)) -> Result<(), String>;
}

pub struct Https;

#[async_trait::async_trait]
impl Fetch for Https {
    async fn get(&self, url: &str, max: u64, out: &mut (dyn Write + Send)) -> Result<(), String> {
        rc_transport::fetch::https_get(url, max, out).await
    }
}

/// What one round of an installing updater did.
#[derive(Debug, PartialEq, Eq)]
pub enum Round {
    Latest,
    /// A session or viewer window is open: the version waits.
    Busy(String),
    /// The installer runs.
    Started(String),
}

impl Round {
    pub fn line(&self) -> String {
        match self {
            Round::Latest => format!("{VERSION} is the latest version"),
            Round::Busy(v) => format!("{v} waits until no session or viewer window is open"),
            Round::Started(v) => format!("installing {v}"),
        }
    }
}

/// Where to look and with which key; [`Feed::real`] outside tests.
pub struct Feed<'a> {
    pub fetch: &'a dyn Fetch,
    /// Ends in `/`.
    pub url: String,
    pub key: [u8; 32],
    pub current: String,
    /// This copy's key in the manifest's `files` (see [`platform`]).
    pub platform: String,
}

/// `BESIDEDESK_UPDATE_URL` is read only by debug builds and `test-feed` builds (test packages):
/// in a release, whoever sets a service's environment must not choose its feed.
const TEST_FEED: bool = cfg!(debug_assertions) || cfg!(feature = "test-feed");
/// publish-update.sh checks this string in the packaged executable without running it.
const UPDATE_CHANNEL: &str = if PRIVATE_FEED.is_some() || cfg!(feature = "h264") || TEST_FEED {
    "BesideDesk-Update-Channel=private-v1"
} else {
    "BesideDesk-Update-Channel=public-v1"
};

impl Feed<'static> {
    pub fn real() -> Self {
        let url = std::env::var("BESIDEDESK_UPDATE_URL")
            .ok()
            .filter(|_| TEST_FEED)
            .unwrap_or_else(|| FEED.into());
        Self::at(&url)
    }

    /// The real feed's fetcher, key and platform, at `url`.
    pub fn at(url: &str) -> Self {
        Feed {
            fetch: &Https,
            url: format!("{}/", url.trim_end_matches('/')),
            key: PUBLIC_KEY,
            current: VERSION.into(),
            platform: platform().0,
        }
    }
}

#[derive(Default)]
pub(crate) struct CheckRetry {
    next: Option<Duration>,
    due: Option<Duration>,
}

impl CheckRetry {
    fn fetch_failed(&mut self) {
        let delay = self.next.unwrap_or(Duration::from_secs(5 * 60));
        self.due = Some(delay);
        self.next = Some((delay * 2).min(Duration::from_secs(60 * 60)));
    }

    pub(crate) fn take_delay(&mut self) -> Option<Duration> {
        self.due.take()
    }
}

impl Feed<'_> {
    /// `latest.signed` only (the 64-byte signature, then the manifest: one object, so never a
    /// new signature beside an old body). `latest.json` + `.sig` stay for older clients; falling
    /// back to them would let a mirror that hides `latest.signed` replay an old manifest.
    pub async fn check(&self) -> Result<Option<Offer>, String> {
        self.check_tracking(None).await
    }

    async fn check_tracking(
        &self,
        retry: Option<&mut CheckRetry>,
    ) -> Result<Option<Offer>, String> {
        let (mut sig, one) = (vec![], format!("{}latest.signed", self.url));
        let fetched = self.fetch.get(&one, MAX_MANIFEST + 64, &mut sig).await;
        if let Err(error) = fetched {
            if let Some(retry) = retry {
                retry.fetch_failed();
            }
            return Err(error);
        }
        if sig.len() <= 64 {
            return Err("latest.signed is too short".into());
        }
        let json = sig.split_off(64);
        let m = verify(&json, &sig, &self.key)?;
        fresh(&m, now_s())?;
        let result = offer(m, &self.current, &self.url, &self.platform)?;
        if let Some(retry) = retry {
            *retry = CheckRetry::default();
        }
        Ok(result)
    }

    /// Check; if there is a newer version and nothing is `busy` (again after the download):
    /// download it into `dir` (only the installing account may write there), verify it and
    /// `install` it. One round at a time per `dir` (`apply.lock`: the Linux timer and a manual
    /// `update apply`, or the Windows service and one, never share a download).
    pub async fn install_round(
        &self,
        dir: &Path,
        busy: &(dyn Fn() -> bool + Sync),
        install: &(dyn Fn(&Path) -> Result<(), String> + Sync),
    ) -> Result<Round, String> {
        self.install_round_tracking(dir, busy, install, None).await
    }

    pub(crate) async fn install_round_tracking(
        &self,
        dir: &Path,
        busy: &(dyn Fn() -> bool + Sync),
        install: &(dyn Fn(&Path) -> Result<(), String> + Sync),
        retry: Option<&mut CheckRetry>,
    ) -> Result<Round, String> {
        let lock = dir.join("apply.lock");
        let e = |e: std::io::Error| format!("{}: {e}", lock.display());
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock)
            .map_err(e)?;
        if lock.try_lock().is_err() {
            return Err("another update is being applied now".into());
        }
        let Some(o) = self.check_tracking(retry).await? else {
            return Ok(Round::Latest);
        };
        let file = o
            .file
            .ok_or_else(|| format!("{} has no file for {}", o.version, self.platform))?;
        if busy() {
            return Ok(Round::Busy(o.version));
        }
        prune(dir, None);
        let path = download(self.fetch, &file, dir).await?;
        if busy() {
            prune(dir, Some(&path));
            return Ok(Round::Busy(o.version)); // a session started during the download
        }
        // a long download may outlast the manifest: refused then, as at the check
        if let Some(e) = o.expires.filter(|&e| now_s() >= e) {
            let _ = std::fs::remove_file(&path);
            return Err(format!(
                "the update manifest expired during the download ({e})"
            ));
        }
        install(&path)?;
        Ok(Round::Started(o.version))
    }
}

/// Removes the packages earlier rounds left in `dir` (and `.part` files of one interrupted), all
/// but `keep`. Runs under `apply.lock`, so none of them is another round's.
fn prune(dir: &Path, keep: Option<&Path>) {
    for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = f.path();
        if Some(p.as_path()) != keep
            && p.extension()
                .is_some_and(|x| x == "msi" || x == "deb" || x == "part")
        {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Writes through, hashing, and refuses more than `size` bytes.
struct Checked {
    out: std::fs::File,
    hash: Sha256,
    n: u64,
    size: u64,
}

impl Write for Checked {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.n += b.len() as u64;
        if self.n > self.size {
            return Err(std::io::Error::other("larger than the manifest says"));
        }
        self.hash.update(b);
        self.out.write_all(b)?;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

fn file_name_ok(n: &str) -> bool {
    (1..=128).contains(&n.len())
        && !n.starts_with('.')
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+~".contains(&b))
}

/// `f` into `dir` under its URL's file name. Ok only with the manifest's size and SHA-256;
/// otherwise nothing is left behind.
pub async fn download(fetch: &dyn Fetch, f: &FileEntry, dir: &Path) -> Result<PathBuf, String> {
    let name = f
        .url
        .rsplit('/')
        .next()
        .filter(|n| file_name_ok(n))
        .ok_or_else(|| format!("{}: bad file name", f.url))?;
    let want = from_hex::<32>(&f.sha256).ok_or_else(|| format!("{}: bad sha256", f.url))?;
    // this call's own file: created new, never one another round has open
    let part = dir.join(format!("{name}.{}-{:x}.part", std::process::id(), jitter()));
    let dst = dir.join(name);
    let e = |e: std::io::Error| format!("{}: {e}", part.display());
    let out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part)
        .map_err(e)?;
    let r = async {
        let mut w = Checked {
            out,
            hash: Sha256::new(),
            n: 0,
            size: f.size,
        };
        fetch.get(&f.url, f.size, &mut w).await?;
        if w.n != f.size {
            return Err(format!("{}: {} bytes, not {}", f.url, w.n, f.size));
        }
        if w.hash.finalize().as_slice() != want {
            return Err(format!("{}: SHA-256 does not match the manifest", f.url));
        }
        w.out.sync_all().map_err(e)?;
        drop(w.out);
        std::fs::rename(&part, &dst).map_err(e)
    }
    .await;
    if r.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    r.map(|()| dst)
}

/// When to look again: soon while a session holds back an install, else every 6 h ± 30 min.
pub fn next_check(busy: bool, random: u64) -> Duration {
    if busy {
        return BUSY_RETRY;
    }
    EVERY - JITTER + Duration::from_secs(random % (2 * JITTER.as_secs()))
}

/// A random number for [`next_check`] (the std hasher's random keys; no RNG dependency).
pub fn jitter() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

/// Linux: `/proc/self/exe` of a binary the package manager replaced reads `<path> (deleted)`.
/// -> the path, where the new binary is.
pub fn replaced(link: &Path) -> Option<PathBuf> {
    let p = Path::new(link.to_str()?.strip_suffix(" (deleted)")?);
    p.is_absolute().then(|| p.to_owned())
}

/// Where the Linux packages install the binary.
pub const SYSTEM_EXE: &str = "/usr/bin/besidedesk";

/// Linux: a replaced binary is run (version, restart, viewers) only if it is the package's:
/// [`SYSTEM_EXE`], root's and writable by no group or other, in a folder likewise. Otherwise
/// whoever could write there would choose what the window runs next. `(uid, mode)` each.
pub fn trusted_exe(path: &Path, file: (u32, u32), dir: (u32, u32)) -> bool {
    let safe = |(uid, mode): (u32, u32)| uid == 0 && mode & 0o022 == 0;
    path == Path::new(SYSTEM_EXE) && safe(file) && safe(dir) && file.1 & 0o111 != 0
}

/// [`trusted_exe`] for the file on disk (a regular file, not a link).
#[cfg(unix)]
pub fn trusted_on_disk(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let meta = |p: &Path| std::fs::symlink_metadata(p).ok();
    let (Some(f), Some(d)) = (meta(path), path.parent().and_then(meta)) else {
        return false;
    };
    f.is_file() && d.is_dir() && trusted_exe(path, (f.uid(), f.mode()), (d.uid(), d.mode()))
}

#[cfg(not(unix))]
pub fn trusted_on_disk(_path: &Path) -> bool {
    false
}

/// The binary that replaced this one (`link` = `/proc/self/exe`), only if it is the package's.
pub fn replaced_exe(link: &Path) -> Option<PathBuf> {
    replaced(link).filter(|p| trusted_on_disk(p))
}

/// Linux: start the replaced binary only when that ends nothing: no session on this host, no
/// viewer window started from it.
pub fn restart_now(replaced: bool, sessions: usize, viewers: usize) -> bool {
    replaced && sessions == 0 && viewers == 0
}

/// The manifest key for this copy, and whether something installs updates here by itself (the
/// Windows service, the .deb's timer); otherwise the app only shows the download.
pub fn platform() -> (String, bool) {
    let arch = std::env::consts::ARCH;
    #[cfg(windows)]
    {
        // the service installs: the installed copy, the service registered (the MSI does it)
        let auto = rc_platform::win::installed_exe().is_ok()
            && rc_platform::win::service_running().is_some();
        (format!("windows-{arch}"), auto)
    }
    #[cfg(target_os = "linux")]
    {
        let system = crate::current_exe().is_ok_and(|e| e == Path::new(SYSTEM_EXE));
        if system && Path::new(DPKG_LIST).exists() {
            (format!("linux-{arch}-deb"), true)
        } else if system {
            (format!("linux-{arch}-rpm"), false) // the .rpm has no timer: notify only
        } else {
            (format!("linux-{arch}-deb"), false)
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        (format!("{}-{arch}", std::env::consts::OS), false)
    }
}

#[cfg(target_os = "linux")]
const DPKG_LIST: &str = "/var/lib/dpkg/info/besidedesk.list";
#[cfg(target_os = "linux")]
const CACHE: &str = "/var/cache/besidedesk";

/// The "updated" toast: true on the first start of a newer version than the one `file` names
/// (none recorded: false). Records `current`.
pub fn first_start_of(file: &Path, current: &str) -> bool {
    let last = std::fs::read_to_string(file).ok();
    let last = last.as_deref().map(str::trim);
    if last != Some(current) {
        let _ = file.parent().map(std::fs::create_dir_all);
        let _ = std::fs::write(file, current);
    }
    last.and_then(parse_version)
        .zip(parse_version(current))
        .is_some_and(|(l, c)| c > l)
}

pub fn just_updated(paths: &rc_store::Paths) -> bool {
    first_start_of(&paths.data.join("last-version"), VERSION)
}

/// The window's side: checks 30 s after start, then every 6 h, for Settings. Linux: notices the
/// package replaced this binary, and says `restart` while nothing runs (no session on `host`, no
/// viewer window in `viewers`); the window then closes and main starts the new binary.
pub fn watch_gui(
    rt: &tokio::runtime::Handle,
    host: watch::Receiver<HostStatus>,
    viewers: Arc<AtomicUsize>,
    updated: bool,
    allow_restart: bool,
) -> UpdatePort {
    let managed = platform().1;
    let automatic = managed.then(automatic_enabled);
    let mut view = UpdateView {
        automatic,
        held_days: gui_held_days(automatic, held_file),
        ..Default::default()
    };
    let (tx, rx) = watch::channel(view.clone());
    let (actions, mut requests) = tokio::sync::mpsc::channel(1);
    rt.spawn(async move {
        let feed = Feed::real();
        let mut due = tokio::time::Instant::now() + FIRST_CHECK;
        let mut retry = CheckRetry::default();
        let mut offer = None;
        #[cfg(target_os = "linux")]
        let mut installed: Option<String> = None;
        loop {
            let action = tokio::select! {
                _ = tokio::time::sleep_until(due.min(tokio::time::Instant::now() + TICK)) => None,
                action = requests.recv() => {
                    let Some(action) = action else { return };
                    Some(action)
                }
            };
            let current_automatic = managed.then(automatic_enabled);
            let held_days = gui_held_days(current_automatic, held_file);
            if current_automatic != view.automatic || held_days != view.held_days {
                view.automatic = current_automatic;
                view.held_days = held_days;
                if view.status != UpdateStatus::Unknown {
                    view.status = offer_status(offer.as_ref(), view.automatic);
                }
                publish(&tx, &view);
            }
            #[cfg(target_os = "linux")]
            {
                // only the package's binary (a copy elsewhere is never restarted into)
                let new = std::fs::read_link("/proc/self/exe")
                    .ok()
                    .and_then(|l| replaced_exe(&l));
                if let Some(exe) = new {
                    let version = installed.get_or_insert_with(|| version_of(&exe)).clone();
                    let restart = restart_now(
                        allow_restart,
                        host.borrow().sessions.len(),
                        viewers.load(std::sync::atomic::Ordering::SeqCst),
                    );
                    view.status = UpdateStatus::Installed { version, restart };
                    view.activity = UpdateActivity::Idle;
                    publish(&tx, &view);
                    due = tokio::time::Instant::now() + TICK;
                    continue;
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = (&host, &viewers, allow_restart);

            match action {
                Some(UpdateAction::SetAutomatic(enabled)) if managed => {
                    view.activity = UpdateActivity::Changing;
                    publish(&tx, &view);
                    view.activity = run_action(move || set_automatic(enabled)).await;
                    view.automatic = Some(automatic_enabled());
                    view.held_days = gui_held_days(view.automatic, held_file);
                    if view.status != UpdateStatus::Unknown {
                        view.status = offer_status(offer.as_ref(), view.automatic);
                    }
                }
                Some(UpdateAction::Install)
                    if managed && offer.as_ref().is_some_and(|o: &Offer| o.file.is_some()) =>
                {
                    view.activity = UpdateActivity::Installing;
                    publish(&tx, &view);
                    view.activity = run_action(install_now).await;
                    if view.activity == UpdateActivity::Idle {
                        due = tokio::time::Instant::now();
                        continue;
                    }
                }
                Some(UpdateAction::Check) | None => {
                    let manual = action.is_some();
                    if !manual && tokio::time::Instant::now() < due {
                        continue;
                    }
                    if manual {
                        view.activity = UpdateActivity::Checking;
                        publish(&tx, &view);
                    }
                    let checked = feed.check_tracking(Some(&mut retry)).await;
                    due = tokio::time::Instant::now()
                        + retry
                            .take_delay()
                            .unwrap_or_else(|| next_check(false, jitter()));
                    match checked {
                        Ok(found) => {
                            offer = found;
                            view.status = offer_status(offer.as_ref(), view.automatic);
                            view.activity = UpdateActivity::Idle;
                        }
                        Err(e) => {
                            offer = None;
                            view.status = UpdateStatus::Unknown;
                            if manual {
                                view.activity = UpdateActivity::Failed(e);
                            } else {
                                tracing::info!("update check failed: {e}");
                            }
                        }
                    }
                }
                _ => {}
            }
            publish(&tx, &view);
        }
    });
    UpdatePort {
        view: rx,
        actions,
        updated,
        hidden: Arc::new(false.into()),
    }
}

fn publish(tx: &watch::Sender<UpdateView>, view: &UpdateView) {
    tx.send_if_modified(|current| {
        if current == view {
            return false;
        }
        current.clone_from(view);
        true
    });
}

fn offer_status(offer: Option<&Offer>, automatic: Option<bool>) -> UpdateStatus {
    match offer {
        None => UpdateStatus::Latest,
        Some(o) if automatic == Some(true) && o.file.is_some() => UpdateStatus::Pending {
            version: o.version.clone(),
        },
        Some(o) => UpdateStatus::Available {
            version: o.version.clone(),
            url: o.file.as_ref().map(|f| f.url.clone()),
        },
    }
}

async fn run_action(
    action: impl FnOnce() -> Result<UpdateActivity, String> + Send + 'static,
) -> UpdateActivity {
    match tokio::task::spawn_blocking(action).await {
        Ok(Ok(activity)) => activity,
        Ok(Err(e)) => UpdateActivity::Failed(e),
        Err(e) => UpdateActivity::Failed(e.to_string()),
    }
}

#[cfg(any(windows, target_os = "linux"))]
const SESSION_BUSY_EXIT: u8 = 75;

#[cfg(windows)]
pub(crate) const SESSION_BUSY_REPLY: &str = "a remote session or viewer window is open";

#[cfg(any(windows, test))]
fn automatic_from_marker(path: &Path) -> bool {
    !path.exists()
}

#[cfg(windows)]
fn automatic_marker() -> Result<PathBuf, String> {
    rc_platform::win::install_dir()
        .map(|d| d.join("auto-update-off"))
        .map_err(|e| e.to_string())
}

#[cfg(windows)]
pub(crate) fn write_automatic(enabled: bool) -> Result<(), String> {
    let file = automatic_marker()?;
    if enabled {
        match std::fs::remove_file(file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.to_string()),
            _ => {}
        }
    } else {
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(file)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
const TIMER: &str = "besidedesk-update.timer";
#[cfg(target_os = "linux")]
const UPDATE_SERVICE: &str = "besidedesk-update-now.service";

#[cfg(windows)]
pub(crate) fn automatic_enabled() -> bool {
    automatic_marker().is_ok_and(|path| automatic_from_marker(&path))
}

#[cfg(target_os = "linux")]
fn automatic_enabled() -> bool {
    systemctl(&["show", "-p", "UnitFileState", "-p", "ActiveState", TIMER])
        .is_ok_and(|out| out.status.success() && timer_enabled(&out.stdout))
}

#[cfg(target_os = "linux")]
fn timer_enabled(properties: &[u8]) -> bool {
    let lines = || properties.split(|b| *b == b'\n');
    lines().any(|line| {
        matches!(
            line,
            b"UnitFileState=enabled" | b"UnitFileState=enabled-runtime"
        )
    }) && lines().any(|line| line == b"ActiveState=active")
}

#[cfg(not(any(windows, target_os = "linux")))]
fn automatic_enabled() -> bool {
    true
}

#[cfg(windows)]
fn set_automatic(enabled: bool) -> Result<UpdateActivity, String> {
    elevated_update(if enabled {
        "automatic on"
    } else {
        "automatic off"
    })
}

#[cfg(windows)]
fn install_now() -> Result<UpdateActivity, String> {
    elevated_update("request")
}

#[cfg(windows)]
fn elevated_update(command: &str) -> Result<UpdateActivity, String> {
    let (exe, _) = rc_platform::win::installed_exe()?;
    match rc_platform::win::run_elevated_wait(&exe, &format!("update {command}"))? {
        0 => Ok(UpdateActivity::Idle),
        code if code == u32::from(SESSION_BUSY_EXIT) => Ok(UpdateActivity::SessionBusy),
        code => Err(format!("the update command exited with code {code}")),
    }
}

#[cfg(target_os = "linux")]
fn systemctl(args: &[&str]) -> Result<std::process::Output, String> {
    std::process::Command::new("/usr/bin/systemctl")
        .args(args)
        .output()
        .map_err(|e| format!("systemctl: {e}"))
}

#[cfg(target_os = "linux")]
fn systemctl_error(out: &std::process::Output) -> String {
    let err = String::from_utf8_lossy(&out.stderr);
    if err.trim().is_empty() {
        format!("systemctl: {}", out.status)
    } else {
        err.trim().to_owned()
    }
}

#[cfg(target_os = "linux")]
fn set_automatic(enabled: bool) -> Result<UpdateActivity, String> {
    let run = |args: &[&str]| {
        let out = systemctl(args)?;
        out.status
            .success()
            .then_some(())
            .ok_or_else(|| systemctl_error(&out))
    };
    if enabled {
        run(&["unmask", TIMER])?;
        run(&["enable", "--now", TIMER])?;
    } else {
        run(&["mask", "--now", TIMER])?;
    }
    Ok(UpdateActivity::Idle)
}

#[cfg(target_os = "linux")]
fn install_now() -> Result<UpdateActivity, String> {
    // systemctl reports any failed start as an error. Distinguish a session refusal from
    // authorization failures and stale results by checking that a fresh service run took place.
    let state = || {
        systemctl(&[
            "show",
            "-p",
            "ExecMainStartTimestampMonotonic",
            "-p",
            "ExecMainStatus",
            UPDATE_SERVICE,
        ])
        .ok()
        .map(|o| o.stdout)
    };
    let before = state();
    let result = systemctl(&["start", UPDATE_SERVICE])?;
    if result.status.success() {
        return Ok(UpdateActivity::Idle);
    }
    if let (Some(before), Some(after)) = (before, state()) {
        let timestamp = |s: &[u8]| {
            s.split(|b| *b == b'\n')
                .find_map(|line| line.strip_prefix(b"ExecMainStartTimestampMonotonic="))
                .map(<[u8]>::to_vec)
        };
        let busy = format!("ExecMainStatus={SESSION_BUSY_EXIT}");
        if timestamp(&before) != timestamp(&after)
            && after
                .split(|b| *b == b'\n')
                .any(|line| line == busy.as_bytes())
        {
            return Ok(UpdateActivity::SessionBusy);
        }
    }
    Err(systemctl_error(&result))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn set_automatic(_: bool) -> Result<UpdateActivity, String> {
    unreachable!("only platforms with a privileged updater expose this action")
}

#[cfg(not(any(windows, target_os = "linux")))]
fn install_now() -> Result<UpdateActivity, String> {
    unreachable!("only platforms with a privileged updater expose this action")
}

/// The replaced binary's `besidedesk --version`; "?" if it does not say or is not the package's.
#[cfg(target_os = "linux")]
fn version_of(exe: &Path) -> String {
    if !trusted_on_disk(exe) {
        return "?".into(); // checked again right before running it
    }
    std::process::Command::new(exe)
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.split_whitespace().nth(1).map(str::to_owned)) // "besidedesk 0.1.3 (h264)"
        .filter(|v| parse_version(v).is_some())
        .unwrap_or_else(|| "?".into())
}

/// Linux: every process with a session or a viewer window holds a shared lock on this file
/// (any user may open it: 0644, made by the package's postinst); the root updater installs only
/// while it could take an exclusive one. As with `win::Busy`, a process that holds it forever
/// only delays updates. The kernel lets go when the process ends.
#[cfg(target_os = "linux")]
pub const BUSY_FILE: &str = "/var/lib/besidedesk/busy";

/// Held while this process has a session or a viewer window (`win::Busy` on Windows).
pub struct Busy(#[allow(dead_code)] Box<dyn Send>);

impl Busy {
    /// None = not taken (no busy file yet; the updater then counts as busy itself).
    #[allow(clippy::let_and_return)]
    pub fn hold() -> Option<Busy> {
        #[cfg(windows)]
        let b = rc_platform::win::Busy::hold().map(|b| Busy(Box::new(b)));
        #[cfg(target_os = "linux")]
        let b = hold_at(Path::new(BUSY_FILE)).map(|f| Busy(Box::new(f)));
        #[cfg(not(any(windows, target_os = "linux")))]
        let b = None;
        b
    }
}

/// The shared lock on `path`.
pub fn hold_at(path: &Path) -> Option<std::fs::File> {
    let f = std::fs::File::open(path).ok()?;
    f.try_lock_shared().is_ok().then_some(f)
}

/// Someone holds `path` shared (or it cannot be checked). A missing file is made (0644, root's
/// folder) and counts as busy this once: a process may have found none to hold.
pub fn anyone_busy_at(path: &Path) -> bool {
    idle_hold(path).is_none()
}

/// The exclusive lock on `path` when nobody holds it shared: kept through the install, so no
/// session or viewer window takes a hold in between (`anyone_busy_at` for the rest).
pub fn idle_hold(path: &Path) -> Option<std::fs::File> {
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o644);
            let _ = path.parent().map(std::fs::create_dir_all);
            let _ = o.open(path);
            return None;
        }
        Err(_) => return None,
    };
    f.try_lock().is_ok().then_some(f)
}

/// Holds [`Busy`] while this host has a session, so the updater waits. A hold not taken is
/// tried again every minute while the session lasts.
pub async fn hold_busy(mut st: watch::Receiver<HostStatus>) {
    let mut held = None;
    loop {
        let on = !st.borrow_and_update().sessions.is_empty();
        if on != held.is_some() {
            held = on.then(Busy::hold).flatten();
        }
        let retry = on && held.is_none();
        let changed = if retry {
            match tokio::time::timeout(Duration::from_secs(60), st.changed()).await {
                Ok(r) => r,
                Err(_) => Ok(()), // look again
            }
        } else {
            st.changed().await
        };
        if changed.is_err() {
            return;
        }
    }
}

/// Updates held back as busy this long are reported loudly: any local process may hold the busy
/// lock forever, which would otherwise keep security updates out without a word.
const HELD_WARN_S: u64 = 7 * 24 * 3600;

/// Since when the updater has been held back as busy (Unix seconds): written by the updater
/// (root / SYSTEM) where users read it but cannot write (`update check` shows it).
#[cfg(target_os = "linux")]
pub fn held_file() -> Option<PathBuf> {
    Some(PathBuf::from("/var/lib/besidedesk/held-since"))
}

#[cfg(windows)]
pub fn held_file() -> Option<PathBuf> {
    rc_platform::win::install_dir()
        .ok()
        .map(|d| d.join("update-held-since.txt"))
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn held_file() -> Option<PathBuf> {
    None
}

fn held_since(file: &Path, now: u64) -> Option<u64> {
    let s = std::fs::read_to_string(file).ok()?;
    s.trim().parse().ok().filter(|&s| s <= now)
}

fn gui_held_days(
    automatic: Option<bool>,
    file: impl FnOnce() -> Option<std::path::PathBuf>,
) -> Option<u64> {
    let now = now_s();
    let file = (automatic == Some(true)).then(file).flatten()?;
    held_days(held_since(&file, now)?, now)
}

fn held_days(since: u64, now: u64) -> Option<u64> {
    let held = now.saturating_sub(since);
    (held >= HELD_WARN_S).then_some(held / 86400)
}

/// The warning once updates have waited `HELD_WARN_S` since `since`.
fn held_warning(since: u64, now: u64) -> Option<String> {
    held_days(since, now).map(|days| {
        format!(
            "WARNING: updates (security fixes too) have been held back for {} days because a \
             session or viewer window seems open. If none is, another process is holding the \
             update lock: find and end it, or install the update by hand",
            days
        )
    })
}

/// When updates were first seen held back in this process (see `note_held`).
static HELD_FIRST: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

/// Records in `file` since when rounds have been held back as busy (a round that was not
/// clears it) -> the warning once that is `HELD_WARN_S` ago, also logged.
pub fn note_held(file: &Path, r: &Result<Round, String>, now: u64) -> Option<String> {
    match r {
        Ok(Round::Busy(_)) => {
            // the first time seen held, also kept here: a file that cannot be written must not
            // restart the count every round (the Windows service lives across rounds)
            let mut first = HELD_FIRST.lock().unwrap_or_else(|e| e.into_inner());
            let since = held_since(file, now).or(*first).unwrap_or_else(|| {
                if let Err(e) = std::fs::write(file, format!("{now}\n")) {
                    tracing::warn!("update: {}: {e}", file.display());
                }
                now
            });
            *first = Some(since);
            let w = held_warning(since, now);
            if let Some(w) = &w {
                tracing::warn!("{w}");
            }
            w
        }
        Ok(_) => {
            let _ = std::fs::remove_file(file);
            *HELD_FIRST.lock().unwrap_or_else(|e| e.into_inner()) = None;
            None
        }
        Err(_) => None,
    }
}

const USAGE: &str = "usage: besidedesk update channel | check | apply | verify <latest.json> <latest.json.sig> [--feed URL]";

/// `besidedesk update channel|check|apply|verify`.
pub fn cli(args: &[String]) -> Result<ExitCode, String> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a[..] {
        ["channel"] => {
            println!("{UPDATE_CHANNEL}");
            Ok(ExitCode::SUCCESS)
        }
        ["check"] => check_cmd(),
        #[cfg(target_os = "linux")]
        ["apply"] => apply_linux_cmd(true),
        #[cfg(not(target_os = "linux"))]
        ["apply"] => print_round(apply()),
        #[cfg(target_os = "linux")]
        ["apply", "--now"] => apply_linux_cmd(false),
        #[cfg(windows)]
        ["request"] => request_windows_update(rc_platform::ipc::AdminUpdate::Install),
        #[cfg(windows)]
        ["automatic", "on"] => request_windows_update(rc_platform::ipc::AdminUpdate::AutomaticOn),
        #[cfg(windows)]
        ["automatic", "off"] => request_windows_update(rc_platform::ipc::AdminUpdate::AutomaticOff),
        ["verify", json, sig] => verify_cmd(json, sig, &Feed::real().url),
        ["verify", json, sig, "--feed", feed] => verify_cmd(json, sig, &Feed::at(feed).url),
        _ => Err(USAGE.into()),
    }
}

#[cfg(windows)]
fn request_windows_update(update: rc_platform::ipc::AdminUpdate) -> Result<ExitCode, String> {
    rc_platform::win::installed_exe()?;
    let req = rc_platform::ipc::AdminRequest {
        password: String::new(),
        off: false,
        update: update as i32,
    };
    match runtime()?.block_on(rc_platform::win::admin_request(&req)) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) if e == SESSION_BUSY_REPLY => Ok(ExitCode::from(SESSION_BUSY_EXIT)),
        Err(e) => Err(e),
    }
}

fn print_round(r: Result<Round, String>) -> Result<ExitCode, String> {
    if automatic_enabled()
        && let Some(w) = held_file().and_then(|f| note_held(&f, &r, now_s()))
    {
        eprintln!("{w}");
    }
    println!("{}", r?.line());
    Ok(ExitCode::SUCCESS)
}

#[cfg(target_os = "linux")]
fn apply_linux_cmd(automatic: bool) -> Result<ExitCode, String> {
    let round = apply(automatic)?;
    let Some(round) = round else {
        println!("automatic updates are off");
        return Ok(ExitCode::SUCCESS);
    };
    if automatic {
        print_round(Ok(round))
    } else {
        println!("{}", round.line());
        Ok(if matches!(round, Round::Busy(_)) {
            ExitCode::from(SESSION_BUSY_EXIT)
        } else {
            ExitCode::SUCCESS
        })
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Runtime::new().map_err(|e| e.to_string())
}

fn check_cmd() -> Result<ExitCode, String> {
    let (platform, auto) = platform();
    let auto = auto && automatic_enabled();
    println!("installed: {VERSION} ({platform})");
    let Some(o) = runtime()?.block_on(Feed::real().check())? else {
        println!("latest:    {VERSION}, up to date");
        return Ok(ExitCode::SUCCESS);
    };
    println!("latest:    {}", o.version);
    match (o.file, auto) {
        (None, _) => println!("this release has no file for {platform}"),
        (Some(_), true) => println!(
            "this computer installs it by itself while no one is connected ({})",
            if cfg!(windows) {
                "the BesideDesk service"
            } else {
                "besidedesk-update.timer"
            }
        ),
        (Some(f), false) => println!("download:  {}", f.url),
    }
    let now = now_s();
    if auto
        && let Some(w) = held_file()
            .and_then(|f| held_since(&f, now))
            .and_then(|s| held_warning(s, now))
    {
        println!("{w}");
    }
    if !o.notes.is_empty() {
        // feed text: no terminal escapes or bidi tricks reach the terminal
        println!("notes:     {}", rc_proto::sanitize_text(&o.notes, 2000));
    }
    Ok(ExitCode::SUCCESS)
}

/// The release script's check: signed by the key this app pins, not expired, every file one the
/// app takes from `feed` (`--feed`, else the feed this build reads). Only a check: `--feed`
/// changes nothing the app trusts.
fn verify_cmd(json: &str, sig: &str, feed: &str) -> Result<ExitCode, String> {
    let read = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
    let m = verify(&read(json)?, &read(sig)?, &PUBLIC_KEY)?;
    parse_version(&m.version).ok_or_else(|| format!("bad version {:?}", m.version))?;
    fresh(&m, now_s())?;
    println!(
        "signature ok (the key this app pins); version {}; expires {}",
        m.version,
        m.expires.map_or("never".into(), |e| format!(
            "in {} h",
            e.saturating_sub(now_s()) / 3600
        ))
    );
    for (k, f) in &m.files {
        file_ok(f, feed)?;
        println!("  {k}: {} ({} bytes)", f.url, f.size);
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(windows)]
fn apply() -> Result<Round, String> {
    crate::service::update_apply()
}

/// Linux .deb, root (`besidedesk-update.service`): downloads into root's own folder and
/// installs with apt-get. Replacing /usr/bin/besidedesk leaves running windows and sessions
/// alone; each window restarts itself once nothing runs.
#[cfg(target_os = "linux")]
fn apply(automatic: bool) -> Result<Option<Round>, String> {
    if !rustix::process::geteuid().is_root() {
        return Err("run as root (besidedesk-update.service does)".into());
    }
    if !platform().1 {
        return Err(
            "this copy is not the installed .deb: update it the way it was installed".into(),
        );
    }
    if automatic && !automatic_enabled() {
        return Ok(None);
    }
    let dir = Path::new(CACHE);
    root_only_dir(dir)?;
    // Check before downloading, then hold the exclusive busy lock through apt.
    let held = std::sync::Mutex::new(None);
    let checks = AtomicUsize::new(0);
    let busy = || {
        if automatic && !automatic_enabled() {
            return true;
        }
        if checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            return anyone_busy_at(Path::new(BUSY_FILE));
        }
        let mut h = held.lock().unwrap_or_else(|e| e.into_inner());
        if h.is_none() {
            *h = idle_hold(Path::new(BUSY_FILE));
        }
        h.is_none()
    };
    let round = runtime()?.block_on(Feed::real().install_round(dir, &busy, &apt_install))?;
    if automatic && matches!(round, Round::Busy(_)) && !automatic_enabled() {
        return Ok(None);
    }
    Ok(Some(round))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn apply() -> Result<Round, String> {
    Err(
        "this computer does not install updates itself: `besidedesk update check` shows the \
         download (a replaced macOS app loses its screen recording and accessibility permissions)"
            .into(),
    )
}

/// Made 0700, or an existing folder only if root owns it and nobody else may use it.
#[cfg(target_os = "linux")]
fn root_only_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let e = |e: std::io::Error| format!("{}: {e}", dir.display());
    if let Err(x) = std::fs::DirBuilder::new().mode(0o700).create(dir)
        && x.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(e(x));
    }
    let m = std::fs::symlink_metadata(dir).map_err(e)?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o077 != 0 {
        return Err(format!(
            "{}: not a folder only root may use; refused",
            dir.display()
        ));
    }
    Ok(())
}

/// apt-get, not dpkg -i: a new version may need a new dependency. The download goes after.
#[cfg(target_os = "linux")]
fn apt_install(deb: &Path) -> Result<(), String> {
    if deb.extension().is_none_or(|x| x != "deb") {
        return Err(format!("{}: not a .deb", deb.display()));
    }
    let st = std::process::Command::new("/usr/bin/apt-get")
        .args(["install", "-y", "-q"])
        .arg(deb)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .status();
    let _ = std::fs::remove_file(deb);
    match st {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("apt-get install: {s}")),
        Err(e) => Err(format!("apt-get: {e}")),
    }
}

#[cfg(test)]
mod tests;
