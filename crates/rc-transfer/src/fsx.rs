//! File-system helpers: never follow a symlink, never overwrite, check free space.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Marks a directory as owned by BesideDesk clipboard staging (`<base>/.besidedesk-clip`).
pub(crate) const CLIP_MARKER: &str = ".besidedesk-clip";

fn no_follow(o: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // open the reparse point itself; the is_file check below then rejects it
        o.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    o
}

fn regular(f: File) -> io::Result<File> {
    let t = f.metadata()?.file_type();
    if t.is_file() && !t.is_symlink() {
        Ok(f)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ))
    }
}

/// Sender side: a regular file, not through a symlink (final component).
pub(crate) fn open_read(p: &Path) -> io::Result<File> {
    if std::fs::symlink_metadata(p)?.file_type().is_symlink() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "symlink"));
    }
    regular(no_follow(OpenOptions::new().read(true)).open(p)?)
}

/// Receiver side: create or reopen a partial file (no truncation: it may be resumed).
pub(crate) fn open_part(p: &Path) -> io::Result<File> {
    regular(no_follow(OpenOptions::new().read(true).write(true).create(true)).open(p)?)
}

/// `part` becomes `dir/name`, or `name (2)`… if taken. The target is reserved with create_new
/// (fails on any existing entry, symlinks included), then replaced by the rename. The file is
/// marked as downloaded first, so the OS warns before it is opened or run.
pub(crate) fn save_unique(part: &Path, dir: &Path, name: &str) -> io::Result<String> {
    if let Err(e) = mark_downloaded(part) {
        tracing::warn!("received file not marked as downloaded: {e}");
    }
    for n in 1..=999 {
        let cand = if n == 1 {
            name.to_owned()
        } else {
            crate::name::numbered(name, n)
        };
        let target: PathBuf = dir.join(&cand);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
        {
            Ok(file) => {
                drop(file);
                return match std::fs::rename(part, &target) {
                    Ok(()) => Ok(cand),
                    Err(e) => {
                        let _ = std::fs::remove_file(&target);
                        Err(e)
                    }
                };
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free name"))
}

/// Sender: the `levels` folders above `p` (a sent folder's subfolders, then the folder itself)
/// are still plain folders, not links swapped in since the walk.
pub(crate) fn plain_parents(p: &Path, levels: usize) -> io::Result<()> {
    for a in p.ancestors().skip(1).take(levels) {
        if !std::fs::symlink_metadata(a)?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a plain folder",
            ));
        }
    }
    Ok(())
}

/// Receiver: `dir/sub` ('/'-separated), each folder created if missing and checked to be a
/// plain folder (not a link or junction a local process put there) before going below it.
/// `symlink_metadata().is_dir()` is false for symlinks and (Windows) junctions.
pub(crate) fn plain_dirs(dir: &Path, sub: &str) -> io::Result<PathBuf> {
    let mut p = dir.to_owned();
    for c in sub.split('/') {
        p.push(c);
        match std::fs::create_dir(&p) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        if !std::fs::symlink_metadata(&p)?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a plain folder",
            ));
        }
    }
    Ok(p)
}

/// A new, empty folder `dir/name`, or `name (2)`… if taken (an existing entry is never reused).
pub(crate) fn create_unique_dir(dir: &Path, name: &str) -> io::Result<String> {
    std::fs::create_dir_all(dir)?;
    for n in 1..=999 {
        let cand = if n == 1 {
            name.to_owned()
        } else {
            crate::name::numbered(name, n)
        };
        match std::fs::create_dir(dir.join(&cand)) {
            Ok(()) => return Ok(cand),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free name"))
}

/// Sender: `p` is an ordinary absolute local path (no relative URI authority, no `.`/`..`, and on
/// Windows a drive path rather than UNC or device namespace).
pub(crate) fn plain_local_path(p: &Path) -> bool {
    if !p.is_absolute() {
        return false;
    }
    for c in p.components() {
        match c {
            Component::CurDir | Component::ParentDir => return false,
            #[cfg(windows)]
            Component::Prefix(pre) => {
                use std::path::Prefix;
                if !matches!(pre.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

#[cfg(target_os = "macos")]
fn is_macos_root_system_link(a: &Path, m: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    m.file_type().is_symlink()
        && a.parent() == Some(Path::new("/"))
        && m.uid() == 0
        && std::fs::metadata(a).is_ok_and(|t| t.is_dir())
}

/// Checks every existing component of `p` (from `/` or drive root up to `p`) is a plain folder,
/// never a symlink, file, or Windows junction. Missing trailing components are allowed.
pub(crate) fn plain_existing_ancestors(p: &Path) -> io::Result<()> {
    for a in p.ancestors() {
        match std::fs::symlink_metadata(a) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(m) => {
                #[cfg(target_os = "macos")]
                if is_macos_root_system_link(a, &m) {
                    continue;
                }
                if !m.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "path or ancestor is not a plain folder",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Sender: every parent ancestor above an existing path `p` must already exist as a plain folder
/// (rejecting selections reached through symlinked or junctioned parent directories).
pub(crate) fn plain_parent_ancestors(p: &Path) -> io::Result<()> {
    let parent = p
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent folder"))?;
    for a in parent.ancestors() {
        let m = std::fs::symlink_metadata(a)?;
        #[cfg(target_os = "macos")]
        if is_macos_root_system_link(a, &m) {
            continue;
        }
        if !m.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ancestor is not a plain folder",
            ));
        }
    }
    Ok(())
}

/// Capability check for `TransferConfig::clip_dir`: local path whose existing ancestors (and
/// `base` itself if present) are plain folders, without creating directories prematurely.
pub(crate) fn stage_base_usable(base: &Path) -> bool {
    plain_local_path(base) && plain_existing_ancestors(base).is_ok()
}

/// Recognize stage paths even when the clipboard uses an alias or another profile's root.
pub(crate) fn is_staged_path(p: &Path) -> bool {
    if !std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() || m.is_file()) {
        return false;
    }
    let Ok(path) = p.canonicalize() else {
        return false;
    };
    let hex = |s: &str, len| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
    path.ancestors().any(|stage| {
        let Some(proc) = stage.parent() else {
            return false;
        };
        let Some((pid, nonce)) = proc
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix("p-"))
            .and_then(|s| s.split_once('-'))
        else {
            return false;
        };
        pid.parse::<u32>().is_ok()
            && hex(nonce, 16)
            && stage
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| hex(name, 32))
            && stage.is_dir()
            && proc.parent().is_some_and(|base| {
                std::fs::symlink_metadata(base.join(CLIP_MARKER)).is_ok_and(|m| m.is_file())
            })
    })
}

#[derive(Default)]
struct ProcStagePool {
    swept: bool,
    /// Most recent OS clipboard selection and earliest time its source may be removed.
    published: Option<(PathBuf, Option<std::time::Instant>)>,
    superseded_clip: std::collections::VecDeque<(PathBuf, std::time::Instant)>,
    /// Includes active, published, retained and deleting stages until removal succeeds.
    reservations: std::collections::BTreeMap<String, StageSize>,
}

// shortcut: OS clipboard paste completion is unavailable, keep a grace period until platforms can report it.
const CLIP_PRESSURE_GRACE: Duration = Duration::from_secs(30);
const DROP_STAGE_RETENTION: Duration = Duration::from_secs(30 * 60);
const STAGE_ENTRY_BYTES: u64 = 4096;
const STAGE_INODE_RESERVE: u64 = 1024;

#[derive(Clone, Copy)]
pub(crate) struct StageSize {
    materialized: bool,
    charged_bytes: u64,
    entries: u64,
}

impl StageSize {
    pub(crate) fn new(payload: u64, entries: u64) -> Self {
        // Stage directory, partial directory and temporary commit name.
        let entries = entries.saturating_add(3);
        Self {
            materialized: false,
            entries,
            charged_bytes: payload.saturating_add(entries.saturating_mul(STAGE_ENTRY_BYTES)),
        }
    }
}

struct StageCapacity {
    bytes: u64,
    inodes: Option<u64>,
}

impl StageCapacity {
    fn available(dir: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let s = rustix::fs::statvfs(dir)?;
            Ok(Self {
                bytes: s.f_bavail.saturating_mul(s.f_frsize),
                inodes: (s.f_files != 0).then_some(s.f_favail),
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                bytes: free_space(dir)?,
                inodes: None,
            })
        }
    }

    fn require(&self, charged_bytes: u64, entries: u64) -> io::Result<()> {
        if self.bytes < charged_bytes {
            return Err(io::Error::other("insufficient staging space"));
        }
        if self
            .inodes
            .is_some_and(|n| n < entries.saturating_add(STAGE_INODE_RESERVE))
        {
            return Err(io::Error::other("insufficient staging inodes"));
        }
        Ok(())
    }
}

pub(crate) fn check_stage_space(dir: &Path, entries: u64, other_bytes: u64) -> io::Result<()> {
    StageCapacity::available(dir)?.require(
        other_bytes.saturating_add(entries.saturating_mul(STAGE_ENTRY_BYTES)),
        entries,
    )
}

fn stage_pools()
-> std::sync::MutexGuard<'static, std::collections::BTreeMap<PathBuf, ProcStagePool>> {
    static POOLS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::BTreeMap<PathBuf, ProcStagePool>>,
    > = std::sync::OnceLock::new();
    POOLS
        .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn proc_dir_name() -> &'static str {
    static PROC: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PROC.get_or_init(|| {
        let mut b = [0u8; 8];
        let _ = getrandom::fill(&mut b);
        let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
        format!("p-{}-{hex}", std::process::id())
    })
}

#[cfg(unix)]
struct VerifiedBase {
    base_fd: std::os::fd::OwnedFd,
}

#[cfg(unix)]
fn open_verified_base(base: &Path, create: bool) -> io::Result<VerifiedBase> {
    use rustix::fs::{CWD, Mode, OFlags, fchmod, mkdirat, openat};
    if !plain_local_path(base) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staging base is not a local path",
        ));
    }
    plain_existing_ancestors(base)?;
    let mut existing = base;
    let mut missing = Vec::new();
    while std::fs::symlink_metadata(existing).is_err() {
        if !create {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        let name = existing
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad base"))?;
        missing.push(name);
        existing = existing
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad base"))?;
    }
    missing.reverse();
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let mut cur = openat(CWD, existing, dir_flags, Mode::empty())?;
    for comp in missing {
        match mkdirat(&cur, comp, Mode::from_raw_mode(0o700)) {
            Ok(()) => {}
            Err(e) if e == rustix::io::Errno::EXIST => {}
            Err(e) => return Err(e.into()),
        }
        cur = openat(&cur, comp, dir_flags, Mode::empty())?;
    }
    if create {
        // Applied to the verified no-follow directory fd: never follows a symlink and fails with
        // EPERM if owned by another user.
        fchmod(&cur, Mode::from_raw_mode(0o700))?;
        let _ = openat(
            &cur,
            CLIP_MARKER,
            OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o600),
        )?;
    } else {
        let _ = openat(
            &cur,
            CLIP_MARKER,
            OFlags::RDONLY | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
    }
    Ok(VerifiedBase { base_fd: cur })
}

#[cfg(windows)]
fn ensure_verified_base_win(base: &Path, create: bool) -> io::Result<()> {
    if !plain_local_path(base) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staging base is not a local path",
        ));
    }
    plain_existing_ancestors(base)?;
    if !create {
        if !std::fs::symlink_metadata(base).is_ok_and(|m| m.is_dir())
            || !std::fs::symlink_metadata(base.join(CLIP_MARKER)).is_ok_and(|m| m.is_file())
        {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        return Ok(());
    }
    let mut existing = base;
    let mut missing = Vec::new();
    while std::fs::symlink_metadata(existing).is_err() {
        let name = existing
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad base"))?;
        missing.push(name);
        existing = existing
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad base"))?;
    }
    missing.reverse();
    let mut cur = existing.to_path_buf();
    for comp in missing {
        cur.push(comp);
        match std::fs::create_dir(&cur) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        if !std::fs::symlink_metadata(&cur)?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a plain folder",
            ));
        }
    }
    let _ = no_follow(OpenOptions::new().write(true).create(true)).open(base.join(CLIP_MARKER))?;
    Ok(())
}

struct StageDirInner {
    base: PathBuf,
    name: String,
    path: PathBuf,
    #[cfg(unix)]
    dir_fd: std::os::fd::OwnedFd,
    committed: std::sync::atomic::AtomicBool,
}

impl Drop for StageDirInner {
    fn drop(&mut self) {
        if !self.committed.load(std::sync::atomic::Ordering::SeqCst) {
            remove_stage_bg(self.path.clone());
        }
    }
}

/// Pinned handle and reservation for one `<base>/<proc>/<name>` staging directory.
/// Dropping the last clone before `commit_stage_dir` automatically releases its reservation and
/// removes the uncommitted directory.
#[derive(Clone)]
pub(crate) struct StageDir {
    inner: std::sync::Arc<StageDirInner>,
}

impl StageDir {
    pub fn base(&self) -> &Path {
        &self.inner.base
    }

    pub fn name(&self) -> &str {
        &self.inner.name
    }

    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    fn mark_committed(&self) {
        self.inner
            .committed
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Exclusively creates a declared relative directory (`AlreadyExists` fails so filesystem
    /// aliases never merge silently). Parent directories must already exist.
    pub fn mkdir_exclusive(&self, rel: &str) -> io::Result<()> {
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags, mkdirat, openat};
            let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
            let (parent_fd, leaf) = match rel.rsplit_once('/') {
                None => (None, rel),
                Some((parents, leaf)) => {
                    let mut cur: Option<std::os::fd::OwnedFd> = None;
                    for comp in parents.split('/') {
                        let next = match &cur {
                            None => openat(&self.inner.dir_fd, comp, dir_flags, Mode::empty())?,
                            Some(fd) => openat(fd, comp, dir_flags, Mode::empty())?,
                        };
                        cur = Some(next);
                    }
                    (cur, leaf)
                }
            };
            match &parent_fd {
                None => mkdirat(&self.inner.dir_fd, leaf, Mode::from_raw_mode(0o700))?,
                Some(fd) => mkdirat(fd, leaf, Mode::from_raw_mode(0o700))?,
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            if !std::fs::symlink_metadata(&self.inner.path)?.is_dir() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad stage"));
            }
            let mut p = self.inner.path.clone();
            let leaf = match rel.rsplit_once('/') {
                None => rel,
                Some((parents, leaf)) => {
                    for comp in parents.split('/') {
                        p.push(comp);
                        if !std::fs::symlink_metadata(&p)?.is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "missing parent folder",
                            ));
                        }
                    }
                    leaf
                }
            };
            std::fs::create_dir(p.join(leaf))
        }
    }

    /// Opens/creates `.partial/<id>.part` relative to the pinned stage directory.
    pub fn open_part(&self, id: u32) -> io::Result<PathBuf> {
        let fname = format!("{id}.part");
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags, mkdirat, openat};
            match mkdirat(
                &self.inner.dir_fd,
                crate::files::PARTIAL_DIR,
                Mode::from_raw_mode(0o700),
            ) {
                Ok(()) => {}
                Err(e) if e == rustix::io::Errno::EXIST => {}
                Err(e) => return Err(e.into()),
            }
            let pdir = openat(
                &self.inner.dir_fd,
                crate::files::PARTIAL_DIR,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                Mode::empty(),
            )?;
            let fd = openat(
                &pdir,
                &fname,
                OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW,
                Mode::from_raw_mode(0o600),
            )?;
            let _ = regular(File::from(fd))?;
            Ok(self.inner.path.join(crate::files::PARTIAL_DIR).join(fname))
        }
        #[cfg(windows)]
        {
            if !std::fs::symlink_metadata(&self.inner.path)?.is_dir() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad stage"));
            }
            let pdir = plain_dirs(&self.inner.path, crate::files::PARTIAL_DIR)?;
            let part = pdir.join(fname);
            open_part(&part)?;
            Ok(part)
        }
    }

    /// Atomically moves `.partial/<id>.part` to `rel` inside the pinned stage directory, failing
    /// on any existing file, folder, symlink, or filesystem-normalized alias.
    pub fn save_exact(&self, id: u32, part_path: &Path, rel: &str) -> io::Result<()> {
        if let Err(e) = mark_downloaded(part_path) {
            tracing::warn!("received file not marked as downloaded: {e}");
        }
        let part_name = format!("{id}.part");
        #[cfg(unix)]
        {
            use rustix::fs::{AtFlags, Mode, OFlags, openat, renameat, unlinkat};
            let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
            let pdir = openat(
                &self.inner.dir_fd,
                crate::files::PARTIAL_DIR,
                dir_flags,
                Mode::empty(),
            )?;
            let (parent_fd, leaf) = match rel.rsplit_once('/') {
                None => (None, rel),
                Some((parents, leaf)) => {
                    let mut cur: Option<std::os::fd::OwnedFd> = None;
                    for comp in parents.split('/') {
                        let next = match &cur {
                            None => openat(&self.inner.dir_fd, comp, dir_flags, Mode::empty())?,
                            Some(fd) => openat(fd, comp, dir_flags, Mode::empty())?,
                        };
                        cur = Some(next);
                    }
                    (cur, leaf)
                }
            };
            let reserve_flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW;
            let res = match &parent_fd {
                None => {
                    let _ = openat(
                        &self.inner.dir_fd,
                        leaf,
                        reserve_flags,
                        Mode::from_raw_mode(0o600),
                    )?;
                    renameat(&pdir, &part_name, &self.inner.dir_fd, leaf)
                }
                Some(fd) => {
                    let _ = openat(fd, leaf, reserve_flags, Mode::from_raw_mode(0o600))?;
                    renameat(&pdir, &part_name, fd, leaf)
                }
            };
            if let Err(e) = res {
                match &parent_fd {
                    None => {
                        let _ = unlinkat(&self.inner.dir_fd, leaf, AtFlags::empty());
                    }
                    Some(fd) => {
                        let _ = unlinkat(fd, leaf, AtFlags::empty());
                    }
                }
                return Err(e.into());
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            let _ = part_name;
            if !std::fs::symlink_metadata(&self.inner.path)?.is_dir() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad stage"));
            }
            let target = match rel.rsplit_once('/') {
                None => self.inner.path.join(rel),
                Some((parents, leaf)) => {
                    let mut p = self.inner.path.clone();
                    for comp in parents.split('/') {
                        p.push(comp);
                        if !std::fs::symlink_metadata(&p)?.is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "missing parent folder",
                            ));
                        }
                    }
                    p.join(leaf)
                }
            };
            no_follow(OpenOptions::new().write(true).create_new(true)).open(&target)?;
            if let Err(e) = std::fs::rename(part_path, &target) {
                let _ = std::fs::remove_file(&target);
                return Err(e);
            }
            Ok(())
        }
    }

    /// Removes `.partial` and verifies every declared root exists with its expected kind
    /// (directory vs regular file) and a distinct OS identity.
    pub fn finalize_roots(
        &self,
        roots: &[String],
        dir_set: &std::collections::BTreeSet<String>,
    ) -> io::Result<Vec<PathBuf>> {
        let pdir = self.inner.path.join(crate::files::PARTIAL_DIR);
        if std::fs::symlink_metadata(&pdir).is_ok_and(|m| m.is_dir()) {
            let _ = std::fs::remove_dir_all(&pdir);
        }
        let mut out = Vec::with_capacity(roots.len());
        #[cfg(unix)]
        let mut ids = std::collections::BTreeSet::new();
        #[cfg(windows)]
        let mut ids = std::collections::BTreeSet::new();

        for r in roots {
            let expect_dir = dir_set.contains(r);
            #[cfg(unix)]
            {
                use rustix::fs::{AtFlags, FileType, statat};
                let st = statat(&self.inner.dir_fd, r, AtFlags::SYMLINK_NOFOLLOW)?;
                let ft = FileType::from_raw_mode(st.st_mode);
                if ft.is_symlink() || (expect_dir && !ft.is_dir()) || (!expect_dir && !ft.is_file())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "root kind mismatch",
                    ));
                }
                #[allow(clippy::unnecessary_cast)]
                let key = (st.st_dev as u64, st.st_ino as u64);
                if !ids.insert(key) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "aliased roots",
                    ));
                }
            }
            #[cfg(windows)]
            {
                let p = self.inner.path.join(r);
                let m = std::fs::symlink_metadata(&p)?;
                let ft = m.file_type();
                if ft.is_symlink() || (expect_dir && !ft.is_dir()) || (!expect_dir && !ft.is_file())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "root kind mismatch",
                    ));
                }
                if !ids.insert(p.canonicalize()?) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "aliased roots",
                    ));
                }
            }
            out.push(self.inner.path.join(r));
        }
        Ok(out)
    }
}

/// Reserves `need_bytes` against `quota_bytes` in the per-process stage pool, creates a private
/// `<base>/<proc>/<name>` stage (`0700`), and exclusively materializes `dirs`.
pub(crate) fn create_leased_stage(
    base: &Path,
    name: &str,
    size: StageSize,
    reserved_other: u64,
    free_margin: u64,
    quota_bytes: u64,
    dirs: &[String],
) -> io::Result<StageDir> {
    if size.charged_bytes > quota_bytes
        || crate::name::sanitize_file_name(name).as_deref() != Some(name)
    {
        return Err(io::Error::other("quota or bad stage name"));
    }
    #[cfg(unix)]
    let vb = open_verified_base(base, true)?;
    #[cfg(windows)]
    ensure_verified_base_win(base, true)?;

    let proc_name = proc_dir_name();
    let proc_path = base.join(proc_name);
    let stage_path = proc_path.join(name);

    let mut reclaim = None;
    loop {
        let available = StageCapacity::available(base)?;
        let mut pools = stage_pools();
        let pool = pools.entry(base.to_path_buf()).or_default();
        if pool.reservations.contains_key(name) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "duplicate stage",
            ));
        }
        // Concurrent pending reservations may not yet have consumed their disk blocks/inodes.
        // Counting materialized stages too would double charge them on small volumes.
        let pending = pool.reservations.values().filter(|s| !s.materialized).fold(
            (0u64, 0u64),
            |(b, i), s| {
                (
                    b.saturating_add(s.charged_bytes),
                    i.saturating_add(s.entries),
                )
            },
        );
        let used = pool
            .reservations
            .values()
            .fold(0u64, |n, s| n.saturating_add(s.charged_bytes));
        let capacity = available.require(
            size.charged_bytes
                .saturating_add(pending.0)
                .saturating_add(reserved_other)
                .saturating_add(free_margin),
            size.entries.saturating_add(pending.1),
        );
        if used.saturating_add(size.charged_bytes) <= quota_bytes
            && pool.reservations.len() < 1024
            && capacity.is_ok()
        {
            pool.reservations.insert(name.to_owned(), size);
            break;
        }
        // Snapshot eligible entries once so a failed deletion can be retried by the next request.
        let candidates = reclaim.get_or_insert_with(|| {
            pool.superseded_clip
                .iter()
                .filter(|(_, since)| since.elapsed() >= CLIP_PRESSURE_GRACE)
                .cloned()
                .collect::<Vec<_>>()
                .into_iter()
        });
        let Some(index) = candidates.find_map(|entry| {
            pool.superseded_clip
                .iter()
                .position(|queued| *queued == entry)
        }) else {
            return capacity.and(Err(io::Error::other("staging quota exceeded")));
        };
        let (path, since) = pool.superseded_clip.remove(index).expect("index checked");
        drop(pools);
        remove_stage_dir(&path);
        if let Some(pool) = stage_pools().get_mut(base)
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| pool.reservations.contains_key(name))
        {
            pool.superseded_clip.push_back((path, since));
        }
    }

    let unreserve = || {
        if let Some(pool) = stage_pools().get_mut(base) {
            pool.reservations.remove(name);
        }
    };

    #[cfg(unix)]
    let dir_fd = {
        use rustix::fs::{Mode, OFlags, fchmod, mkdirat, openat};
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
        match mkdirat(&vb.base_fd, proc_name, Mode::from_raw_mode(0o700)) {
            Ok(()) => {}
            Err(e) if e == rustix::io::Errno::EXIST => {}
            Err(e) => {
                unreserve();
                return Err(e.into());
            }
        }
        let proc_fd = match openat(&vb.base_fd, proc_name, dir_flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(e) => {
                unreserve();
                return Err(e.into());
            }
        };
        if let Err(e) = fchmod(&proc_fd, Mode::from_raw_mode(0o700)) {
            unreserve();
            return Err(e.into());
        }
        if let Err(e) = mkdirat(&proc_fd, name, Mode::from_raw_mode(0o700)) {
            unreserve();
            return Err(e.into());
        }
        match openat(&proc_fd, name, dir_flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(e) => {
                unreserve();
                let _ = std::fs::remove_dir_all(&stage_path);
                return Err(e.into());
            }
        }
    };
    #[cfg(windows)]
    {
        match std::fs::create_dir(&proc_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                unreserve();
                return Err(e);
            }
        }
        if !std::fs::symlink_metadata(&proc_path).is_ok_and(|m| m.is_dir()) {
            unreserve();
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a plain folder",
            ));
        }
        if let Err(e) = std::fs::create_dir(&stage_path) {
            unreserve();
            return Err(e);
        }
        if !std::fs::symlink_metadata(&stage_path).is_ok_and(|m| m.is_dir()) {
            unreserve();
            let _ = std::fs::remove_dir_all(&stage_path);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a plain folder",
            ));
        }
    }

    let stage = StageDir {
        inner: std::sync::Arc::new(StageDirInner {
            base: base.to_path_buf(),
            name: name.to_owned(),
            path: stage_path.clone(),
            #[cfg(unix)]
            dir_fd,
            committed: std::sync::atomic::AtomicBool::new(false),
        }),
    };
    for d in dirs {
        if let Err(e) = stage.mkdir_exclusive(d) {
            remove_stage_dir(stage.path());
            return Err(e);
        }
    }
    Ok(stage)
}

/// The current clipboard stage survives session teardown. After replacement, ordinary stages
/// remain readable for a paste already in flight. Drop sources have their own grace
/// period from publication, since the file manager starts pasting immediately.
pub(crate) fn commit_stage_dir(stage: &StageDir, is_drop: bool) {
    stage.mark_committed();
    let now = std::time::Instant::now();
    let until = is_drop.then(|| now + DROP_STAGE_RETENTION);
    let previous = {
        let mut pools = stage_pools();
        let pool = pools.entry(stage.base().to_path_buf()).or_default();
        if let Some(size) = pool.reservations.get_mut(stage.name()) {
            size.materialized = true;
        }
        let previous = pool.published.replace((stage.path().to_owned(), until));
        if let Some((path, None)) = &previous {
            pool.superseded_clip.push_back((path.clone(), now));
        }
        previous
    };
    if let Some((path, until)) = previous {
        remove_stage_at(path, until.unwrap_or(now + DROP_STAGE_RETENTION));
    }
}

/// The agent may have published before its reply was lost. Preserve the current clipboard slot.
pub(crate) fn retain_unconfirmed_drop(stage: &StageDir) {
    stage.mark_committed();
    if let Some(size) = stage_pools()
        .get_mut(stage.base())
        .and_then(|p| p.reservations.get_mut(stage.name()))
    {
        size.materialized = true;
    }
    remove_stage_at(
        stage.path().to_owned(),
        std::time::Instant::now() + DROP_STAGE_RETENTION,
    );
}

fn remove_stage_at(path: PathBuf, until: std::time::Instant) {
    if until <= std::time::Instant::now() {
        remove_stage_bg(path);
    } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            tokio::time::sleep_until(until.into()).await;
            remove_stage_bg(path);
        });
    } else {
        std::thread::spawn(move || {
            std::thread::sleep(until.saturating_duration_since(std::time::Instant::now()));
            remove_stage_dir(&path);
        });
    }
}

/// Removes an owned staging folder (`<base>/<proc>/<name>`) and clears its in-memory reservation.
pub(crate) fn remove_stage_dir(stage: &Path) {
    let (Some(proc_dir), Some(name)) = (stage.parent(), stage.file_name().and_then(|n| n.to_str()))
    else {
        return;
    };
    let (Some(base), Some(proc_name)) = (
        proc_dir.parent(),
        proc_dir.file_name().and_then(|n| n.to_str()),
    ) else {
        return;
    };
    if crate::name::sanitize_file_name(name).as_deref() != Some(name)
        || crate::name::sanitize_file_name(proc_name).as_deref() != Some(proc_name)
    {
        return;
    }
    #[cfg(unix)]
    {
        if let Ok(vb) = open_verified_base(base, false) {
            use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
            let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
            if let Ok(proc_fd) = openat(&vb.base_fd, proc_name, dir_flags, Mode::empty())
                && let Ok(st) = statat(&proc_fd, name, AtFlags::SYMLINK_NOFOLLOW)
                && FileType::from_raw_mode(st.st_mode).is_dir()
            {
                let _ = std::fs::remove_dir_all(stage);
            }
        }
    }
    #[cfg(windows)]
    {
        if ensure_verified_base_win(base, false).is_ok()
            && std::fs::symlink_metadata(proc_dir).is_ok_and(|m| m.is_dir())
            && std::fs::symlink_metadata(stage).is_ok_and(|m| m.is_dir())
        {
            let _ = std::fs::remove_dir_all(stage);
        }
    }
    // Keep the full reservation while remove_dir_all runs, including failed Windows cleanups.
    if std::fs::symlink_metadata(stage).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        let mut pools = stage_pools();
        if let Some(pool) = pools.get_mut(base) {
            pool.reservations.remove(name);
            pool.superseded_clip.retain(|(path, _)| path != stage);
            if pool.published.as_ref().is_some_and(|(p, _)| p == stage) {
                pool.published = None;
            }
        }
    }
}

/// Removes an owned staging folder on the blocking pool (with a short Windows retry if an aborted
/// writer handle had not yet closed), or synchronously when outside a Tokio runtime.
pub(crate) fn remove_stage_bg(stage: PathBuf) {
    let run = move || {
        remove_stage_dir(&stage);
        #[cfg(windows)]
        if stage.exists() {
            std::thread::sleep(Duration::from_millis(50));
            remove_stage_dir(&stage);
        }
    };
    if let Ok(h) = tokio::runtime::Handle::try_current() {
        drop(h.spawn_blocking(run));
    } else {
        run();
    }
}

/// Runs `expire_stage_dirs` at most once per `base` per process (never reading the OS clipboard).
pub(crate) fn sweep_stage_base_once(base: &Path, max_age: Duration) {
    let first = {
        let mut pools = stage_pools();
        let pool = pools.entry(base.to_path_buf()).or_default();
        !std::mem::replace(&mut pool.swept, true)
    };
    if first {
        expire_stage_dirs(base, max_age);
    }
}

fn proc_dir_expired(proc_dir: &Path, max_age: Duration) -> bool {
    let meta_older = |m: std::fs::Metadata| {
        m.modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > max_age)
    };
    if !std::fs::symlink_metadata(proc_dir).is_ok_and(meta_older) {
        return false;
    }
    let Ok(rd) = std::fs::read_dir(proc_dir) else {
        return false;
    };
    for e in rd {
        let Ok(e) = e else { return false };
        if !e.metadata().is_ok_and(meta_older) {
            return false;
        }
    }
    true
}

/// Age-only sweep of previous-process stage directories (`p-*`) under `base`: never touches the
/// OS clipboard, never touches unowned directories, and skips this process's own `proc_dir_name()`.
pub(crate) fn expire_stage_dirs(base: &Path, max_age: Duration) {
    #[cfg(unix)]
    if open_verified_base(base, false).is_err() {
        return;
    }
    #[cfg(windows)]
    if ensure_verified_base_win(base, false).is_err() {
        return;
    }
    let my_proc = proc_dir_name();
    let Ok(rd) = std::fs::read_dir(base) else {
        return;
    };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if !ft.is_dir() {
            continue;
        }
        let fname = e.file_name();
        let Some(s) = fname.to_str() else { continue };
        if s == my_proc || !s.starts_with("p-") {
            continue;
        }
        let p = e.path();
        if proc_dir_expired(&p, max_age) {
            let _ = std::fs::remove_dir_all(&p);
        }
    }
}

/// Mark of the Web: the `Zone.Identifier` stream with the Internet zone (fails on FAT/exFAT).
#[cfg(windows)]
fn mark_downloaded(p: &Path) -> io::Result<()> {
    let mut ads = p.as_os_str().to_owned();
    ads.push(":Zone.Identifier");
    std::fs::write(ads, "[ZoneTransfer]\r\nZoneId=3\r\n")
}

/// Gatekeeper quarantine attribute (flags;hex time;agent;), as browsers set it.
#[cfg(target_os = "macos")]
fn mark_downloaded(p: &Path) -> io::Result<()> {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let v = format!("0081;{t:08x};BesideDesk;");
    let flags = rustix::fs::XattrFlags::empty();
    Ok(rustix::fs::setxattr(
        p,
        "com.apple.quarantine",
        v.as_bytes(),
        flags,
    )?)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn mark_downloaded(_: &Path) -> io::Result<()> {
    Ok(()) // no OS-wide download mark on Linux
}

/// Bytes available to this user on the volume holding `dir`.
#[cfg(any(windows, test))]
pub(crate) fn free_space(dir: &Path) -> io::Result<u64> {
    #[cfg(unix)]
    {
        let s = rustix::fs::statvfs(dir)?;
        Ok(s.f_bavail.saturating_mul(s.f_frsize))
    }
    #[cfg(windows)]
    {
        win::free_space(dir)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    pub(super) fn free_space(dir: &Path) -> std::io::Result<u64> {
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        let mut avail = 0u64;
        // SAFETY: `wide` is NUL-terminated and outlives the call; the out pointer is a valid u64,
        // the other two outputs are optional (null).
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut avail,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(avail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_overwrites_and_numbers() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.txt"), b"old").unwrap();
        let part = d.path().join("p.part");
        std::fs::write(&part, b"new").unwrap();
        assert_eq!(save_unique(&part, d.path(), "a.txt").unwrap(), "a (2).txt");
        assert_eq!(std::fs::read(d.path().join("a.txt")).unwrap(), b"old");
        assert_eq!(std::fs::read(d.path().join("a (2).txt")).unwrap(), b"new");
        assert!(!part.exists());
        std::fs::create_dir(d.path().join("f")).unwrap();
        assert_eq!(create_unique_dir(d.path(), "f").unwrap(), "f (2)");
        // a file of that name is taken too
        assert_eq!(create_unique_dir(d.path(), "a.txt").unwrap(), "a (3).txt");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let secret = d.path().join("secret");
        std::fs::write(&secret, b"s").unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        assert!(open_read(&link).is_err());
        assert!(open_part(&link).is_err());
        assert_eq!(std::fs::read(&secret).unwrap(), b"s");
        // a symlink (even dangling) at the target name is skipped, not written through
        let part = d.path().join("p.part");
        std::fs::write(&part, b"new").unwrap();
        std::os::unix::fs::symlink(d.path().join("nowhere"), d.path().join("x")).unwrap();
        assert_eq!(save_unique(&part, d.path(), "x").unwrap(), "x (2)");
        assert!(!d.path().join("nowhere").exists());
        assert!(open_read(d.path()).is_err()); // a directory is not a file
        // a folder swapped for a link: neither side goes through it
        let real = d.path().join("real");
        std::fs::create_dir_all(real.join("in")).unwrap();
        std::fs::write(real.join("in/f"), b"f").unwrap();
        assert!(plain_parents(&real.join("in/f"), 2).is_ok());
        std::os::unix::fs::symlink(&real, d.path().join("swapped")).unwrap();
        assert!(plain_parents(&d.path().join("swapped/in/f"), 2).is_err());
        assert!(plain_parents(&d.path().join("swapped/in/f"), 1).is_ok());
        assert!(plain_dirs(d.path(), "swapped/in").is_err());
        assert!(plain_dirs(d.path(), "fresh/sub").unwrap().is_dir());
        assert!(free_space(d.path()).unwrap() > 0);
    }

    fn units(charged_bytes: u64) -> StageSize {
        StageSize {
            charged_bytes,
            entries: 0,
            materialized: false,
        }
    }

    #[test]
    fn empty_trees_require_space_and_preserve_free_inodes() {
        let empty = StageSize::new(0, 1_000_000);
        assert!(empty.charged_bytes >= 4_096_000_000);
        let volume = StageCapacity {
            bytes: u64::MAX,
            inodes: Some(1_000_000),
        };
        assert!(volume.require(empty.charged_bytes, empty.entries).is_err());
        assert!(volume.require(0, 1_000_000 - STAGE_INODE_RESERVE).is_ok());
        assert!(
            StageCapacity {
                bytes: empty.charged_bytes - 1,
                inodes: None
            }
            .require(empty.charged_bytes, empty.entries)
            .is_err()
        );
    }

    #[test]
    fn pressure_reclaims_only_older_superseded_clipboard_sources() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("private");
        let stage = |name, size| create_leased_stage(&base, name, units(size), 0, 0, 2000, &[]);
        let superseded = stage("superseded", 800).unwrap();
        commit_stage_dir(&superseded, false);
        let published = stage("published", 800).unwrap();
        commit_stage_dir(&published, false);
        let inflight = stage("inflight", 300).unwrap();
        assert!(stage("next", 800).is_err());
        assert!(superseded.path().exists());

        stage_pools().get_mut(&base).unwrap().superseded_clip[0].1 -= CLIP_PRESSURE_GRACE;
        assert!(stage("next", 800).is_ok());
        assert!(!superseded.path().exists());
        assert!(published.path().exists());
        assert!(inflight.path().exists());
    }

    #[test]
    fn pressure_retries_failed_clipboard_cleanup_on_the_next_request() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("private");
        let stage = |name, size| create_leased_stage(&base, name, units(size), 0, 0, 2000, &[]);
        let first = stage("first", 900).unwrap();
        commit_stage_dir(&first, false);
        let second = stage("second", 900).unwrap();
        commit_stage_dir(&second, false);
        stage_pools().get_mut(&base).unwrap().superseded_clip[0].1 -= CLIP_PRESSURE_GRACE;

        // A non-directory at this path makes removal fail on every supported OS.
        std::fs::remove_dir(first.path()).unwrap();
        std::fs::write(first.path(), b"blocked").unwrap();
        assert!(stage("next", 900).is_err());

        std::fs::remove_file(first.path()).unwrap();
        std::fs::create_dir(first.path()).unwrap();
        assert!(stage("next", 900).is_ok());
        assert!(!first.path().exists());
        assert!(second.path().exists());
    }

    #[tokio::test]
    async fn superseded_drop_is_retained_and_charged_until_cleanup() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("private");
        let stage = |name, size| create_leased_stage(&base, name, units(size), 0, 0, 2000, &[]);
        let first = stage("first", 900).unwrap();
        let source = first.path().join("file");
        std::fs::write(&source, b"drop").unwrap();
        commit_stage_dir(&first, true);
        let replacement = stage("next", 900).unwrap();
        commit_stage_dir(&replacement, false);
        assert_eq!(std::fs::read(source).unwrap(), b"drop");
        assert!(stage("pending", 300).is_err());
        remove_stage_dir(first.path());
        assert!(stage("pending", 300).is_ok());
    }

    #[tokio::test]
    async fn lost_publication_ack_retains_both_possible_clipboards() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("private");
        let stage = |name, size| create_leased_stage(&base, name, units(size), 0, 0, 2000, &[]);
        let published = stage("published", 900).unwrap();
        commit_stage_dir(&published, false);
        let uncertain = stage("uncertain", 900).unwrap();
        let source = uncertain.path().join("file");
        std::fs::write(&source, b"copy").unwrap();
        retain_unconfirmed_drop(&uncertain);
        drop(uncertain);
        assert_eq!(std::fs::read(source).unwrap(), b"copy");
        assert_eq!(
            stage_pools()[&base].published.as_ref().unwrap().0,
            published.path()
        );
        assert!(stage("over", 300).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn staging_base_rejects_linked_base_without_chmod_and_rejects_linked_ancestor() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let victim = d.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Symlinked staging base: rejected and target permissions remain 0o755 (not 0o700)
        let linked_base = d.path().join("linked-clip");
        std::os::unix::fs::symlink(&victim, &linked_base).unwrap();
        assert!(!stage_base_usable(&linked_base));
        assert!(create_leased_stage(&linked_base, "s1", units(4), 0, 0, 1024, &[]).is_err());
        let mode = std::fs::symlink_metadata(&victim)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755, "must never chmod through a symlinked base");

        // Symlinked ancestor above staging base: rejected
        let linked_ancestor_base = linked_base.join("sub/clip");
        assert!(!stage_base_usable(&linked_ancestor_base));
        assert!(
            create_leased_stage(&linked_ancestor_base, "s2", units(4), 0, 0, 1024, &[]).is_err()
        );
    }

    #[test]
    fn per_process_stage_dir_retention_quota_and_age_sweep() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("private/clip");
        assert!(stage_base_usable(&base));

        // Exclusive mkdir rejects duplicate declared directories
        assert!(
            create_leased_stage(
                &base,
                "dupdir",
                units(10),
                0,
                0,
                2000,
                &["a".into(), "a".into()]
            )
            .is_err()
        );

        // Quota of 2000 (mirrors the quota of two maximum-size batches). Both batches
        // stay charged while a paste from the superseded clipboard may still be running.
        let s1 = create_leased_stage(
            &base,
            "00000000000000000000000000000001",
            units(900),
            0,
            0,
            2000,
            &["r1".into()],
        )
        .unwrap();
        assert!(is_staged_path(s1.path()));
        assert!(is_staged_path(&s1.path().join("r1")));
        commit_stage_dir(&s1, false);
        assert!(s1.path().exists());

        let s2 =
            create_leased_stage(&base, "stage2", units(900), 0, 0, 2000, &["r2".into()]).unwrap();
        // While s1 (900) is published and s2 (900) is active in-flight, a concurrent 300-unit
        // batch (900 + 900 + 300 = 2100 > 2000) is refused without deleting s1.
        assert!(create_leased_stage(&base, "concurrent", units(300), 0, 0, 2000, &[]).is_err());
        assert!(s1.path().exists(), "s1 stays until s2 commits");

        commit_stage_dir(&s2, false);
        assert!(s1.path().exists() && s2.path().exists());
        assert!(create_leased_stage(&base, "retained", units(300), 0, 0, 2000, &[]).is_err());
        // Simulate expiration of the retained copy.
        remove_stage_dir(s1.path());
        let s3 =
            create_leased_stage(&base, "stage3", units(300), 0, 0, 2000, &["r3".into()]).unwrap();
        commit_stage_dir(&s3, false);
        assert!(s2.path().exists() && s3.path().exists());
        remove_stage_dir(s2.path());

        let s4 =
            create_leased_stage(&base, "stage4", units(1000), 0, 0, 2000, &["r4".into()]).unwrap();
        commit_stage_dir(&s4, false);
        assert!(s3.path().exists() && s4.path().exists());

        // Startup sweep: leaves unowned directory and current process's directory alone, removes
        // expired previous-process `p-*` directory, and `sweep_stage_base_once` runs only once.
        let unowned = base.join("user-note");
        std::fs::create_dir(&unowned).unwrap();
        let old_proc = base.join("p-999999-deadbeef01020304");
        let old_stage = old_proc.join("batch01");
        std::fs::create_dir_all(&old_stage).unwrap();
        let old_time = std::time::SystemTime::now() - Duration::from_secs(48 * 3600);
        filetime_backdate(&old_stage, old_time);
        filetime_backdate(&old_proc, old_time);

        let young_proc = base.join("p-999998-cafebabe01020304");
        std::fs::create_dir_all(young_proc.join("batch02")).unwrap();

        sweep_stage_base_once(&base, Duration::from_secs(24 * 3600));
        assert!(!old_proc.exists(), "expired old process stage dir removed");
        assert!(young_proc.exists(), "recent process stage dir preserved");
        assert!(s4.path().exists(), "own process stage dir preserved");
        assert!(unowned.exists(), "unowned directory untouched");

        // Second `sweep_stage_base_once` on the same `base` is a no-op
        filetime_backdate(&young_proc.join("batch02"), old_time);
        filetime_backdate(&young_proc, old_time);
        sweep_stage_base_once(&base, Duration::from_secs(24 * 3600));
        assert!(
            young_proc.exists(),
            "sweep_stage_base_once runs at most once per base per process"
        );
    }

    fn filetime_backdate(p: &Path, t: std::time::SystemTime) {
        #[cfg(unix)]
        {
            use rustix::fs::{AtFlags, CWD, Timespec, Timestamps, utimensat};
            let secs = t.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
            let ts = Timespec {
                tv_sec: secs,
                tv_nsec: 0,
            };
            let times = Timestamps {
                last_access: ts,
                last_modification: ts,
            };
            utimensat(CWD, p, &times, AtFlags::SYMLINK_NOFOLLOW).unwrap();
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let f = OpenOptions::new()
                .write(true)
                .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS)
                .open(p)
                .unwrap();
            f.set_modified(t).unwrap();
        }
    }
}
