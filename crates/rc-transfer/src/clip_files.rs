//! Clipboard file batch manifest validation, sender enumeration, and private staging folders.

use crate::files::FREE_MARGIN;
use crate::fsx::{self, StageDir};
use crate::name::{is_reserved_clip_component, sanitize_clip_path};
use crate::sanitize_file_name;
use rc_core::{DataDirection, TransferState};
use rc_proto::ClipboardFiles;
use rc_proto::limits::{
    CLIP_FILES_MAX_BYTES, CLIP_FILES_MAX_DEPTH, CLIP_FILES_MAX_ENTRIES, CLIP_FILES_MAX_ROOTS,
    CLIP_FILES_PATH_BYTES, TRANSFER_PATH_BUDGET,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Published staging folders older than this are removed at startup.
pub(crate) const CLIP_STAGE_MAX_AGE: Duration = Duration::from_secs(24 * 3600);

/// Canonical collision key: Unicode NFC + lowercase so NFC/NFD and case aliases are rejected
/// consistently across APFS, HFS+, NTFS, and ext4.
fn alias_key(s: &str) -> String {
    let nfc = icu_normalizer::ComposingNormalizerBorrowed::new_nfc();
    nfc.normalize(s).to_lowercase()
}

/// Summary of a clipboard file batch for session audit and OS clipboard publication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipBatchInfo {
    pub drop_at: Option<rc_core::DropPoint>,
    pub seq: u64,
    pub direction: DataDirection,
    pub roots: u32,
    pub dirs: u32,
    pub files: u32,
    pub bytes: u64,
    pub done: u64,
    pub state: TransferState,
    /// Set only on receiver `Done`: the staging folder and ordered root paths to place on the OS
    /// clipboard.
    pub stage_dir: Option<PathBuf>,
    pub staged_roots: Vec<PathBuf>,
}

/// Pure in-memory validation preview for host audit-before-write on incoming `ClipboardFiles`.
pub fn preview_clip_in(cf: &ClipboardFiles, direction: DataDirection) -> Option<ClipBatchInfo> {
    ValidatedClipIn::validate(cf).map(|v| v.info(direction, TransferState::Active))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ClipWalkErr {
    /// An unavailable path or a selection we cannot reproduce on the receiver.
    Skip,
    Staged,
    UnsupportedType,
    InvalidName,
    /// Exceeded batch limits (roots, entries, depth, bytes, path bytes, or legacy frame size).
    OverLimit,
}

pub(crate) type ManifestFrames = Box<dyn Iterator<Item = rc_proto::control::Body> + Send + Sync>;
pub(crate) struct WalkedClipOut {
    pub roots: u32,
    pub dirs: u32,
    pub bytes: u64,
    pub first_frame: Option<rc_proto::control::Body>,
    pub frames: Option<ManifestFrames>,
    /// (source path, relative path, expected size)
    pub files: std::collections::VecDeque<(PathBuf, String, u64)>,
}

impl WalkedClipOut {
    /// Size and validate the complete manifest on the walker thread. The session consumes
    /// one bounded frame at a time and never traverses the full directory list.
    pub(crate) fn prepare(
        manifest: ClipboardFiles,
        files: Vec<(PathBuf, String, u64)>,
        expanded: bool,
    ) -> Result<Self, ClipWalkErr> {
        let (roots, dirs, bytes) = (
            manifest.roots.len() as u32,
            manifest.dirs.len() as u32,
            manifest.bytes,
        );
        let mut frames =
            rc_proto::clipboard_frames(manifest).map_err(|_| ClipWalkErr::OverLimit)?;
        let first_frame = frames.next().ok_or(ClipWalkErr::Skip)?;
        let chunked = matches!(first_frame, rc_proto::control::Body::ClipboardDirs(_));
        if chunked && !expanded {
            return Err(ClipWalkErr::OverLimit);
        }
        Ok(Self {
            roots,
            dirs,
            bytes,
            first_frame: Some(first_frame),
            frames: chunked.then(|| Box::new(frames) as ManifestFrames),
            files: files.into(),
        })
    }
}

impl Drop for WalkedClipOut {
    fn drop(&mut self) {
        // A cancellation may have overtaken the completed worker or closed its result channel.
        let dirs = if self.first_frame.is_some() || self.frames.is_some() {
            self.dirs as usize
        } else {
            0
        };
        release_clip_buffer(
            dirs + self.files.len(),
            (
                self.first_frame.take(),
                self.frames.take(),
                std::mem::take(&mut self.files),
            ),
        );
    }
}

fn batch_limits(expanded: bool) -> (usize, usize, u64) {
    if expanded {
        (
            CLIP_FILES_MAX_ROOTS,
            CLIP_FILES_MAX_ENTRIES,
            CLIP_FILES_MAX_BYTES,
        )
    } else {
        (128, 4096, 1 << 30)
    }
}

/// Walks local clipboard `paths` before sending anything. Refuses symlinks, special files, linked
/// ancestors, staged BesideDesk paths, relative/UNC paths, and enforces all batch limits up front
/// (bounding per-directory reads before buffering).
pub(crate) fn walk_clip_out(
    paths: &[PathBuf],
    seq: u64,
    stop: &AtomicBool,
    expanded: bool,
    at: Option<rc_core::DropPoint>,
) -> Result<WalkedClipOut, ClipWalkErr> {
    let (roots_limit, entries_limit, bytes_limit) = batch_limits(expanded);
    if paths.len() > roots_limit {
        return Err(ClipWalkErr::OverLimit);
    }
    if paths.is_empty() {
        return Err(ClipWalkErr::Skip);
    }
    let mut roots = Vec::with_capacity(paths.len());
    let mut root_folded = BTreeSet::new();
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut entries = 0usize;
    let mut bytes = 0u64;
    let mut path_bytes = 0usize;

    for p in paths {
        if stop.load(Ordering::Relaxed) || !fsx::plain_local_path(p) {
            return Err(ClipWalkErr::Skip);
        }
        if fsx::is_staged_path(p) {
            return Err(ClipWalkErr::Staged);
        }
        fsx::plain_parent_ancestors(p).map_err(|err| {
            if err.kind() == std::io::ErrorKind::InvalidInput {
                ClipWalkErr::UnsupportedType
            } else {
                ClipWalkErr::Skip
            }
        })?;
        let raw = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(ClipWalkErr::InvalidName)?;
        let name = sanitize_file_name(raw)
            .filter(|s| s == raw && !is_reserved_clip_component(s))
            .ok_or(ClipWalkErr::InvalidName)?;
        if !root_folded.insert(alias_key(&name)) {
            return Err(ClipWalkErr::InvalidName);
        }
        let meta = std::fs::symlink_metadata(p).map_err(|_| ClipWalkErr::Skip)?;
        let ft = meta.file_type();
        if ft.is_symlink() || !(ft.is_dir() || ft.is_file()) {
            return Err(ClipWalkErr::UnsupportedType);
        }
        entries += 1;
        if entries > entries_limit {
            return Err(ClipWalkErr::OverLimit);
        }
        path_bytes += name.len() + p.as_os_str().len();
        if path_bytes > TRANSFER_PATH_BUDGET {
            return Err(ClipWalkErr::OverLimit);
        }
        roots.push(name.clone());
        if ft.is_file() {
            bytes = bytes
                .checked_add(meta.len())
                .filter(|&b| b <= bytes_limit)
                .ok_or(ClipWalkErr::OverLimit)?;
            files.push((p.clone(), name, meta.len()));
            continue;
        }
        dirs.push(name.clone());
        let mut stack = vec![(
            std::fs::read_dir(p).map_err(|_| ClipWalkErr::Skip)?,
            name,
            BTreeSet::new(),
        )];
        while !stack.is_empty() {
            let depth = stack.len() + 1;
            let (rd, parent, siblings) = stack.last_mut().expect("nonempty");
            let Some(entry) = rd.next() else {
                stack.pop();
                continue;
            };
            if stop.load(Ordering::Relaxed) {
                return Err(ClipWalkErr::Skip);
            }
            entries += 1;
            if entries > entries_limit || depth > CLIP_FILES_MAX_DEPTH {
                return Err(ClipWalkErr::OverLimit);
            }
            let entry = entry.map_err(|_| ClipWalkErr::Skip)?;
            let kind = entry.file_type().map_err(|_| ClipWalkErr::Skip)?;
            if !(kind.is_file() || kind.is_dir()) {
                return Err(ClipWalkErr::UnsupportedType);
            }
            let raw = entry.file_name();
            let raw = raw.to_str().ok_or(ClipWalkErr::InvalidName)?;
            let name = sanitize_file_name(raw)
                .filter(|s| s == raw && !is_reserved_clip_component(s))
                .ok_or(ClipWalkErr::InvalidName)?;
            if !siblings.insert(alias_key(&name)) {
                return Err(ClipWalkErr::InvalidName);
            }
            let rel = format!("{parent}/{name}");
            let path = entry.path();
            path_bytes += rel.len()
                + if kind.is_file() {
                    path.as_os_str().len()
                } else {
                    0
                };
            if rel.len() > CLIP_FILES_PATH_BYTES || path_bytes > TRANSFER_PATH_BUDGET {
                return Err(ClipWalkErr::OverLimit);
            }
            if kind.is_dir() {
                dirs.push(rel.clone());
                stack.push((
                    std::fs::read_dir(path).map_err(|_| ClipWalkErr::Skip)?,
                    rel,
                    BTreeSet::new(),
                ));
            } else {
                let len = entry.metadata().map_err(|_| ClipWalkErr::Skip)?.len();
                bytes = bytes
                    .checked_add(len)
                    .filter(|&b| b <= bytes_limit)
                    .ok_or(ClipWalkErr::OverLimit)?;
                files.push((path, rel, len));
            }
        }
    }
    dirs.sort_unstable();
    files.sort_by(|a, b| a.1.cmp(&b.1));
    if stop.load(Ordering::Acquire) {
        return Err(ClipWalkErr::Skip);
    }
    let manifest = ClipboardFiles {
        drop_at: at.map(Into::into),
        seq,
        roots,
        dirs,
        files: u32::try_from(files.len()).map_err(|_| ClipWalkErr::OverLimit)?,
        bytes,
    };
    WalkedClipOut::prepare(manifest, files, expanded)
}

/// Validated incoming `ClipboardFiles` batch and its offer/verification accounting.
#[derive(Clone, Debug)]
pub struct ValidatedClipIn {
    pub(crate) drop_at: Option<rc_core::DropPoint>,
    pub(crate) seq: u64,
    pub(crate) roots: Vec<String>,
    pub(crate) files: u32,
    pub(crate) bytes: u64,
    root_set: BTreeSet<String>,
    pub(crate) dir_set: std::sync::Arc<BTreeSet<String>>,
    path_bytes: usize,
    folded_dirs: BTreeSet<String>,
    file_roots: BTreeSet<String>,
    folded_files: BTreeSet<String>,
    offered_files: u32,
    offered_bytes: u64,
    pub(crate) verified_files: u32,
    pub(crate) verified_bytes: u64,
}

/// Dropping millions of owned names on the session loop can starve control frames.
pub(crate) fn release_clip_buffer<T: Send + 'static>(entries: usize, buffer: T) {
    if entries > 4096
        && let Ok(rt) = tokio::runtime::Handle::try_current()
    {
        rt.spawn_blocking(move || drop(buffer));
    }
}

impl Drop for ValidatedClipIn {
    fn drop(&mut self) {
        let entries = self.dir_set.len() + self.folded_files.len();
        if entries > 4096 {
            release_clip_buffer(
                entries,
                (
                    std::mem::take(&mut self.dir_set),
                    std::mem::take(&mut self.folded_dirs),
                    std::mem::take(&mut self.folded_files),
                ),
            );
        }
    }
}

impl ValidatedClipIn {
    pub fn validate(cf: &ClipboardFiles) -> Option<Self> {
        Self::validate_owned(cf.clone(), true, &AtomicBool::new(false))
    }

    pub fn validate_owned(cf: ClipboardFiles, expanded: bool, stop: &AtomicBool) -> Option<Self> {
        let (roots_limit, entries_limit, bytes_limit) = batch_limits(expanded);
        if stop.load(Ordering::Relaxed)
            || cf.seq == 0
            || !(1..=roots_limit).contains(&cf.roots.len())
        {
            return None;
        }
        let entries = cf.dirs.len().checked_add(cf.files as usize)?;
        if !(1..=entries_limit).contains(&entries) {
            return None;
        }
        if cf.bytes > bytes_limit || (cf.files == 0 && cf.bytes != 0) {
            return None;
        }
        let path_bytes = cf
            .dirs
            .iter()
            .chain(&cf.roots)
            .map(String::len)
            .sum::<usize>();
        if path_bytes > TRANSFER_PATH_BUDGET {
            return None;
        }
        let mut root_set = BTreeSet::new();
        let mut folded_roots = BTreeSet::new();
        for r in &cf.roots {
            let comps = sanitize_clip_path(r)?;
            if comps.len() != 1 || !root_set.insert(r.clone()) || !folded_roots.insert(alias_key(r))
            {
                return None;
            }
        }
        let mut dir_set = BTreeSet::new();
        let mut folded_dirs = BTreeSet::new();
        for d in cf.dirs {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            let comps = sanitize_clip_path(&d)?;
            let folded = alias_key(&d);
            if !root_set.contains(&comps[0])
                || folded_dirs.contains(&folded)
                || dir_set.contains(&folded)
            {
                return None;
            }
            // Most paths already have canonical spelling. Keep a second lookup key only for aliases.
            if folded != d {
                folded_dirs.insert(folded);
            }
            dir_set.insert(d);
        }
        for d in &dir_set {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            if let Some((parent, _)) = d.rsplit_once('/')
                && !dir_set.contains(parent)
            {
                return None;
            }
        }
        let file_roots: BTreeSet<String> = root_set.difference(&dir_set).cloned().collect();
        if file_roots.len() > cf.files as usize {
            return None;
        }
        Some(Self {
            drop_at: cf.drop_at.map(TryInto::try_into).transpose().ok()?,
            seq: cf.seq,
            roots: cf.roots,
            files: cf.files,
            bytes: cf.bytes,
            root_set,
            dir_set: dir_set.into(),
            path_bytes,
            folded_dirs,
            file_roots,
            folded_files: BTreeSet::new(),
            offered_files: 0,
            offered_bytes: 0,
            verified_files: 0,
            verified_bytes: 0,
        })
    }

    /// Validates and records an incoming `FileOffer` belonging to this batch.
    pub fn accept_offer(&mut self, name: &str, size: u64) -> bool {
        let Some(comps) = sanitize_clip_path(name) else {
            return false;
        };
        if !self.root_set.contains(&comps[0]) {
            return false;
        }
        let folded = comps
            .iter()
            .map(|c| alias_key(c))
            .collect::<Vec<_>>()
            .join("/");
        if self.dir_set.contains(&folded)
            || self.folded_dirs.contains(&folded)
            || name.len() > TRANSFER_PATH_BUDGET - self.path_bytes
            || self.folded_files.contains(&folded)
        {
            return false;
        }
        if comps.len() == 1 {
            if !self.file_roots.contains(name) {
                return false;
            }
        } else {
            let Some((parent, _)) = name.rsplit_once('/') else {
                return false;
            };
            if !self.dir_set.contains(parent) {
                return false;
            }
        }
        let next_files = self.offered_files + 1;
        if next_files > self.files {
            return false;
        }
        let Some(next_bytes) = self.offered_bytes.checked_add(size) else {
            return false;
        };
        if next_bytes > self.bytes {
            return false;
        }
        if next_files == self.files {
            if next_bytes != self.bytes {
                return false;
            }
            if self.file_roots.len() != usize::from(self.file_roots.contains(name)) {
                return false;
            }
        }
        self.path_bytes += name.len();
        self.file_roots.remove(name);
        self.folded_files.insert(folded);
        self.offered_files = next_files;
        self.offered_bytes = next_bytes;
        true
    }

    pub fn info(&self, direction: DataDirection, state: TransferState) -> ClipBatchInfo {
        ClipBatchInfo {
            drop_at: self.drop_at,
            seq: self.seq,
            direction,
            roots: self.roots.len() as u32,
            dirs: self.dir_set.len() as u32,
            files: self.files,
            bytes: self.bytes,
            done: self.verified_bytes,
            state,
            stage_dir: None,
            staged_roots: Vec::new(),
        }
    }
}

fn random_hex32() -> Result<String, ()> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(drop)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_clip_stage(
    base: &Path,
    need_bytes: u64,
    files: u32,
    reserved_other: u64,
    quota_bytes: u64,
    dirs: &BTreeSet<String>,
    cancelled: &AtomicBool,
    access: Option<crate::StageAccess>,
) -> Result<StageDir, ()> {
    if cancelled.load(Ordering::SeqCst) {
        return Err(());
    }
    let name = random_hex32()?;
    let stage = fsx::create_leased_stage(
        base,
        &name,
        fsx::StageSize::new(need_bytes, dirs.len() as u64 + u64::from(files)),
        reserved_other,
        FREE_MARGIN,
        quota_bytes,
        &[],
    )
    .map_err(drop)?;
    if access.is_some_and(|apply| !apply(stage.path())) {
        return Err(());
    }
    for (index, dir) in dirs.iter().enumerate() {
        if index % 256 == 0 {
            fsx::check_stage_space(
                stage.path(),
                files as u64 + (dirs.len() - index) as u64,
                FREE_MARGIN,
            )
            .map_err(drop)?;
        }
        if cancelled.load(Ordering::Relaxed) {
            return Err(());
        }
        stage.mkdir_exclusive(dir).map_err(drop)?;
    }
    if cancelled.load(Ordering::SeqCst) {
        return Err(());
    }
    Ok(stage)
}

pub(crate) fn prepare_clip_in(
    stage: &StageDir,
    id: u32,
    size: u64,
    reserved_other: u64,
    cancelled: &AtomicBool,
) -> Result<(PathBuf, u64), ()> {
    if cancelled.load(Ordering::SeqCst) {
        return Err(());
    }
    fsx::check_stage_space(
        stage.path(),
        2,
        size.saturating_add(reserved_other)
            .saturating_add(FREE_MARGIN),
    )
    .map_err(drop)?;
    let part = stage.open_part(id).map_err(drop)?;
    if cancelled.load(Ordering::SeqCst) {
        let _ = std::fs::remove_file(&part);
        return Err(());
    }
    Ok((part, 0))
}

pub(crate) fn finalize_clip_stage(
    stage: StageDir,
    roots: Vec<String>,
    dir_set: std::sync::Arc<BTreeSet<String>>,
    cancelled: &AtomicBool,
) -> Result<(StageDir, Vec<PathBuf>), ()> {
    if cancelled.load(Ordering::SeqCst) {
        return Err(());
    }
    let out = stage.finalize_roots(&roots, &dir_set).map_err(drop)?;
    if cancelled.load(Ordering::SeqCst) {
        return Err(());
    }
    Ok((stage, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_validation_obeys_negotiated_roots_files_and_bytes() {
        let cf = ClipboardFiles {
            seq: 1,
            roots: vec!["a".into()],
            dirs: vec![],
            files: 1,
            bytes: 0,
            drop_at: None,
        };
        let stop = AtomicBool::new(false);
        for large in [
            ClipboardFiles {
                roots: (0..129).map(|i| i.to_string()).collect(),
                files: 129,
                ..cf.clone()
            },
            ClipboardFiles {
                files: 4097,
                ..cf.clone()
            },
            ClipboardFiles {
                bytes: (1 << 30) + 1,
                ..cf.clone()
            },
        ] {
            assert!(ValidatedClipIn::validate_owned(large.clone(), false, &stop).is_none());
            assert!(ValidatedClipIn::validate_owned(large, true, &stop).is_some());
        }
        assert!(ValidatedClipIn::validate_owned(cf, true, &AtomicBool::new(true)).is_none());
    }

    #[test]
    fn manifest_validation_rejects_malformed_reserved_and_unicode_aliased_trees() {
        let ok = ClipboardFiles {
            drop_at: None,
            seq: 1,
            roots: vec!["a.txt".into(), "dir".into()],
            dirs: vec!["dir".into(), "dir/empty".into(), "dir/sub".into()],
            files: 2,
            bytes: 10,
        };
        let mut v = ValidatedClipIn::validate(&ok).expect("valid");
        assert!(!v.accept_offer("dir", 0), "cannot offer a dir as a file");
        assert!(!v.accept_offer("dir/missing/x.txt", 5), "undeclared parent");
        assert!(v.accept_offer("a.txt", 4));
        assert!(!v.accept_offer("A.TXT", 6), "case-folded duplicate");
        assert!(!v.accept_offer("dir/sub/b.txt", 5), "final byte mismatch");
        assert!(v.accept_offer("dir/sub/b.txt", 6));
        assert!(!v.accept_offer("dir/sub/c.txt", 0), "exceeds file count");

        // seq 0 rejected
        assert!(
            ValidatedClipIn::validate(&ClipboardFiles {
                seq: 0,
                ..ok.clone()
            })
            .is_none()
        );

        // Reserved staging markers (`.partial`, `.besidedesk-clip`, `.besidedesk-meta`) rejected
        for bad in [
            ".partial",
            ".PARTIAL",
            ".besidedesk-clip",
            ".BESIDEDESK-META",
        ] {
            assert!(
                ValidatedClipIn::validate(&ClipboardFiles {
                    drop_at: None,
                    seq: 1,
                    roots: vec![bad.into()],
                    dirs: vec![],
                    files: 1,
                    bytes: 1,
                })
                .is_none(),
                "must reject {bad}"
            );
            assert!(
                ValidatedClipIn::validate(&ClipboardFiles {
                    drop_at: None,
                    seq: 1,
                    roots: vec!["top".into()],
                    dirs: vec!["top".into(), format!("top/{bad}")],
                    files: 0,
                    bytes: 0,
                })
                .is_none(),
                "must reject nested {bad}"
            );
        }

        // Unicode NFC ("caf\u{00e9}") vs NFD ("cafe\u{0301}") collisions rejected in roots, dirs, and files
        let nfc = "caf\u{00e9}";
        let nfd = "cafe\u{0301}";
        assert_ne!(nfc, nfd);
        assert!(
            ValidatedClipIn::validate(&ClipboardFiles {
                drop_at: None,
                seq: 1,
                roots: vec![nfc.into(), nfd.into()],
                dirs: vec![],
                files: 2,
                bytes: 2,
            })
            .is_none(),
            "NFC/NFD root collision must be rejected"
        );
        assert!(
            ValidatedClipIn::validate(&ClipboardFiles {
                drop_at: None,
                seq: 1,
                roots: vec!["r".into()],
                dirs: vec!["r".into(), format!("r/{nfc}"), format!("r/{nfd}")],
                files: 0,
                bytes: 0,
            })
            .is_none(),
            "NFC/NFD dir collision must be rejected"
        );
        let mut vf = ValidatedClipIn::validate(&ClipboardFiles {
            drop_at: None,
            seq: 1,
            roots: vec!["r".into()],
            dirs: vec!["r".into()],
            files: 2,
            bytes: 2,
        })
        .unwrap();
        assert!(vf.accept_offer(&format!("r/{nfc}.txt"), 1));
        assert!(
            !vf.accept_offer(&format!("r/{nfd}.txt"), 1),
            "NFC/NFD file collision must be rejected"
        );
    }

    #[test]
    fn walk_clip_out_rejects_links_linked_ancestors_markers_and_caps_dir_read() {
        let d = tempfile::tempdir().unwrap();
        let stop = AtomicBool::new(false);

        // Staged paths are classified separately so clipboard echoes can be ignored.
        let stage_base = d.path().join("clip");
        let cancelled = AtomicBool::new(false);
        let st = prepare_clip_stage(
            &stage_base,
            4,
            1,
            0,
            1024 * 1024,
            &BTreeSet::new(),
            &cancelled,
            None,
        )
        .unwrap();
        let staged_file = st.path().join("echo.txt");
        std::fs::write(&staged_file, b"hi").unwrap();
        assert_eq!(
            walk_clip_out(std::slice::from_ref(&staged_file), 1, &stop, false, None).err(),
            Some(ClipWalkErr::Staged)
        );

        // Reserved `.besidedesk-clip` file or folder is refused.
        let sneaky = d.path().join(".besidedesk-clip");
        std::fs::write(&sneaky, b"x").unwrap();
        assert_eq!(
            walk_clip_out(std::slice::from_ref(&sneaky), 1, &stop, false, None).err(),
            Some(ClipWalkErr::InvalidName)
        );
        let ordinary = d.path().join("ordinary.txt");
        std::fs::write(&ordinary, b"copy me").unwrap();
        assert!(walk_clip_out(&[ordinary], 1, &stop, false, None).is_ok());
        std::fs::remove_file(sneaky).unwrap();

        #[cfg(unix)]
        {
            let alias = d.path().join("stage-parent-alias");
            std::os::unix::fs::symlink(st.path().parent().unwrap(), &alias).unwrap();
            let aliased_file = alias.join(st.path().file_name().unwrap()).join("echo.txt");
            assert_eq!(
                walk_clip_out(&[aliased_file], 1, &stop, false, None).err(),
                Some(ClipWalkErr::Staged)
            );

            // Selection reached through a symlinked parent directory is refused
            let real_dir = d.path().join("real");
            std::fs::create_dir_all(&real_dir).unwrap();
            std::fs::write(real_dir.join("secret.txt"), b"secret").unwrap();
            let link_parent = d.path().join("via-link");
            std::os::unix::fs::symlink(&real_dir, &link_parent).unwrap();
            assert_eq!(
                walk_clip_out(&[link_parent.join("secret.txt")], 1, &stop, false, None).err(),
                Some(ClipWalkErr::UnsupportedType)
            );
            // Symlink inside a copied folder is refused
            let tree = d.path().join("tree");
            std::fs::create_dir_all(&tree).unwrap();
            std::os::unix::fs::symlink(real_dir.join("secret.txt"), tree.join("lnk")).unwrap();
            assert_eq!(
                walk_clip_out(&[tree], 1, &stop, false, None).err(),
                Some(ClipWalkErr::UnsupportedType)
            );
        }

        // A legacy peer rejects this directory before any offer.
        let big = d.path().join("big");
        std::fs::create_dir_all(&big).unwrap();
        for i in 0..=4096 {
            std::fs::write(big.join(format!("f{i}.txt")), b"").unwrap();
        }
        assert_eq!(
            walk_clip_out(&[big], 1, &stop, false, None).err(),
            Some(ClipWalkErr::OverLimit)
        );
    }
}
