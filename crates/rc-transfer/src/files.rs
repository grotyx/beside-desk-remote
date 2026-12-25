//! File transfer state machine, driven by the session loop on each side.
//!
//! Sender: `offer` (hash on a blocking thread) → FileOffer → peer FileAccept{offset} → File
//! stream from `offset` → peer FileDone. Receiver: FileOffer → name/size/space checks, partial
//! file `.partial/<peer>-<key>.part`, key = hash of (peer, name, BLAKE3) (same peer + name +
//! hash = resume; partials older than `PARTIAL_MAX_AGE` are removed, and each peer keeps at most
//! `MAX_TRANSFERS` files / `FILE_MAX_BYTES`, oldest evicted first) → FileAccept → stream →
//! BLAKE3 check → rename to a free name → FileDone. FileCancel from either side ends it at once. The caller
//! checks permissions and audits; everything here treats the peer as untrusted.
//!
//! Folders: the sender walks the folder and offers its files one by one (a few at a time), each
//! with `FileOffer.path` "root/sub/name" and the folder's id; the UI sees one transfer for the
//! folder. The receiver creates a new root folder (a free name) per sent folder and saves every
//! file below it, under the same checks as a single file.

use crate::clip_files::{
    CLIP_STAGE_MAX_AGE, ClipBatchInfo, ClipWalkErr, ValidatedClipIn, WalkedClipOut,
    finalize_clip_stage, prepare_clip_in, prepare_clip_stage, walk_clip_out,
};
use crate::fsx::{self, StageDir};
use crate::name::sanitize_rel_path;
use crate::{ClipboardSkipReason, sanitize_file_name};
use rc_core::{
    Connection, DataDirection, DeviceId, RecvStream, SendStream, TransferInfo, TransferState,
};
use rc_proto::control::Body;
use rc_proto::limits::{
    CLIP_FILES_IDLE_TIMEOUT, CLIP_STAGE_QUOTA_BYTES, FILE_DATA_MSG, FILE_MAX_BYTES,
    FOLDER_MAX_BYTES, FOLDER_MAX_DEPTH, FOLDER_MAX_FILES, FOLDER_PATH_BYTES, HANDSHAKE_TIMEOUT,
    MAX_FOLDERS, MAX_TRANSFERS, TRANSFER_PATH_BUDGET,
};
use rc_proto::{
    ClipboardFiles, ClipboardFilesCancel, FileAccept, FileCancel, FileData, FileDone, FileOffer,
    StreamKind,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};

/// Kept free on the receiving volume beyond the file itself.
pub(crate) const FREE_MARGIN: u64 = 64 * 1024 * 1024;
/// Partial files live in this subfolder of the receive folder: a peer-chosen name can never
/// address (truncate, resume into, delete) a file the user keeps in the receive folder itself.
pub(crate) const PARTIAL_DIR: &str = ".partial";
/// An interrupted transfer can be resumed this long; older partial files are removed.
const PARTIAL_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
const CHUNK: usize = 64 * 1024;
const PROGRESS_EVERY: Duration = Duration::from_millis(100);
/// File streams read at once up to their header; more are stopped (panel + clipboard transfers).
const HEADER_READERS_PER_SLOT: usize = 4;
/// Finished transfers kept for the UI list.
const KEEP_FINISHED: usize = 32;

/// What the session loop must do: send a Control message, show/audit a changed transfer, or
/// handle clipboard file batch events.
#[derive(Debug)]
pub enum Action {
    Validated(Box<ValidatedClipIn>),
    Send(Body),
    Changed(TransferInfo),
    /// Bounded UI preview of the discarded, never-started queue. No audit was opened.
    CancelledQueued(Vec<TransferInfo>),
    ClipBatch(ClipBatchInfo),
    ClipProgress(ClipBatchInfo),
    ClipOverLimit,
    ClipSkipped(ClipboardSkipReason),
    SessionFileLimit,
    DropUnavailable,
}

/// Result of background work; feed it back with `Files::on_update`.
pub struct Update(Up);

enum Up {
    Validated(u64, Option<Box<ValidatedClipIn>>),
    Prepared(u32, u64, Result<(String, u64, [u8; 32], std::fs::File), ()>),
    Accepted(u32, u64, Result<(PathBuf, u64), ()>),
    Header(u32, u64, RecvStream),
    Progress(u32, u64, u64),
    Sent(u32, u64, bool),
    Received(u32, u64, Result<String, Fail>),
    Walked(u32, Result<(FolderQueue, u64), ()>),
    NextManifestFrame(u64),
    ClipWalked(u64, Result<WalkedClipOut, ClipWalkErr>),
    ClipStagePrepared(u64, Result<StageDir, ()>),
    ClipStaged(u64, Result<(StageDir, Vec<PathBuf>), ()>),
}

#[derive(Debug)]
enum Fail {
    /// stream ended early or broke: the partial file stays for a resume
    Interrupted,
    /// Hash or length wrong, or a clipboard stage failed: the partial file is removed.
    Bad,
    /// Verified ordinary download whose completed partial is kept for retry.
    Save,
}

struct PendingSingle {
    info: TransferInfo,
    path: PathBuf,
    previous: Option<u32>,
    next: Option<u32>,
}

impl PendingSingle {
    fn path_bytes(&self) -> usize {
        self.path.as_os_str().len() + self.info.name.len()
    }
}

/// Index only the first waiting ID for each leaf. An open leaf can block at most
/// one candidate in the scheduler, regardless of how many duplicates await it.
#[derive(Default)]
struct SingleQueue {
    entries: BTreeMap<u32, PendingSingle>,
    heads: BTreeSet<u32>,
    tails: HashMap<String, u32>,
    visible: BTreeSet<u32>,
    path_bytes: usize,
}

impl SingleQueue {
    fn insert(&mut self, mut p: PendingSingle) -> Option<Action> {
        let id = p.info.id;
        p.previous = self.tails.insert(p.info.name.clone(), id);
        if let Some(prev) = p.previous {
            self.entries.get_mut(&prev).expect("queue tail").next = Some(id);
        } else {
            self.heads.insert(id);
        }
        self.path_bytes += p.path_bytes();
        let preview = self.visible.len() < KEEP_FINISHED;
        let action = preview.then(|| {
            self.visible.insert(id);
            Action::Changed(p.info.clone())
        });
        self.entries.insert(id, p);
        action
    }

    fn remove(&mut self, id: u32) -> Option<PendingSingle> {
        let p = self.entries.remove(&id)?;
        self.visible.remove(&id);
        self.path_bytes -= p.path_bytes();
        if let Some(prev) = p.previous {
            self.entries
                .get_mut(&prev)
                .expect("previous queued ID")
                .next = p.next;
        } else {
            self.heads.remove(&id);
            if let Some(next) = p.next {
                self.heads.insert(next);
            }
        }
        if let Some(next) = p.next {
            self.entries
                .get_mut(&next)
                .expect("next queued ID")
                .previous = p.previous;
        } else if let Some(prev) = p.previous {
            *self.tails.get_mut(&p.info.name).expect("queue tail") = prev;
        } else {
            self.tails.remove(&p.info.name);
        }
        Some(p)
    }
}

struct Entry {
    info: TransferInfo,
    token: u64,
    outgoing: bool,
    /// outgoing: source file; incoming: partial file (once accepted)
    path: PathBuf,
    /// outgoing: verified no-follow file handle opened during `prepare_out`
    src_file: Option<std::fs::File>,
    hash: [u8; 32],
    offset: u64,
    /// incoming: FileAccept sent, stream not yet seen
    accepted: bool,
    task: Option<AbortHandle>,
    /// outgoing: the folder this file belongs to (0 = none; then `info.name` is its path)
    folder: u32,
    /// clipboard batch sequence (`0` = ordinary panel/banner transfer)
    clip_seq: u64,
}

/// Sender: a folder sent as its files, shown as one transfer.
struct Folder {
    info: TransferInfo,
    source: PathBuf,
    queue: FolderQueue,
    /// bytes of the files already Done
    sent: u64,
    /// a file failed: the others still go, the folder ends Failed
    failed: bool,
    /// set when the folder ends: a walk still running gives up
    stop: Arc<AtomicBool>,
}

/// Receiver: the root folder created for one sent folder.
struct Root {
    /// root name as offered, and as created here
    offered: String,
    saved: String,
    files: u64,
    bytes: u64,
}

/// Sender: one outgoing clipboard file batch.
struct ClipOut {
    drop_at: Option<rc_core::DropPoint>,
    seq: u64,
    roots: u32,
    dirs: u32,
    total_files: u32,
    bytes: u64,
    frames: Option<crate::clip_files::ManifestFrames>,
    done_files: u32,
    done_bytes: u64,
    active: bool,
    queue: VecDeque<(PathBuf, String, u64)>,
    stop: Arc<AtomicBool>,
}

impl Drop for ClipOut {
    fn drop(&mut self) {
        let dirs = if self.frames.is_some() {
            self.dirs as usize
        } else {
            0
        };
        crate::clip_files::release_clip_buffer(
            dirs + self.queue.len(),
            (self.frames.take(), std::mem::take(&mut self.queue)),
        );
    }
}

impl ClipOut {
    fn info(&self, direction: DataDirection, state: TransferState) -> ClipBatchInfo {
        ClipBatchInfo {
            drop_at: self.drop_at,
            seq: self.seq,
            direction,
            roots: self.roots,
            dirs: self.dirs,
            files: self.total_files,
            bytes: self.bytes,
            done: self.done_bytes,
            state,
            stage_dir: None,
            staged_roots: Vec::new(),
        }
    }
}

/// Receiver: the one pending incoming clipboard file batch.
struct ClipIn {
    batch: ValidatedClipIn,
    /// `None` while `prepare_clip_stage` is running on `spawn_blocking`.
    stage: Option<StageDir>,
    pending_offers: Vec<FileOffer>,
    cancelled: Arc<AtomicBool>,
    finalizing: bool,
    last_progress: tokio::time::Instant,
}

struct Validation {
    seq: u64,
    stop: Arc<AtomicBool>,
    offers: Vec<FileOffer>,
}

impl Drop for Validation {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

pub struct Files {
    validation: Option<Validation>,
    conn: Arc<dyn Connection>,
    host: bool,
    dir: Option<PathBuf>,
    clip_dir: Option<PathBuf>,
    quota_bytes: u64,
    idle_timeout: Duration,
    /// peer device id: one peer's partial files are not resumable by (or visible to) another
    peer: DeviceId,
    next_id: u32,
    next_token: u64,
    /// Cumulative offers admitted for incoming file preparation, including clipboard batches.
    admitted_files: u64,
    file_limit_reported: bool,
    map: BTreeMap<u32, Entry>,
    singles: SingleQueue,
    folder_budget: Arc<Mutex<(usize, usize)>>,
    walk_slots: Arc<tokio::sync::Semaphore>,
    open_leaves: BTreeSet<String>,
    transfer_limits_v2: bool,
    clip_dirs: rc_proto::ClipboardDirReader,
    clip_dirs_deadline: Option<tokio::time::Instant>,
    folders: BTreeMap<u32, Folder>,
    /// by the peer's folder id
    roots: BTreeMap<u32, Root>,
    clip_out: Option<ClipOut>,
    clip_in: Option<ClipIn>,
    clip_progress: Option<[Option<Instant>; 2]>,
    /// Stages finalized (`Up::ClipStaged`) awaiting OS clipboard publication (`commit_stage` vs `discard_stage`).
    uncommitted_stages: BTreeMap<PathBuf, (StageDir, bool)>,
    tx: mpsc::Sender<Update>,
    rx: Option<mpsc::Receiver<Update>>,
    tasks: JoinSet<()>,
    /// File streams whose first frame is still being read (bounded by the negotiated slot count)
    headers: JoinSet<()>,
}

impl Drop for Files {
    fn drop(&mut self) {
        self.discard_clip_dirs();
        for folder in self.folders.values() {
            folder.stop.store(true, Ordering::Release);
        }
        // Teardown may run on the same executor that serves the next session.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let folders = std::mem::take(&mut self.folders);
            let singles = std::mem::take(&mut self.singles);
            if !folders.is_empty() || !singles.entries.is_empty() {
                runtime.spawn_blocking(move || drop((folders, singles)));
            }
        }
        if let Some(out) = &self.clip_out {
            out.stop.store(true, Ordering::Release);
        }
        if let Some(cin) = self.clip_in.take() {
            cin.cancelled.store(true, Ordering::SeqCst);
        }
    }
}

impl Entry {
    /// Incoming and accepted: the partial file a cancel removes (an interruption keeps it).
    fn partial(&self) -> Option<PathBuf> {
        let has = !self.outgoing && !self.path.as_os_str().is_empty();
        has.then(|| self.path.clone())
    }
}

fn hex16(h: &[u8; 32]) -> String {
    h[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// `.partial/` file name for this peer's file `name` with BLAKE3 `hash`: `<peer tag>-<key>.part`,
/// so `prepare_in` can cap one peer's partial files.
fn part_name(peer: &DeviceId, name: &str, hash: &[u8; 32]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(&peer.0).update(hash).update(name.as_bytes());
    let tag = hex16(blake3::hash(&peer.0).as_bytes());
    format!("{tag}-{}.part", hex16(h.finalize().as_bytes()))
}

impl Files {
    /// `host` picks the id space (host even, viewer odd). `dir` None = refuse incoming files.
    pub fn new(conn: Arc<dyn Connection>, host: bool, dir: Option<PathBuf>) -> Self {
        let (tx, rx) = mpsc::channel(64);
        if let Some(d) = &dir {
            let pdir = d.join(PARTIAL_DIR);
            tokio::task::spawn_blocking(move || expire_partials(&pdir, PARTIAL_MAX_AGE));
        }
        Self {
            peer: conn.peer().device_id,
            conn,
            host,
            dir,
            clip_dir: None,
            quota_bytes: CLIP_STAGE_QUOTA_BYTES,
            idle_timeout: CLIP_FILES_IDLE_TIMEOUT,
            next_id: if host { 2 } else { 1 },
            next_token: 1,
            admitted_files: 0,
            file_limit_reported: false,
            map: BTreeMap::new(),
            singles: SingleQueue::default(),
            folder_budget: Default::default(),
            walk_slots: Arc::new(tokio::sync::Semaphore::new(MAX_FOLDERS)),
            open_leaves: BTreeSet::new(),
            transfer_limits_v2: false,
            clip_dirs: Default::default(),
            clip_dirs_deadline: None,
            folders: BTreeMap::new(),
            roots: BTreeMap::new(),
            clip_out: None,
            validation: None,
            clip_in: None,
            clip_progress: None,
            uncommitted_stages: BTreeMap::new(),
            tx,
            rx: Some(rx),
            tasks: JoinSet::new(),
            headers: JoinSet::new(),
        }
    }

    /// Configures the private staging base folder (`<clip_dir>/<proc>/<random>/`) and runs the
    /// age-only startup sweep at most once per `clip_dir` per process (never touching the OS
    /// clipboard).
    pub fn with_clip_dir(mut self, clip_dir: Option<PathBuf>) -> Self {
        if let Some(cdir) = clip_dir {
            if cdir.exists() {
                let sweep = cdir.clone();
                tokio::task::spawn_blocking(move || {
                    fsx::sweep_stage_base_once(&sweep, CLIP_STAGE_MAX_AGE);
                });
            }
            self.clip_dir = Some(cdir);
        } else {
            self.clip_dir = None;
        }
        self
    }

    /// Overrides the aggregate staging disk quota (default `CLIP_STAGE_QUOTA_BYTES`).
    pub fn with_clip_quota(mut self, quota_bytes: u64) -> Self {
        self.quota_bytes = quota_bytes;
        self
    }

    /// Overrides the idle timeout for stalled incoming clipboard file batches.
    pub fn with_clip_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// True while an incoming clipboard file batch is staging or finalizing.
    pub fn has_clip_in(&self) -> bool {
        self.clip_in.is_some() || self.validation.is_some()
    }

    /// Next idle-timeout deadline while an incoming clipboard file batch is waiting on peer progress.
    pub fn clip_in_deadline(&self) -> Option<tokio::time::Instant> {
        self.clip_in
            .as_ref()
            .filter(|c| c.stage.is_some() && !c.finalizing)
            .map(|c| c.last_progress + self.idle_timeout)
            .into_iter()
            .chain(self.clip_dirs_deadline)
            .min()
    }

    /// Fails and cleans up an incoming clipboard file batch if its idle deadline elapsed.
    pub fn on_clip_in_timeout(&mut self) -> Vec<Action> {
        if self
            .clip_dirs_deadline
            .is_some_and(|d| tokio::time::Instant::now() >= d)
        {
            self.clip_dirs_deadline = None;
            self.discard_clip_dirs();
        }
        if self
            .clip_in_deadline()
            .is_some_and(|d| tokio::time::Instant::now() >= d)
        {
            let a = self.stop_clip_in(TransferState::Failed);
            return self.fold(a);
        }
        vec![]
    }

    fn direction(&self, outgoing: bool) -> DataDirection {
        if outgoing == self.host {
            DataDirection::HostToViewer
        } else {
            DataDirection::ViewerToHost
        }
    }

    pub fn info(&self, id: u32) -> Option<&TransferInfo> {
        self.map
            .get(&id)
            .filter(|e| e.clip_seq == 0)
            .map(|e| &e.info)
            .or_else(|| self.singles.entries.get(&id).map(|e| &e.info))
    }

    /// Single files and folders (a folder's or clipboard batch's files are not listed), oldest first.
    pub fn list(&self) -> Vec<TransferInfo> {
        let files = self
            .map
            .values()
            .filter(|e| e.folder == 0 && e.clip_seq == 0)
            .map(|e| &e.info);
        let mut l: Vec<_> = files
            .chain(
                self.singles
                    .visible
                    .iter()
                    .map(|id| &self.singles.entries[id].info),
            )
            .chain(self.folders.values().map(|f| &f.info))
            .cloned()
            .collect();
        l.sort_by_key(|i| i.id);
        l
    }

    /// Background results for `on_update`, taken once by the session loop (a separate receiver,
    /// so the loop can poll it while other branches borrow the session). Never ends while `self` lives.
    pub fn updates(&mut self) -> mpsc::Receiver<Update> {
        self.rx.take().expect("updates taken once")
    }

    pub fn set_transfer_limits_v2(&mut self, negotiated: bool) {
        self.transfer_limits_v2 = negotiated;
    }

    /// Consume negotiated chunks before passing the completed manifest to the usual permission,
    /// audit, clipboard-guard and staging checks. A revoked direction discards any pending paths.
    pub fn clip_dirs(
        &mut self,
        chunk: rc_proto::ClipboardDirs,
        may_receive: bool,
    ) -> Result<Option<ClipboardFiles>, rc_proto::ProtoError> {
        if !self.transfer_limits_v2 {
            return Err(rc_proto::ProtoError::Unexpected(
                "clipboard directory chunk",
            ));
        }
        if !may_receive {
            let dirs = self.clip_dirs.ignore(chunk.seq);
            if self.clip_dirs.pending_seq().is_none() {
                self.clip_dirs_deadline = None;
            }
            crate::clip_files::release_clip_buffer(dirs.len(), dirs);
            return Ok(None);
        }
        let result = self.clip_dirs.push(chunk)?;
        self.clip_dirs_deadline = self
            .clip_dirs
            .pending_seq()
            .is_some()
            .then(|| tokio::time::Instant::now() + self.idle_timeout);
        Ok(result)
    }

    fn discard_clip_dirs(&mut self) {
        let dirs = self.clip_dirs.discard();
        crate::clip_files::release_clip_buffer(dirs.len(), dirs);
    }

    fn send_slots(&self) -> usize {
        if self.transfer_limits_v2 {
            MAX_TRANSFERS
        } else {
            4.min(MAX_TRANSFERS)
        }
    }

    fn open(&self, outgoing: bool) -> usize {
        let dir = self.direction(outgoing);
        let open =
            |e: &&Entry| e.clip_seq == 0 && e.info.direction == dir && !e.info.state.is_final();
        self.map.values().filter(open).count()
    }

    fn open_clip(&self, outgoing: bool) -> usize {
        let dir = self.direction(outgoing);
        let open =
            |e: &&Entry| e.clip_seq != 0 && e.info.direction == dir && !e.info.state.is_final();
        self.map.values().filter(open).count()
    }

    fn incoming_slots(&self) -> usize {
        self.open(false)
            + self.validation.as_ref().map_or(0, |v| v.offers.len())
            + self.open_clip(false)
            + self.clip_in.as_ref().map_or(0, |c| c.pending_offers.len())
    }

    fn reserved_regular_in(&self) -> u64 {
        (self.map.values())
            .filter(|e| e.clip_seq == 0 && !e.outgoing)
            .filter(|e| matches!(e.info.state, TransferState::Waiting | TransferState::Active))
            .map(|e| e.info.size.saturating_sub(e.info.done))
            .sum()
    }

    fn reserved_in(&self) -> u64 {
        let clip = self
            .clip_in
            .as_ref()
            .map_or(0, |c| c.batch.bytes.saturating_sub(c.batch.verified_bytes));
        self.reserved_regular_in().saturating_add(clip)
    }

    fn insert(&mut self, e: Entry) -> Option<Action> {
        let clip = e.clip_seq != 0;
        let info = e.info.clone();
        self.map.insert(info.id, e);
        let done: Vec<u32> = (self.map.values())
            .filter(|e| e.info.state.is_final())
            .map(|e| e.info.id)
            .collect();
        for id in done.iter().take(done.len().saturating_sub(KEEP_FINISHED)) {
            self.map.remove(id);
        }
        (!clip).then_some(Action::Changed(info))
    }

    fn set(&mut self, id: u32, state: TransferState) -> (bool, Vec<Action>) {
        let Some(e) = self.map.get_mut(&id) else {
            return (false, vec![]);
        };
        if e.info.state.is_final() {
            return (false, vec![]);
        }
        if state.is_final() && e.outgoing && e.clip_seq == 0 {
            self.open_leaves.remove(leaf(&e.info.name));
        }
        e.info.state = state;
        if matches!(state, TransferState::Done | TransferState::ReceivedNotSaved) {
            e.info.done = e.info.size;
        }
        if state.is_final() {
            e.src_file = None;
            if let Some(t) = e.task.take() {
                t.abort();
            }
        }
        if e.clip_seq != 0 {
            let a = if state.is_final() {
                self.on_clip_entry_done(id)
            } else {
                vec![]
            };
            return (true, a);
        }
        (true, vec![Action::Changed(e.info.clone())])
    }

    fn new_id(&mut self) -> u32 {
        loop {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(2);
            if id != 0
                && !self.map.contains_key(&id)
                && !self.singles.entries.contains_key(&id)
                && !self.folders.contains_key(&id)
            {
                return id;
            }
        }
    }

    fn new_token(&mut self) -> u64 {
        let t = self.next_token;
        self.next_token = self.next_token.wrapping_add(1);
        t
    }

    /// Offer a local file or folder (the caller checked the permission). Refused ones show as
    /// Failed. A symlink is never followed (a link to a folder fails like one to a file).
    pub fn offer(&mut self, path: PathBuf) -> Vec<Action> {
        let a = if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            self.offer_folder(path)
        } else {
            self.offer_file(path, 0, None)
        };
        self.fold(a)
    }

    /// `folder` != 0: a file of that folder, at `rel` ("root/sub/name").
    fn offer_file(&mut self, path: PathBuf, folder: u32, rel: Option<String>) -> Vec<Action> {
        let id = self.new_id();

        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(sanitize_file_name);
        let state = if name.is_none() {
            TransferState::Failed
        } else {
            TransferState::Preparing
        };
        let mut info = TransferInfo {
            id,
            direction: self.direction(true),
            name: rel
                .or(name)
                .unwrap_or_else(|| path.to_string_lossy().into_owned()),
            size: 0,
            done: 0,
            state,
        };
        if folder == 0 && state == TransferState::Preparing {
            let pending = PendingSingle {
                info,
                path,
                previous: None,
                next: None,
            };
            let bytes = pending.path_bytes();
            if self.singles.entries.len() < FOLDER_MAX_FILES as usize
                && bytes <= TRANSFER_PATH_BUDGET - self.singles.path_bytes
            {
                return self.singles.insert(pending).into_iter().collect();
            }
            info = pending.info;
            info.state = TransferState::Failed;
            return self
                .insert_file(info, pending.path, folder)
                .into_iter()
                .collect();
        }
        self.insert_file(info, path, folder).into_iter().collect()
    }

    fn insert_file(&mut self, info: TransferInfo, path: PathBuf, folder: u32) -> Option<Action> {
        let id = info.id;
        let start = info.state == TransferState::Preparing;
        let token = self.new_token();
        let e = Entry {
            info,
            token,
            outgoing: true,
            path,
            src_file: None,
            hash: [0; 32],
            offset: 0,
            accepted: false,
            task: None,
            folder,
            clip_seq: 0,
        };
        let a = self.insert(e);
        if start {
            self.open_leaves
                .insert(leaf(&self.map[&id].info.name).to_owned());
            self.start_file(id);
        }
        a
    }

    fn start_file(&mut self, id: u32) {
        let e = self.map.get_mut(&id).expect("queued file");
        let levels = if e.folder == 0 {
            0
        } else {
            e.info.name.matches('/').count()
        };
        let path = e.path.clone();
        let token = e.token;
        let tx = self.tx.clone();
        e.task = Some(self.tasks.spawn(async move {
            let r = tokio::task::spawn_blocking(move || prepare_out(&path, levels, false))
                .await
                .unwrap_or(Err(()));
            let _ = tx.send(Update(Up::Prepared(id, token, r))).await;
        }));
    }

    pub fn has_outgoing_drop(&self) -> bool {
        self.clip_out.as_ref().is_some_and(|o| o.drop_at.is_some())
    }

    fn reject_clip_walk(&mut self, reason: ClipWalkErr) -> Vec<Action> {
        let Some(out) = self.clip_out.take() else {
            return vec![];
        };
        let mut actions = match reason {
            ClipWalkErr::OverLimit => vec![Action::ClipOverLimit],
            _ if out.drop_at.is_some() => vec![Action::DropUnavailable],
            ClipWalkErr::UnsupportedType => {
                vec![Action::ClipSkipped(ClipboardSkipReason::UnsupportedType)]
            }
            ClipWalkErr::InvalidName => vec![Action::ClipSkipped(ClipboardSkipReason::InvalidName)],
            ClipWalkErr::Skip => vec![Action::ClipSkipped(ClipboardSkipReason::Unreadable)],
            ClipWalkErr::Staged => vec![],
        };
        if out.drop_at.is_some() {
            actions.push(Action::Send(Body::ClipboardFilesCancel(
                ClipboardFilesCancel { seq: out.seq },
            )));
        }
        actions
    }

    /// Offer a local native clipboard file list at sequence `seq`. Replaces any outgoing clipboard
    /// batch still in flight.
    pub fn offer_clip(&mut self, seq: u64, paths: Vec<PathBuf>) -> Vec<Action> {
        if self.has_outgoing_drop() {
            return vec![Action::ClipSkipped(ClipboardSkipReason::DropInProgress)];
        }
        self.start_clip_out(seq, paths, None)
    }

    fn start_clip_out(
        &mut self,
        seq: u64,
        paths: Vec<PathBuf>,
        at: Option<rc_core::DropPoint>,
    ) -> Vec<Action> {
        let a = self.stop_clip_out(TransferState::Cancelled);
        let stop = Arc::new(AtomicBool::new(false));
        self.clip_out = Some(ClipOut {
            drop_at: at,
            seq,
            roots: 0,
            dirs: 0,
            total_files: 0,
            bytes: 0,
            frames: None,
            done_files: 0,
            done_bytes: 0,
            active: false,
            queue: VecDeque::new(),
            stop: stop.clone(),
        });
        let tx = self.tx.clone();
        let expanded = self.transfer_limits_v2;
        self.tasks.spawn(async move {
            let r = tokio::task::spawn_blocking(move || {
                walk_clip_out(&paths, seq, &stop, expanded, at)
            })
            .await
            .unwrap_or(Err(ClipWalkErr::Skip));
            let _ = tx.send(Update(Up::ClipWalked(seq, r))).await;
        });
        self.fold(a)
    }

    /// Begins an explicit drop without replacing another drop.
    pub fn offer_drop(
        &mut self,
        seq: u64,
        paths: Vec<PathBuf>,
        at: rc_core::DropPoint,
    ) -> Vec<Action> {
        if self.has_outgoing_drop() {
            return vec![Action::DropUnavailable];
        }
        let mut actions = self.start_clip_out(seq, paths, Some(at));
        actions.push(Action::Send(Body::DropBegin(rc_proto::DropBegin {
            seq,
            at: Some(at.into()),
        })));
        actions
    }

    /// Aborts a batch whose Active audit failed before its manifest went on the wire.
    pub fn abort_unstarted_clip_out(&mut self) {
        let Some(out) = self.clip_out.take() else {
            return;
        };
        out.stop.store(true, Ordering::SeqCst);
        let ids: Vec<u32> = (self.map.values())
            .filter(|e| e.outgoing && e.clip_seq == out.seq)
            .map(|e| e.info.id)
            .collect();
        for id in ids {
            if let Some(mut e) = self.map.remove(&id)
                && let Some(t) = e.task.take()
            {
                t.abort();
            }
        }
    }

    pub fn with_clip_progress(mut self) -> Self {
        self.clip_progress = Some([None; 2]);
        self
    }

    /// Cancel only the batch the viewer saw. A newer clipboard selection can overtake a click.
    pub fn cancel_clip_batch(&mut self, direction: DataDirection, seq: u64) -> Vec<Action> {
        if direction == self.direction(true) && self.clip_out.as_ref().is_some_and(|o| o.seq == seq)
        {
            self.cancel_clip_out()
        } else if direction == self.direction(false)
            && self.clip_in.as_ref().is_some_and(|i| i.batch.seq == seq)
        {
            // Keep the manifest admission watermark so stale offers will be refused.
            self.abandon_clip_in()
        } else {
            Vec::new()
        }
    }

    fn clip_progress(&mut self, outgoing: bool, seq: u64) -> Option<Action> {
        let now = Instant::now();
        let at = &mut self.clip_progress.as_mut()?[usize::from(outgoing)];
        if at.is_some_and(|last| now.duration_since(last) < PROGRESS_EVERY) {
            return None;
        }
        *at = Some(now);
        let dir = self.direction(outgoing);
        let mut batch = if outgoing {
            self.clip_out
                .as_ref()
                .filter(|o| o.seq == seq)?
                .info(dir, TransferState::Active)
        } else {
            self.clip_in
                .as_ref()
                .filter(|i| i.batch.seq == seq)?
                .batch
                .info(dir, TransferState::Active)
        };
        if batch.drop_at.is_some() {
            return None;
        }
        let in_flight: u64 = self
            .map
            .values()
            .filter(|e| e.outgoing == outgoing && e.clip_seq == seq)
            .map(|e| e.info.done)
            .sum();
        batch.done = (batch.done + in_flight).min(batch.bytes);
        Some(Action::ClipProgress(batch))
    }

    /// Cancels any outgoing clipboard file batch in flight.
    pub fn cancel_clip_out(&mut self) -> Vec<Action> {
        let a = self.stop_clip_out(TransferState::Cancelled);
        self.fold(a)
    }

    /// Abandons any pending incoming clipboard file batch (cancels its transfers, deletes its
    /// staging folder).
    pub fn abandon_clip_in(&mut self) -> Vec<Action> {
        self.clip_dirs_deadline = None;
        self.discard_clip_dirs();
        let a = self.stop_clip_in(TransferState::Cancelled);
        self.fold(a)
    }

    /// Publishes the stage and schedules cleanup of the replaced clipboard selection.
    /// Call only after OS clipboard publication succeeds.
    pub async fn commit_stage(&mut self, stage_path: &Path) {
        if let Some((stage, is_drop)) = self.uncommitted_stages.remove(stage_path) {
            fsx::commit_stage_dir(&stage, is_drop);
        }
    }

    /// Keep a possibly published service drop available to asynchronous shell copies.
    pub fn retain_unconfirmed_drop(&mut self, path: &Path) {
        if let Some((stage, true)) = self.uncommitted_stages.remove(path) {
            fsx::retain_unconfirmed_drop(&stage);
        }
    }

    /// Deletes a staged folder the session chose not to publish (e.g. permission, guard, audit,
    /// or OS `set_files` failure at publication).
    pub fn discard_stage(&mut self, stage: &Path) {
        self.uncommitted_stages.remove(stage);
    }

    fn stop_clip_out(&mut self, state: TransferState) -> Vec<Action> {
        let Some(out) = self.clip_out.take() else {
            return vec![];
        };
        out.stop.store(true, Ordering::SeqCst);
        let open: Vec<u32> = (self.map.values())
            .filter(|e| e.outgoing && e.clip_seq == out.seq && !e.info.state.is_final())
            .map(|e| e.info.id)
            .collect();
        let mut a = Vec::new();
        if (out.active || out.drop_at.is_some()) && state == TransferState::Cancelled {
            a.push(Action::Send(Body::ClipboardFilesCancel(
                ClipboardFilesCancel { seq: out.seq },
            )));
        }
        for id in open {
            a.extend(self.cancel_one(id));
        }
        if out.active {
            a.push(Action::ClipBatch(out.info(self.direction(true), state)));
        }
        a
    }

    fn stop_clip_in(&mut self, state: TransferState) -> Vec<Action> {
        let mut refused = self.cancel_validation();
        let Some(cin) = self.clip_in.take() else {
            return refused;
        };
        cin.cancelled.store(true, Ordering::SeqCst);
        let seq = cin.batch.seq;
        let open: Vec<u32> = (self.map.values())
            .filter(|e| !e.outgoing && e.clip_seq == seq && !e.info.state.is_final())
            .map(|e| e.info.id)
            .collect();
        let mut a = std::mem::take(&mut refused);
        for po in cin.pending_offers {
            a.push(Action::Send(Body::FileCancel(FileCancel { id: po.id })));
        }
        for id in open {
            a.extend(self.cancel_one(id));
        }
        a.push(Action::ClipBatch(
            cin.batch.info(self.direction(false), state),
        ));
        a
    }

    fn on_clip_entry_done(&mut self, id: u32) -> Vec<Action> {
        let Some(e) = self.map.remove(&id) else {
            return vec![];
        };
        if e.outgoing {
            if self.clip_out.as_ref().map(|o| o.seq) != Some(e.clip_seq) {
                return vec![];
            }
            if e.info.state != TransferState::Done {
                return self.stop_clip_out(TransferState::Failed);
            }
            let out = self.clip_out.as_mut().expect("checked");
            out.done_files += 1;
            out.done_bytes += e.info.size;
            if out.done_files == out.total_files && out.queue.is_empty() {
                let out = self.clip_out.take().expect("checked");
                return vec![Action::ClipBatch(
                    out.info(self.direction(true), TransferState::Done),
                )];
            }
            return self.clip_progress(true, e.clip_seq).into_iter().collect();
        }
        if self
            .clip_in
            .as_ref()
            .is_none_or(|c| c.batch.seq != e.clip_seq || c.finalizing)
        {
            return vec![];
        }
        if e.info.state != TransferState::Done {
            return self.stop_clip_in(TransferState::Failed);
        }
        let cin = self.clip_in.as_mut().expect("checked");
        cin.last_progress = tokio::time::Instant::now();
        cin.batch.verified_files += 1;
        cin.batch.verified_bytes = cin.batch.verified_bytes.saturating_add(e.info.size);
        if cin.batch.verified_files == cin.batch.files {
            if cin.batch.verified_bytes != cin.batch.bytes {
                return self.stop_clip_in(TransferState::Failed);
            }
            let Some(stage) = cin.stage.clone() else {
                return self.stop_clip_in(TransferState::Failed);
            };
            cin.finalizing = true;
            let (seq, roots, dir_set, cancelled) = (
                cin.batch.seq,
                cin.batch.roots.clone(),
                cin.batch.dir_set.clone(),
                cin.cancelled.clone(),
            );
            let tx = self.tx.clone();
            self.tasks.spawn(async move {
                let r = tokio::task::spawn_blocking(move || {
                    finalize_clip_stage(stage, roots, dir_set, &cancelled)
                })
                .await
                .unwrap_or(Err(()));
                let _ = tx.send(Update(Up::ClipStaged(seq, r))).await;
            });
        }
        self.clip_progress(false, e.clip_seq).into_iter().collect()
    }

    fn offer_clip_file(
        &mut self,
        path: PathBuf,
        clip_seq: u64,
        rel: String,
        expected_size: u64,
    ) -> Vec<Action> {
        let id = self.new_id();
        let token = self.new_token();
        let levels = rel.matches('/').count();
        let e = Entry {
            info: TransferInfo {
                id,
                direction: self.direction(true),
                name: rel,
                size: expected_size,
                done: 0,
                state: TransferState::Preparing,
            },
            token,
            outgoing: true,
            path: path.clone(),
            src_file: None,
            hash: [0; 32],
            offset: 0,
            accepted: false,
            task: None,
            folder: 0,
            clip_seq,
        };
        let _ = self.insert(e);
        let tx = self.tx.clone();
        let h = self.tasks.spawn(async move {
            let r = tokio::task::spawn_blocking(move || prepare_out(&path, levels, true))
                .await
                .unwrap_or(Err(()));
            let _ = tx.send(Update(Up::Prepared(id, token, r))).await;
        });
        self.map.get_mut(&id).expect("inserted").task = Some(h);
        vec![]
    }

    fn pump_clip(&mut self) -> Vec<Action> {
        let mut a = vec![];
        while self.open_leaves.len() + self.open_clip(true) < self.send_slots() - 1 {
            let Some(out) = self
                .clip_out
                .as_mut()
                .filter(|o| o.active && o.frames.is_none())
            else {
                break;
            };
            let Some((path, rel, size)) = out.queue.pop_front() else {
                break;
            };
            let seq = out.seq;
            a.extend(self.offer_clip_file(path, seq, rel, size));
        }
        a
    }

    /// Walks the folder on a blocking thread (`Up::Walked`); its files are offered by `pump`.
    fn offer_folder(&mut self, path: PathBuf) -> Vec<Action> {
        let id = self.new_id();
        let root = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|raw| sanitize_file_name(raw).as_deref() == Some(*raw))
            .map(str::to_owned);
        let permit = self
            .walk_slots
            .clone()
            .try_acquire_owned()
            .ok()
            .filter(|_| {
                self.folders
                    .values()
                    .filter(|f| !f.info.state.is_final())
                    .count()
                    < MAX_FOLDERS
            });
        let shown = root.clone();
        let info = TransferInfo {
            id,
            direction: self.direction(true),
            name: format!(
                "{}/",
                shown.unwrap_or_else(|| path.to_string_lossy().into_owned())
            ),
            size: 0,
            done: 0,
            state: if root.is_some() && permit.is_some() {
                TransferState::Preparing
            } else {
                TransferState::Failed
            },
        };
        let done: Vec<u32> = (self.folders.iter())
            .filter(|f| f.1.info.state.is_final())
            .map(|f| *f.0)
            .collect();
        for id in done.iter().take(done.len().saturating_sub(KEEP_FINISHED)) {
            self.folders.remove(id);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let f = Folder {
            info: info.clone(),
            source: path.clone(),
            queue: FolderQueue::default(),
            sent: 0,
            failed: false,
            stop: stop.clone(),
        };
        self.folders.insert(id, f);
        if let (Some(root), Some(permit)) = (root, permit) {
            let budget = FolderReservation {
                shared: self.folder_budget.clone(),
                entries: 0,
                path_bytes: 0,
            };
            let tx = self.tx.clone();
            let max_files = if self.transfer_limits_v2 {
                FOLDER_MAX_FILES
            } else {
                10_000
            };
            // a cancel meanwhile sets `stop`; the walk then ends early and its result is ignored
            self.tasks.spawn(async move {
                let r = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    walk(&path, &root, &stop, max_files, budget)
                })
                .await
                .unwrap_or(Err(()));
                let _ = tx.send(Update(Up::Walked(id, r))).await;
            });
        }
        vec![Action::Changed(info)]
    }

    /// Starts queued singles in order. Folder files leave one slot free for singles.
    /// Never two open files of one file name: an older receiver (which saves them flat and
    /// ignores the path) refuses the second while the first is open, if the contents match.
    fn pump(&mut self) -> Vec<Action> {
        let mut a = vec![];
        loop {
            let used = self.open_leaves.len() + self.open_clip(true);
            if used >= self.send_slots() {
                break;
            }
            // Locally assigned IDs are monotonic modulo u32. Start at next_id to preserve FIFO across wrap.
            let id = self
                .singles
                .heads
                .range(self.next_id..)
                .chain(self.singles.heads.range(..self.next_id))
                .find(|id| {
                    !self
                        .open_leaves
                        .contains(&self.singles.entries[id].info.name)
                })
                .copied();
            if let Some(id) = id {
                let visible = self.singles.visible.contains(&id);
                let pending = self.singles.remove(id).expect("queued single");
                let action = self.insert_file(pending.info, pending.path, 0);
                if !visible {
                    a.extend(action);
                }
                continue;
            }
            if used >= self.send_slots() - 1 {
                break;
            }
            let next = self.folders.iter_mut().find_map(|(id, f)| {
                let rel = f.queue.pop(&self.open_leaves)?;
                let mut path = f.source.clone();
                path.extend(rel.split('/').skip(1));
                Some((*id, (path, rel)))
            });
            let Some((folder, (path, rel))) = next else {
                break;
            };
            a.extend(self.offer_file(path, folder, Some(rel)));
        }
        a
    }

    /// Ends a folder: nothing more is offered, its open files are cancelled.
    fn stop_folder(&mut self, id: u32, state: TransferState) -> Vec<Action> {
        let Some(f) = self
            .folders
            .get_mut(&id)
            .filter(|f| !f.info.state.is_final())
        else {
            return vec![];
        };
        f.queue = FolderQueue::default();
        f.stop.store(true, Ordering::Relaxed);
        f.info.state = state;
        let mut a = vec![Action::Changed(f.info.clone())];
        let open: Vec<u32> = (self.map.values())
            .filter(|e| e.folder == id)
            .map(|e| e.info.id)
            .collect();
        for c in open {
            a.extend(self.cancel_one(c));
        }
        a
    }

    /// Folder files' changes become their folder's (with total progress); a file that ended
    /// lets the next one start. Every public entry point passes its actions through here.
    fn fold(&mut self, a: Vec<Action>) -> Vec<Action> {
        let mut q: VecDeque<Action> = a.into();
        q.extend(self.pump());
        q.extend(self.pump_clip());
        let (mut out, mut touched) = (vec![], BTreeSet::new());
        while let Some(a) = q.pop_front() {
            let Action::Changed(i) = &a else {
                out.push(a);
                continue;
            };
            if let Some(e) = self.map.get(&i.id).filter(|e| e.clip_seq != 0) {
                out.extend(self.clip_progress(e.outgoing, e.clip_seq));
                continue;
            }
            let Some(f) = (self.map.get(&i.id).map(|e| e.folder)).filter(|&f| f != 0) else {
                out.push(a);
                continue;
            };
            touched.insert(f);
            if !i.state.is_final() {
                continue;
            }
            self.map.remove(&i.id); // its bytes now count in `sent`
            match i.state {
                TransferState::Done => {
                    if let Some(d) = self.folders.get_mut(&f) {
                        d.sent += i.size;
                    }
                }
                // failed here, or refused / cancelled by the peer (an older receiver refuses a
                // second open file of the same name and content): the others still go
                _ => {
                    if let Some(d) = self.folders.get_mut(&f) {
                        d.failed = true;
                    }
                }
            }
            q.extend(self.pump());
        }
        for f in touched {
            let live: u64 = (self.map.values())
                .filter(|e| e.folder == f)
                .map(|e| e.info.done)
                .sum();
            let open = self.map.values().any(|e| e.folder == f);
            let Some(d) = self.folders.get_mut(&f) else {
                continue;
            };
            let before = d.info.clone();
            if !d.info.state.is_final() {
                d.info.done = (d.sent + live).min(d.info.size);
                if !open && d.queue.is_empty() {
                    d.info.state = if d.failed {
                        TransferState::Failed
                    } else {
                        d.info.done = d.info.size;
                        TransferState::Done
                    };
                }
            }
            if d.info != before {
                out.push(Action::Changed(d.info.clone()));
            }
        }
        out.extend(self.pump_clip());
        out
    }

    /// Local cancel (either direction; a folder with its files).
    pub fn cancel(&mut self, id: u32) -> Vec<Action> {
        let a = if self.folders.contains_key(&id) {
            self.stop_folder(id, TransferState::Cancelled)
        } else {
            self.cancel_one(id)
        };
        self.fold(a)
    }

    fn cancel_one(&mut self, id: u32) -> Vec<Action> {
        if let Some(mut pending) = self.singles.remove(id) {
            pending.info.state = TransferState::Cancelled;
            return self
                .insert_file(pending.info, pending.path, 0)
                .into_iter()
                .collect();
        }
        let Some(e) = self.map.get(&id) else {
            return vec![];
        };
        if e.info.state.is_final() {
            return vec![];
        }
        let was_unoffered_out = e.outgoing && e.info.state == TransferState::Preparing;
        let part = e.partial();
        let (_, mut a) = self.set(id, TransferState::Cancelled);
        if let Some(p) = part {
            remove_later(p);
        }
        if !was_unoffered_out {
            a.push(Action::Send(Body::FileCancel(FileCancel { id })));
        }
        a
    }

    /// Permission lost: cancel every open transfer in that direction.
    pub fn cancel_all(&mut self, outgoing: bool) -> Vec<Action> {
        let mut a = if outgoing {
            self.stop_clip_out(TransferState::Cancelled)
        } else {
            self.clip_dirs_deadline = None;
            self.discard_clip_dirs();
            self.stop_clip_in(TransferState::Cancelled)
        };
        let dir = self.direction(outgoing);
        let ids: Vec<u32> = (self.map.values())
            .filter(|e| e.clip_seq == 0 && e.info.direction == dir && !e.info.state.is_final())
            .map(|e| e.info.id)
            .collect();
        if outgoing {
            let visible = self.singles.visible.clone();
            let mut cancelled = Vec::with_capacity(visible.len());
            for id in visible {
                let mut pending = self.singles.remove(id).expect("visible queued file");
                pending.info.state = TransferState::Cancelled;
                cancelled.push(pending.info);
            }
            if !cancelled.is_empty() {
                a.push(Action::CancelledQueued(cancelled));
            }
            // Never-started, unlisted files have no active audit or UI row to close.
            let backlog = std::mem::take(&mut self.singles);
            if !backlog.entries.is_empty() {
                tokio::task::spawn_blocking(move || drop(backlog));
            }
        }
        let folders: Vec<u32> = (self.folders.values())
            .filter(|f| f.info.direction == dir)
            .map(|f| f.info.id)
            .collect();
        a.extend(
            (folders.into_iter()).flat_map(|id| self.stop_folder(id, TransferState::Cancelled)),
        );
        a.extend(ids.into_iter().flat_map(|id| self.cancel_one(id)));
        self.fold(a)
    }

    /// A FileOffer/FileAccept/FileCancel/FileDone from the peer. `may_receive` = the incoming
    /// direction is granted now (the caller has already rejected offers that never were).
    pub fn on_control(&mut self, body: &Body, may_receive: bool) -> Vec<Action> {
        let a = self.control(body, may_receive);
        self.fold(a)
    }

    fn control(&mut self, body: &Body, may_receive: bool) -> Vec<Action> {
        match body {
            Body::ClipboardFiles(cf) => self.on_clip_files(cf, may_receive),
            Body::ClipboardFilesCancel(c) => {
                if self.validation.as_ref().is_some_and(|v| v.seq == c.seq) {
                    return self.cancel_validation();
                }
                if self.clip_dirs.pending_seq() == Some(c.seq) {
                    self.clip_dirs_deadline = None;
                    self.discard_clip_dirs();
                }
                if self
                    .clip_in
                    .as_ref()
                    .is_some_and(|cin| cin.batch.seq == c.seq)
                {
                    self.stop_clip_in(TransferState::Cancelled)
                } else {
                    vec![]
                }
            }
            Body::FileOffer(o) if o.clip_seq != 0 => self.on_clip_offer(o, may_receive),
            Body::FileOffer(o) => self.on_offer(o, may_receive),
            Body::FileAccept(a) => self.on_accept(a),
            Body::FileCancel(c) => {
                if self
                    .validation
                    .as_ref()
                    .is_some_and(|v| v.offers.iter().any(|o| o.id == c.id))
                {
                    return self.cancel_validation();
                }
                if self
                    .clip_in
                    .as_ref()
                    .is_some_and(|cin| cin.pending_offers.iter().any(|o| o.id == c.id))
                {
                    return self.stop_clip_in(TransferState::Failed);
                }
                let part = self.map.get(&c.id).and_then(Entry::partial);
                let (changed, a) = self.set(c.id, TransferState::Cancelled);
                if let Some(p) = part.filter(|_| changed) {
                    remove_later(p);
                }
                a
            }
            Body::FileDone(d) => match self.map.get(&d.id) {
                Some(e) if e.outgoing && e.info.state == TransferState::Active => {
                    let s = if d.ok {
                        TransferState::Done
                    } else {
                        TransferState::Failed
                    };
                    self.set(d.id, s).1
                }
                _ => vec![],
            },
            _ => vec![],
        }
    }

    fn on_clip_files(&mut self, cf: &ClipboardFiles, may_receive: bool) -> Vec<Action> {
        if !may_receive {
            return vec![];
        }
        let Some(batch) = ValidatedClipIn::validate_owned(
            cf.clone(),
            self.transfer_limits_v2,
            &AtomicBool::new(false),
        ) else {
            return self.stop_clip_in(TransferState::Cancelled);
        };
        self.start_clip_in(batch, None)
    }

    fn cancel_validation(&mut self) -> Vec<Action> {
        self.validation.take().map_or_else(Vec::new, |mut v| {
            v.offers
                .drain(..)
                .map(|o| Action::Send(Body::FileCancel(FileCancel { id: o.id })))
                .collect()
        })
    }

    pub fn validate_manifest(&mut self, cf: ClipboardFiles) -> Vec<Action> {
        let actions = self.abandon_clip_in();
        let stop = Arc::new(AtomicBool::new(false));
        let seq = cf.seq;
        self.validation = Some(Validation {
            seq,
            stop: stop.clone(),
            offers: Vec::new(),
        });
        let expanded = self.transfer_limits_v2;
        let tx = self.tx.clone();
        self.tasks.spawn_blocking(move || {
            let batch = ValidatedClipIn::validate_owned(cf, expanded, &stop).map(Box::new);
            if !stop.load(Ordering::Acquire) {
                let _ = tx.blocking_send(Update(Up::Validated(seq, batch)));
            }
        });
        actions
    }

    /// Start a manifest that the session already validated before capturing its clipboard guard.
    pub fn receive_clip_manifest(&mut self, batch: ValidatedClipIn) -> Vec<Action> {
        self.receive_clip_with_access(batch, None)
    }

    pub fn receive_clip_with_access(
        &mut self,
        batch: ValidatedClipIn,
        access: Option<crate::StageAccess>,
    ) -> Vec<Action> {
        let offers = self
            .validation
            .take()
            .map_or_else(Vec::new, |mut v| std::mem::take(&mut v.offers));
        let mut a = self.start_clip_in(batch, access);
        for o in offers {
            a.extend(self.on_clip_offer(&o, true));
        }
        self.fold(a)
    }

    fn start_clip_in(
        &mut self,
        batch: ValidatedClipIn,
        access: Option<crate::StageAccess>,
    ) -> Vec<Action> {
        let mut a = self.stop_clip_in(TransferState::Cancelled);
        let Some(base) = self.clip_dir.clone() else {
            a.push(Action::ClipBatch(
                batch.info(self.direction(false), TransferState::Failed),
            ));
            return a;
        };
        let reserved_other = self.reserved_regular_in();
        let quota = if self.transfer_limits_v2 {
            self.quota_bytes
        } else {
            self.quota_bytes.min(2 << 30)
        };
        let cancelled = Arc::new(AtomicBool::new(false));
        let (seq, need_bytes, files, dirs) =
            (batch.seq, batch.bytes, batch.files, batch.dir_set.clone());
        a.push(Action::ClipBatch(
            batch.info(self.direction(false), TransferState::Active),
        ));
        self.clip_in = Some(ClipIn {
            batch,
            stage: None,
            pending_offers: Vec::new(),
            cancelled: cancelled.clone(),
            finalizing: false,
            last_progress: tokio::time::Instant::now(),
        });
        let tx = self.tx.clone();
        self.tasks.spawn(async move {
            let r = tokio::task::spawn_blocking(move || {
                prepare_clip_stage(
                    &base,
                    need_bytes,
                    files,
                    reserved_other,
                    quota,
                    &dirs,
                    &cancelled,
                    access,
                )
            })
            .await
            .unwrap_or(Err(()));
            let _ = tx.send(Update(Up::ClipStagePrepared(seq, r))).await;
        });
        a
    }

    fn reject_offer_id_or_limit(&mut self, id: u32) -> Option<Vec<Action>> {
        let cancel = || Action::Send(Body::FileCancel(FileCancel { id }));
        let peer_id = id % 2 == u32::from(self.host) && id != 0;
        if !peer_id
            || self.map.contains_key(&id)
            || self
                .validation
                .as_ref()
                .is_some_and(|v| v.offers.iter().any(|p| p.id == id))
            || self
                .clip_in
                .as_ref()
                .is_some_and(|c| c.pending_offers.iter().any(|p| p.id == id))
        {
            return Some(vec![cancel()]); // not the peer's id space, or a replayed id
        }
        if self.admitted_files >= FOLDER_MAX_FILES {
            let mut reject = vec![cancel()];
            if !self.file_limit_reported {
                self.file_limit_reported = true;
                reject.push(Action::SessionFileLimit);
            }
            return Some(reject);
        }
        None
    }

    fn on_clip_offer(&mut self, o: &FileOffer, may_receive: bool) -> Vec<Action> {
        if let Some(actions) = self.reject_offer_id_or_limit(o.id) {
            return actions;
        }
        let reject = vec![Action::Send(Body::FileCancel(FileCancel { id: o.id }))];
        let open_now = self.incoming_slots();
        let ok = may_receive
            && o.blake3.len() == 32
            && o.size <= FILE_MAX_BYTES
            && o.path.is_empty()
            && o.folder == 0
            && open_now < self.send_slots();
        if !ok {
            return reject;
        }
        if let Some(v) = self.validation.as_mut().filter(|v| v.seq == o.clip_seq) {
            if o.name.len() > rc_proto::limits::CLIP_FILES_PATH_BYTES {
                return reject;
            }
            v.offers.push(o.clone());
            return vec![];
        }
        let Some(cin) = self
            .clip_in
            .as_mut()
            .filter(|c| c.batch.seq == o.clip_seq && !c.finalizing)
        else {
            return reject;
        };
        if !cin.batch.accept_offer(&o.name, o.size) {
            return reject;
        }
        self.admitted_files += 1;
        cin.last_progress = tokio::time::Instant::now();
        let Some(stage) = cin.stage.clone() else {
            cin.pending_offers.push(o.clone());
            return vec![];
        };
        self.spawn_accepted_clip_offer(o, stage);
        vec![]
    }

    fn spawn_accepted_clip_offer(&mut self, o: &FileOffer, stage: StageDir) {
        let hash: [u8; 32] = o.blake3.as_slice().try_into().expect("checked");
        let reserved_other = self.reserved_in().saturating_sub(o.size);
        let cancelled = self
            .clip_in
            .as_ref()
            .map_or_else(|| Arc::new(AtomicBool::new(true)), |c| c.cancelled.clone());
        let token = self.new_token();
        let e = Entry {
            info: TransferInfo {
                id: o.id,
                direction: self.direction(false),
                name: o.name.clone(),
                size: o.size,
                done: 0,
                state: TransferState::Waiting,
            },
            token,
            outgoing: false,
            path: PathBuf::new(),
            src_file: None,
            hash,
            offset: 0,
            accepted: false,
            task: None,
            folder: 0,
            clip_seq: o.clip_seq,
        };
        let _ = self.insert(e);
        let (tx, id, size) = (self.tx.clone(), o.id, o.size);
        self.tasks.spawn(async move {
            let r = tokio::task::spawn_blocking(move || {
                prepare_clip_in(&stage, id, size, reserved_other, &cancelled)
            })
            .await
            .unwrap_or(Err(()));
            let _ = tx.send(Update(Up::Accepted(id, token, r))).await;
        });
    }

    fn on_offer(&mut self, o: &FileOffer, may_receive: bool) -> Vec<Action> {
        if let Some(actions) = self.reject_offer_id_or_limit(o.id) {
            return actions;
        }
        let reject = vec![Action::Send(Body::FileCancel(FileCancel { id: o.id }))];
        let hash: Option<[u8; 32]> = o.blake3.as_slice().try_into().ok();
        let ok =
            may_receive && o.size <= FILE_MAX_BYTES && self.incoming_slots() < self.send_slots();
        let (Some(hash), true, Some(dir)) = (hash, ok, self.dir.clone()) else {
            return reject;
        };
        let name = if o.path.is_empty() {
            sanitize_file_name(&o.name)
        } else {
            self.folder_path(o, &dir)
        };
        let Some(name) = name else {
            return reject;
        };
        // two open panel transfers of one file would share (and truncate) one partial file
        let same = |e: &Entry| {
            e.clip_seq == 0
                && !e.outgoing
                && !e.info.state.is_final()
                && e.hash == hash
                && e.info.name == name
        };
        if self.map.values().any(same) {
            return reject;
        }
        self.admitted_files += 1;
        let part = part_name(&self.peer, &name, &hash);
        // bytes still owed to the other incoming transfers: they share the free space
        let reserved = self.reserved_in();
        // partial files of this peer's open transfers: never evicted to make room
        let keep: Vec<String> = (self.map.values())
            .filter(|e| e.clip_seq == 0 && !e.outgoing && !e.info.state.is_final())
            .map(|e| part_name(&self.peer, &e.info.name, &e.hash))
            .collect();
        let token = self.new_token();
        let e = Entry {
            info: TransferInfo {
                id: o.id,
                direction: self.direction(false),
                name: name.clone(),
                size: o.size,
                done: 0,
                state: TransferState::Waiting,
            },
            token,
            outgoing: false,
            path: PathBuf::new(),
            src_file: None,
            hash,
            offset: 0,
            accepted: false,
            task: None,
            folder: 0,
            clip_seq: 0,
        };
        let a = self.insert(e);
        let (tx, id, size) = (self.tx.clone(), o.id, o.size);
        // not abortable (no `task`): a cancel meanwhile still gets the result and removes the file
        self.tasks.spawn(async move {
            let r =
                tokio::task::spawn_blocking(move || prepare_in(&dir, &part, size, reserved, &keep))
                    .await
                    .unwrap_or(Err(()));
            let _ = tx.send(Update(Up::Accepted(id, token, r))).await;
        });
        a.into_iter().collect()
    }

    /// Receiver: `o.path` below the root folder made for the peer's folder `o.folder` (created on
    /// its first file); None = refuse (bad path, another root, over the folder limits).
    fn folder_path(&mut self, o: &FileOffer, dir: &Path) -> Option<String> {
        let c = sanitize_rel_path(&o.path)?;
        // never saved among (or resumed into as) partial files
        if o.folder == 0 || c[0].eq_ignore_ascii_case(PARTIAL_DIR) {
            return None;
        }
        if !self.roots.contains_key(&o.folder) {
            if self.roots.len() >= MAX_FOLDERS {
                return None;
            }
            // the one blocking call on the session loop: a single mkdir per sent folder
            let saved = fsx::create_unique_dir(dir, &c[0]).ok()?;
            let r = Root {
                offered: c[0].clone(),
                saved,
                files: 0,
                bytes: 0,
            };
            self.roots.insert(o.folder, r);
        }
        let r = self.roots.get_mut(&o.folder)?;
        r.files = r.files.saturating_add(1); // refused offers count too
        r.bytes = r.bytes.saturating_add(o.size);
        if r.offered != c[0]
            || r.files
                > if self.transfer_limits_v2 {
                    FOLDER_MAX_FILES
                } else {
                    10_000
                }
            || r.bytes > FOLDER_MAX_BYTES
        {
            return None;
        }
        Some(format!("{}/{}", r.saved, c[1..].join("/")))
    }

    fn on_accept(&mut self, a: &FileAccept) -> Vec<Action> {
        let Some(e) = self.map.get_mut(&a.id) else {
            return vec![];
        };
        if !e.outgoing
            || e.info.state != TransferState::Waiting
            || a.offset > e.info.size
            || (e.clip_seq != 0 && a.offset != 0)
        {
            return vec![];
        }
        e.offset = a.offset;
        e.info.done = a.offset;
        e.info.state = TransferState::Active;
        let (conn, tx, id, token) = (self.conn.clone(), self.tx.clone(), a.id, e.token);
        let (path, size, offset, clip_seq) = (e.path.clone(), e.info.size, a.offset, e.clip_seq);
        let pinned = e.src_file.take();
        let expected_hash = e.hash;
        let levels = if e.folder == 0 && clip_seq == 0 {
            0
        } else {
            e.info.name.matches('/').count()
        };
        e.task = Some(self.tasks.spawn(async move {
            let ok = send_file(
                conn,
                (id, token),
                (&path, levels, clip_seq != 0),
                pinned,
                (size, offset, expected_hash),
                &tx,
            )
            .await
            .is_ok();
            let _ = tx.send(Update(Up::Sent(id, token, ok))).await;
        }));
        if clip_seq != 0 {
            vec![]
        } else {
            vec![Action::Changed(e.info.clone())]
        }
    }

    /// A File stream from the peer (preface already read, permission checked by the caller).
    pub fn on_stream(&mut self, mut s: RecvStream) {
        // a peer opening and dropping streams must not grow either set without bound
        while self.tasks.try_join_next().is_some() {}
        while self.headers.try_join_next().is_some() {}
        if self.headers.len() >= HEADER_READERS_PER_SLOT * self.send_slots() {
            return s.stop(rc_proto::reset_code::UNKNOWN_KIND);
        }
        let tx = self.tx.clone();
        self.headers.spawn(async move {
            let r = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                rc_proto::read_frame(&mut s, FILE_DATA_MSG),
            );
            let h = match r.await {
                Ok(Ok(Some(b))) => rc_proto::decode::<FileData>(&b).ok(),
                _ => None,
            };
            match h {
                Some(h) => {
                    let _ = tx.send(Update(Up::Header(h.id, h.offset, s))).await;
                }
                None => s.stop(rc_proto::reset_code::UNKNOWN_KIND),
            }
        });
    }

    pub fn on_update(&mut self, u: Update) -> Vec<Action> {
        while self.tasks.try_join_next().is_some() {}
        let a = self.update(u);
        self.fold(a)
    }

    // Yield to session commands, heartbeat and permission changes between manifest frames.
    fn schedule_manifest_frame(&mut self, seq: u64) {
        let tx = self.tx.clone();
        self.tasks.spawn(async move {
            let _ = tx.send(Update(Up::NextManifestFrame(seq))).await;
        });
    }

    fn update(&mut self, u: Update) -> Vec<Action> {
        match u.0 {
            Up::Validated(seq, batch) => {
                if !self.validation.as_ref().is_some_and(|v| v.seq == seq) {
                    return vec![];
                }
                match batch {
                    Some(batch) => vec![Action::Validated(batch)],
                    None => {
                        let mut a = self.cancel_validation();
                        if self.clip_progress.is_some() {
                            a.push(Action::ClipSkipped(ClipboardSkipReason::InvalidRemoteList));
                        }
                        a
                    }
                }
            }
            Up::ClipWalked(seq, r) => {
                let dir = self.direction(true);
                let Some(out) = self.clip_out.as_mut().filter(|o| o.seq == seq && !o.active) else {
                    return vec![];
                };
                match r {
                    Err(reason) => self.reject_clip_walk(reason),
                    Ok(mut walked) => {
                        out.roots = walked.roots;
                        out.dirs = walked.dirs;
                        out.total_files = walked.files.len() as u32;
                        out.bytes = walked.bytes;
                        out.queue = std::mem::take(&mut walked.files);
                        out.frames = walked.frames.take();
                        out.active = true;
                        let mut a = vec![
                            Action::ClipBatch(out.info(dir, TransferState::Active)),
                            Action::Send(walked.first_frame.take().expect("prepared manifest")),
                        ];
                        if out.frames.is_some() {
                            self.schedule_manifest_frame(seq);
                        } else if out.total_files == 0 {
                            let out = self.clip_out.take().expect("checked");
                            a.push(Action::ClipBatch(out.info(dir, TransferState::Done)));
                        }
                        a
                    }
                }
            }
            Up::NextManifestFrame(seq) => {
                let direction = self.direction(true);
                let Some(out) = self.clip_out.as_mut().filter(|out| out.seq == seq) else {
                    return vec![];
                };
                let Some(frame) = out.frames.as_mut().and_then(|frames| frames.next()) else {
                    return vec![];
                };
                let last = matches!(&frame, Body::ClipboardDirs(chunk) if chunk.manifest.is_some());
                let mut actions = vec![Action::Send(frame)];
                if last {
                    out.frames = None;
                    if out.total_files == 0 {
                        actions.push(Action::ClipBatch(out.info(direction, TransferState::Done)));
                        self.clip_out = None;
                    }
                } else {
                    self.schedule_manifest_frame(seq);
                }
                actions
            }
            Up::ClipStagePrepared(seq, r) => {
                let matches = self
                    .clip_in
                    .as_ref()
                    .is_some_and(|c| c.batch.seq == seq && c.stage.is_none() && !c.finalizing);
                if !matches {
                    return vec![];
                }
                let Ok(stage) = r else {
                    return self.stop_clip_in(TransferState::Failed);
                };
                let cin = self.clip_in.as_mut().expect("checked");
                cin.stage = Some(stage.clone());
                cin.last_progress = tokio::time::Instant::now();
                if cin.batch.files == 0 {
                    cin.finalizing = true;
                    let (roots, dir_set, cancelled) = (
                        cin.batch.roots.clone(),
                        cin.batch.dir_set.clone(),
                        cin.cancelled.clone(),
                    );
                    let tx = self.tx.clone();
                    self.tasks.spawn(async move {
                        let r = tokio::task::spawn_blocking(move || {
                            finalize_clip_stage(stage, roots, dir_set, &cancelled)
                        })
                        .await
                        .unwrap_or(Err(()));
                        let _ = tx.send(Update(Up::ClipStaged(seq, r))).await;
                    });
                    return vec![];
                }
                let pending = std::mem::take(&mut cin.pending_offers);
                for o in pending {
                    self.spawn_accepted_clip_offer(&o, stage.clone());
                }
                vec![]
            }
            Up::ClipStaged(seq, r) => {
                let matches = self
                    .clip_in
                    .as_ref()
                    .is_some_and(|c| c.batch.seq == seq && c.finalizing);
                if !matches {
                    return vec![];
                }
                let cin = self.clip_in.take().expect("checked");
                match r {
                    Ok((stage, staged_roots)) => {
                        let stage_path = stage.path().to_owned();
                        self.uncommitted_stages
                            .insert(stage_path.clone(), (stage, cin.batch.drop_at.is_some()));
                        let mut info = cin.batch.info(self.direction(false), TransferState::Done);
                        info.stage_dir = Some(stage_path);
                        info.staged_roots = staged_roots;
                        vec![Action::ClipBatch(info)]
                    }
                    Err(()) => {
                        vec![Action::ClipBatch(
                            cin.batch.info(self.direction(false), TransferState::Failed),
                        )]
                    }
                }
            }
            Up::Walked(id, r) => {
                let Some(f) = (self.folders.get_mut(&id))
                    .filter(|f| f.info.state == TransferState::Preparing)
                else {
                    return vec![];
                };
                match r {
                    // an empty folder (or only links): nothing would arrive
                    Ok((files, size)) if !files.is_empty() => {
                        (f.queue, f.info.size) = (files, size);
                        f.info.state = TransferState::Active;
                    }
                    _ => f.info.state = TransferState::Failed,
                }
                vec![Action::Changed(f.info.clone())]
            }
            Up::Prepared(id, token, r) => {
                let Some(e) = self.map.get_mut(&id) else {
                    return vec![];
                };
                if e.token != token || e.info.state != TransferState::Preparing {
                    return vec![];
                }
                e.task = None;
                let clip_seq = e.clip_seq;
                if clip_seq != 0 {
                    let expected = e.info.size;
                    let Some((_, size, hash, f)) =
                        r.ok().filter(|(_, size, _, _)| *size == expected)
                    else {
                        return self.set(id, TransferState::Failed).1;
                    };
                    e.hash = hash;
                    e.src_file = Some(f);
                    e.info.state = TransferState::Waiting;
                    let offer = FileOffer {
                        id,
                        name: e.info.name.clone(),
                        size,
                        blake3: hash.to_vec(),
                        path: String::new(),
                        folder: 0,
                        clip_seq,
                    };
                    return vec![Action::Send(Body::FileOffer(offer))];
                }
                let Ok((name, size, hash, f)) = r else {
                    return self.set(id, TransferState::Failed).1;
                };
                (e.info.size, e.hash, e.src_file) = (size, hash, Some(f));
                let path = if e.folder == 0 {
                    e.info.name = name.clone();
                    String::new()
                } else {
                    e.info.name.clone()
                };
                e.info.state = TransferState::Waiting;
                // an older receiver ignores path/folder and saves `name` flat
                let offer = FileOffer {
                    id,
                    name,
                    size,
                    blake3: hash.to_vec(),
                    path,
                    folder: e.folder,
                    clip_seq: 0,
                };
                vec![
                    Action::Changed(e.info.clone()),
                    Action::Send(Body::FileOffer(offer)),
                ]
            }
            Up::Accepted(id, token, r) => {
                let ok = self
                    .map
                    .get(&id)
                    .is_some_and(|e| e.token == token && e.info.state == TransferState::Waiting);
                if !ok {
                    // cancelled (or id reused) while the partial file was being prepared: nobody resumes it
                    if let Ok((part, _)) = r {
                        remove_later(part);
                    }
                    return vec![];
                }
                let e = self.map.get_mut(&id).expect("checked");
                e.task = None;
                let clip_seq = e.clip_seq;
                let Ok((part, offset)) = r else {
                    let (_, mut a) = self.set(id, TransferState::Failed);
                    a.push(Action::Send(Body::FileCancel(FileCancel { id })));
                    return a;
                };
                (e.path, e.offset, e.accepted) = (part, offset, true);
                e.info.done = offset;
                e.info.state = TransferState::Active;
                if clip_seq != 0 {
                    vec![Action::Send(Body::FileAccept(FileAccept { id, offset }))]
                } else {
                    vec![
                        Action::Changed(e.info.clone()),
                        Action::Send(Body::FileAccept(FileAccept { id, offset })),
                    ]
                }
            }
            Up::Header(id, offset, mut s) => {
                let clip_seq = self.map.get(&id).map_or(0, |e| e.clip_seq);
                let stage = if clip_seq != 0 {
                    let st = self
                        .clip_in
                        .as_ref()
                        .filter(|c| c.batch.seq == clip_seq && !c.finalizing)
                        .and_then(|c| c.stage.clone().map(|st| (st, c.cancelled.clone())));
                    let Some(st) = st else {
                        s.stop(rc_proto::reset_code::UNKNOWN_KIND);
                        return vec![];
                    };
                    Some(st)
                } else {
                    None
                };
                let e = self.map.get_mut(&id);
                let ok = |e: &&mut Entry| {
                    e.accepted && e.offset == offset && e.info.state == TransferState::Active
                };
                let Some(e) = e.filter(ok) else {
                    s.stop(rc_proto::reset_code::UNKNOWN_KIND);
                    return vec![];
                };
                e.accepted = false; // one stream per offer
                let token = e.token;
                let (tx, dir) = (self.tx.clone(), self.dir.clone().unwrap_or_default());
                let (part, name, size, hash) =
                    (e.path.clone(), e.info.name.clone(), e.info.size, e.hash);
                e.task = Some(self.tasks.spawn(async move {
                    let r = recv_file(s, &part, size, offset, &hash, &tx, (id, token)).await;
                    let r = match r {
                        Ok(()) => tokio::task::spawn_blocking(move || {
                            let res = match &stage {
                                Some((st, cancelled)) => {
                                    if cancelled.load(Ordering::SeqCst) {
                                        Err(std::io::Error::other("cancelled"))
                                    } else {
                                        st.save_exact(id, &part, &name).map(|()| name)
                                    }
                                }
                                None => save(&part, &dir, &name),
                            };
                            res.map_err(|_| {
                                if stage.is_some() {
                                    let _ = std::fs::remove_file(&part);
                                    Fail::Bad
                                } else {
                                    Fail::Save
                                }
                            })
                        })
                        .await
                        .unwrap_or(Err(Fail::Bad)),
                        Err(f) => {
                            if matches!(f, Fail::Bad) || stage.is_some() {
                                let _ = tokio::fs::remove_file(&part).await;
                            }
                            Err(f)
                        }
                    };
                    let _ = tx.send(Update(Up::Received(id, token, r))).await;
                }));
                vec![]
            }
            Up::Progress(id, token, done) => match self.map.get_mut(&id) {
                Some(e) if e.token == token && e.info.state == TransferState::Active => {
                    e.info.done = done.min(e.info.size);
                    if !e.outgoing
                        && let Some(cin) =
                            self.clip_in.as_mut().filter(|c| c.batch.seq == e.clip_seq)
                    {
                        cin.last_progress = tokio::time::Instant::now();
                    }
                    vec![Action::Changed(e.info.clone())]
                }
                _ => vec![],
            },
            Up::Sent(id, token, ok) => {
                if !self.map.get(&id).is_some_and(|e| e.token == token) {
                    return vec![];
                }
                if let Some(e) = self.map.get_mut(&id) {
                    e.task = None;
                }
                if ok {
                    // every byte is out; Done waits for the receiver's FileDone
                    match self.map.get_mut(&id) {
                        Some(e) if e.info.state == TransferState::Active => {
                            e.info.done = e.info.size;
                            vec![Action::Changed(e.info.clone())]
                        }
                        _ => vec![],
                    }
                } else {
                    let (changed, mut a) = self.set(id, TransferState::Failed);
                    if changed {
                        a.push(Action::Send(Body::FileCancel(FileCancel { id })));
                    }
                    a
                }
            }
            Up::Received(id, token, r) => {
                if !self.map.get(&id).is_some_and(|e| e.token == token) {
                    return vec![];
                }
                if let Some(e) = self.map.get_mut(&id) {
                    e.task = None;
                    if let Ok(saved) = &r {
                        e.info.name = saved.clone();
                    }
                }
                let ok = r.is_ok();
                let state = match r {
                    Ok(_) => TransferState::Done,
                    Err(Fail::Save) => TransferState::ReceivedNotSaved,
                    Err(_) => TransferState::Failed,
                };
                let (changed, mut a) = self.set(id, state);
                if changed {
                    a.insert(0, Action::Send(Body::FileDone(FileDone { id, ok })));
                }
                a
            }
        }
    }
}

/// `part` saved as `dir/name` (a free name); a folder file's `name` "root/sub/file" has its
/// folders created first (all below `dir`: every component was sanitized), each checked to be
/// no link right before the save. -> saved name
fn save(part: &Path, dir: &Path, name: &str) -> std::io::Result<String> {
    let Some((sub, file)) = name.rsplit_once('/') else {
        return fsx::save_unique(part, dir, name);
    };
    let d = fsx::plain_dirs(dir, sub)?;
    Ok(format!("{sub}/{}", fsx::save_unique(part, &d, file)?))
}

/// Sender: the regular files below `dir` as (path, "root/sub/name"), and their total size.
fn leaf(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// A reservation follows the paths from the walker through the queue, including
/// stale results and background destruction after cancellation.
#[derive(Default)]
struct FolderReservation {
    shared: Arc<Mutex<(usize, usize)>>,
    entries: usize,
    path_bytes: usize,
}

impl FolderReservation {
    fn reserve(&mut self, bytes: usize) -> Result<(), ()> {
        let mut used = self.shared.lock().expect("folder budget");
        if used.0 >= FOLDER_MAX_FILES as usize || bytes > TRANSFER_PATH_BUDGET - used.1 {
            return Err(());
        }
        used.0 += 1;
        used.1 += bytes;
        self.entries += 1;
        self.path_bytes += bytes;
        Ok(())
    }
}

impl Drop for FolderReservation {
    fn drop(&mut self) {
        let mut used = self.shared.lock().expect("folder budget");
        used.0 -= self.entries;
        used.1 -= self.path_bytes;
    }
}

/// One cursor per distinct leaf. A blocked name costs one lookup regardless of its backlog.
#[derive(Default)]
struct FolderQueue {
    paths: Vec<String>,
    groups: VecDeque<std::ops::Range<usize>>,
    reservation: Option<FolderReservation>,
}

impl Drop for FolderQueue {
    fn drop(&mut self) {
        // Worker results can be discarded after cancellation, before the queue reaches a Folder.
        crate::clip_files::release_clip_buffer(
            self.paths.len(),
            (
                std::mem::take(&mut self.paths),
                std::mem::take(&mut self.groups),
                self.reservation.take(),
            ),
        );
    }
}

impl FolderQueue {
    fn new(mut paths: Vec<String>) -> Self {
        paths.sort_unstable_by(|a, b| leaf(a).cmp(leaf(b)).then_with(|| a.cmp(b)));
        let mut groups = VecDeque::new();
        let mut start = 0;
        for group in paths.chunk_by(|a, b| leaf(a) == leaf(b)) {
            groups.push_back(start..start + group.len());
            start += group.len();
        }
        Self {
            paths,
            groups,
            reservation: None,
        }
    }

    fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    fn pop(&mut self, open: &BTreeSet<String>) -> Option<String> {
        let i = self
            .groups
            .iter()
            .position(|g| !open.contains(leaf(&self.paths[g.start])))?;
        let mut group = self.groups.remove(i)?;
        let path = std::mem::take(&mut self.paths[group.next()?]);
        if !group.is_empty() {
            self.groups.push_back(group);
        } else if self.groups.is_empty() {
            *self = Self::default();
        }
        Some(path)
    }
}

/// Symlinks and special files are skipped, never followed; empty folders are not sent.
/// Err = a name a receiver could not keep, unreadable, over the folder limits (every entry
/// counts, folders and skipped ones too), or `stop` set.
fn walk(
    dir: &Path,
    root: &str,
    stop: &AtomicBool,
    max_files: u64,
    mut reservation: FolderReservation,
) -> Result<(FolderQueue, u64), ()> {
    let mut paths = Vec::new();
    let (mut bytes, mut seen) = (0u64, 0u64);
    // One read_dir cursor per level. Wide directories do not grow the traversal stack.
    let mut stack = vec![(std::fs::read_dir(dir).map_err(drop)?, root.to_owned())];
    while let Some((entries, parent)) = stack.last_mut() {
        let Some(entry) = entries.next() else {
            stack.pop();
            continue;
        };
        seen += 1;
        if seen > max_files || stop.load(Ordering::Relaxed) {
            return Err(());
        }
        let entry = entry.map_err(drop)?;
        let kind = entry.file_type().map_err(drop)?;
        if !kind.is_dir() && !kind.is_file() {
            continue;
        }
        let raw = entry.file_name();
        let name = raw.to_str().ok_or(())?;
        if sanitize_file_name(name).as_deref() != Some(name) {
            return Err(());
        }
        let rel = format!("{parent}/{name}");
        if rel.len() > FOLDER_PATH_BYTES || stack.len() + 1 > FOLDER_MAX_DEPTH {
            return Err(());
        }
        if kind.is_dir() {
            stack.push((std::fs::read_dir(entry.path()).map_err(drop)?, rel));
        } else {
            bytes = bytes.saturating_add(entry.metadata().map_err(drop)?.len());
            reservation.reserve(rel.len())?;
            if bytes > FOLDER_MAX_BYTES {
                return Err(());
            }
            paths.push(rel);
        }
    }
    let mut queue = FolderQueue::new(paths);
    queue.reservation = Some(reservation);
    Ok((queue, bytes))
}

/// The removal can wait for an aborted writer to let go of the file (Windows).
fn remove_later(p: PathBuf) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = tokio::fs::remove_file(&p).await;
    });
}

/// (sanitized name, size, BLAKE3, rewound File) of a regular file that is not a symlink; its
/// `levels` parent folders (or every ancestor when `check_all_ancestors` is set) are plain folders.
fn prepare_out(
    path: &Path,
    levels: usize,
    check_all_ancestors: bool,
) -> Result<(String, u64, [u8; 32], std::fs::File), ()> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(sanitize_file_name)
        .ok_or(())?;
    if check_all_ancestors {
        fsx::plain_parent_ancestors(path).map_err(drop)?;
    } else {
        fsx::plain_parents(path, levels).map_err(drop)?;
    }
    let mut f = fsx::open_read(path).map_err(drop)?;
    let size = f.metadata().map_err(drop)?.len();
    if size > FILE_MAX_BYTES {
        return Err(());
    }
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; CHUNK];
    let mut n = 0u64;
    loop {
        let r = f.read(&mut buf).map_err(drop)?;
        if r == 0 {
            break;
        }
        h.update(&buf[..r]);
        n += r as u64;
    }
    if n != size || f.metadata().map_err(drop)?.len() != size {
        return Err(()); // changed while hashing
    }
    f.seek(SeekFrom::Start(0)).map_err(drop)?;
    Ok((name, size, *h.finalize().as_bytes(), f))
}

fn partial_tag(name: &str) -> Option<&str> {
    let hex16 = |part: &str| {
        part.len() == 16
            && part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let (tag, key) = name.strip_suffix(".part")?.split_once('-')?;
    (hex16(tag) && hex16(key)).then_some(tag)
}

fn plain_partial_entry(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    !meta.file_type().is_symlink()
}

fn partial_dir(path: &Path) -> std::io::Result<std::fs::ReadDir> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() || !plain_partial_entry(&meta) {
        return Err(std::io::Error::other(
            "partial transfer directory is not a plain directory",
        ));
    }
    std::fs::read_dir(path)
}

/// Receiver: folder, per-peer partial cap (evicts this peer's oldest partial files, except
/// `part` and `keep`), free space (minus `reserved` for other incoming transfers and the other
/// partial files), partial file `part` (created last, so a refusal leaves none).
/// -> (partial path, resume offset)
fn prepare_in(
    dir: &Path,
    part: &str,
    size: u64,
    reserved: u64,
    keep: &[String],
) -> Result<(PathBuf, u64), ()> {
    let pdir = dir.join(PARTIAL_DIR);
    std::fs::create_dir_all(&pdir).map_err(drop)?;
    let tag = partial_tag(part).ok_or(())?;
    let mut others = 0u64; // bytes of the other partial files left after eviction
    let mut mine = vec![]; // this peer's evictable partials: (modified, bytes, path)
    for e in partial_dir(&pdir).map_err(drop)?.flatten() {
        let Ok(n) = e.file_name().into_string() else {
            continue;
        };
        let Some(owner) = partial_tag(&n) else {
            continue;
        };
        let Ok(m) = e.metadata() else { continue };
        if !m.is_file() || !plain_partial_entry(&m) || n == part {
            continue;
        }
        if owner == tag && !keep.contains(&n) {
            mine.push((m.modified().ok(), m.len(), e.path()));
        } else {
            others = others.saturating_add(m.len());
        }
    }
    mine.sort(); // oldest first (unknown times first)
    let mut files = keep.len() + 1 + mine.len();
    let mut bytes = (mine.iter()).fold(size, |b, m| b.saturating_add(m.1));
    for (_, len, path) in mine {
        // a failed removal still counts against the free space below
        if (files > MAX_TRANSFERS || bytes > FILE_MAX_BYTES) && std::fs::remove_file(&path).is_ok()
        {
            files -= 1;
            bytes = bytes.saturating_sub(len);
        } else {
            others = others.saturating_add(len);
        }
    }
    let part = pdir.join(part);
    let have = match std::fs::symlink_metadata(&part) {
        Ok(m) if !m.is_file() || !plain_partial_entry(&m) => return Err(()),
        Ok(m) if m.len() <= size => m.len(),
        Ok(_) => 0, // longer than the offer: recv_file truncates it to 0
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(_) => return Err(()),
    };
    let need = (size - have)
        .saturating_add(reserved)
        .saturating_add(others)
        .saturating_add(FREE_MARGIN);
    fsx::check_stage_space(dir, 1, need).map_err(drop)?;
    fsx::open_part(&part).map_err(drop)?; // a regular file, not a symlink
    Ok((part, have))
}

/// Remove partial files not written for `max_age` (interrupted transfers nobody resumed).
fn expire_partials(pdir: &Path, max_age: Duration) {
    let Ok(rd) = partial_dir(pdir) else {
        return;
    };
    for e in rd.flatten() {
        if e.file_name().to_str().and_then(partial_tag).is_none() {
            continue;
        }
        let old = (e.metadata().ok())
            .filter(|m| m.is_file() && plain_partial_entry(m))
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > max_age);
        if old {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Streams from the pinned `std::fs::File` opened in `prepare_out` (reopening only when a panel
/// transfer had no pinned handle) and verifies length + BLAKE3 before closing the stream cleanly.
async fn send_file(
    conn: Arc<dyn Connection>,
    (id, token): (u32, u64),
    (path, levels, require_pinned): (&Path, usize, bool),
    pinned: Option<std::fs::File>,
    (size, offset, expected_hash): (u64, u64, [u8; 32]),
    tx: &mpsc::Sender<Update>,
) -> Result<(), ()> {
    let p = path.to_owned();
    let f = tokio::task::spawn_blocking(move || {
        let mut f = match pinned {
            Some(f) => f,
            None if !require_pinned => {
                fsx::plain_parents(&p, levels)?;
                fsx::open_read(&p)?
            }
            None => return Err(std::io::Error::other("missing pinned source")),
        };
        if f.metadata()?.len() != size {
            return Err(std::io::Error::other("source length changed"));
        }
        f.seek(SeekFrom::Start(offset))?;
        Ok::<_, std::io::Error>(f)
    });
    let f = f.await.map_err(drop)?.map_err(drop)?;
    let mut f = tokio::fs::File::from_std(f).take(size - offset);
    let mut s: SendStream = conn.open_uni().await.map_err(drop)?;
    s.set_priority(-10);
    let r = async {
        s.write_all(&rc_proto::preface(StreamKind::File))
            .await
            .map_err(drop)?;
        let hdr = rc_proto::encode(&FileData { id, offset });
        rc_proto::write_frame(&mut s, &hdr).await.map_err(drop)?;
        let mut buf = vec![0u8; CHUNK];
        let mut hasher = (offset == 0).then(blake3::Hasher::new);
        let (mut done, mut last) = (offset, Instant::now());
        loop {
            let n = f.read(&mut buf).await.map_err(drop)?;
            if n == 0 {
                break;
            }
            if let Some(h) = hasher.as_mut() {
                h.update(&buf[..n]);
            }
            s.write_all(&buf[..n]).await.map_err(drop)?;
            done += n as u64;
            if last.elapsed() >= PROGRESS_EVERY {
                last = Instant::now();
                let _ = tx.try_send(Update(Up::Progress(id, token, done)));
            }
        }
        if done != size {
            return Err(()); // file shrank since it was hashed
        }
        if let Some(h) = hasher
            && h.finalize().as_bytes() != &expected_hash
        {
            return Err(()); // file mutated in place since it was hashed
        }
        if f.into_inner().metadata().await.map_err(drop)?.len() != size {
            return Err(());
        }
        s.shutdown().await.map_err(drop)
    };
    let r = r.await;
    if r.is_err() {
        s.reset(rc_proto::reset_code::REVOKED);
    }
    r
}

/// Appends bytes offset..size to the partial file and checks the whole file's BLAKE3.
async fn recv_file(
    mut s: RecvStream,
    part: &Path,
    size: u64,
    offset: u64,
    want: &[u8; 32],
    tx: &mpsc::Sender<Update>,
    (id, token): (u32, u64),
) -> Result<(), Fail> {
    let p = part.to_owned();
    // the bytes already there count toward the hash (resume)
    let opened = tokio::task::spawn_blocking(move || {
        let mut f = fsx::open_part(&p)?;
        let mut h = blake3::Hasher::new();
        let mut r = (&mut f).take(offset);
        std::io::copy(&mut r, &mut h)?;
        f.set_len(offset)?;
        f.seek(SeekFrom::Start(offset))?;
        Ok::<_, std::io::Error>((f, h))
    });
    let (f, mut h) = opened
        .await
        .map_err(|_| Fail::Bad)?
        .map_err(|_| Fail::Interrupted)?;
    let mut f = tokio::fs::File::from_std(f);
    let mut buf = vec![0u8; CHUNK];
    let (mut done, mut last) = (offset, Instant::now());
    loop {
        let n = s.read(&mut buf).await.map_err(|_| Fail::Interrupted)?;
        if n == 0 {
            break;
        }
        if done + n as u64 > size {
            s.stop(rc_proto::reset_code::UNKNOWN_KIND);
            return Err(Fail::Bad); // more bytes than offered
        }
        h.update(&buf[..n]);
        f.write_all(&buf[..n])
            .await
            .map_err(|_| Fail::Interrupted)?;
        done += n as u64;
        if last.elapsed() >= PROGRESS_EVERY {
            last = Instant::now();
            let _ = tx.try_send(Update(Up::Progress(id, token, done)));
        }
    }
    f.sync_all().await.map_err(|_| Fail::Interrupted)?;
    if done != size {
        return Err(Fail::Interrupted);
    }
    if h.finalize().as_bytes() != want {
        return Err(Fail::Bad);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_testkit::{NetProfile, device, mem_pair};

    /// The partial lives under `.partial/`: a same-named file the user keeps in the receive
    /// folder is never truncated or resumed into. Space owed to other transfers is counted,
    /// and a refusal leaves no partial file behind.
    #[test]
    fn partial_dir_and_reserved_space() {
        let d = tempfile::tempdir().unwrap();
        let h = [7u8; 32];
        let key = part_name(&device(1), "a.bin", &h);
        let mine = d.path().join(&key);
        std::fs::write(&mine, b"user data, much longer than the offer").unwrap();
        let (part, have) = prepare_in(d.path(), &key, 4, 0, &[]).unwrap();
        assert_eq!(part, d.path().join(PARTIAL_DIR).join(&key));
        assert_eq!(have, 0);
        assert_eq!(
            std::fs::read(&mine).unwrap(),
            b"user data, much longer than the offer"
        );
        let other = part_name(&device(1), "b.bin", &h);
        assert!(prepare_in(d.path(), &other, 4, u64::MAX / 2, &[]).is_err());
        assert!(!d.path().join(PARTIAL_DIR).join(other).exists());
        // another peer offering the same file gets a different partial (no size leak, no sharing)
        assert_ne!(key, part_name(&device(2), "a.bin", &h));
    }

    /// One peer keeps at most `MAX_TRANSFERS` partial files: its oldest are evicted (never a
    /// `keep` one or another peer's), and the other partials count against the free space.
    #[test]
    fn partials_are_capped_per_peer() {
        let d = tempfile::tempdir().unwrap();
        let pdir = d.path().join(PARTIAL_DIR);
        std::fs::create_dir_all(&pdir).unwrap();
        let h = [7u8; 32];
        let name = |p: u8, i: usize| part_name(&device(p), &format!("{i}.bin"), &h);
        let t0 = std::time::SystemTime::now() - Duration::from_secs(3600);
        for i in 0..MAX_TRANSFERS + 2 {
            let f = std::fs::File::create(pdir.join(name(1, i))).unwrap();
            f.set_modified(t0 + Duration::from_secs(i as u64)).unwrap();
        }
        std::fs::write(pdir.join(name(2, 0)), b"x").unwrap();
        let foreign = format!("{}-notes.part", partial_tag(&name(1, 0)).unwrap());
        let f = std::fs::File::create(pdir.join(&foreign)).unwrap();
        f.set_modified(t0 - Duration::from_secs(1)).unwrap();
        let keep = [name(1, 0)]; // the oldest, but open
        prepare_in(d.path(), &name(1, MAX_TRANSFERS + 2), 4, 0, &keep).unwrap();
        let mut left: Vec<String> = (std::fs::read_dir(&pdir).unwrap())
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        let mut want = vec![name(1, 0), name(2, 0), foreign];
        want.extend((4..=MAX_TRANSFERS + 2).map(|i| name(1, i)));
        want.sort();
        assert_eq!(left, want);
        // the other partials' bytes are needed on top of the offer
        std::fs::write(pdir.join(name(2, 1)), vec![0u8; 1 << 20]).unwrap();
        let free = fsx::free_space(d.path()).unwrap();
        let size = free - FREE_MARGIN - (1 << 19);
        assert!(prepare_in(d.path(), &name(3, 0), size, 0, &[]).is_err());
    }

    #[test]
    fn old_partials_expire() {
        let d = tempfile::tempdir().unwrap();
        let old = d.path().join(part_name(&device(1), "old", &[1; 32]));
        let new = d.path().join(part_name(&device(1), "new", &[1; 32]));
        let foreign = d.path().join("old-notes.part");
        let foreign_file = std::fs::File::create(&foreign).unwrap();
        std::fs::write(&old, b"x").unwrap();
        std::fs::write(&new, b"x").unwrap();
        let t = std::time::SystemTime::now() - Duration::from_secs(8 * 24 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(t)
            .unwrap();
        foreign_file.set_modified(t).unwrap();
        expire_partials(d.path(), PARTIAL_MAX_AGE);
        assert!(!old.exists());
        assert!(new.exists());
        assert!(foreign.exists());
    }

    #[cfg(unix)]
    #[test]
    fn linked_partial_directory_is_left_alone() {
        let receive = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let partial = receive.path().join(PARTIAL_DIR);
        std::os::unix::fs::symlink(target.path(), &partial).unwrap();
        let name = part_name(&device(1), "old", &[1; 32]);
        let old = target.path().join(&name);
        let f = std::fs::File::create(&old).unwrap();
        f.set_modified(std::time::UNIX_EPOCH).unwrap();
        expire_partials(&partial, PARTIAL_MAX_AGE);
        assert!(prepare_in(receive.path(), &name, 4, 0, &[]).is_err());
        assert!(old.exists());
    }

    fn offer(id: u32) -> Body {
        Body::FileOffer(FileOffer {
            id,
            name: "a.bin".into(),
            size: 4,
            blake3: vec![7; 32],
            ..Default::default()
        })
    }

    fn rejected(a: &[Action]) -> bool {
        matches!(a, [Action::Send(Body::FileCancel(_))])
    }

    #[tokio::test]
    async fn unreadable_clipboard_selection_reports_why_it_was_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut files = Files::new(conn, false, None);
        let mut updates = files.updates();
        files.offer_clip(1, vec![dir.path().join("missing.txt")]);
        let update = updates.recv().await.unwrap();
        assert!(matches!(
            files.on_update(update).as_slice(),
            [Action::ClipSkipped(_)]
        ));
    }

    #[tokio::test]
    async fn receiver_enforces_negotiated_regular_slots_and_folder_entries() {
        let dir = tempfile::tempdir().unwrap();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut f = Files::new(conn, true, Some(dir.path().into()));
        let file = |id| FileOffer {
            id,
            name: format!("file-{id}"),
            blake3: vec![0; 32],
            ..Default::default()
        };
        for id in [1, 3, 5, 7] {
            assert!(!rejected(&f.on_offer(&file(id), true)));
        }
        assert!(rejected(&f.on_offer(&file(9), true)));
        f.set_transfer_limits_v2(true);
        for id in (9..=31).step_by(2) {
            assert!(!rejected(&f.on_offer(&file(id), true)));
        }
        assert!(rejected(&f.on_offer(&file(33), true)));

        let folder = FileOffer {
            folder: 1,
            path: "folder/file".into(),
            ..file(1)
        };
        assert!(f.folder_path(&folder, dir.path()).is_some());
        f.roots.get_mut(&1).unwrap().files = 9999;
        f.set_transfer_limits_v2(false);
        assert!(f.folder_path(&folder, dir.path()).is_some());
        assert!(f.folder_path(&folder, dir.path()).is_none());
        f.set_transfer_limits_v2(true);
        assert!(f.folder_path(&folder, dir.path()).is_some());
    }

    #[tokio::test]
    async fn incoming_file_limit_counts_empty_files_across_batches() {
        let limit_rejected = |a: &[Action]| {
            matches!(
                a,
                [Action::Send(Body::FileCancel(_)), Action::SessionFileLimit]
            )
        };
        let dir = tempfile::tempdir().unwrap();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut f = Files::new(conn, true, Some(dir.path().into()))
            .with_clip_dir(Some(dir.path().join("clip")));
        f.admitted_files = FOLDER_MAX_FILES - 1;
        let file = FileOffer {
            id: 1,
            name: "empty".into(),
            blake3: vec![0; 32],
            ..Default::default()
        };
        let manifest = ClipboardFiles {
            seq: 1,
            roots: vec![file.name.clone()],
            files: 1,
            ..Default::default()
        };
        f.on_clip_files(&manifest, true);
        assert!(!rejected(&f.on_clip_offer(
            &FileOffer {
                clip_seq: 1,
                ..file.clone()
            },
            true
        )));
        f.abandon_clip_in();
        assert!(matches!(
            f.on_offer(
                &FileOffer {
                    id: 2,
                    ..file.clone()
                },
                true
            )
            .as_slice(),
            [Action::Send(Body::FileCancel(_))]
        ));
        assert!(limit_rejected(&f.on_offer(
            &FileOffer {
                id: 3,
                ..file.clone()
            },
            true
        )));

        f.admitted_files = FOLDER_MAX_FILES - 1;
        assert!(!rejected(&f.on_offer(&file, true)));
        f.cancel(file.id);
        f.on_clip_files(&manifest, true);
        assert!(matches!(
            &f.on_clip_offer(
                &FileOffer {
                    clip_seq: 1,
                    id: 5,
                    ..file
                },
                true
            )
            .as_slice(),
            [Action::Send(Body::FileCancel(_))]
        ));
    }

    #[tokio::test]
    async fn validation_holds_bounded_offers_until_session_accepts_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut f = Files::new(conn, true, Some(dir.path().into()))
            .with_clip_dir(Some(dir.path().join("clip")));
        let mut updates = f.updates();
        let manifest = ClipboardFiles {
            seq: 2,
            roots: vec!["dir".into()],
            dirs: vec!["dir".into()],
            files: 5,
            ..Default::default()
        };
        f.validate_manifest(manifest);
        let clip_offer = |id| FileOffer {
            id,
            clip_seq: 2,
            name: format!("dir/file-{id}"),
            blake3: vec![0; 32],
            ..Default::default()
        };
        for id in [1, 3, 5, 7] {
            assert!(f.on_clip_offer(&clip_offer(id), true).is_empty());
        }
        assert!(rejected(&f.on_clip_offer(&clip_offer(9), true)));
        let mut actions = f.on_update(updates.recv().await.unwrap());
        let [Action::Validated(_)] = actions.as_slice() else {
            panic!("expected validated manifest")
        };
        let Action::Validated(batch) = actions.pop().unwrap() else {
            unreachable!()
        };
        f.receive_clip_manifest(*batch);
        let incoming = f.clip_in.as_ref().unwrap();
        assert_eq!(incoming.pending_offers.len(), 4);
        assert_eq!(f.incoming_slots(), 4);
        f.abandon_clip_in();
        assert_eq!(f.incoming_slots(), 0);
    }

    #[tokio::test]
    async fn clipboard_progress_is_aggregated_throttled_and_cancelled_by_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut files = Files::new(conn, false, None)
            .with_clip_dir(Some(dir.path().to_owned()))
            .with_clip_progress();
        let mut updates = files.updates();
        let direction = DataDirection::HostToViewer;
        let body = Body::ClipboardFiles(ClipboardFiles {
            seq: 8,
            roots: vec!["a.txt".into()],
            files: 1,
            bytes: 100,
            ..Default::default()
        });
        assert!(matches!(files.on_control(&body, true).as_slice(),
            [Action::ClipBatch(b)] if b.state == TransferState::Active));
        files.on_update(updates.recv().await.unwrap()); // stage prepared
        files.on_control(
            &Body::FileOffer(FileOffer {
                id: 2,
                name: "a.txt".into(),
                size: 100,
                clip_seq: 8,
                blake3: vec![0; 32],
                ..Default::default()
            }),
            true,
        );
        assert!(
            matches!(files.on_update(updates.recv().await.unwrap()).as_slice(),
            [Action::Send(Body::FileAccept(a))] if a.id == 2)
        );
        let token = files.map[&2].token;
        let progress = files.on_update(Update(Up::Progress(2, token, 40)));
        assert!(matches!(progress.as_slice(),
            [Action::ClipProgress(b)] if b.seq == 8 && b.done == 40 && b.bytes == 100));
        assert!(
            files
                .on_update(Update(Up::Progress(2, token, 80)))
                .is_empty()
        );
        assert!(files.cancel_clip_batch(direction, 7).is_empty());
        assert!(
            files.cancel_clip_batch(direction, 8).iter().any(|a| {
                matches!(a, Action::ClipBatch(b) if b.state == TransferState::Cancelled)
            })
        );
    }

    /// A second open offer of the same file would truncate the first one's partial file.
    #[tokio::test]
    async fn same_file_twice_is_refused_while_open() {
        let d = tempfile::tempdir().unwrap();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut f = Files::new(conn, true, Some(d.path().into()));
        assert!(!rejected(&f.on_control(&offer(1), true)));
        assert!(rejected(&f.on_control(&offer(3), true)));
        f.cancel(1);
        assert!(!rejected(&f.on_control(&offer(5), true)));
    }

    #[tokio::test]
    async fn queued_singles_start_in_order_as_slots_free() {
        let dir = tempfile::tempdir().unwrap();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut files = Files::new(conn, false, None);
        let mut updates = files.updates();
        for i in 0..10 {
            let path = dir.path().join(format!("{i}.txt"));
            std::fs::write(&path, []).unwrap();
            files.offer(path);
        }
        let list = files.list();
        assert_eq!(list.len(), 10);
        assert!(list.iter().all(|i| i.state == TransferState::Preparing));
        assert_eq!(files.open(true), 4);
        let waiting: VecDeque<_> = list[4..].iter().map(|i| i.id).collect();
        assert!(files.singles.entries.keys().eq(waiting.iter()));

        // A peer accepts each offer and acknowledges its empty file.
        let mut completed = 0;
        while completed < 10 {
            let update = tokio::time::timeout(Duration::from_secs(5), updates.recv())
                .await
                .unwrap()
                .unwrap();
            for action in files.on_update(update) {
                if let Action::Send(Body::FileOffer(o)) = action {
                    files.on_control(
                        &Body::FileAccept(FileAccept {
                            id: o.id,
                            offset: 0,
                        }),
                        false,
                    );
                    files.on_control(&Body::FileDone(FileDone { id: o.id, ok: true }), false);
                    completed += 1;
                    assert!(
                        files
                            .singles
                            .entries
                            .keys()
                            .eq(waiting.iter().skip(completed))
                    );
                    assert_eq!(files.open(true), (10 - completed).min(4));
                }
            }
        }
        assert!(files.list().iter().all(|i| i.state == TransferState::Done));
    }

    #[tokio::test]
    async fn cancel_queued_singles_before_they_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("same.txt");
        std::fs::write(&path, []).unwrap();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut files = Files::new(conn, false, None);
        for _ in 0..3 {
            files.offer(path.clone());
        }
        assert_eq!(files.open(true), 1);
        assert_eq!(files.singles.entries.len(), 2);
        let id = *files.singles.entries.first_key_value().unwrap().0;
        assert!(
            matches!(files.cancel(id).as_slice(), [Action::Changed(i)] if i.id == id && i.state == TransferState::Cancelled)
        );
        assert_eq!(files.singles.entries.len(), 1);
        files.cancel_all(true);
        assert!(files.singles.entries.is_empty());
        assert_eq!(files.open(true), 0);
        assert!(
            files
                .list()
                .iter()
                .all(|i| i.state == TransferState::Cancelled)
        );
    }

    #[tokio::test]
    async fn duplicate_single_leaves_do_not_block_other_offers() {
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut files = Files::new(conn, false, None);
        for name in ["one/a", "two/a", "three/a", "four/b"] {
            files.offer(PathBuf::from(name));
        }
        assert_eq!(files.open_leaves, BTreeSet::from(["a".into(), "b".into()]));
        let waiting = files.singles.entries.keys().copied().collect::<Vec<_>>();
        files.cancel(waiting[0]);
        files.cancel(1);
        assert!(files.map.contains_key(&waiting[1]));
        assert!(files.singles.entries.is_empty());
    }

    #[test]
    fn folder_reservations_share_entry_and_byte_limits() {
        let mut a = FolderReservation::default();
        let mut b = FolderReservation {
            shared: a.shared.clone(),
            entries: 0,
            path_bytes: 0,
        };
        a.reserve(TRANSFER_PATH_BUDGET).unwrap();
        assert!(b.reserve(1).is_err());
        drop(a);
        b.reserve(1).unwrap();
        b.shared.lock().unwrap().0 = FOLDER_MAX_FILES as usize;
        assert!(b.reserve(1).is_err());
    }

    #[tokio::test]
    async fn disconnect_stops_folder_and_clipboard_walkers() {
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut files = Files::new(conn, false, None);
        let dir = tempfile::tempdir().unwrap();
        files.offer_folder(dir.path().into());
        let stop = files.folders.values().next().unwrap().stop.clone();
        files.offer_clip(1, vec![]);
        let clip_stop = files.clip_out.as_ref().unwrap().stop.clone();
        drop(files);
        assert!(stop.load(Ordering::Acquire));
        assert!(clip_stop.load(Ordering::Acquire));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn folder_root_cannot_rewrite_the_source_path() {
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut files = Files::new(conn, false, None);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(r"a\b");
        std::fs::create_dir(&path).unwrap();
        assert!(
            matches!(&files.offer(path)[..], [Action::Changed(info)] if info.state == TransferState::Failed)
        );
    }

    #[tokio::test]
    async fn explicit_drop_rejects_overlap_and_reports_a_skipped_walk() {
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut files = Files::new(conn, false, None);
        let at = rc_core::DropPoint {
            display: 0,
            x: 1,
            y: 2,
        };
        let mut updates = files.updates();
        files.offer_drop(1, vec![], at);
        assert!(matches!(
            &files.offer_drop(2, vec![], at)[..],
            [Action::DropUnavailable]
        ));
        assert!(matches!(
            files.offer_clip(3, vec![]).as_slice(),
            [Action::ClipSkipped(_)]
        ));
        let update = updates.recv().await.unwrap();
        assert!(
            matches!(&files.on_update(update)[..], [Action::DropUnavailable, Action::Send(Body::ClipboardFilesCancel(c))] if c.seq == 1)
        );
    }

    #[tokio::test]
    async fn cancelled_and_stale_manifest_buffers_release_on_blocking_pool() {
        // Carry a probe in the lazy directory iterator. It records which thread freed the buffer.
        struct Probe(Option<tokio::sync::oneshot::Sender<std::thread::ThreadId>>);
        impl Drop for Probe {
            fn drop(&mut self) {
                let _ = self.0.take().unwrap().send(std::thread::current().id());
            }
        }
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut files = Files::new(conn, false, None);
        let session_thread = std::thread::current().id();
        for active in [false, true] {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let probe = Probe(Some(tx));
            let mut walked = WalkedClipOut::prepare(
                ClipboardFiles {
                    seq: 1,
                    roots: vec!["root".into()],
                    dirs: vec!["root/entry".into(); 100_000],
                    ..Default::default()
                },
                vec![],
                true,
            )
            .unwrap();
            let frames = walked.frames.take().expect("large manifest is chunked");
            walked.frames = Some(Box::new(frames.inspect(move |_| {
                let _ = &probe;
            })));
            if active {
                files.offer_clip(1, vec![]);
            }
            let actions = files.on_update(Update(Up::ClipWalked(1, Ok(walked))));
            if active {
                assert!(matches!(
                    actions.as_slice(),
                    [Action::ClipBatch(_), Action::Send(Body::ClipboardDirs(_))]
                ));
                files.cancel_clip_out();
            } else {
                assert!(actions.is_empty());
            }
            assert_ne!(rx.await.unwrap(), session_thread);
        }
    }

    #[tokio::test]
    async fn legacy_drop_that_outgrows_control_frame_is_refused() {
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut files = Files::new(conn, false, None);
        let at = rc_core::DropPoint {
            display: 0,
            x: 1,
            y: 2,
        };
        files.offer_drop(1, vec![], at);
        let mut manifest = ClipboardFiles {
            seq: 1,
            dirs: vec!["x".repeat(510); 2043],
            ..Default::default()
        };
        let remaining = rc_proto::limits::CONTROL_MSG - rc_proto::clipboard_control_len(&manifest);
        manifest.dirs.push("y".repeat(remaining - 3));
        assert_eq!(
            rc_proto::clipboard_control_len(&manifest),
            rc_proto::limits::CONTROL_MSG
        );
        manifest.drop_at = Some(at.into());
        let update = Update(Up::ClipWalked(
            1,
            WalkedClipOut::prepare(manifest, vec![], false),
        ));
        assert!(
            matches!(&files.on_update(update)[..], [Action::ClipOverLimit, Action::Send(Body::ClipboardFilesCancel(c))] if c.seq == 1)
        );
    }

    #[test]
    fn folder_queue_handles_100_000_paths_with_duplicate_leaves() {
        let start = Instant::now();
        let open = BTreeSet::from(["busy".to_owned()]);
        let mut paths: Vec<_> = (0..99_999).map(|i| format!("root/{i}/busy")).collect();
        paths.push("root/free".into());
        let mut queue = FolderQueue::new(paths);
        assert_eq!(queue.pop(&open).as_deref(), Some("root/free"));
        let free = BTreeSet::new();
        for _ in 0..99_999 {
            assert!(queue.pop(&open).is_none());
            assert!(queue.pop(&free).is_some());
        }
        assert!(queue.is_empty());
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn single_queue_handles_100_000_pending_files() {
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut files = Files::new(conn, false, None);
        files.set_transfer_limits_v2(true);
        let start = Instant::now();
        for id in 0..MAX_TRANSFERS + 100_000 {
            // Drive the scheduler without timing disk I/O or creating 100,000 inodes.
            let a = files.offer_file(PathBuf::from(format!("file-{id}")), 0, None);
            files.fold(a);
        }
        assert_eq!(files.open(true), MAX_TRANSFERS);
        assert_eq!(files.singles.entries.len(), 100_000);
        let last = *files.singles.entries.last_key_value().unwrap().0;
        assert!(matches!(files.cancel(last).as_slice(), [Action::Changed(i)] if i.id == last));
        assert_eq!(files.singles.entries.len(), 99_999);
        assert!(files.list().len() <= MAX_TRANSFERS + KEEP_FINISHED + 1);
        let cancelled = files.cancel_all(true);
        assert!(cancelled.len() <= MAX_TRANSFERS + 1);
        assert!(cancelled.iter().any(
            |a| matches!(a, Action::CancelledQueued(preview) if preview.len() == KEEP_FINISHED)
        ));
        assert!(files.singles.entries.is_empty());
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn legacy_clipboard_limit_surfaces_notice_before_sending() {
        let dir = tempfile::tempdir().unwrap();
        let paths: Vec<_> = (0..129)
            .map(|i| {
                let path = dir.path().join(format!("r{i}"));
                std::fs::write(&path, []).unwrap();
                path
            })
            .collect();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut files = Files::new(conn, false, None);
        let mut updates = files.updates();
        files.offer_clip(1, paths.clone());
        assert!(matches!(
            files.on_update(updates.recv().await.unwrap()).as_slice(),
            [Action::ClipOverLimit]
        ));
        assert!(files.clip_out.is_none());
        files.set_transfer_limits_v2(true);
        files.offer_clip(2, paths);
        assert!(
            files
                .on_update(updates.recv().await.unwrap())
                .iter()
                .any(|a| matches!(a, Action::Send(Body::ClipboardFiles(m)) if m.files == 129))
        );
    }

    /// A folder's files go out a few at a time, each as a plain file offer (`name` = the file
    /// name alone, what an older receiver saves flat) plus its path and the folder id; the folder
    /// is one listed transfer. Links are skipped; a name no receiver could keep fails the folder.
    #[tokio::test]
    async fn folder_offers_are_flat_names_plus_paths() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("top");
        for rel in ["a.txt", "s/b.txt", "s/t/c.txt", "s/t/d.txt"] {
            let f = src.join(rel);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, rel).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(d.path(), src.join("s/loop")).unwrap();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut f = Files::new(conn, false, None);
        let mut rx = f.updates();
        let a = f.offer(src.clone());
        let folder = match a.as_slice() {
            [Action::Changed(i)] => (i.id, i.name.clone(), i.state),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            (folder.1.as_str(), folder.2),
            ("top/", TransferState::Preparing)
        );
        let mut offers = vec![];
        while offers.len() < 3 {
            for a in f.on_update(rx.recv().await.unwrap()) {
                match a {
                    Action::Send(Body::FileOffer(o)) => offers.push(o),
                    Action::Changed(i) => assert_eq!(i.id, folder.0, "only the folder shows"),
                    a => panic!("{a:?}"),
                }
            }
        }
        // one slot stays free for single files
        assert_eq!(f.open(true), f.send_slots() - 1);
        let mut got: Vec<_> = (offers.iter())
            .map(|o| (o.name.as_str(), o.path.as_str(), o.folder))
            .collect();
        got.sort();
        let id = folder.0;
        assert_eq!(
            got,
            [
                ("a.txt", "top/a.txt", id),
                ("b.txt", "top/s/b.txt", id),
                ("c.txt", "top/s/t/c.txt", id)
            ]
        );
        assert_eq!(f.list().len(), 1);
        assert_eq!(f.list()[0].size, 5 + 7 + 9 + 9); // each file holds its own path
        // cancel ends the folder and its open files
        let a = f.cancel(id);
        let cancels = a
            .iter()
            .filter(|a| matches!(a, Action::Send(Body::FileCancel(_))));
        assert_eq!(cancels.count(), 3);
        assert_eq!(f.list()[0].state, TransferState::Cancelled);
        assert_eq!(f.open(true), 0);

        // Unix only: on Windows "bad:name" would write the stream "name" of a file "bad"
        #[cfg(unix)]
        {
            std::fs::write(src.join("bad:name"), b"x").unwrap();
            f.offer(src.clone());
            let a = f.on_update(rx.recv().await.unwrap());
            let failed = |a: &[Action]| matches!(a, [Action::Changed(i)] if i.state == TransferState::Failed);
            assert!(failed(&a));
            std::fs::remove_file(src.join("bad:name")).unwrap();
        }
    }

    /// Two files of one name are never open at once (an older receiver would refuse the
    /// second); a tree of only folders hits the entry limit; a cancel stops a running walk.
    #[tokio::test]
    async fn folder_same_names_wait_and_walk_limits() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("top");
        for rel in ["a/x.txt", "b/x.txt", "c/x.txt", "y.txt"] {
            let f = src.join(rel);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, b"same").unwrap();
        }
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut f = Files::new(conn, false, None);
        let mut rx = f.updates();
        f.offer(src);
        f.on_update(rx.recv().await.unwrap()); // walked
        let open: Vec<String> = (f.map.values()).map(|e| e.info.name.clone()).collect();
        assert_eq!(open, ["top/a/x.txt", "top/y.txt"]);
        // the first x.txt ends: the next one starts
        let a = f.map.keys().next().copied().unwrap();
        f.cancel(a);
        let open: Vec<String> = (f.map.values())
            .filter(|e| !e.info.state.is_final())
            .map(|e| e.info.name.clone())
            .collect();
        assert!(open.contains(&"top/b/x.txt".to_owned()), "{open:?}");

        let deep = d.path().join("dirs");
        for i in 0..=100 {
            std::fs::create_dir_all(deep.join(format!("{}/{}", i / 100, i % 100))).unwrap();
        }
        let stop = AtomicBool::new(false);
        assert!(walk(&deep, "dirs", &stop, 100, Default::default()).is_err());
        stop.store(true, Ordering::Relaxed);
        assert!(
            walk(
                &d.path().join("top"),
                "top",
                &stop,
                FOLDER_MAX_FILES,
                Default::default()
            )
            .is_err()
        );
    }

    /// Streams that never send a header: only a few are read at once, the rest are stopped.
    #[tokio::test]
    async fn header_readers_are_capped() {
        for (expanded, slots) in [(false, 4), (true, MAX_TRANSFERS)] {
            let (conn, peer) = mem_pair(device(1), device(2), NetProfile::default());
            let mut f = Files::new(conn.clone(), true, None);
            f.set_transfer_limits_v2(expanded);
            let mut keep = vec![];
            let cap = HEADER_READERS_PER_SLOT * slots;
            for _ in 0..cap + 2 {
                let mut s = peer.open_uni().await.unwrap();
                s.write_all(b"x").await.unwrap();
                keep.push(s);
                f.on_stream(conn.accept_uni().await.unwrap());
            }
            assert_eq!(f.headers.len(), cap);
        }
    }

    /// Cancelled while the partial file was being prepared: the late result removes it.
    #[tokio::test]
    async fn cancel_while_waiting_leaves_no_partial() {
        let d = tempfile::tempdir().unwrap();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut f = Files::new(conn, true, Some(d.path().into()));
        let mut rx = f.updates();
        f.on_control(&offer(1), true);
        f.cancel(1);
        let u = rx.recv().await.unwrap();
        assert!(f.on_update(u).is_empty());
        tokio::time::sleep(Duration::from_millis(300)).await;
        let left = std::fs::read_dir(d.path().join(PARTIAL_DIR))
            .unwrap()
            .count();
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn clip_batches_stage_retain_abandon_and_drop_cleanly() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("src");
        let rx_dir = d.path().join("rx");
        let clip_dir = d.path().join("clip");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&rx_dir).unwrap();

        let (c_tx, c_rx) = mem_pair(device(1), device(2), NetProfile::default());
        let mut sender = Files::new(c_tx.clone(), false, None);
        let mut s_up = sender.updates();
        let mut receiver = Files::new(c_rx.clone(), true, Some(rx_dir.clone()))
            .with_clip_dir(Some(clip_dir.clone()));
        let mut r_up = receiver.updates();

        async fn run_batch(
            sender: &mut Files,
            s_up: &mut mpsc::Receiver<Update>,
            receiver: &mut Files,
            r_up: &mut mpsc::Receiver<Update>,
            c_rx: &Arc<dyn Connection>,
            seq: u64,
            paths: Vec<PathBuf>,
        ) -> crate::ClipBatchInfo {
            let mut q_to_rx: VecDeque<Body> = VecDeque::new();
            let mut q_to_tx: VecDeque<Body> = VecDeque::new();
            for a in sender.offer_clip(seq, paths) {
                if let Action::Send(b) = a {
                    q_to_rx.push_back(b);
                }
            }
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    while let Some(b) = q_to_rx.pop_front() {
                        for a in receiver.on_control(&b, true) {
                            match a {
                                Action::Send(rb) => q_to_tx.push_back(rb),
                                Action::ClipBatch(info) if info.state.is_final() => return info,
                                Action::Changed(_) => panic!("clip batch leaked into UI transfers"),
                                _ => {}
                            }
                        }
                    }
                    while let Some(b) = q_to_tx.pop_front() {
                        for a in sender.on_control(&b, false) {
                            if let Action::Send(sb) = a {
                                q_to_rx.push_back(sb);
                            }
                        }
                    }
                    tokio::select! {
                        Some(u) = s_up.recv() => {
                            for a in sender.on_update(u) {
                                if let Action::Send(sb) = a {
                                    q_to_rx.push_back(sb);
                                }
                            }
                        }
                        Some(u) = r_up.recv() => {
                            for a in receiver.on_update(u) {
                                match a {
                                    Action::Send(rb) => q_to_tx.push_back(rb),
                                    Action::ClipBatch(info) if info.state.is_final() => return info,
                                    Action::Changed(_) => panic!("clip batch leaked into UI transfers"),
                                    _ => {}
                                }
                            }
                        }
                        Ok(mut s) = c_rx.accept_uni() => {
                            let mut pre = [0u8; 4];
                            s.read_exact(&mut pre).await.unwrap();
                            receiver.on_stream(s);
                        }
                    }
                }
            })
            .await
            .expect("batch finished")
        }

        // Batch 1: empty folder tree (`files == 0`) survives intact
        let empty = src.join("empty-root");
        std::fs::create_dir_all(empty.join("nested/leaf")).unwrap();
        let b1 = run_batch(
            &mut sender,
            &mut s_up,
            &mut receiver,
            &mut r_up,
            &c_rx,
            1,
            vec![empty],
        )
        .await;
        assert_eq!(b1.state, TransferState::Done);
        let st1 = b1.stage_dir.unwrap();
        receiver.commit_stage(&st1).await;
        assert!(st1.join("empty-root/nested/leaf").is_dir());
        assert!(receiver.list().is_empty());
        assert!(
            std::fs::read_dir(&rx_dir).unwrap().next().is_none(),
            "receive_dir untouched"
        );

        // Failed 2nd publication (`discard_stage`) MUST NOT evict `st1`!
        let f_unpub = src.join("unpub.txt");
        std::fs::write(&f_unpub, b"unpub").unwrap();
        let b_unpub = run_batch(
            &mut sender,
            &mut s_up,
            &mut receiver,
            &mut r_up,
            &c_rx,
            2,
            vec![f_unpub],
        )
        .await;
        let st_unpub = b_unpub.stage_dir.unwrap();
        assert!(st1.exists() && st_unpub.exists());
        receiver.discard_stage(&st_unpub);
        tokio::time::timeout(Duration::from_secs(2), async {
            while st_unpub.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("discarded stage deleted");
        assert!(
            st1.exists(),
            "failed publication must keep previous published stage"
        );

        // A paste from the first batch can still read its files after the next commit.
        let f1 = src.join("one.txt");
        std::fs::write(&f1, b"batch2").unwrap();
        let b2 = run_batch(
            &mut sender,
            &mut s_up,
            &mut receiver,
            &mut r_up,
            &c_rx,
            3,
            vec![f1],
        )
        .await;
        let st2 = b2.stage_dir.unwrap();
        assert!(st1.exists(), "st1 stays until commit_stage succeeds");
        receiver.commit_stage(&st2).await;
        assert!(st1.join("empty-root/nested/leaf").is_dir());
        assert_eq!(std::fs::read(st2.join("one.txt")).unwrap(), b"batch2");

        let f2 = src.join("two.txt");
        std::fs::write(&f2, b"batch3").unwrap();
        let b3 = run_batch(
            &mut sender,
            &mut s_up,
            &mut receiver,
            &mut r_up,
            &c_rx,
            4,
            vec![f2],
        )
        .await;
        let st3 = b3.stage_dir.unwrap();
        assert!(st2.exists(), "st2 stays until st3 commits");
        receiver.commit_stage(&st3).await;
        assert_eq!(std::fs::read(st2.join("one.txt")).unwrap(), b"batch2");
        assert!(st3.exists());

        // Batch 5: BLAKE3 mismatch fails the batch and deletes its staging folder
        let cf_bad = Body::ClipboardFiles(ClipboardFiles {
            drop_at: None,
            seq: 5,
            roots: vec!["corrupt.bin".into()],
            dirs: vec![],
            files: 1,
            bytes: 4,
        });
        assert!(matches!(
            receiver.on_control(&cf_bad, true).as_slice(),
            [Action::ClipBatch(i)] if i.state == TransferState::Active
        ));
        let bad_offer = Body::FileOffer(FileOffer {
            id: 99,
            name: "corrupt.bin".into(),
            size: 4,
            blake3: vec![0xaa; 32],
            clip_seq: 5,
            ..Default::default()
        });
        assert!(receiver.on_control(&bad_offer, true).is_empty());
        let mut got_accept = false;
        while !got_accept {
            for a in receiver.on_update(r_up.recv().await.unwrap()) {
                if let Action::Send(Body::FileAccept(fa)) = a
                    && fa.id == 99
                {
                    got_accept = true;
                }
            }
        }
        let mut s = c_tx.open_uni().await.unwrap();
        let hdr = rc_proto::encode(&FileData { id: 99, offset: 0 });
        rc_proto::write_frame(&mut s, &hdr).await.unwrap();
        s.write_all(b"nope").await.unwrap();
        s.shutdown().await.unwrap();
        receiver.on_stream(c_rx.accept_uni().await.unwrap());
        let mut saw_failed = false;
        while !saw_failed {
            for a in receiver.on_update(r_up.recv().await.unwrap()) {
                if let Action::ClipBatch(i) = a
                    && i.state == TransferState::Failed
                {
                    saw_failed = true;
                }
            }
        }

        let stage_count = || {
            std::fs::read_dir(&clip_dir)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|p| {
                    p.file_type().is_ok_and(|t| t.is_dir())
                        && p.file_name().to_str().is_some_and(|n| n.starts_with("p-"))
                })
                .flat_map(|p| std::fs::read_dir(p.path()).into_iter().flatten().flatten())
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .count()
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            while stage_count() != 3 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("corrupt batch stage deleted");

        // Batch 6: in-progress when `Files` drops (disconnect) -> pending stage deleted,
        // published stage (`st3`) preserved so paste after disconnect works!
        let cf_drop = Body::ClipboardFiles(ClipboardFiles {
            drop_at: None,
            seq: 6,
            roots: vec!["pending.bin".into()],
            dirs: vec![],
            files: 1,
            bytes: 100,
        });
        receiver.on_control(&cf_drop, true);
        let _ = receiver.on_update(r_up.recv().await.unwrap()); // ClipStagePrepared
        assert_eq!(
            stage_count(),
            4,
            "three published batches plus the pending batch"
        );
        drop(receiver);
        tokio::time::timeout(Duration::from_secs(2), async {
            while stage_count() != 3 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("pending stage deleted on drop");
        assert!(st3.exists(), "published stage survives disconnect");
    }

    #[tokio::test]
    async fn delayed_worker_completion_after_cancel_and_id_reuse_is_ignored_via_token() {
        let d = tempfile::tempdir().unwrap();
        let rx_dir = d.path().join("rx");
        let clip_dir = d.path().join("clip");
        std::fs::create_dir_all(&rx_dir).unwrap();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut f =
            Files::new(conn, true, Some(rx_dir.clone())).with_clip_dir(Some(clip_dir.clone()));
        let mut rx = f.updates();

        // Offer batch 1, file id 1 -> stage prepared -> spawn prepare_clip_in(token = 1)
        f.on_control(
            &Body::ClipboardFiles(ClipboardFiles {
                drop_at: None,
                seq: 1,
                roots: vec!["a.bin".into()],
                dirs: vec![],
                files: 1,
                bytes: 4,
            }),
            true,
        );
        let _ = f.on_update(rx.recv().await.unwrap()); // ClipStagePrepared
        f.on_control(
            &Body::FileOffer(FileOffer {
                id: 1,
                name: "a.bin".into(),
                size: 4,
                blake3: vec![1; 32],
                clip_seq: 1,
                ..Default::default()
            }),
            true,
        );
        // Capture batch 1's `Up::Accepted(1, token_1, ...)` BEFORE applying it, cancel batch 1,
        // then start a new offer reusing `id = 1` (with `token_2 != token_1`).
        let stale_accepted = rx.recv().await.unwrap();
        f.abandon_clip_in();

        // New panel offer reusing id = 1
        assert!(!rejected(&f.on_control(&offer(1), true)));
        // Feed the delayed stale `Accepted` from batch 1 first: must be ignored via token!
        assert!(f.on_update(stale_accepted).is_empty());
        assert_eq!(f.map.get(&1).unwrap().info.state, TransferState::Waiting);

        // Now feed the real `Accepted` for the new offer: succeeds cleanly!
        let fresh_accepted = rx.recv().await.unwrap();
        let a = f.on_update(fresh_accepted);
        assert!(
            a.iter()
                .any(|x| matches!(x, Action::Send(Body::FileAccept(fa)) if fa.id == 1))
        );
    }

    #[tokio::test]
    async fn source_replaced_or_mutated_after_hash_uses_pinned_handle_or_fails_closed() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("src");
        let clip_dir = d.path().join("clip");
        std::fs::create_dir_all(&src).unwrap();

        let (c_tx, c_rx) = mem_pair(device(1), device(2), NetProfile::default());
        let mut sender = Files::new(c_tx.clone(), false, None);
        let mut s_up = sender.updates();
        let mut receiver =
            Files::new(c_rx.clone(), true, None).with_clip_dir(Some(clip_dir.clone()));
        let mut r_up = receiver.updates();

        // Case 1: path unlinked & replaced by a different file between `Up::Prepared` and `FileAccept`.
        // Because `prepare_out` pinned the verified no-follow `File` handle, the original bytes
        // are sent and the swapped file (or symlink) at the path is never opened!
        let p1 = src.join("swap.txt");
        std::fs::write(&p1, b"original").unwrap();
        sender.offer_clip(1, vec![p1.clone()]);
        let walked = sender.on_update(s_up.recv().await.unwrap());
        let cf = walked
            .into_iter()
            .find_map(|a| match a {
                Action::Send(b @ Body::ClipboardFiles(_)) => Some(b),
                _ => None,
            })
            .unwrap();
        let prepared = sender.on_update(s_up.recv().await.unwrap());
        let fo = prepared
            .into_iter()
            .find_map(|a| match a {
                Action::Send(b @ Body::FileOffer(_)) => Some(b),
                _ => None,
            })
            .unwrap();

        // Atomically replace `p1` on disk with secret content of the same length!
        let tmp = src.join("evil.txt");
        std::fs::write(&tmp, b"SECRET!!").unwrap();
        std::fs::rename(&tmp, &p1).unwrap();

        receiver.on_control(&cf, true);
        let _ = receiver.on_update(r_up.recv().await.unwrap()); // ClipStagePrepared
        receiver.on_control(&fo, true);
        let fa = receiver
            .on_update(r_up.recv().await.unwrap())
            .into_iter()
            .find_map(|a| match a {
                Action::Send(b @ Body::FileAccept(_)) => Some(b),
                _ => None,
            })
            .unwrap();
        sender.on_control(&fa, false);
        let mut uni = c_rx.accept_uni().await.unwrap();
        let mut pre = [0u8; 4];
        uni.read_exact(&mut pre).await.unwrap();
        receiver.on_stream(uni);
        let _ = sender.on_update(s_up.recv().await.unwrap()); // Up::Sent
        let mut done_stage = None;
        while done_stage.is_none() {
            for a in receiver.on_update(r_up.recv().await.unwrap()) {
                match a {
                    Action::Send(b) => {
                        sender.on_control(&b, false);
                    }
                    Action::ClipBatch(info) if info.state == TransferState::Done => {
                        done_stage = Some(info.staged_roots);
                    }
                    _ => {}
                }
            }
        }
        let roots = done_stage.unwrap();
        assert_eq!(
            std::fs::read(&roots[0]).unwrap(),
            b"original",
            "pinned fd sent original snapshot, never opened swapped path"
        );

        // Case 2: same inode mutated in place between `Up::Prepared` and `FileAccept` ->
        // `send_file` detects BLAKE3 mismatch, resets stream (`REVOKED`), and fails batch!
        let p2 = src.join("mutate.txt");
        std::fs::write(&p2, b"gooddata").unwrap();
        sender.offer_clip(2, vec![p2.clone()]);
        let _ = sender.on_update(s_up.recv().await.unwrap()); // ClipWalked
        let prepared2 = sender.on_update(s_up.recv().await.unwrap());
        let fo2 = prepared2
            .into_iter()
            .find_map(|a| match a {
                Action::Send(Body::FileOffer(o)) => Some(o),
                _ => None,
            })
            .unwrap();
        // Overwrite the SAME inode in place!
        std::fs::write(&p2, b"MUTATED!").unwrap();
        sender.on_control(
            &Body::FileAccept(FileAccept {
                id: fo2.id,
                offset: 0,
            }),
            false,
        );
        let sent_actions = sender.on_update(s_up.recv().await.unwrap());
        assert!(
            sent_actions.iter().any(
                |a| matches!(a, Action::ClipBatch(b) if b.seq == 2 && b.state == TransferState::Failed)
            ),
            "in-place mutation must fail batch: {sent_actions:?}"
        );
    }

    #[tokio::test]
    async fn clip_batch_cancel_idle_timeout_and_concurrent_panel_same_file_offer() {
        let d = tempfile::tempdir().unwrap();
        let rx_dir = d.path().join("rx");
        let clip_dir = d.path().join("clip");
        std::fs::create_dir_all(&rx_dir).unwrap();
        let (conn, _peer) = mem_pair(device(1), device(2), NetProfile::default());
        let mut f = Files::new(conn, true, Some(rx_dir))
            .with_clip_dir(Some(clip_dir.clone()))
            .with_clip_idle_timeout(Duration::from_millis(40));
        let mut rx = f.updates();

        // 1) Stale / unpermitted manifest (`may_receive = false`) does NOT cancel active batch
        f.on_control(
            &Body::ClipboardFiles(ClipboardFiles {
                drop_at: None,
                seq: 1,
                roots: vec!["a.bin".into()],
                dirs: vec![],
                files: 1,
                bytes: 4,
            }),
            true,
        );
        let _ = f.on_update(rx.recv().await.unwrap()); // ClipStagePrepared
        assert!(
            f.on_control(
                &Body::ClipboardFiles(ClipboardFiles {
                    drop_at: None,
                    seq: 0,
                    roots: vec!["x.bin".into()],
                    dirs: vec![],
                    files: 1,
                    bytes: 4,
                }),
                false
            )
            .is_empty()
        );
        assert!(f.has_clip_in(), "may_receive=false must leave batch intact");

        // 2) Active clipboard offer of `a.bin` (hash=[7;32]) does NOT block panel offer of `a.bin` (hash=[7;32])
        assert!(
            f.on_control(
                &Body::FileOffer(FileOffer {
                    id: 1,
                    name: "a.bin".into(),
                    size: 4,
                    blake3: vec![7; 32],
                    clip_seq: 1,
                    ..Default::default()
                }),
                true
            )
            .is_empty()
        );
        assert!(
            !rejected(&f.on_control(&offer(3), true)),
            "panel offer of same name+hash must not collide with clipboard entry"
        );
        f.cancel(3);

        // 3) Negotiated `ClipboardFilesCancel { seq: 1 }` cancels active batch immediately
        let cancelled = f.on_control(
            &Body::ClipboardFilesCancel(ClipboardFilesCancel { seq: 1 }),
            false,
        );
        assert!(
            cancelled.iter().any(
                |a| matches!(a, Action::ClipBatch(b) if b.seq == 1 && b.state == TransferState::Cancelled)
            )
        );
        assert!(!f.has_clip_in());

        // 4) Stalled batch hits `clip_in_deadline` -> `on_clip_in_timeout` fails and cleans up stage
        f.on_control(
            &Body::ClipboardFiles(ClipboardFiles {
                drop_at: None,
                seq: 2,
                roots: vec!["stalled.bin".into()],
                dirs: vec![],
                files: 1,
                bytes: 100,
            }),
            true,
        );
        let deadline = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                f.on_update(rx.recv().await.unwrap());
                if let Some(deadline) = f.clip_in_deadline() {
                    break deadline;
                }
            }
        })
        .await
        .expect("stage prepared");
        tokio::time::sleep_until(deadline + Duration::from_millis(5)).await;
        let timed_out = f.on_clip_in_timeout();
        assert!(timed_out.iter().any(
            |a| matches!(a, Action::ClipBatch(b) if b.seq == 2 && b.state == TransferState::Failed)
        ));
        assert!(!f.has_clip_in());
    }
}
