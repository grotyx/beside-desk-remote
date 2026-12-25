//! Clipboard text and images: change detection with echo suppression, one uni stream per change.

use rc_core::{ClipImage, Clipboard, Connection, RecvStream};
use rc_proto::limits::{
    CLIPBOARD_BYTES, CLIPBOARD_IMAGE_BYTES, CLIPBOARD_IMAGE_MSG, CLIPBOARD_IMAGE_PIXELS,
    CLIPBOARD_IMAGE_TIMEOUT, CLIPBOARD_MSG, HANDSHAKE_TIMEOUT,
};
use rc_proto::{ClipboardImage, ClipboardText, ProtoError, StreamKind};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

/// One clipboard change as it crosses: text, an image as PNG (kind 7), or local file paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Clip {
    Text(String),
    Png(Vec<u8>),
    Files(Vec<PathBuf>),
}

impl Clip {
    /// Size for the text/image audit record (UTF-8 or PNG bytes).
    pub fn bytes(&self) -> usize {
        match self {
            Clip::Text(t) => t.len(),
            Clip::Png(p) => p.len(),
            Clip::Files(_) => 0,
        }
    }
}

/// One side's view of its OS clipboard. Only changes cross: `baseline` records what is there
/// when sync starts (a password copied before the session is never sent), and what was received
/// from the peer is remembered so it is not sent back (loop prevention by hash).
/// A clipboard that cannot be read yet gives no baseline: nothing is sent until a read succeeds
/// (that content becomes the baseline), so anything copied before the grant never crosses.
/// Text and image share one hash, so whichever was copied last is what crosses.
pub struct ClipSync {
    cb: Arc<dyn Clipboard>,
    last: Option<blake3::Hash>,
    based: bool,
    /// `Clipboard::change_count` at the last read: the same count skips the read.
    seen: Option<u64>,
    /// Sequence numbers (image-capable peers only; 0 = none): the last one sent, and the newest
    /// received. A text stream can overtake a big image sent before it: the late one is dropped.
    out_seq: u64,
    in_seq: u64,
    batch_starts: std::collections::VecDeque<std::time::Instant>,
    /// The peer takes images (negotiated: `SessionGrant.clip_image`). Off = text only, as before.
    pub images: bool,
    /// Both sides sync native file lists (`SessionGrant.clip_files`). Off = text/PNG only.
    pub files: bool,
}

/// Snapshot of the local clipboard when an incoming `ClipboardFiles` batch started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClipGuard {
    service: Option<rc_core::DropClipboardStamp>,
    hash: [u8; 32],
    change_count: Option<u64>,
}

impl ClipGuard {
    fn service(stamp: rc_core::DropClipboardStamp) -> Self {
        Self {
            service: Some(stamp),
            change_count: None,
            hash: [0; 32],
        }
    }
}

/// What the local clipboard holds now (native file list wins over text/image). None = unreadable.
enum Local {
    Text(String),
    Image(ClipImage),
    Files(Vec<PathBuf>),
    /// Native file selection containing non-local / invalid paths (never sent, never falls back to
    /// accompanying text, never touches the filesystem).
    InvalidFiles(Vec<PathBuf>),
}

impl Local {
    fn hash(&self) -> blake3::Hash {
        match self {
            Local::Text(t) => blake3::hash(t.as_bytes()),
            Local::Image(i) => image_hash(i),
            Local::Files(f) => files_hash(b"rc-clip-files\0", f),
            Local::InvalidFiles(f) => files_hash(b"rc-clip-bad-files\0", f),
        }
    }
}

/// Hashes only the clipboard path list (never filesystem metadata: editing a file on disk must not
/// trigger an unprompted upload, and UNC/non-local paths must never hit the filesystem).
fn files_hash(tag: &[u8], files: &[PathBuf]) -> blake3::Hash {
    let mut h = blake3::Hasher::new();
    h.update(tag);
    h.update(&(files.len() as u64).to_le_bytes());
    for p in files {
        let b = p.as_os_str().as_encoded_bytes();
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(b);
    }
    h.finalize()
}

fn image_hash(i: &ClipImage) -> blake3::Hash {
    let mut h = blake3::Hasher::new();
    h.update(b"rc-clip-image\0");
    h.update(&i.width.to_le_bytes());
    h.update(&i.height.to_le_bytes());
    if fits(i.width, i.height) {
        h.update(&i.rgba); // an oversized image is never sent: its size alone tells changes apart
    }
    h.finalize()
}

impl ClipSync {
    pub fn new(cb: Arc<dyn Clipboard>) -> Self {
        Self {
            cb,
            last: None,
            based: false,
            seen: None,
            out_seq: 0,
            in_seq: 0,
            batch_starts: Default::default(),
            images: false,
            files: false,
        }
    }

    /// The change count before the read, and the content. None = unreadable.
    async fn read(&self) -> Option<(Option<u64>, Local)> {
        let (cb, images, files) = (self.cb.clone(), self.images, self.files);
        // shortcut: without an OS change count (X11/Wayland, macOS) an image is re-read (on X11
        // re-decoded) and hashed every poll while it sits on the clipboard; add NSPasteboard
        // changeCount / X11 XFixes selection events if this shows up in CPU profiles
        tokio::task::spawn_blocking(move || {
            let n = cb.change_count();
            if files
                && let Some(f) = cb.get_files()?
                && !f.is_empty()
            {
                let local = if f.iter().all(|p| crate::fsx::plain_local_path(p)) {
                    Local::Files(f)
                } else {
                    Local::InvalidFiles(f)
                };
                return Some((n, local));
            }
            let t = cb.get_text()?;
            if t.is_empty()
                && images
                && let Some(i) = cb.get_image()?
            {
                return Some((n, Local::Image(i)));
            }
            Some((n, Local::Text(t)))
        })
        .await
        .ok()
        .flatten()
    }

    /// Captures a guard snapshot before accepting an incoming `ClipboardFiles` batch. Returns
    /// `None` if the clipboard cannot currently be read (caller refuses admission, fail closed).
    pub async fn capture_guard(&self) -> Option<ClipGuard> {
        if let Some(service) = self.cb.drop_only() {
            return Some(ClipGuard::service(service.snapshot().await?));
        }
        self.read().await.map(|(change_count, l)| ClipGuard {
            service: None,
            hash: *l.hash().as_bytes(),
            change_count,
        })
    }

    /// Publish staged paths and verify what the OS actually exposed. A successful write can
    /// lack a guard (unreadable clipboard or intervening owner copy): keep the stage in either case.
    pub async fn apply_staged_files(&mut self, paths: Vec<PathBuf>) -> (bool, Option<ClipGuard>) {
        let cb = self.cb.clone();
        let result = tokio::task::spawn_blocking(move || {
            if !cb.set_files(&paths) {
                return None;
            }
            let expected = files_hash(b"rc-clip-files\0", &paths);
            let before = cb.change_count();
            let guard = cb.get_files().flatten().and_then(|back| {
                if back.is_empty() || before != cb.change_count() || back.len() != paths.len() {
                    return None;
                }
                for (actual, staged) in back.iter().zip(&paths) {
                    if !crate::fsx::plain_local_path(actual) {
                        return None;
                    }
                    if actual != staged {
                        // Both spellings must resolve to the same staged root. Refuse aliases
                        // through mutable links, as the file manager opens the roots later.
                        crate::fsx::plain_parent_ancestors(actual).ok()?;
                        if std::fs::symlink_metadata(actual).ok()?.is_symlink()
                            || actual.canonicalize().ok()? != staged.canonicalize().ok()?
                        {
                            return None;
                        }
                    }
                }
                Some(ClipGuard {
                    service: None,
                    hash: *files_hash(b"rc-clip-files\0", &back).as_bytes(),
                    change_count: before,
                })
            });
            Some((expected, guard))
        })
        .await;
        let Ok(Some((expected, guard))) = result else {
            return (false, None);
        };
        self.last = Some(guard.map_or(expected, |g| blake3::Hash::from(g.hash)));
        (true, guard)
    }

    pub fn stage_access(&self, guard: &ClipGuard) -> Option<crate::StageAccess> {
        let stamp = guard.service?;
        let cb = self.cb.clone();
        Some(Box::new(move |stage| {
            cb.drop_only()
                .is_some_and(|s| s.grant_stage_read(stage, stamp.logon))
        }))
    }

    /// Reject publication to a different console or an intervening clipboard selection.
    pub async fn publish_verified(
        &mut self,
        paths: Vec<PathBuf>,
        guard: ClipGuard,
    ) -> (bool, Option<ClipGuard>) {
        if let Some(service) = self.cb.drop_only() {
            let Some(stamp) = guard.service else {
                return (false, None);
            };
            let next = service.publish(stamp, paths).await;
            return (next.is_some(), next.map(ClipGuard::service));
        }
        self.apply_staged_files(paths).await
    }

    /// Checks whether `g` still matches the local clipboard.
    /// - `strict == false` (periodic poll while staging): short-circuits on `change_count` when
    ///   unchanged, and treats a transient unreadable clipboard (`None`) as intact.
    /// - `strict == true` (publication time): reads the clipboard and requires an exact match
    ///   (both hash and `change_count` where available), failing closed on read errors.
    pub async fn guard_intact(&self, g: &ClipGuard, strict: bool) -> bool {
        if let Some(service) = self.cb.drop_only() {
            return g.service.is_some() && service.snapshot().await == g.service;
        }
        if !strict
            && let Some(c0) = g.change_count
            && self.cb.change_count() == Some(c0)
        {
            return true;
        }
        match self.read().await {
            None => !strict,
            Some((c1, l)) => {
                *l.hash().as_bytes() == g.hash && (g.change_count.is_none() || c1 == g.change_count)
            }
        }
    }

    /// Underlying clipboard handle (for checking pinned paths during staging eviction).
    pub fn clipboard(&self) -> &Arc<dyn Clipboard> {
        &self.cb
    }

    pub async fn baseline(&mut self) {
        self.based = false;
        self.seen = None;
        self.take_baseline().await;
    }

    async fn take_baseline(&mut self) {
        if let Some((n, l)) = self.read().await {
            self.last = Some(l.hash());
            self.seen = n;
            self.based = true;
        }
    }

    /// Local content that changed since the last baseline/poll/apply and fits the limits.
    pub async fn poll(&mut self) -> Option<Clip> {
        if !self.based {
            self.take_baseline().await;
            return None;
        }
        if self.seen.is_some() && self.cb.change_count() == self.seen {
            return None; // unchanged since the last read
        }
        let (n, l) = self.read().await?;
        self.seen = n;
        let h = l.hash();
        if self.last == Some(h) {
            return None;
        }
        self.last = Some(h); // too large: skipped once, not retried every poll
        match l {
            Local::Text(t) => {
                (!t.is_empty() && t.len() <= CLIPBOARD_BYTES).then_some(Clip::Text(t))
            }
            Local::Image(i) => {
                let png = tokio::task::spawn_blocking(move || encode_png(&i))
                    .await
                    .ok()
                    .flatten();
                if png.is_none() {
                    tracing::warn!("clipboard image not sent: over the size limit");
                }
                png.map(Clip::Png)
            }
            Local::Files(f) => (!f.is_empty()).then_some(Clip::Files(f)),
            Local::InvalidFiles(_) => None,
        }
    }

    /// The sequence number for the change `poll` just returned: 0 (not sent) to a text-only peer.
    pub fn next_seq(&mut self) -> u64 {
        if !self.images && !self.files {
            return 0;
        }
        self.out_seq += 1;
        self.out_seq
    }

    /// A received change is newer than every one before it (0 = an older peer: always). Call once
    /// per completed receive, before `apply`.
    pub fn fresh(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return true;
        }
        let newer = seq > self.in_seq;
        self.in_seq = self.in_seq.max(seq);
        newer
    }

    /// Strict sequence check for `ClipboardFiles` (requires `seq > 0` and strictly greater than
    /// `in_seq`; never mutates `in_seq` on `0` or stale values).
    pub fn fresh_batch(&mut self, seq: u64) -> bool {
        if seq <= self.in_seq {
            return false;
        }
        self.in_seq = seq;
        true
    }

    /// Reserve sequence and rate budget before allocating a chunked or ordinary manifest.
    pub fn admit_batch(&mut self, seq: u64, now: std::time::Instant) -> bool {
        while self
            .batch_starts
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= std::time::Duration::from_secs(1))
        {
            self.batch_starts.pop_front();
        }
        if !self.fresh_batch(seq) || self.batch_starts.len() >= 4 {
            return false;
        }
        self.batch_starts.push_back(now);
        true
    }

    /// Put peer content on the local clipboard. false = clipboard unavailable or a bad image.
    pub async fn apply(&mut self, c: Clip) -> bool {
        if let Clip::Files(paths) = c {
            return self.apply_staged_files(paths).await.0;
        }
        let cb = self.cb.clone();
        let h = tokio::task::spawn_blocking(move || match c {
            Clip::Text(t) => cb.set_text(&t).then(|| blake3::hash(t.as_bytes())),
            Clip::Png(p) => {
                let Some(i) = decode_png(&p) else {
                    tracing::warn!("clipboard image dropped: not a PNG within the limits");
                    return None;
                };
                if !cb.set_image(&i) {
                    return None;
                }
                // what the OS gives back (macOS: TIFF, maybe premultiplied) is what the next
                // poll sees: remember that, so the image is not sent back
                Some(match cb.get_image() {
                    Some(Some(back)) => image_hash(&back),
                    _ => image_hash(&i),
                })
            }
            Clip::Files(_) => unreachable!("file publication handled above"),
        })
        .await
        .ok()
        .flatten();
        if h.is_some() {
            self.last = h;
        }
        h.is_some()
    }
}

fn fits(width: u32, height: u32) -> bool {
    width > 0 && height > 0 && u64::from(width) * u64::from(height) <= CLIPBOARD_IMAGE_PIXELS
}

/// None = over CLIPBOARD_IMAGE_PIXELS / CLIPBOARD_IMAGE_BYTES or malformed.
fn encode_png(i: &ClipImage) -> Option<Vec<u8>> {
    if !fits(i.width, i.height)
        || i.rgba.len() as u64 != u64::from(i.width) * u64::from(i.height) * 4
    {
        return None;
    }
    let mut out = Vec::new();
    let mut e = png::Encoder::new(&mut out, i.width, i.height);
    e.set_color(png::ColorType::Rgba);
    e.set_depth(png::BitDepth::Eight);
    e.set_compression(png::Compression::Fast);
    let mut w = e.write_header().ok()?;
    w.write_image_data(&i.rgba).ok()?;
    w.finish().ok()?;
    (out.len() <= CLIPBOARD_IMAGE_BYTES).then_some(out)
}

/// The PNG header's size is within CLIPBOARD_IMAGE_PIXELS (reads only the header).
fn png_fits(png: &[u8]) -> bool {
    let mut d = png::Decoder::new(std::io::Cursor::new(png));
    d.read_header_info().is_ok_and(|h| fits(h.width, h.height))
}

/// Any 8-bit/16-bit PNG to RGBA8; the pixel count is checked from the header before decoding.
fn decode_png(png: &[u8]) -> Option<ClipImage> {
    if !png_fits(png) {
        return None;
    }
    let mut d = png::Decoder::new(std::io::Cursor::new(png));
    use png::Transformations as T;
    d.set_transformations(T::EXPAND | T::STRIP_16 | T::ALPHA);
    let mut r = d.read_info().ok()?;
    let mut buf = vec![0; r.output_buffer_size()?];
    let f = r.next_frame(&mut buf).ok()?;
    buf.truncate(f.buffer_size());
    let rgba = match f.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::GrayscaleAlpha => buf
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|&[g, a]| [g, g, g, a])
            .collect(),
        _ => return None,
    };
    let (width, height) = (f.width, f.height);
    let ok = rgba.len() as u64 == u64::from(width) * u64::from(height) * 4;
    ok.then_some(ClipImage {
        width,
        height,
        rgba,
    })
}

/// `preface | ClipboardText or ClipboardImage | FIN` on a new uni stream. False = the stream
/// failed (session ending).
pub async fn send_clip(conn: &dyn Connection, seq: u64, c: Clip) -> bool {
    let Ok(mut s) = conn.open_uni().await else {
        return false;
    };
    s.set_priority(0);
    let (kind, b) = match c {
        Clip::Text(text) => (
            StreamKind::Clipboard,
            rc_proto::encode(&ClipboardText { text, seq }),
        ),
        Clip::Png(png) => (
            StreamKind::ClipboardImage,
            rc_proto::encode(&ClipboardImage { png, seq }),
        ),
        Clip::Files(_) => return false,
    };
    s.write_all(&rc_proto::preface(kind)).await.is_ok()
        && rc_proto::write_frame(&mut s, &b).await.is_ok()
        && s.shutdown().await.is_ok()
}

/// The rest of a Clipboard / ClipboardImage stream whose preface was read. None = malformed,
/// too large or stalled. An image's byte size and pixel count are checked here, before decoding.
/// With the sender's sequence number (see `ClipSync::fresh`).
pub async fn read_clip(kind: StreamKind, mut s: RecvStream) -> Option<(u64, Clip)> {
    if kind != StreamKind::ClipboardImage {
        let r = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            rc_proto::read_frame(&mut s, CLIPBOARD_MSG),
        );
        let b = r.await.ok()?.ok()??;
        let m = rc_proto::decode::<ClipboardText>(&b).ok()?;
        return (m.text.len() <= CLIPBOARD_BYTES).then_some((m.seq, Clip::Text(m.text)));
    }
    let r = tokio::time::timeout(
        CLIPBOARD_IMAGE_TIMEOUT,
        rc_proto::read_frame(&mut s, CLIPBOARD_IMAGE_MSG),
    );
    let b = match r.await {
        Ok(Ok(Some(b))) => b,
        Ok(Err(ProtoError::TooLarge { .. })) => {
            s.stop(rc_proto::reset_code::UNKNOWN_KIND);
            tracing::warn!("clipboard image dropped: over {CLIPBOARD_IMAGE_BYTES} bytes");
            return None;
        }
        _ => return None,
    };
    let ClipboardImage { png, seq } = rc_proto::decode(&b).ok()?;
    if png.len() > CLIPBOARD_IMAGE_BYTES || !png_fits(&png) {
        tracing::warn!("clipboard image dropped: over the size limit or not a PNG");
        return None;
    }
    Some((seq, Clip::Png(png)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

    /// `None` = unreadable (like a clipboard another process holds open). `image_err`: image
    /// reads fail (text reads still work). `counted`: has a change count, bumped by every set.
    #[derive(Default)]
    struct Mem {
        c: Mutex<Option<Local>>,
        image_err: AtomicBool,
        counted: bool,
        n: AtomicU64,
    }
    impl Mem {
        /// Changes the content without bumping the change count.
        fn put(&self, l: Local) {
            *self.c.lock().unwrap() = Some(l);
        }
    }
    impl Clipboard for Mem {
        fn get_text(&self) -> Option<String> {
            match &*self.c.lock().unwrap() {
                None => None,
                Some(Local::Text(t)) => Some(t.clone()),
                Some(Local::Image(_)) => Some(String::new()),
                // Finder / Nautilus also put path/name text next to a file list
                Some(Local::Files(f) | Local::InvalidFiles(f)) => Some(
                    f.iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
            }
        }
        fn set_text(&self, t: &str) -> bool {
            self.put(Local::Text(t.into()));
            self.n.fetch_add(1, SeqCst);
            true
        }
        fn get_image(&self) -> Option<Option<ClipImage>> {
            if self.image_err.load(SeqCst) {
                return None;
            }
            match &*self.c.lock().unwrap() {
                Some(Local::Image(i)) => Some(Some(i.clone())),
                _ => Some(None),
            }
        }
        fn set_image(&self, i: &ClipImage) -> bool {
            self.put(Local::Image(i.clone()));
            self.n.fetch_add(1, SeqCst);
            true
        }
        fn get_files(&self) -> Option<Option<Vec<PathBuf>>> {
            match &*self.c.lock().unwrap() {
                None => None,
                Some(Local::Files(f) | Local::InvalidFiles(f)) => Some(Some(f.clone())),
                _ => Some(None),
            }
        }
        fn set_files(&self, f: &[PathBuf]) -> bool {
            self.put(Local::Files(f.to_vec()));
            self.n.fetch_add(1, SeqCst);
            true
        }
        fn supports_files(&self) -> bool {
            true
        }
        fn change_count(&self) -> Option<u64> {
            self.counted.then(|| self.n.load(SeqCst))
        }
    }

    #[test]
    fn late_receives_are_dropped_and_text_only_peers_send_no_seq() {
        let mut c = ClipSync::new(Arc::new(Mem::default()));
        assert_eq!(c.next_seq(), 0, "text-only peer: the field stays unset");
        c.images = true;
        assert_eq!((c.next_seq(), c.next_seq()), (1, 2));
        assert!(c.fresh(2), "text overtook the image");
        assert!(!c.fresh(1), "the late image is dropped");
        assert!(c.fresh(3));
        assert!(c.fresh(0) && c.fresh(0), "an older peer: never dropped");
    }

    /// macOS reads back what it stored in another form: that form's hash suppresses the echo.
    #[tokio::test]
    async fn applied_image_is_remembered_as_read_back() {
        struct Lossy(Mem);
        impl Clipboard for Lossy {
            fn get_text(&self) -> Option<String> {
                self.0.get_text()
            }
            fn set_text(&self, t: &str) -> bool {
                self.0.set_text(t)
            }
            fn get_image(&self) -> Option<Option<ClipImage>> {
                self.0.get_image()
            }
            fn set_image(&self, i: &ClipImage) -> bool {
                let mut i = i.clone();
                i.rgba.iter_mut().for_each(|b| *b /= 2); // "premultiplied"
                self.0.set_image(&i)
            }
        }
        let m = Arc::new(Lossy(Mem::default()));
        let mut c = ClipSync::new(m.clone());
        c.images = true;
        c.baseline().await;
        assert!(c.apply(Clip::Png(encode_png(&img(9)).unwrap())).await);
        assert_ne!(m.get_image(), Some(Some(img(9))));
        assert_eq!(c.poll().await, None, "the read-back form is not sent back");
    }

    #[tokio::test]
    async fn failed_image_read_defers_the_baseline() {
        let m = Arc::new(Mem::default());
        m.set_image(&img(0)); // the pre-session screenshot
        m.image_err.store(true, SeqCst); // its first read fails, the text read ("") works
        let mut c = ClipSync::new(m.clone());
        c.images = true;
        c.baseline().await;
        assert_eq!(c.poll().await, None);
        m.image_err.store(false, SeqCst);
        assert_eq!(c.poll().await, None, "the first good read is the baseline");
        assert_eq!(c.poll().await, None, "the pre-session image never crosses");
        m.set_image(&img(1));
        assert!(matches!(c.poll().await, Some(Clip::Png(_))));
    }

    #[tokio::test]
    async fn unchanged_change_count_skips_the_read() {
        let m = Arc::new(Mem {
            counted: true,
            ..Mem::default()
        });
        m.set_text("before");
        let mut c = ClipSync::new(m.clone());
        c.baseline().await;
        m.put(Local::Text("same count".into()));
        assert_eq!(c.poll().await, None, "same count: not read");
        m.set_text("new");
        assert_eq!(c.poll().await, text("new"));
        assert!(c.apply(Clip::Text("peer".into())).await);
        assert_eq!(c.poll().await, None, "applied: re-read once, same hash");
    }

    fn img(seed: u8) -> ClipImage {
        let rgba = (0..3 * 2 * 4).map(|i| seed.wrapping_add(i)).collect();
        ClipImage {
            width: 3,
            height: 2,
            rgba,
        }
    }

    fn text(t: &str) -> Option<Clip> {
        Some(Clip::Text(t.into()))
    }

    #[tokio::test]
    async fn unreadable_at_baseline_never_sends_older_text() {
        let m = Arc::new(Mem::default());
        let mut c = ClipSync::new(m.clone());
        c.baseline().await; // read fails
        m.set_text("copied before the grant");
        assert_eq!(
            c.poll().await,
            None,
            "first successful read is the baseline"
        );
        assert_eq!(c.poll().await, None);
        m.set_text("new");
        assert_eq!(c.poll().await, text("new"));
    }

    #[tokio::test]
    async fn only_changes_cross_and_applied_text_is_not_echoed() {
        let m = Arc::new(Mem::default());
        m.set_text("password copied before the session");
        let mut c = ClipSync::new(m.clone());
        c.baseline().await;
        assert_eq!(c.poll().await, None);
        m.set_text("hello");
        assert_eq!(c.poll().await, text("hello"));
        assert_eq!(c.poll().await, None);
        assert!(c.apply(Clip::Text("from peer".into())).await);
        assert_eq!(m.get_text().as_deref(), Some("from peer"));
        assert_eq!(c.poll().await, None, "applied text must not be sent back");
        m.set_text(&"x".repeat(CLIPBOARD_BYTES + 1));
        assert_eq!(c.poll().await, None, "over the limit is never sent");
        m.set_text("");
        assert_eq!(c.poll().await, None);
    }

    #[tokio::test]
    async fn images_follow_baseline_echo_and_last_change_wins() {
        let m = Arc::new(Mem::default());
        m.set_image(&img(0)); // copied before the grant
        let mut c = ClipSync::new(m.clone());
        c.images = true;
        c.baseline().await;
        assert_eq!(c.poll().await, None, "an image from before the grant stays");
        m.set_image(&img(1));
        let Some(Clip::Png(p)) = c.poll().await else {
            panic!("a new image crosses as PNG")
        };
        assert_eq!(decode_png(&p), Some(img(1)), "lossless round trip");
        assert_eq!(c.poll().await, None);

        // peer image applied: on the clipboard, not sent back
        let peer = encode_png(&img(2)).unwrap();
        assert!(c.apply(Clip::Png(peer)).await);
        assert_eq!(m.get_image(), Some(Some(img(2))));
        assert_eq!(c.poll().await, None, "applied image must not be sent back");

        // text copied after an image wins, and an image after text
        m.set_text("after");
        assert_eq!(c.poll().await, text("after"));
        m.set_image(&img(3));
        assert!(matches!(c.poll().await, Some(Clip::Png(_))));

        // a garbage "PNG" from the peer is dropped, the clipboard is unchanged
        assert!(!c.apply(Clip::Png(b"not a png".to_vec())).await);
        assert_eq!(m.get_image(), Some(Some(img(3))));
    }

    #[tokio::test]
    async fn text_only_peer_never_gets_images() {
        let m = Arc::new(Mem::default());
        let mut c = ClipSync::new(m.clone()); // images off: an older peer
        c.baseline().await;
        m.set_image(&img(1));
        assert_eq!(c.poll().await, None);
        m.set_text("t");
        assert_eq!(c.poll().await, text("t"));
    }

    #[tokio::test]
    async fn oversized_images_are_skipped_once() {
        let m = Arc::new(Mem::default());
        let mut c = ClipSync::new(m.clone());
        c.images = true;
        c.baseline().await;
        // over the pixel count: rejected before any work (the buffer is never looked at)
        let huge = ClipImage {
            width: 7680 * 4320 + 1,
            height: 1,
            rgba: vec![],
        };
        m.set_image(&huge);
        assert_eq!(c.poll().await, None);
        assert_eq!(c.poll().await, None, "not retried every poll");
        assert!(!fits(0, 1) && fits(7680, 4320) && !fits(7681, 4320));
    }

    #[test]
    fn bomb_header_is_rejected_before_decoding() {
        // a valid header for 100000 × 100000 with no pixel data
        let mut out = Vec::new();
        let mut e = png::Encoder::new(&mut out, 100_000, 100_000);
        e.set_color(png::ColorType::Rgba);
        drop(e.write_header().unwrap());
        assert!(!png_fits(&out));
        assert_eq!(decode_png(&out), None);
        assert!(png_fits(&encode_png(&img(0)).unwrap()));
        assert!(!png_fits(b"\x89PNG"));
    }

    #[test]
    fn gray_alpha_png_decodes_to_rgba() {
        let mut out = Vec::new();
        let mut e = png::Encoder::new(&mut out, 1, 1);
        e.set_color(png::ColorType::GrayscaleAlpha);
        let mut w = e.write_header().unwrap();
        w.write_image_data(&[7, 9]).unwrap();
        w.finish().unwrap();
        let i = decode_png(&out).unwrap();
        assert_eq!(i.rgba, vec![7, 7, 7, 9]);
    }

    #[tokio::test]
    async fn native_files_win_over_accompanying_text_and_suppress_echo() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("pre.txt");
        let b = d.path().join("copied.txt");
        std::fs::write(&a, b"before").unwrap();
        std::fs::write(&b, b"hello").unwrap();

        let m = Arc::new(Mem::default());
        m.set_files(std::slice::from_ref(&a));

        // 0.1.15 peer (`files == false`): ignores native file list, reads accompanying text
        let mut legacy = ClipSync::new(m.clone());
        legacy.baseline().await;
        m.set_files(std::slice::from_ref(&b));
        assert_eq!(legacy.poll().await, text(&b.to_string_lossy()));

        // Negotiated `files == true`: native file list wins over accompanying text
        m.set_files(std::slice::from_ref(&a));
        let mut c = ClipSync::new(m.clone());
        c.files = true;
        c.baseline().await;
        assert_eq!(c.poll().await, None, "pre-session files stay");
        m.set_files(std::slice::from_ref(&b));
        assert_eq!(c.poll().await, Some(Clip::Files(vec![b.clone()])));
        assert_eq!(
            c.next_seq(),
            1,
            "files advance shared sequence even without images"
        );
        assert_eq!(c.poll().await, None);

        // Applied staged paths (even if canonicalized on read-back) are not echoed back
        struct Canon(Mem, Mutex<Option<PathBuf>>);
        impl Clipboard for Canon {
            fn get_text(&self) -> Option<String> {
                self.0.get_text()
            }
            fn set_text(&self, t: &str) -> bool {
                self.0.set_text(t)
            }
            fn get_files(&self) -> Option<Option<Vec<PathBuf>>> {
                self.0.get_files()
            }
            fn set_files(&self, f: &[PathBuf]) -> bool {
                let canon: Vec<_> = f.iter().map(|p| p.canonicalize().unwrap()).collect();
                if let Some(other) = self.1.lock().unwrap().take() {
                    // Another application replaced the selection before the OS read-back.
                    return self.0.set_files(&[other]);
                }
                self.0.set_files(&canon)
            }
        }
        let mc = Arc::new(Canon(Mem::default(), Mutex::default()));
        let mut cc = ClipSync::new(mc.clone());
        cc.files = true;
        cc.baseline().await;
        let non_canon = d.path().join(".").join("copied.txt");
        let (published, guard) = cc.apply_staged_files(vec![non_canon]).await;
        assert!(published);
        let guard = guard.expect("the normalized staged root is still the same file");
        assert!(cc.guard_intact(&guard, true).await);
        mc.set_files(std::slice::from_ref(&a));
        assert!(!cc.guard_intact(&guard, true).await);
        mc.set_files(std::slice::from_ref(&b));
        assert_eq!(cc.poll().await, None, "read-back canonical path suppressed");
        *mc.1.lock().unwrap() = Some(a);
        assert_eq!(cc.apply_staged_files(vec![b]).await, (true, None));
    }

    #[tokio::test]
    async fn modifying_pre_session_or_copied_files_on_disk_never_triggers_reupload() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("notes.txt");
        let dir = d.path().join("project");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&file, b"v1").unwrap();

        let m = Arc::new(Mem::default());
        m.set_files(&[file.clone(), dir.clone()]);
        let mut c = ClipSync::new(m);
        c.files = true;
        c.baseline().await;
        let g = c.capture_guard().await.expect("guard");

        // Mutate file contents/size and directory mtime on disk without copying again
        std::fs::write(&file, b"much longer updated contents v2").unwrap();
        std::fs::write(dir.join("added.rs"), b"fn main() {}").unwrap();

        assert_eq!(
            c.poll().await,
            None,
            "disk edits must never upload pre-session files"
        );
        assert!(
            c.guard_intact(&g, true).await,
            "disk edits must not trip incoming batch guard"
        );
    }

    #[tokio::test]
    async fn invalid_native_file_selection_never_touches_disk_or_falls_back_to_text() {
        let m = Arc::new(Mem::default());
        let mut c = ClipSync::new(m.clone());
        c.files = true;
        c.baseline().await;

        // Relative path in native file list + accompanying text
        m.put(Local::InvalidFiles(vec![PathBuf::from("relative/doc.txt")]));
        assert_eq!(c.poll().await, None);

        // Empty sentinel (used by macOS adapter for non-local URL host) + accompanying text
        m.put(Local::InvalidFiles(Vec::new()));
        assert_eq!(c.poll().await, None);
    }

    #[test]
    fn cancelled_directory_assemblies_still_consume_their_rate_budget() {
        let mut c = ClipSync::new(Arc::new(Mem::default()));
        let now = std::time::Instant::now();
        assert!(!c.admit_batch(0, now));
        for seq in 1..=4 {
            assert!(c.admit_batch(seq, now));
            assert!(!c.admit_batch(seq, now), "stale assembly");
        }
        assert!(!c.admit_batch(5, now), "cancelled before the final frame");
        let later = now + std::time::Duration::from_secs(1);
        assert!(c.admit_batch(6, later));
        assert!(!c.admit_batch(4, later), "stale after burst expiry");
    }

    #[tokio::test]
    async fn clip_guard_handles_transient_unreadable_change_count_and_fresh_batch_rules() {
        let m = Arc::new(Mem {
            counted: true,
            ..Default::default()
        });
        m.set_text("local initial");
        let mut c = ClipSync::new(m.clone());
        c.files = true;

        assert!(!c.fresh_batch(0), "ClipboardFiles seq 0 must be rejected");
        assert!(c.fresh_batch(2));
        assert!(!c.fresh_batch(2), "duplicate seq rejected");
        assert!(!c.fresh_batch(1), "stale seq rejected");

        let g = c.capture_guard().await.expect("guard");
        assert!(c.guard_intact(&g, false).await);
        assert!(c.guard_intact(&g, true).await);

        // Simulate transient clipboard open failure on another app while change_count is unavailable
        let m2 = Arc::new(Mem::default());
        m2.set_text("stay");
        let c2 = ClipSync::new(m2.clone());
        let g2 = c2.capture_guard().await.expect("guard");
        *m2.c.lock().unwrap() = None;
        assert!(
            c2.guard_intact(&g2, false).await,
            "transient read failure during poll must not abort batch"
        );
        assert!(
            !c2.guard_intact(&g2, true).await,
            "unreadable clipboard at publication must fail closed"
        );
        assert!(c2.capture_guard().await.is_none());

        // Bumping change_count immediately invalidates guard
        m.set_text("user copied locally");
        assert!(!c.guard_intact(&g, false).await);
        assert!(!c.guard_intact(&g, true).await);
    }
}
