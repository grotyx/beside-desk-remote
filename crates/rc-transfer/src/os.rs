//! OS clipboard via arboard (X11 / Win32 / AppKit), with native Win32 ownership + copy-effect
//! file publication and macOS NSURL authority validation.

use rc_core::{ClipImage, Clipboard};
use std::path::PathBuf;
use std::sync::Mutex;

/// Opened on first use, so a session without clipboard permission never touches the clipboard.
/// Kept open: on X11 the process serves data it set only while the handle lives.
#[derive(Default)]
pub struct OsClipboard(Mutex<Option<arboard::Clipboard>>);

impl OsClipboard {
    pub fn new() -> Self {
        Self::default()
    }

    fn with<R>(&self, f: impl FnOnce(&mut arboard::Clipboard) -> Option<R>) -> Option<R> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            *g = arboard::Clipboard::new().ok();
        }
        f(g.as_mut()?)
    }
}

/// True only for local file URL authorities (`None`, `""`, or `"localhost"`).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn is_local_url_host(host: Option<&str>) -> bool {
    host.is_none_or(|h| h.is_empty() || h.eq_ignore_ascii_case("localhost"))
}

/// Strips a Windows `\\?\X:\` verbatim-disk prefix to plain DOS `X:\`, leaving `\\?\UNC\...` and
/// device/volume namespaces untouched so `plain_local_path` rejects non-drive paths.
#[cfg(any(windows, test))]
fn strip_win_verbatim_disk_u16(wide: &[u16]) -> Option<&[u16]> {
    let prefix = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    if wide.starts_with(&prefix)
        && wide
            .get(4)
            .is_some_and(|c| u8::try_from(*c).is_ok_and(|b| b.is_ascii_alphabetic()))
        && wide.get(5) == Some(&(b':' as u16))
        && wide.get(6) == Some(&(b'\\' as u16))
    {
        Some(&wide[4..])
    } else {
        None
    }
}

/// Encodes a Win32 `CF_HDROP` buffer (`20-byte DROPFILES` header with `fWide = 1`, NUL-terminated
/// UTF-16LE paths, and a trailing NUL) plus the 4-byte `DROPEFFECT_COPY` (`1u32`) payload.
#[cfg(any(windows, test))]
pub(crate) fn encode_cf_hdrop(wide_paths: &[Vec<u16>]) -> Option<(Vec<u8>, [u8; 4])> {
    const HEADER_BYTES: usize = 20; // sizeof(DROPFILES): pFiles(4) + pt(8) + fNC(4) + fWide(4)
    if wide_paths.is_empty() {
        return None;
    }
    let mut u16_units = 1usize; // final trailing NUL
    for p in wide_paths {
        if p.is_empty() || p.contains(&0) {
            return None;
        }
        u16_units = u16_units.checked_add(p.len() + 1)?;
    }
    let total = HEADER_BYTES.checked_add(u16_units.checked_mul(2)?)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(HEADER_BYTES as u32).to_le_bytes()); // pFiles = 20
    out.extend_from_slice(&0i32.to_le_bytes()); // pt.x
    out.extend_from_slice(&0i32.to_le_bytes()); // pt.y
    out.extend_from_slice(&0i32.to_le_bytes()); // fNC = FALSE
    out.extend_from_slice(&1i32.to_le_bytes()); // fWide = TRUE (UTF-16LE)
    for p in wide_paths {
        for &ch in p {
            out.extend_from_slice(&ch.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    Some((out, 1u32.to_le_bytes()))
}

#[cfg(windows)]
#[allow(unsafe_code)] // Win32 clipboard ownership + CF_HDROP + Preferred DropEffect FFI
mod win_clip {
    use super::{encode_cf_hdrop, strip_win_verbatim_disk_u16};
    use std::ffi::OsString;
    use std::fs::OpenOptions;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::ptr::{copy_nonoverlapping, null_mut};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, GetFinalPathNameByHandleW,
        VOLUME_NAME_DOS,
    };
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GHND, GlobalAlloc, GlobalLock, GlobalUnlock};
    use windows_sys::Win32::System::Ole::CF_HDROP;

    fn wide_dos_path(p: &Path) -> Option<Vec<u16>> {
        if !crate::fsx::plain_local_path(p) {
            return None;
        }
        let meta = std::fs::symlink_metadata(p).ok()?;
        let ft = meta.file_type();
        if ft.is_symlink() || !(ft.is_file() || ft.is_dir()) {
            return None;
        }
        let f = OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(p)
            .ok()?;
        let raw = f.as_raw_handle() as HANDLE;
        // SAFETY: first call with null buffer queries required length including NUL.
        let need = unsafe { GetFinalPathNameByHandleW(raw, null_mut(), 0, VOLUME_NAME_DOS) };
        if need == 0 {
            return None;
        }
        let mut buf = vec![0u16; need as usize];
        // SAFETY: `buf` has `need` UTF-16 elements.
        let got =
            unsafe { GetFinalPathNameByHandleW(raw, buf.as_mut_ptr(), need, VOLUME_NAME_DOS) };
        if got == 0 || got as usize >= buf.len() {
            return None;
        }
        buf.truncate(got as usize);
        // Strip extended-length `\\?\C:\` prefix to standard DOS `C:\` for Explorer CF_HDROP.
        let prefix = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
        let stripped = if let Some(dos) = strip_win_verbatim_disk_u16(&buf) {
            dos.to_vec()
        } else if buf.starts_with(&prefix) {
            return None; // `\\?\UNC\...` or volume GUID: never publish non-drive paths
        } else {
            buf
        };
        (!stripped.is_empty() && !stripped.contains(&0)).then_some(stripped)
    }

    pub(super) fn normalize_dos_path(p: PathBuf) -> PathBuf {
        let wide: Vec<u16> = p.as_os_str().encode_wide().collect();
        match strip_win_verbatim_disk_u16(&wide) {
            Some(dos) => PathBuf::from(OsString::from_wide(dos)),
            None => p,
        }
    }

    /// Caller must hold the open clipboard after `EmptyClipboard()`.
    unsafe fn put_global_bytes(format: u32, bytes: &[u8]) -> bool {
        // SAFETY: GHND allocates zero-initialized movable memory required by SetClipboardData.
        let hmem: HGLOBAL = unsafe { GlobalAlloc(GHND, bytes.len()) };
        if hmem.is_null() {
            return false;
        }
        // SAFETY: `hmem` was just allocated with `bytes.len()` bytes.
        let dst = unsafe { GlobalLock(hmem) }.cast::<u8>();
        if dst.is_null() {
            // SAFETY: `hmem` has not been transferred to the clipboard.
            unsafe {
                let _ = GlobalFree(hmem);
            }
            return false;
        }
        // SAFETY: `bytes.as_ptr()` and `dst` are valid non-overlapping regions of `bytes.len()`
        // bytes, and `hmem` is currently locked once.
        unsafe {
            copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
            let _ = GlobalUnlock(hmem);
        }
        // SAFETY: clipboard is open and owned by us; on success the system owns `hmem`.
        let placed = unsafe { SetClipboardData(format, hmem as HANDLE) };
        if placed.is_null() {
            // SAFETY: SetClipboardData failed, so ownership of `hmem` stayed with us.
            unsafe {
                let _ = GlobalFree(hmem);
            }
            return false;
        }
        true
    }

    struct OpenGuard;
    impl Drop for OpenGuard {
        fn drop(&mut self) {
            // SAFETY: paired with a successful OpenClipboard.
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    pub(super) fn set_files(files: &[PathBuf], current: impl FnOnce() -> bool) -> Option<u32> {
        use windows_sys::Win32::System::DataExchange::{
            GetClipboardOwner, GetClipboardSequenceNumber,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, HWND_MESSAGE,
        };
        struct Owner(windows_sys::Win32::Foundation::HWND);
        impl Drop for Owner {
            fn drop(&mut self) {
                // SAFETY: this function created the window on the current thread.
                unsafe {
                    DestroyWindow(self.0);
                }
            }
        }
        let wide: Option<Vec<Vec<u16>>> = files.iter().map(|p| wide_dos_path(p)).collect();
        let (hdrop, drop_effect) = wide.as_deref().and_then(encode_cf_hdrop)?;
        // EmptyClipboard needs a non-null owner for the subsequent SetClipboardData calls.
        // A message-only system STATIC lives on this worker until all formats are rendered.
        // SAFETY: STATIC is a system class, and no caller-owned pointers are retained.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                windows_sys::core::w!("STATIC"),
                std::ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                null_mut(),
                null_mut(),
                std::ptr::null(),
            )
        };
        if hwnd.is_null() {
            return None;
        }
        let owner = Owner(hwnd);
        let mut opened = false;
        for attempt in 0..=5 {
            // SAFETY: owner is a live window on this thread.
            if unsafe { OpenClipboard(owner.0) } != 0 {
                opened = true;
                break;
            }
            if attempt < 5 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        if !opened {
            return None;
        }
        let guard = OpenGuard;
        if !current() {
            return None;
        }
        // SAFETY: clipboard is open; EmptyClipboard clears all stale formats (`Shell IDList Array`,
        // `DROPEFFECT_MOVE`, text, images) and takes ownership for `SetClipboardData`.
        if unsafe { EmptyClipboard() } == 0 {
            return None;
        }
        // SAFETY: clipboard is open and emptied above; `hdrop` is a valid `DROPFILES` buffer.
        if unsafe { !put_global_bytes(u32::from(CF_HDROP), &hdrop) } {
            return None;
        }
        let fmt_name: Vec<u16> = "Preferred DropEffect\0".encode_utf16().collect();
        // SAFETY: NUL-terminated wide format name.
        let effect_fmt = unsafe { RegisterClipboardFormatW(fmt_name.as_ptr()) };
        // SAFETY: clipboard is open and owned by us; `drop_effect` is 4-byte `DROPEFFECT_COPY`.
        if effect_fmt == 0 || unsafe { !put_global_bytes(effect_fmt, &drop_effect) } {
            // SAFETY: clipboard is still open; clear partial `CF_HDROP` on failure.
            let _ = unsafe { EmptyClipboard() };
            return None;
        }
        drop(guard);
        // The sequence may advance on close. Reject a competing publisher before returning
        // its sequence as if it represented our files. All formats above are rendered eagerly.
        // SAFETY: both queries take no arguments and the owner window is still live.
        let (seq, current_owner) = unsafe { (GetClipboardSequenceNumber(), GetClipboardOwner()) };
        (current_owner == owner.0 && seq != 0).then_some(seq)
    }
}

#[cfg(windows)]
impl OsClipboard {
    /// Compare the clipboard sequence and interactive logon while holding the clipboard lock.
    #[allow(unsafe_code)]
    pub fn publish_console_drop(
        paths: &[PathBuf],
        expected: u32,
        same_logon: impl FnOnce() -> bool,
    ) -> Option<u32> {
        if paths.is_empty() || paths.iter().any(|p| !crate::fsx::plain_local_path(p)) {
            return None;
        }
        win_clip::set_files(paths, || {
            // SAFETY: the sequence query takes no arguments.
            same_logon()
                && unsafe { windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber() }
                    == expected
        })
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)] // NSPasteboard / NSURL Objective-C calls for authority validation
mod mac_clip {
    use super::is_local_url_host;
    use objc2::ClassType;
    use objc2::rc::autoreleasepool;
    use objc2::runtime::AnyObject;
    use objc2_app_kit::{NSPasteboard, NSPasteboardURLReadingFileURLsOnlyKey};
    use objc2_foundation::{NSArray, NSDictionary, NSNumber, NSURL};
    use std::path::PathBuf;

    pub(super) fn change_count() -> Option<u64> {
        let n = NSPasteboard::generalPasteboard().changeCount();
        u64::try_from(n).ok()
    }

    pub(super) fn get_files() -> Option<Option<Vec<PathBuf>>> {
        autoreleasepool(|_| {
            let pb = NSPasteboard::generalPasteboard();
            let classes = NSArray::from_slice(&[NSURL::class()]);
            let val = NSNumber::new_bool(true);
            let val_any: &AnyObject = val.as_ref();
            // SAFETY: NSPasteboardURLReadingFileURLsOnlyKey is a valid AppKit extern constant.
            let key = unsafe { NSPasteboardURLReadingFileURLsOnlyKey };
            let opts = NSDictionary::from_slices(&[key], &[val_any]);
            // SAFETY: `classes` contains `NSURL` (conforms to NSPasteboardReading) and `opts`
            // holds `NSPasteboardURLReadingFileURLsOnlyKey`.
            let objs = unsafe { pb.readObjectsForClasses_options(&classes, Some(&opts)) };
            let Some(objs) = objs else {
                return Some(None);
            };
            if objs.is_empty() {
                return Some(None);
            }
            let mut out = Vec::with_capacity(objs.len());
            for obj in objs.iter() {
                let Ok(url) = obj.downcast::<NSURL>() else {
                    return Some(Some(vec![PathBuf::new()]));
                };
                let host = url.host().map(|h| h.to_string());
                if !is_local_url_host(host.as_deref()) {
                    // Remote file URL authority (e.g. file://server/share): mark as an invalid
                    // native file selection so ClipSync neither accesses it nor falls back to text.
                    return Some(Some(vec![PathBuf::new()]));
                }
                let Some(path) = url.path().map(|p| PathBuf::from(p.to_string())) else {
                    return Some(Some(vec![PathBuf::new()]));
                };
                out.push(path);
            }
            Some((!out.is_empty()).then_some(out))
        })
    }
}

impl Clipboard for OsClipboard {
    fn get_text(&self) -> Option<String> {
        // empty or not text is a successful read; other errors (e.g. Windows: another process has
        // the clipboard open) are None, so ClipSync takes no baseline from them
        self.with(|c| match c.get_text() {
            Ok(t) => Some(t),
            Err(arboard::Error::ContentNotAvailable) => Some(String::new()),
            Err(_) => None,
        })
    }

    fn set_text(&self, text: &str) -> bool {
        self.with(|c| c.set_text(text).ok()).is_some()
    }

    fn get_image(&self) -> Option<Option<ClipImage>> {
        // no image format is a successful read; other errors defer the baseline (like get_text)
        self.with(|c| match c.get_image() {
            Ok(i) => Some(Some(ClipImage {
                width: i.width as u32,
                height: i.height as u32,
                rgba: i.bytes.into_owned(),
            })),
            Err(arboard::Error::ContentNotAvailable) => Some(None),
            Err(_) => None,
        })
    }

    #[cfg(windows)]
    #[allow(unsafe_code)] // user32 FFI, no arguments
    fn change_count(&self) -> Option<u64> {
        // SAFETY: no arguments; 0 = no window station access (then every poll reads)
        let n = unsafe { windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber() };
        (n != 0).then_some(n.into())
    }

    #[cfg(target_os = "macos")]
    fn change_count(&self) -> Option<u64> {
        mac_clip::change_count()
    }

    fn set_image(&self, i: &ClipImage) -> bool {
        let data = arboard::ImageData {
            width: i.width as usize,
            height: i.height as usize,
            bytes: std::borrow::Cow::Borrowed(&i.rgba),
        };
        self.with(|c| c.set_image(data).ok()).is_some()
    }

    fn get_files(&self) -> Option<Option<Vec<PathBuf>>> {
        #[cfg(target_os = "macos")]
        {
            mac_clip::get_files()
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.with(|c| match c.get().file_list() {
                Ok(f) if f.is_empty() => Some(None),
                Ok(f) => {
                    #[cfg(windows)]
                    let f = f.into_iter().map(win_clip::normalize_dos_path).collect();
                    Some(Some(f))
                }
                Err(arboard::Error::ContentNotAvailable | arboard::Error::ConversionFailure) => {
                    Some(None)
                }
                Err(_) => None,
            })
        }
    }

    fn set_files(&self, files: &[PathBuf]) -> bool {
        if files.is_empty() || files.iter().any(|p| !crate::fsx::plain_local_path(p)) {
            return false;
        }
        #[cfg(windows)]
        {
            win_clip::set_files(files, || true).is_some()
        }
        #[cfg(not(windows))]
        {
            self.with(|c| c.set().file_list(files).ok()).is_some()
        }
    }

    fn supports_files(&self) -> bool {
        #[cfg(any(windows, target_os = "macos"))]
        {
            true
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn win32_hdrop_payload_layout_and_url_host_validation() {
        let a: Vec<u16> = "C:\\stage\\a.txt".encode_utf16().collect();
        let b: Vec<u16> = "C:\\stage\\dir".encode_utf16().collect();
        let (hdrop, effect) = encode_cf_hdrop(&[a.clone(), b.clone()]).unwrap();
        assert_eq!(effect, 1u32.to_le_bytes(), "DROPEFFECT_COPY = 1");
        assert_eq!(u32::from_le_bytes(hdrop[0..4].try_into().unwrap()), 20);
        assert_eq!(i32::from_le_bytes(hdrop[16..20].try_into().unwrap()), 1);
        let tail_u16: Vec<u16> = hdrop[20..]
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        let mut expected = a;
        expected.push(0);
        expected.extend_from_slice(&b);
        expected.push(0);
        expected.push(0);
        assert_eq!(tail_u16, expected);

        assert!(encode_cf_hdrop(&[]).is_none());
        assert!(encode_cf_hdrop(&[vec![]]).is_none());
        assert!(encode_cf_hdrop(&[vec![b'a' as u16, 0]]).is_none());

        assert!(is_local_url_host(None));
        assert!(is_local_url_host(Some("")));
        assert!(is_local_url_host(Some("localhost")));
        assert!(is_local_url_host(Some("LOCALHOST")));
        assert!(!is_local_url_host(Some("fileserver.local")));
        assert!(!is_local_url_host(Some("10.0.0.5")));

        let verb_disk: Vec<u16> = r"\\?\C:\stage\a.txt".encode_utf16().collect();
        let plain_disk: Vec<u16> = r"C:\stage\a.txt".encode_utf16().collect();
        let verb_unc: Vec<u16> = r"\\?\UNC\server\share\a.txt".encode_utf16().collect();
        let verb_vol: Vec<u16> = r"\\?\Volume{1234}\a.txt".encode_utf16().collect();
        assert_eq!(
            strip_win_verbatim_disk_u16(&verb_disk),
            Some(plain_disk.as_slice())
        );
        assert_eq!(strip_win_verbatim_disk_u16(&plain_disk), None);
        assert_eq!(strip_win_verbatim_disk_u16(&verb_unc), None);
        assert_eq!(strip_win_verbatim_disk_u16(&verb_vol), None);
    }

    #[test]
    fn os_clipboard_file_list_round_trip_and_survives_session_drop() {
        // Opt-in only (`RC_OS_CLIPBOARD_TESTS=1`): plain `cargo test` must never overwrite a user's
        // live desktop clipboard on Windows, macOS, or Linux.
        if std::env::var_os("RC_OS_CLIPBOARD_TESTS").as_deref() != Some(std::ffi::OsStr::new("1")) {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("한글 공백 %20.txt");
        let b = d.path().join("empty-folder");
        std::fs::write(&a, b"hi").unwrap();
        std::fs::create_dir(&b).unwrap();
        let process_cb = Arc::new(OsClipboard::new());
        if process_cb.get_text().is_none() {
            return; // no display server in this environment
        }
        let want_canon = vec![a.canonicalize().unwrap(), b.canonicalize().unwrap()];
        {
            // Production callers pass plain non-canonicalized `<paths.data>/clip/...` paths.
            let session_cb = process_cb.clone();
            assert!(session_cb.set_files(&[a, b]));
        }
        // Independent reader sees selection even after the session clone dropped
        let reader = OsClipboard::new();
        let got = reader.get_files().expect("read ok").expect("has files");
        for p in &got {
            assert!(crate::fsx::plain_local_path(p), "not plain local: {p:?}");
            #[cfg(windows)]
            assert!(
                !p.to_string_lossy().starts_with(r"\\?\"),
                "Windows CF_HDROP read-back must use plain DOS path, got {p:?}"
            );
        }
        let got_canon: Vec<PathBuf> = got.iter().map(|p| p.canonicalize().unwrap()).collect();
        assert_eq!(got_canon, want_canon);

        // Also accept `\\?\C:\...` verbatim disk paths in `set_files` and normalize to plain DOS.
        assert!(process_cb.set_files(&want_canon));
        let got2 = reader.get_files().expect("read ok").expect("has files");
        #[cfg(windows)]
        for p in &got2 {
            assert!(!p.to_string_lossy().starts_with(r"\\?\"));
        }
        let got2_canon: Vec<PathBuf> = got2.iter().map(|p| p.canonicalize().unwrap()).collect();
        assert_eq!(got2_canon, want_canon);

        assert!(process_cb.set_text("plain text"));
        assert_eq!(reader.get_files(), Some(None));
        assert!(!process_cb.set_files(&[]));
        assert!(!process_cb.set_files(&[PathBuf::from("relative/path.txt")]));
    }
}
