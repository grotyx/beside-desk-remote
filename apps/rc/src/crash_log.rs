use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;

const LOG_LIMIT: u64 = 256 * 1024;
const RECORD_LIMIT: u64 = 16 * 1024;
static DESTINATION: OnceLock<(PathBuf, &'static str)> = OnceLock::new();

pub fn install() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some((data, role)) = DESTINATION.get()
            && let Ok(mut log) = open(data)
        {
            let thread = std::thread::current();
            // Panic payloads and thread names can contain arbitrary user data. A thread ID
            // identifies the crashing thread without persisting either string.
            let _ = writeln!(
                log,
                "\n{:?} version={} role={} thread={:?}\nmessage={}",
                SystemTime::now(),
                rc::update::VERSION,
                role,
                thread.id(),
                message(info.payload()),
            );
            if let Some(location) = info.location() {
                let _ = writeln!(log, "location={location}");
            }
            let _ = writeln!(log, "backtrace:");
            stack::write(&mut log);
        }
        default(info);
    }));
}

/// Keep a fixed diagnostic category for familiar Rust panics, without logging any payload text.
fn message(payload: &(dyn std::any::Any + Send)) -> &'static str {
    let message = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied());
    match message {
        Some(s) if s.starts_with("index out of bounds:") => "index out of bounds",
        Some(s) if s.starts_with("attempt to ") && s.ends_with(" with overflow") => {
            "arithmetic overflow"
        }
        Some(s) if s.starts_with("called `Option::unwrap()` on a `None` value") => "missing value",
        Some(s) if s.starts_with("called `Result::unwrap()` on an `Err` value") => {
            "unexpected error"
        }
        _ => "[redacted]",
    }
}

pub fn destination(paths: &rc_store::Paths, role: &'static str) {
    let _ = DESTINATION.set((paths.data.clone(), role));
}

fn open(data: &Path) -> io::Result<LimitedLog> {
    std::fs::create_dir_all(data)?;
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(data.join("crash.log"))?;
    // Never wait for another panicking thread or process.
    file.try_lock()?;
    if file.metadata()?.len() > LOG_LIMIT - RECORD_LIMIT {
        file.set_len(0)?;
    }
    file.seek(SeekFrom::End(0))?;
    Ok(LimitedLog(file, RECORD_LIMIT))
}

struct LimitedLog(File, u64);

impl Write for LimitedLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.0.write(&bytes[..bytes.len().min(self.1 as usize)])?;
        self.1 -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

// Capture into a fixed array. std::backtrace collects every frame before formatting, so
// bounding just the written bytes would still allow allocation proportional to stack depth.
#[allow(unsafe_code)]
mod stack {
    use std::ffi::c_void;
    use std::io::Write;
    use std::ptr;

    const MAX_FRAMES: usize = 64;
    type Frames = [*mut c_void; MAX_FRAMES];

    pub(super) fn write(log: &mut impl Write) {
        let mut frames = [ptr::null_mut(); MAX_FRAMES];
        let len = capture(&mut frames);
        for (i, frame) in frames.into_iter().take(len).enumerate() {
            let pc = frame as usize;
            let base = image_base(frame);
            let _ = writeln!(
                log,
                "#{i:02} pc={pc:#x} image={base:#x} offset={:#x}",
                pc.saturating_sub(base)
            );
        }
        if len == 0 {
            let _ = writeln!(log, "[unavailable]");
        }
    }

    #[cfg(windows)]
    fn capture(frames: &mut Frames) -> usize {
        use windows_sys::Win32::System::Diagnostics::Debug::RtlCaptureStackBackTrace;
        // SAFETY: the output buffer can hold MAX_FRAMES addresses. The hash is optional.
        unsafe {
            RtlCaptureStackBackTrace(0, MAX_FRAMES as u32, frames.as_mut_ptr(), ptr::null_mut())
                as usize
        }
    }

    #[cfg(windows)]
    fn image_base(frame: *mut c_void) -> usize {
        use windows_sys::Win32::System::LibraryLoader::{
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            GetModuleHandleExW,
        };
        let mut module = ptr::null_mut();
        // SAFETY: FROM_ADDRESS treats the input as an address, and module is writable.
        unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                frame.cast(),
                &mut module,
            );
        }
        module as usize
    }

    #[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
    #[cfg_attr(target_os = "linux", link(name = "dl"))]
    unsafe extern "C" {
        fn backtrace(buffer: *mut *mut c_void, size: std::ffi::c_int) -> std::ffi::c_int;
        fn dladdr(address: *const c_void, result: *mut DlInfo) -> std::ffi::c_int;
    }

    #[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
    #[repr(C)]
    struct DlInfo {
        file: *const std::ffi::c_char,
        base: *mut c_void,
        symbol: *const std::ffi::c_char,
        symbol_address: *mut c_void,
    }

    #[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
    fn capture(frames: &mut Frames) -> usize {
        // SAFETY: the output buffer can hold MAX_FRAMES addresses.
        unsafe { backtrace(frames.as_mut_ptr(), MAX_FRAMES as std::ffi::c_int).max(0) as usize }
    }

    #[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
    fn image_base(frame: *mut c_void) -> usize {
        let mut info = std::mem::MaybeUninit::<DlInfo>::uninit();
        // SAFETY: dladdr looks up the address and initializes DlInfo on success.
        unsafe {
            if dladdr(frame, info.as_mut_ptr()) == 0 {
                0
            } else {
                info.assume_init().base as usize
            }
        }
    }

    #[cfg(not(any(
        windows,
        all(target_os = "linux", target_env = "gnu"),
        target_os = "macos"
    )))]
    fn capture(_: &mut Frames) -> usize {
        0
    }

    #[cfg(not(any(
        windows,
        all(target_os = "linux", target_env = "gnu"),
        target_os = "macos"
    )))]
    fn image_base(_: *mut c_void) -> usize {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(
        windows,
        all(target_os = "linux", target_env = "gnu"),
        target_os = "macos"
    ))]
    #[test]
    fn native_stack_trace_has_a_fixed_frame_limit() {
        let mut log = Vec::new();
        stack::write(&mut log);
        let log = String::from_utf8(log).unwrap();
        assert!(log.starts_with("#00 pc="));
        assert!(log.lines().count() <= 64);
    }

    #[test]
    fn crash_messages_only_emit_fixed_categories() {
        assert_eq!(message(&"clipboard: secret"), "[redacted]");
        assert_eq!(
            message(&"called `Result::unwrap()` on an `Err` value: secret"),
            "unexpected error"
        );
    }

    #[test]
    fn log_caps_records_and_rolls_over() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("crash.log");
        let record = vec![b'x'; RECORD_LIMIT as usize];
        for _ in 0..LOG_LIMIT / RECORD_LIMIT {
            let mut log = open(dir.path()).unwrap();
            log.write_all(&record).unwrap();
            assert!(log.write_all(b"extra").is_err());
        }
        assert_eq!(std::fs::metadata(&path).unwrap().len(), LOG_LIMIT);
        open(dir.path()).unwrap().write_all(b"new").unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"new");
    }
}
