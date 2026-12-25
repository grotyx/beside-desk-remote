use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};

const SAMPLE: Duration = Duration::from_secs(10 * 60);
const GUI_LOG_LIMIT: u64 = 256 * 1024;

pub fn set_gui_log(dir: &Path) {
    let path = dir.join("host-diagnostics.log");
    let lock = std::sync::Mutex::new(());
    set_log("gui-host", move |line| {
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = append_capped(&path, line);
    });
}

pub(crate) fn set_log(role: &'static str, write: impl Fn(&str) + Send + Sync + 'static) {
    let pid = std::process::id();
    rc_core::diagnostics::set_sink(move |line| {
        let unix_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        write(&format!("unix_s={unix_s} role={role} pid={pid} {line}"));
    });
}

fn append_capped(path: &Path, line: &str) -> io::Result<()> {
    let len = line.len() as u64 + 1;
    if len > GUI_LOG_LIMIT {
        return Ok(());
    }
    let mut file =
        rc_store::private_open(std::fs::OpenOptions::new().create(true).append(true)).open(path)?;
    if file.metadata()?.len() > GUI_LOG_LIMIT - len {
        // An append-only Windows handle cannot truncate.
        drop(file);
        file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)?;
    }
    writeln!(file, "{line}")
}

pub async fn watch_sessions<T: Send + Sync>(
    mut status: watch::Receiver<T>,
    active: impl Fn(&T) -> bool,
    queues: impl Fn() -> String,
) {
    while status.wait_for(&active).await.is_ok() {
        let mut due = tokio::time::Instant::now() + SAMPLE;
        loop {
            tokio::select! {
                changed = status.changed() => {
                    if changed.is_err() || !active(&status.borrow_and_update()) {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(due) => {
                    if !active(&status.borrow()) {
                        break;
                    }
                    due = tokio::time::Instant::now() + SAMPLE;
                    let queues = queues();
                    let _ = tokio::task::spawn_blocking(move || {
                        rc_core::diagnostics::log(&format!("memory {} {queues}", memory()));
                    }).await;
                }
            }
        }
    }
}

pub fn depth<T>(tx: &mpsc::WeakSender<T>) -> usize {
    tx.upgrade()
        .map_or(0, |tx| tx.max_capacity() - tx.capacity())
}

pub fn local_media_depths(media: &rc_host::LocalMedia) -> String {
    media
        .video_queue_depths()
        .map_or_else(String::new, |(frame, packets)| {
            format!("capture_queue={frame} packet_queue={packets}")
        })
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn memory() -> String {
    use windows_sys::Win32::System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
        Threading::{GetCurrentProcess, GetProcessHandleCount},
    };
    let mut stats = PROCESS_MEMORY_COUNTERS_EX {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        ..Default::default()
    };
    let mut handles = 0;
    // SAFETY: the process pseudo-handle is valid and both out buffers are writable.
    let (got_memory, got_handles) = unsafe {
        let process = GetCurrentProcess();
        (
            K32GetProcessMemoryInfo(process, (&raw mut stats).cast(), stats.cb) != 0,
            GetProcessHandleCount(process, &raw mut handles) != 0,
        )
    };
    let metric = |ok, value: usize| {
        if ok {
            value.to_string()
        } else {
            "unavailable".into()
        }
    };
    format!(
        "private_bytes={} rss_bytes={} handles={} mf_transform_opens={}",
        metric(got_memory, stats.PrivateUsage),
        metric(got_memory, stats.WorkingSetSize),
        metric(got_handles, handles as usize),
        rc_core::diagnostics::mf_transform_opens(),
    )
}

#[cfg(target_os = "linux")]
fn memory() -> String {
    let rss = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmRSS:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        });
    rss_field(rss)
}

#[cfg(target_os = "macos")]
fn memory() -> String {
    let rss = std::process::Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| std::str::from_utf8(&out.stdout).ok()?.trim().parse().ok());
    rss_field(rss)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rss_field(rss_kib: Option<u64>) -> String {
    rss_kib.and_then(|kib| kib.checked_mul(1024)).map_or_else(
        || "rss_bytes=unavailable".into(),
        |bytes| format!("rss_bytes={bytes}"),
    )
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn memory() -> String {
    "rss_bytes=unavailable".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn memory_sampling_runs_each_ten_minutes_only_during_sessions() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let (tx, rx) = watch::channel(false);
        let seen = Arc::new(AtomicUsize::new(0));
        let count = seen.clone();
        let (sampled, mut samples) = mpsc::unbounded_channel();
        let task = tokio::spawn(watch_sessions(
            rx,
            |active| *active,
            move || {
                count.fetch_add(1, Ordering::SeqCst);
                let _ = sampled.send(());
                String::new()
            },
        ));
        tokio::time::advance(SAMPLE).await;
        assert_eq!(seen.load(Ordering::SeqCst), 0);
        tx.send_replace(true);
        tokio::task::yield_now().await;
        tokio::time::advance(SAMPLE - Duration::from_secs(1)).await;
        assert_eq!(seen.load(Ordering::SeqCst), 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        samples.recv().await.unwrap();
        assert_eq!(seen.load(Ordering::SeqCst), 1);
        tokio::time::advance(SAMPLE).await;
        samples.recv().await.unwrap();
        assert_eq!(seen.load(Ordering::SeqCst), 2);
        tx.send_replace(false);
        tokio::time::advance(SAMPLE).await;
        assert_eq!(seen.load(Ordering::SeqCst), 2);
        drop(tx);
        task.await.unwrap();
    }

    #[test]
    fn gui_diagnostics_remain_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host-diagnostics.log");
        append_capped(&path, &"x".repeat(GUI_LOG_LIMIT as usize - 1)).unwrap();
        assert_eq!(path.metadata().unwrap().len(), GUI_LOG_LIMIT);
        append_capped(&path, "memory rss_bytes=42").unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "memory rss_bytes=42\n"
        );
    }
}
