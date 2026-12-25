//! A second `besidedesk gui` asks the running one to show its window: files in the profile's
//! data folder (the app menu on Windows and Linux; a Dock click on macOS reopens the running app).
//!
//! - `show-window.req-<id>`: a request; `<id>` is the launcher's request id (unique per launch),
//!   so two launches asking at once each get their own file and their own answer. Written whole
//!   (a temporary file renamed into place), so it is never seen half-written.
//! - `show-window.ack-<id>`: the running GUI took request `<id>` (content: its PID).
//! - `show-window`: the same request as 0.1.13 wrote it (content: the id), written too, so a
//!   0.1.13 GUI still in the tray after an update answers a new launcher; taken here as well.
//! - `show-window.owner`: the PID of the GUI that holds the host lock, written once it holds it;
//!   the launcher lets that process (and only it) take the foreground (Windows).
//!
//! The GUI takes a request by removing it, so a newer request written meanwhile is a new file
//! and is never deleted unseen. Nobody but the lock holder removes a request: one left when the
//! holder had no window (`besidedesk host`) is cleared by the next GUI once it holds the lock,
//! and only if it is clearly older than that GUI's start. Acks nobody waits for any more (the
//! launcher gave up) are cleared the same way, and by the running GUI once a minute old.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::SHOW_REQUEST;

const OWNER: &str = "show-window.owner";
const TAKEN: &str = "show-window.taken";
/// File times can be coarser than `SystemTime::now()` (seconds on some file systems).
const MTIME_SLACK: Duration = Duration::from_secs(2);
/// The launcher waits 5 s for its ack; one older than this has nobody left to read it.
const ACK_STALE: Duration = Duration::from_secs(60);

#[cfg_attr(target_os = "linux", path = "show_request/linux.rs")]
#[cfg_attr(windows, path = "show_request/windows.rs")]
#[cfg(any(windows, target_os = "linux"))]
pub(crate) mod wake;

fn req_prefix() -> String {
    format!("{SHOW_REQUEST}.req-")
}

fn ack_prefix() -> String {
    format!("{SHOW_REQUEST}.ack-")
}

fn req_path(data: &Path, id: &str) -> PathBuf {
    data.join(format!("{}{id}", req_prefix()))
}

fn ack_path(data: &Path, id: &str) -> PathBuf {
    data.join(format!("{}{id}", ack_prefix()))
}

/// Ids name a file: digits, letters and `-` only, bounded.
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A fresh request id: this process and the time.
pub fn new_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{}-{nanos}", std::process::id())
}

/// Launcher: write request `id`.
pub fn ask(data: &Path, id: &str) -> std::io::Result<()> {
    if !valid_id(id) {
        return Err(std::io::Error::other("bad request id"));
    }
    let put = |dest: PathBuf| {
        let tmp = data.join(format!("{SHOW_REQUEST}.{id}.tmp"));
        std::fs::write(&tmp, id)?;
        std::fs::rename(&tmp, dest).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    };
    put(req_path(data, id))?;
    // best effort: only a 0.1.13 GUI reads it
    let _ = put(data.join(SHOW_REQUEST));
    #[cfg(windows)]
    if let Some(pid) = owner_pid(data) {
        wake::signal(pid);
    }
    Ok(())
}

/// Launcher: wait up to `timeout` for the running GUI to take request `id`. True = taken.
pub fn wait_ack(data: &Path, id: &str, timeout: Duration) -> bool {
    let ack = ack_path(data, id);
    let step = Duration::from_millis(100);
    let mut waited = Duration::ZERO;
    loop {
        if std::fs::remove_file(&ack).is_ok() {
            return true;
        }
        if waited >= timeout {
            return false;
        }
        std::thread::sleep(step);
        waited += step;
    }
}

/// The ids of files named `<prefix><id>`, with their modification times.
fn files(data: &Path, prefix: &str) -> Vec<(String, Option<SystemTime>)> {
    let Ok(dir) = std::fs::read_dir(data) else {
        return Vec::new();
    };
    dir.flatten()
        .filter_map(|e| {
            let id = e.file_name().to_str()?.strip_prefix(prefix)?.to_owned();
            let t = e.metadata().and_then(|m| m.modified()).ok();
            Some((id, t))
        })
        .collect()
}

/// Removes the `<prefix>*` files last modified clearly before `before` ([`MTIME_SLACK`]).
fn sweep(data: &Path, prefix: &str, before: SystemTime) {
    for (id, t) in files(data, prefix) {
        if t.is_some_and(|t| t + MTIME_SLACK < before) {
            let _ = std::fs::remove_file(data.join(format!("{prefix}{id}")));
        }
    }
}

/// GUI: take every pending request and acknowledge each. True = at least one was there.
pub fn take(data: &Path) -> bool {
    let mut any = false;
    // the 0.1.13 form: renamed away first, so a newer one written meanwhile is never lost
    let taken = data.join(TAKEN);
    if std::fs::rename(data.join(SHOW_REQUEST), &taken).is_ok() {
        let id = std::fs::read_to_string(&taken).unwrap_or_default();
        let _ = std::fs::remove_file(&taken);
        let id = id.trim();
        any = true;
        if valid_id(id) {
            // the same launcher's own file: answered once, here
            let _ = std::fs::remove_file(req_path(data, id));
            let _ = std::fs::write(ack_path(data, id), std::process::id().to_string());
        }
    }
    for (id, _) in files(data, &req_prefix()) {
        // removing it is taking it: a request written meanwhile is a new file
        if std::fs::remove_file(req_path(data, &id)).is_err() {
            continue;
        }
        any = true;
        if valid_id(&id) {
            // best effort: without it the launcher only reports that no answer came
            let _ = std::fs::write(ack_path(data, &id), std::process::id().to_string());
        }
    }
    if let Some(before) = SystemTime::now().checked_sub(ACK_STALE) {
        sweep(data, &ack_prefix(), before);
    }
    any
}

/// GUI, holding the host lock: drop requests (and unread acks) written before `started` (for a
/// previous lock holder that never took them), and record this process as the one to bring
/// forward.
pub fn own(data: &Path, started: SystemTime) {
    sweep(data, &req_prefix(), started);
    sweep(data, &ack_prefix(), started);
    let legacy = data.join(SHOW_REQUEST);
    let modified = std::fs::metadata(&legacy).and_then(|m| m.modified()).ok();
    if modified.is_some_and(|t| t + MTIME_SLACK < started) {
        let _ = std::fs::remove_file(legacy);
    }
    let _ = std::fs::write(data.join(OWNER), std::process::id().to_string());
}

/// GUI, on exit: no longer the one to bring forward.
pub fn disown(data: &Path) {
    let owner = data.join(OWNER);
    if owner_pid(data) == Some(std::process::id()) {
        let _ = std::fs::remove_file(owner);
    }
}

/// The PID [`own`] recorded (maybe stale after a crash: then it names no window of ours).
pub fn owner_pid(data: &Path) -> Option<u32> {
    std::fs::read_to_string(data.join(OWNER))
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rc-show-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_request_is_taken_and_acknowledged() {
        let d = dir("ack");
        assert!(!take(&d), "nothing asked");
        let id = new_id();
        ask(&d, &id).unwrap();
        assert!(!wait_ack(&d, &id, Duration::ZERO), "not taken yet");
        assert!(take(&d));
        assert!(!req_path(&d, &id).exists());
        assert!(wait_ack(&d, &id, Duration::ZERO));
        assert!(!ack_path(&d, &id).exists(), "the launcher removes its ack");
        // a 0.1.13 GUI takes the plain request file; this launcher's own file is then swept
        let id = new_id();
        ask(&d, &id).unwrap();
        assert_eq!(std::fs::read_to_string(d.join(SHOW_REQUEST)).unwrap(), id);
        std::fs::remove_file(d.join(SHOW_REQUEST)).unwrap(); // as the old GUI renames it away
        std::fs::write(ack_path(&d, &id), "1").unwrap();
        assert!(wait_ack(&d, &id, Duration::ZERO));
        std::fs::remove_file(req_path(&d, &id)).unwrap();
        // a 0.1.13 launcher writes only the plain file: this GUI answers it
        std::fs::write(d.join(SHOW_REQUEST), "9-9").unwrap();
        assert!(take(&d));
        assert!(wait_ack(&d, "9-9", Duration::ZERO));
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
        // two launches asking at once: both are answered; no stray files stay behind
        ask(&d, "1-1").unwrap();
        ask(&d, "2-2").unwrap();
        assert!(take(&d));
        assert!(wait_ack(&d, "1-1", Duration::ZERO));
        assert!(wait_ack(&d, "2-2", Duration::ZERO));
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
        // a bad id is refused by the launcher; one written by hand is taken but names no ack
        assert!(ask(&d, "../x").is_err());
        std::fs::write(d.join(format!("{}a.b", req_prefix())), "").unwrap();
        assert!(take(&d));
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
    }

    #[test]
    fn only_requests_clearly_older_than_the_start_are_stale() {
        let d = dir("stale");
        ask(&d, "1-1").unwrap();
        std::fs::write(ack_path(&d, "0-0"), "1").unwrap(); // its launcher gave up
        own(&d, SystemTime::now() + Duration::from_secs(1));
        assert!(
            req_path(&d, "1-1").exists(),
            "within the file time slack: kept"
        );
        assert!(ack_path(&d, "0-0").exists());
        assert_eq!(owner_pid(&d), Some(std::process::id()));
        own(&d, SystemTime::now() + Duration::from_secs(60));
        assert!(!req_path(&d, "1-1").exists(), "older: cleared");
        assert!(!ack_path(&d, "0-0").exists(), "a late ack: cleared");
        disown(&d);
        assert_eq!(owner_pid(&d), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn publishing_a_request_wakes_the_watcher() {
        let d = dir("watch");
        let (tx, rx) = std::sync::mpsc::channel();
        let watcher = wake::Listener::start(&d, move || {
            let _ = tx.send(());
        })
        .unwrap();
        let id = new_id();
        ask(&d, &id).unwrap();
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(take(&d));
        assert!(wait_ack(&d, &id, Duration::ZERO));
        drop(watcher);
        std::fs::remove_dir(d).unwrap();
    }
}
