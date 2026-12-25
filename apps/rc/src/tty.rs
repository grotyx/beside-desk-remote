//! Terminal for `besidedesk host` and `besidedesk view`. One thread owns terminal input (`open_terminal`): a typed line goes to the
//! open consent prompt (`TtyConsent::offer`), otherwise it is a host command. Consent fails closed.

use rc_core::{ConsentDecision, ConsentPrompt, ConsentRequest, Permissions};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;

/// Plan §6: for a first-seen device, answers typed before this much time after the prompt are discarded.
pub const FIRST_SEEN_DELAY: Duration = Duration::from_secs(3);

pub struct TtyConsent {
    /// Where `offer` sends lines while a prompt is open.
    pending: Mutex<Option<mpsc::UnboundedSender<String>>>,
    out: Mutex<Box<dyn Write + Send>>,
    /// Discards terminal input the kernel / console holds but nobody has read yet (a partly typed line).
    flush_input: Box<dyn Fn() + Send + Sync>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl TtyConsent {
    fn new(out: Box<dyn Write + Send>, flush_input: Box<dyn Fn() + Send + Sync>) -> Self {
        TtyConsent {
            pending: Mutex::new(None),
            out: Mutex::new(out),
            flush_input,
        }
    }

    /// Gives a typed line to the open prompt. `Some(line)` = no prompt is open: the line is a host command.
    pub fn offer(&self, line: String) -> Option<String> {
        match &*lock(&self.pending) {
            Some(tx) => tx.send(line).err().map(|e| e.0),
            None => Some(line),
        }
    }

    fn say(&self, s: &str) {
        let mut w = lock(&self.out);
        let _ = w.write_all(s.as_bytes());
        let _ = w.flush();
    }

    async fn answer(
        &self,
        req: &ConsentRequest,
        rx: &mut mpsc::UnboundedReceiver<String>,
    ) -> Option<Permissions> {
        let deadline = Instant::now() + req.expires_in;
        let secs = req.expires_in.as_secs();
        let mut msg = format!(
            "\n=== {} ===\nname (typed by the other side): {}\nfingerprint: {}\npath: {:?}\n",
            if req.current.is_empty() {
                "Connection request"
            } else {
                "Permission request (running session)"
            },
            req.claimed_label,
            req.fingerprint,
            req.path
        );
        if req.first_seen {
            msg.push_str(
                "WARNING: first connection from this device. Allow only if you started this yourself.\n\
                 Never allow it for someone who called or messaged you.\n\
                 (anything typed in the next 3 s is ignored)\n",
            );
        }
        self.say(&msg);
        if req.first_seen {
            tokio::time::sleep_until(deadline.min(Instant::now() + FIRST_SEEN_DELAY)).await;
        }
        // keystrokes from before the question (typed ahead, or by a remote viewer) never answer it
        (self.flush_input)();
        while rx.try_recv().is_ok() {}
        self.say(&if req.requested.contains(Permissions::INPUT) {
            format!("Allow? [y = view only, c = view and control, N = deny] ({secs} s): ")
        } else {
            format!("Allow viewing? [y/N] ({secs} s): ")
        });
        let Ok(line) = tokio::time::timeout_at(deadline, rx.recv()).await else {
            self.say("\nno answer: denied\n");
            rx.close(); // the next typed line is a host command
            // The host's own timer ends the request as "no answer"; None would read as a refusal.
            tokio::time::sleep(Duration::from_secs(1)).await;
            return None;
        };
        let p = line.and_then(|l| parse_answer(&l, req.requested));
        self.say(if p.is_some() { "allowed\n" } else { "denied\n" });
        p
    }
}

#[async_trait::async_trait]
impl ConsentPrompt for TtyConsent {
    async fn ask(&self, req: ConsentRequest) -> ConsentDecision {
        let (tx, mut rx) = mpsc::unbounded_channel();
        *lock(&self.pending) = Some(tx);
        let answer = self.answer(&req, &mut rx).await;
        // a later line is a host command again, never swallowed by a finished prompt
        *lock(&self.pending) = None;
        match answer {
            Some(permissions) => ConsentDecision::Grant {
                permissions,
                remember: false,
            },
            None => ConsentDecision::Deny,
        }
    }
}

/// Consent on the controlling terminal (not stdin, which may be redirected), and every line typed there.
/// Pass each line to `TtyConsent::offer`.
pub fn open_terminal() -> io::Result<(TtyConsent, mpsc::UnboundedReceiver<String>)> {
    let (r, w) = open_tty()?;
    let input = r.try_clone()?;
    let consent = TtyConsent::new(Box::new(w), Box::new(move || flush_input(&input)));
    let (tx, rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for l in BufReader::new(r).lines() {
            let Ok(Ok(())) = l.map(|l| tx.send(l)) else {
                return;
            };
        }
    });
    Ok((consent, rx))
}

#[cfg(unix)]
fn flush_input(tty: &File) {
    let _ = rustix::termios::tcflush(tty, rustix::termios::QueueSelector::IFlush);
}

#[cfg(windows)]
#[allow(unsafe_code)] // Win32 console FFI
fn flush_input(conin: &File) {
    use std::os::windows::io::AsRawHandle;
    // SAFETY: `conin` is an open CONIN$ handle for the duration of the call.
    unsafe { windows_sys::Win32::System::Console::FlushConsoleInputBuffer(conin.as_raw_handle()) };
}

#[cfg(not(any(unix, windows)))]
fn flush_input(_: &File) {}

#[cfg(unix)]
fn open_tty() -> io::Result<(File, File)> {
    let f = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    Ok((f.try_clone()?, f))
}

#[cfg(windows)]
fn open_tty() -> io::Result<(File, File)> {
    Ok((
        OpenOptions::new().read(true).write(true).open("CONIN$")?,
        OpenOptions::new().read(true).write(true).open("CONOUT$")?,
    ))
}

#[cfg(not(any(unix, windows)))]
fn open_tty() -> io::Result<(File, File)> {
    Err(io::ErrorKind::Unsupported.into())
}

pub fn parse_answer(line: &str, requested: Permissions) -> Option<Permissions> {
    match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Some(Permissions::VIEW),
        "c" if requested.contains(Permissions::INPUT) => {
            Some(Permissions::VIEW | Permissions::INPUT)
        }
        _ => None,
    }
}

/// Terminal echo off on stdin until dropped (`besidedesk view` reading the OTP).
#[cfg(unix)]
pub struct EchoOff(rustix::termios::Termios);

#[cfg(unix)]
impl EchoOff {
    pub fn stdin() -> io::Result<Self> {
        use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
        let old = tcgetattr(io::stdin())?;
        let mut t = old.clone();
        t.local_modes.remove(LocalModes::ECHO);
        tcsetattr(io::stdin(), OptionalActions::Now, &t)?;
        Ok(EchoOff(old))
    }
}

#[cfg(unix)]
impl Drop for EchoOff {
    fn drop(&mut self) {
        let _ =
            rustix::termios::tcsetattr(io::stdin(), rustix::termios::OptionalActions::Now, &self.0);
    }
}

#[cfg(windows)]
pub struct EchoOff(u32);

#[cfg(windows)]
#[allow(unsafe_code)] // Win32 console FFI: plain integer mode on the process's stdin handle
impl EchoOff {
    pub fn stdin() -> io::Result<Self> {
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
        };
        let mut mode = 0u32;
        // SAFETY: GetStdHandle has no preconditions.
        let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        // SAFETY: h is our stdin handle (a non-console handle just fails); mode is a valid out-pointer.
        let got = unsafe { GetConsoleMode(h, &mut mode) } != 0;
        // SAFETY: same handle; the mode value comes from GetConsoleMode.
        if !got || unsafe { SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(EchoOff(mode))
    }
}

#[cfg(windows)]
#[allow(unsafe_code)] // see EchoOff::stdin
impl Drop for EchoOff {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode};
        // SAFETY: restores the mode read in `stdin` on the same handle.
        unsafe { SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), self.0) };
    }
}

#[cfg(not(any(unix, windows)))]
pub struct EchoOff;

#[cfg(not(any(unix, windows)))]
impl EchoOff {
    pub fn stdin() -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn answers() {
        let vi = Permissions::VIEW | Permissions::INPUT;
        assert_eq!(parse_answer("y\n", vi), Some(Permissions::VIEW));
        assert_eq!(parse_answer(" YES ", vi), Some(Permissions::VIEW));
        assert_eq!(parse_answer("c\n", vi), Some(vi));
        assert_eq!(parse_answer("c\n", Permissions::VIEW), None);
        for deny in ["", "\n", "n", "no", "yy", "allow"] {
            assert_eq!(parse_answer(deny, vi), None);
        }
    }

    fn req(first_seen: bool) -> ConsentRequest {
        ConsentRequest {
            request_id: [0; 16],
            peer: rc_core::DeviceId([1; 32]),
            fingerprint: "fp".into(),
            claimed_label: "viewer".into(),
            rebind: false,
            first_seen,
            path: rc_core::PathKind::Lan,
            tailnet: None,
            requested: Permissions::VIEW | Permissions::INPUT,
            suggested: Permissions::VIEW,
            expires_in: Duration::from_secs(60),
            current: Permissions::empty(),
        }
    }

    /// Opens a prompt, then offers each `(ms, line)` that many ms after it opened.
    async fn ask_with(
        first_seen: bool,
        lines: &[(u64, &str)],
    ) -> (ConsentDecision, Arc<TtyConsent>) {
        let c = Arc::new(TtyConsent::new(Box::new(io::sink()), Box::new(|| ())));
        let task = tokio::spawn({
            let c = c.clone();
            async move { c.ask(req(first_seen)).await }
        });
        while lock(&c.pending).is_none() {
            tokio::task::yield_now().await;
        }
        let t0 = Instant::now();
        for &(ms, l) in lines {
            tokio::time::sleep_until(t0 + Duration::from_millis(ms)).await;
            assert_eq!(c.offer(l.into()), None, "prompt is open at {ms} ms");
        }
        (task.await.unwrap(), c)
    }

    fn grant(p: Permissions) -> ConsentDecision {
        ConsentDecision::Grant {
            permissions: p,
            remember: false,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn first_seen_discards_answers_from_the_first_3_s() {
        let vi = Permissions::VIEW | Permissions::INPUT;
        let (d, _) = ask_with(true, &[(0, "c"), (2900, "c"), (3100, "y")]).await;
        assert_eq!(d, grant(Permissions::VIEW));
        // a pinned device has no delay
        let (d, _) = ask_with(false, &[(0, "c")]).await;
        assert_eq!(d, grant(vi));
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_denies_and_the_next_line_is_a_command() {
        let (d, c) = ask_with(true, &[(2000, "y")]).await;
        assert_eq!(d, ConsentDecision::Deny);
        assert_eq!(c.offer("n".into()).as_deref(), Some("n"));
    }

    #[tokio::test(start_paused = true)]
    async fn no_answer_is_left_to_the_host_timer() {
        let c = TtyConsent::new(Box::new(io::sink()), Box::new(|| ()));
        let r = req(false);
        assert!(tokio::time::timeout(r.expires_in, c.ask(r)).await.is_err());
        assert_eq!(c.offer("n".into()).as_deref(), Some("n"));
    }
}
