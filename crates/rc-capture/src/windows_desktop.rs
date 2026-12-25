//! B6-SECDESK: capture and input threads follow the Windows input desktop (Default ↔ Winlogon:
//! sign-in screen, lock screen, UAC prompt, Ctrl+Alt+Del) when allowed. Only a SYSTEM process in
//! the console session (the `besidedesk agent` the service starts) can open the Winlogon desktop;
//! the service turns following on only for a session its policy allows. Everyone else keeps the
//! M3-WIN behaviour: the secure desktop is reported and paused, never captured.
#![allow(unsafe_code)] // user32 desktop FFI

use crate::win_util::{DeskStep, desk_step, is_user_desktop};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use windows::Win32::Foundation::{GENERIC_ALL, HANDLE};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS, DESKTOP_READOBJECTS,
    GetThreadDesktop, GetUserObjectInformationW, HDESK, OpenInputDesktop, SetThreadDesktop,
    UOI_NAME,
};
use windows::Win32::System::Threading::GetCurrentThreadId;

static FOLLOW: AtomicBool = AtomicBool::new(false);

/// The desktop handle a thread switched to (kept open while the thread uses it), and the
/// thread's first desktop. Injection runs on pool threads that end when idle: the thread goes
/// back to its first desktop and the handle is closed then, not leaked (F-WIN).
struct Held {
    now: Cell<Option<HDESK>>,
    first: Cell<Option<HDESK>>,
}

impl Drop for Held {
    fn drop(&mut self) {
        if let (Some(h), Some(first)) = (self.now.get(), self.first.get()) {
            // SAFETY: `first` is the system-owned handle of the thread's first desktop; a
            // desktop still in use by this thread cannot be closed, so move off it first.
            unsafe {
                let _ = SetThreadDesktop(first);
                let _ = CloseDesktop(h);
            }
        }
    }
}

thread_local! {
    static HELD: Held = const {
        Held {
            now: Cell::new(None),
            first: Cell::new(None),
        }
    };
}

/// The agent sets this per session (service policy). Off = pause on the secure desktop.
pub fn set_follow_input_desktop(on: bool) {
    FOLLOW.store(on, Ordering::SeqCst);
}

/// The service agent follows the input desktop (secure screens included) for this session.
pub(crate) fn follows() -> bool {
    FOLLOW.load(Ordering::SeqCst)
}

/// For the agent's injector: put the calling thread on the input desktop before SendInput
/// (SendInput reaches only the desktop the thread is on). false = paused (a secure desktop this
/// session may not use, or one the thread cannot reach): drop the event.
pub fn follow_input_desktop() -> bool {
    sync_thread() != Desk::Paused
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Desk {
    /// Same desktop as before: existing DXGI objects stay valid.
    Same,
    /// The thread moved to another desktop: re-create the duplication.
    Switched,
    /// A secure desktop this process may not use (or a failed switch): pause.
    Paused,
}

/// SAFETY: `h` is a valid desktop handle.
unsafe fn desk_name(h: HDESK) -> Option<String> {
    let mut name = [0u16; 64];
    // SAFETY: the buffer is passed with its real byte size.
    let ok = unsafe {
        GetUserObjectInformationW(
            HANDLE(h.0),
            UOI_NAME,
            Some(name.as_mut_ptr().cast()),
            size_of_val(&name) as u32,
            None,
        )
    }
    .is_ok();
    let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    ok.then(|| String::from_utf16_lossy(&name[..len]))
}

/// None = this process may not open the input desktop (a user process while Winlogon has input).
fn input_name() -> Option<String> {
    // SAFETY: the handle is closed right after its name is read.
    unsafe {
        let desk = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS).ok()?;
        let n = desk_name(desk);
        let _ = CloseDesktop(desk);
        n
    }
}

/// This process's session is locked (WTS SessionFlags; Windows 10 and later report it right).
fn session_lock_state() -> Option<bool> {
    use windows::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SESSION, WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW,
        WTSSessionInfoEx,
    };
    let mut buf = windows::core::PWSTR::null();
    let mut len = 0u32;
    // SAFETY: on success WTS hands back a WTSINFOEXW buffer of `len` bytes, freed right after.
    unsafe {
        if WTSQuerySessionInformationW(
            None,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buf,
            &mut len,
        )
        .is_err()
            || buf.is_null()
        {
            return None;
        }
        let locked = ((len as usize) >= size_of::<WTSINFOEXW>())
            .then(|| {
                let info = &*buf.0.cast::<WTSINFOEXW>();
                let l1 = &info.Data.WTSInfoExLevel1;
                // session 0 (services, ssh) reports the lock flag too but shows no one's desktop;
                // any other session's flag counts, whatever its connection state (fail closed)
                use windows::Win32::System::RemoteDesktop::{
                    WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK,
                };
                if info.Level != 1 || l1.SessionId == 0 {
                    return None;
                }
                match l1.SessionFlags as u32 {
                    WTS_SESSIONSTATE_LOCK => Some(true),
                    WTS_SESSIONSTATE_UNLOCK => Some(false),
                    _ => None,
                }
            })
            .flatten();
        WTSFreeMemory(buf.0.cast());
        locked
    }
}

/// Guarded drops are restricted to the signed-in user's unlocked Default desktop.
pub fn on_user_input_desktop() -> bool {
    session_lock_state() == Some(false)
        && is_user_desktop(input_name().as_deref())
        && is_user_desktop(thread_name().as_deref())
}

fn thread_name() -> Option<String> {
    // SAFETY: GetThreadDesktop returns a handle owned by the system (not closed here).
    unsafe {
        let h = GetThreadDesktop(GetCurrentThreadId()).ok()?;
        desk_name(h)
    }
}

/// Moves the calling thread onto the current input desktop. Fails if the thread owns windows or
/// hooks (capture and injector threads own none) or the desktop may not be opened.
fn switch_thread() -> bool {
    // SAFETY: the new handle is kept in HELD while this thread uses it; the previous one is no
    // longer this thread's desktop once SetThreadDesktop succeeded, so closing it is allowed.
    unsafe {
        let access = DESKTOP_ACCESS_FLAGS(GENERIC_ALL.0);
        let Ok(h) = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, access) else {
            return false;
        };
        let first = GetThreadDesktop(GetCurrentThreadId()).ok();
        if SetThreadDesktop(h).is_err() {
            let _ = CloseDesktop(h);
            return false;
        }
        HELD.with(|held| {
            if held.first.get().is_none() {
                held.first.set(first);
            }
            if let Some(old) = held.now.replace(Some(h)) {
                let _ = CloseDesktop(old);
            }
        });
        true
    }
}

/// Checks the input desktop, reports a secure one in `platform_status`, and, when following,
/// moves this thread onto it.
pub(crate) fn sync_thread() -> Desk {
    let input = input_name();
    // the Windows 10/11 lock screen (LockApp, PIN entry) runs on the user's Default desktop
    let locked = session_lock_state().unwrap_or(false);
    crate::windows::set_secure(!is_user_desktop(input.as_deref()) || locked);
    let follow = FOLLOW.load(Ordering::SeqCst);
    if locked && !follow {
        return Desk::Paused; // the app shows no lock screen (the service may)
    }
    let step = desk_step(input.as_deref(), thread_name().as_deref(), follow);
    match step {
        DeskStep::Stay => Desk::Same,
        DeskStep::Switch if switch_thread() => Desk::Switched,
        DeskStep::Switch | DeskStep::Pause => Desk::Paused,
    }
}
