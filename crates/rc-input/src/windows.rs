//! Windows SendInput injector: scancodes for keys, ABSOLUTE|VIRTUALDESK for the pointer. Owner: I2.
//!
//! UIPI (M3-WIN): Windows drops input to a window of higher integrity (an app run as administrator)
//! without a reliable error, so the foreground window's integrity is checked whenever it changes
//! and each blocked window bumps `rc_core::platform_status().input_blocked` once.
#![allow(unsafe_code)]
mod drop;

use std::collections::BTreeSet;

use rc_core::{DisplayInfo, InputError, InputEvent, InputInjector, MouseButton};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TokenIntegrityLevel,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Input::Ime::{
    IMC_SETCONVERSIONMODE, IME_CMODE_NATIVE, ImmGetDefaultIMEWnd,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE, MOUSE_EVENT_FLAGS,
    MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
    MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN,
    MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN,
    MOUSEEVENTF_XUP, MOUSEINPUT, SendInput, VK_PAUSE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetWindowThreadProcessId, SMTO_ABORTIFHUNG, SendMessageTimeoutW,
    WM_IME_CONTROL,
};

use crate::win_math::{Foreground, uipi_blocks, virtual_abs};
use crate::{keymap, to_pixel};

/// Max wheel delta per event and axis (10 notches), as the X11 and Wayland injectors.
const SCROLL_CAP: i32 = 1200;
const XBUTTON1: u32 = 1;
const XBUTTON2: u32 = 2;
const PAUSE_USAGE: u16 = 0x48;
const MEDIUM_RID: u32 = 0x2000;

/// `set_layout` must get every display (rc-capture `displays()`): their union is taken as the
/// virtual desktop, in physical pixels, so the result does not depend on this process's DPI awareness.
#[derive(Default)]
pub(crate) struct WinInjector {
    layout: Vec<DisplayInfo>,
    keys: BTreeSet<u16>,
    buttons: Vec<MouseButton>,
    foreground: Foreground,
    own_integrity: Option<u32>,
    drop_watch: Option<drop::Watch>,
}

/// Integrity RID of a process token; None = not readable.
///
/// SAFETY: `process` is a valid process handle (or the current-process pseudo handle).
unsafe fn integrity(process: HANDLE) -> Option<u32> {
    // SAFETY: out pointers are valid; the token handle is closed before returning; the label is
    // read from a buffer the call filled (u64 storage keeps it aligned).
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut buf = [0u64; 16];
        let mut len = 0;
        let ok = GetTokenInformation(
            token,
            TokenIntegrityLevel,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut len,
        ) != 0;
        CloseHandle(token);
        if !ok {
            return None;
        }
        let sid = (*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        let n = *GetSidSubAuthorityCount(sid);
        (n > 0).then(|| *GetSidSubAuthority(sid, u32::from(n - 1)))
    }
}

/// Some(None) = the window's process exists but its token is not readable.
fn window_integrity(hwnd: HWND) -> Option<Option<u32>> {
    // SAFETY: plain user32/kernel32 calls; the process handle is closed below.
    unsafe {
        let mut pid = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return None; // window already gone
        }
        let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if p.is_null() {
            return Some(None);
        }
        let il = integrity(p);
        CloseHandle(p);
        Some(il)
    }
}

impl WinInjector {
    fn check_foreground(&mut self) {
        // SAFETY: no arguments; the pseudo handle needs no close.
        let own = *self
            .own_integrity
            .get_or_insert_with(|| unsafe { integrity(GetCurrentProcess()) }.unwrap_or(MEDIUM_RID));
        // SAFETY: no arguments.
        let hwnd = unsafe { GetForegroundWindow() };
        let blocked = || window_integrity(hwnd).is_some_and(|il| uipi_blocks(own, il));
        if self.foreground.changed_to(hwnd as usize, blocked) {
            rc_core::platform_status().send_modify(|s| s.input_blocked += 1);
        }
    }
}

fn send(inputs: &[INPUT]) -> Result<(), InputError> {
    if inputs.is_empty() {
        return Ok(());
    }
    // SAFETY: `inputs` is a valid slice of initialized INPUT structs and cbsize is their real size.
    let n = unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            size_of::<INPUT>() as i32,
        )
    };
    send_result(n, inputs.len())
}

fn send_result(n: u32, requested: usize) -> Result<(), InputError> {
    if n as usize == requested {
        Ok(())
    } else if n == 0 {
        // UIPI or a secure desktop may block every event without setting a last error.
        Err(InputError::Unavailable("SendInput blocked".into()))
    } else {
        Err(InputError::Os(format!(
            "SendInput {n}/{requested}: {}",
            std::io::Error::last_os_error()
        )))
    }
}

fn kbd(vk: u16, scan: u16, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn mouse(dx: i32, dy: i32, data: u32, flags: MOUSE_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn key_input(usage: u16, down: bool) -> Result<INPUT, InputError> {
    let up = if down { 0 } else { KEYEVENTF_KEYUP };
    if usage == PAUSE_USAGE {
        return Ok(kbd(VK_PAUSE, 0, up)); // Pause has no single scancode (E1 1D 45)
    }
    let (sc, ext) = keymap::hid_to_win_scancode(usage).ok_or(InputError::Unmapped(usage))?;
    let ext = if ext { KEYEVENTF_EXTENDEDKEY } else { 0 };
    Ok(kbd(0, sc, KEYEVENTF_SCANCODE | ext | up))
}

fn button_input(b: MouseButton, down: bool) -> INPUT {
    let (flags, data) = match (b, down) {
        (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
        (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
        (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
        (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
        (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
        (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
        (MouseButton::Back, true) => (MOUSEEVENTF_XDOWN, XBUTTON1),
        (MouseButton::Back, false) => (MOUSEEVENTF_XUP, XBUTTON1),
        (MouseButton::Forward, true) => (MOUSEEVENTF_XDOWN, XBUTTON2),
        (MouseButton::Forward, false) => (MOUSEEVENTF_XUP, XBUTTON2),
    };
    mouse(0, 0, data, flags)
}

impl InputInjector for WinInjector {
    fn supports_guarded_drop(&self) -> bool {
        true
    }

    fn cancel_drop(&mut self, _target: u64, activity: rc_core::PointerActivity) {
        if self.activity_stamp().is_none_or(|s| s == activity.serial) {
            self.drop_watch = None;
        }
    }

    fn drop_target(&mut self, at: rc_core::DropPoint) -> Option<u64> {
        self.drop_watch = None;
        let point = to_pixel(&self.layout, at.display, at.x, at.y).ok()?;
        // SAFETY: GetCurrentProcess returns a valid pseudo handle.
        let own = unsafe { integrity(GetCurrentProcess()) }?;
        self.drop_watch = drop::Watch::start(point, own);
        self.drop_watch.as_ref()?.target()
    }

    fn activity_stamp(&self) -> Option<u64> {
        self.drop_watch.as_ref()?.stamp()
    }

    fn click_drop(
        &mut self,
        at: rc_core::DropPoint,
        target: u64,
        activity: rc_core::PointerActivity,
    ) -> bool {
        let Ok(point) = to_pixel(&self.layout, at.display, at.x, at.y) else {
            return false;
        };
        self.keys.is_empty()
            && self.buttons.is_empty()
            && self.drop_watch.as_ref().is_some_and(|w| {
                w.click(
                    point,
                    virtual_abs(&self.layout, point.0, point.1),
                    target,
                    activity.serial,
                )
            })
    }

    fn paste_drop(&mut self, target: u64, activity: rc_core::PointerActivity) -> bool {
        self.drop_watch.take().is_some_and(|w| {
            self.keys.is_empty() && self.buttons.is_empty() && w.paste(target, activity.serial)
        })
    }

    fn set_layout(&mut self, displays: &[DisplayInfo]) -> Result<(), InputError> {
        if self.layout != displays {
            self.drop_watch = None;
        }
        self.layout = displays.to_vec();
        Ok(())
    }

    fn inject(&mut self, ev: &InputEvent) -> Result<(), InputError> {
        self.check_foreground();
        match ev {
            InputEvent::PointerAbs { display, x, y } => {
                let (px, py) = to_pixel(&self.layout, *display, *x, *y)?;
                let (ax, ay) = virtual_abs(&self.layout, px, py);
                send(&[mouse(
                    ax,
                    ay,
                    0,
                    MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                )])
            }
            InputEvent::Button { button, down } => {
                send(&[button_input(*button, *down)])?;
                self.buttons.retain(|b| b != button);
                if *down {
                    self.buttons.push(*button);
                }
                Ok(())
            }
            InputEvent::Scroll { dx, dy } => {
                // 120 = WHEEL_DELTA, same sign as Windows (dy > 0 = up, dx > 0 = right)
                let c = |v: i32| v.clamp(-SCROLL_CAP, SCROLL_CAP) as u32;
                let mut v = Vec::new();
                if *dy != 0 {
                    v.push(mouse(0, 0, c(*dy), MOUSEEVENTF_WHEEL));
                }
                if *dx != 0 {
                    v.push(mouse(0, 0, c(*dx), MOUSEEVENTF_HWHEEL));
                }
                send(&v)
            }
            InputEvent::Key { usage, down } => {
                if *down && crate::types_text(*usage) {
                    ime_alphanumeric();
                }
                send(&[key_input(*usage, *down)?])?;
                if *down {
                    self.keys.insert(*usage);
                } else {
                    self.keys.remove(usage);
                }
                Ok(())
            }
            InputEvent::Text(s) => {
                let mut v = Vec::new();
                for c in s.chars() {
                    let c = match c {
                        '\n' => '\r',
                        '\t' => '\t',
                        c if c.is_control() => continue,
                        c => c,
                    };
                    for u in c.encode_utf16(&mut [0; 2]) {
                        v.push(kbd(0, *u, KEYEVENTF_UNICODE));
                        v.push(kbd(0, *u, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
                    }
                }
                send(&v)
            }
            InputEvent::ReleaseAll => self.release_all(),
        }
    }

    fn release_all(&mut self) -> Result<(), InputError> {
        self.drop_watch = None;
        let mut v = Vec::new();
        for u in &self.keys {
            v.extend(key_input(*u, false).ok());
        }
        for b in &self.buttons {
            v.push(button_input(*b, false));
        }
        // kept on failure (secure desktop): rc-host releases again when the user's desktop is back
        send(&v)?;
        self.keys.clear();
        self.buttons.clear();
        Ok(())
    }
}

impl Drop for WinInjector {
    fn drop(&mut self) {
        let _ = self.release_all();
    }
}

/// The viewer composes Hangul (and other scripts) with its own IME and sends the text; a key it
/// sends is the plain key. So the foreground window's IME is put in alphanumeric mode first, or a
/// host left in Korean mode would compose those keys again ("dkssud" for "안녕"). The host user
/// toggles it back with the Hangul key.
fn ime_alphanumeric() {
    const IMC_GETCONVERSIONMODE: usize = 1;
    // SAFETY: plain Win32 calls on window handles (any of them may be null or stale: the calls
    // then fail and nothing changes); the timeout keeps a hung window from stalling input.
    unsafe {
        let ime = ImmGetDefaultIMEWnd(GetForegroundWindow());
        if ime.is_null() {
            return;
        }
        let ask = |w: usize, l: isize, out: &mut usize| {
            SendMessageTimeoutW(ime, WM_IME_CONTROL, w, l, SMTO_ABORTIFHUNG, 50, out) != 0
        };
        let mut mode = 0usize;
        if ask(IMC_GETCONVERSIONMODE, 0, &mut mode) && mode as u32 & IME_CMODE_NATIVE != 0 {
            let off = (mode as u32 & !IME_CMODE_NATIVE) as isize;
            ask(IMC_SETCONVERSIONMODE as usize, off, &mut mode);
        }
    }
}

#[cfg(test)]
#[test]
fn blocked_input_is_retryable() {
    assert!(matches!(send_result(0, 2), Err(InputError::Unavailable(_))));
    assert!(matches!(send_result(1, 2), Err(InputError::Os(_))));
    assert!(send_result(2, 2).is_ok());
}
