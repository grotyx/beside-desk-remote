//! A drop owns one pair of low-level hooks on the interactive desktop. Hook procedures run
//! on their installing thread. Only a physical-activity bit is retained, never input contents.
use super::{SendInput, kbd, mouse};
use crate::win_math::{DropWindow, uipi_blocks};
use std::cell::OnceCell;
use std::hash::{BuildHasher, RandomState};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Accessibility::{HWINEVENTHOOK, SetWinEventHook, UnhookWinEvent};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_MOUSE, KEYEVENTF_KEYUP, MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_VIRTUALDESK,
    VK_CONTROL, VK_V,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

struct Guard {
    point: (i32, i32),
    window: OnceLock<DropWindow>,
    tag: usize,
    invalid: AtomicBool,
    dispatching: Mutex<()>,
    observed: AtomicUsize,
    held: AtomicU8,
}

thread_local! {
    static GUARD: OnceCell<Arc<Guard>> = const { OnceCell::new() };
}

fn window_at(point: (i32, i32)) -> Option<DropWindow> {
    // SAFETY: the capture layout uses physical virtual-desktop pixels. Handles are borrowed.
    unsafe {
        let hit = WindowFromPhysicalPoint(POINT {
            x: point.0,
            y: point.1,
        });
        let root = GetAncestor(hit, GA_ROOT);
        let mut pid = 0;
        let tid = GetWindowThreadProcessId(root, &mut pid);
        if root.is_null() || tid == 0 || pid == 0 {
            return None;
        }
        // Keep the actual shell root (Progman or WorkerW) for desktop hits. Explorer folder
        // windows share the desktop process, so a matching PID alone never authorizes a paste.
        Some(DropWindow {
            root: root as usize,
            pid,
            tid,
        })
    }
}

fn clear_input() -> bool {
    // SAFETY: GetAsyncKeyState takes a virtual key code. The high bit reports held keys/buttons.
    (1..=254).all(|vk| unsafe { GetAsyncKeyState(vk) >= 0 })
}

impl Guard {
    fn target_matches(&self, paste: bool) -> bool {
        let Some(target) = self.window.get() else {
            return false;
        };
        // SAFETY: user32 fills the sized GUITHREADINFO and returns a borrowed foreground handle.
        unsafe {
            let foreground = GetForegroundWindow() as usize;
            let mut gui = GUITHREADINFO {
                cbSize: size_of::<GUITHREADINFO>() as u32,
                ..Default::default()
            };
            !self.invalid.load(Ordering::Acquire)
                && target.permits(window_at(self.point), foreground, paste)
                && GetGUIThreadInfo(0, &mut gui) != 0
                && (!paste
                    || (!gui.hwndFocus.is_null()
                        && GetAncestor(gui.hwndFocus, GA_ROOT) as usize == target.root))
                && gui.hwndCapture.is_null()
                && (gui.flags
                    & (GUI_INMENUMODE | GUI_INMOVESIZE | GUI_POPUPMENUMODE | GUI_SYSTEMMENUMODE))
                    == 0
        }
    }

    // Physical input cancels the intent; ordinary viewer injection is ignored. Only the
    // tagged SendInput batch belonging to this specific watch needs edge-by-edge checks.
    fn is_tagged(&self, injected: bool, extra: usize) -> bool {
        if !injected {
            self.invalid.store(true, Ordering::Release);
        }
        injected && extra == self.tag
    }

    fn tagged_edge(
        &self,
        paste: bool,
        point: Option<(i32, i32)>,
        button: u8,
        release: bool,
    ) -> bool {
        // Only let through release events for downs we accepted. Always release those, even
        // after a focus change; never leave Ctrl held or emit an orphan click/key release.
        let allow = if release {
            self.held.fetch_and(!button, Ordering::AcqRel) & button != 0
        } else if point.is_none_or(|p| p == self.point) && self.target_matches(paste) {
            self.held.fetch_or(button, Ordering::Release);
            true
        } else {
            self.invalid.store(true, Ordering::Release);
            false
        };
        self.observed.fetch_add(1, Ordering::Release);
        allow
    }
}

unsafe extern "system" fn mouse_hook(code: i32, msg: WPARAM, data: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        // SAFETY: WH_MOUSE_LL supplies a valid MSLLHOOKSTRUCT for HC_ACTION.
        let e = unsafe { &*(data as *const MSLLHOOKSTRUCT) };
        let allow = GUARD.with(|slot| {
            let Some(g) = slot.get() else { return true };
            if g.is_tagged(e.flags & LLMHF_INJECTED != 0, e.dwExtraInfo) {
                return g.tagged_edge(
                    false,
                    Some((e.pt.x, e.pt.y)),
                    u8::from(msg != WM_MOUSEMOVE as usize),
                    msg == WM_LBUTTONUP as usize,
                );
            }
            true
        });
        if !allow {
            return 1;
        }
    }
    // SAFETY: forward the unmodified hook arguments.
    unsafe { CallNextHookEx(null_mut(), code, msg, data) }
}

unsafe extern "system" fn key_hook(code: i32, msg: WPARAM, data: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        // SAFETY: WH_KEYBOARD_LL supplies a valid KBDLLHOOKSTRUCT for HC_ACTION.
        let e = unsafe { &*(data as *const KBDLLHOOKSTRUCT) };
        let allow = GUARD.with(|slot| {
            let Some(g) = slot.get() else { return true };
            if g.is_tagged(e.flags & LLKHF_INJECTED != 0, e.dwExtraInfo) {
                return g.tagged_edge(
                    true,
                    None,
                    if e.vkCode == u32::from(VK_V) { 4 } else { 2 },
                    e.flags & LLKHF_UP != 0,
                );
            }
            true
        });
        if !allow {
            return 1;
        }
    }
    // SAFETY: forward the unmodified hook arguments.
    unsafe { CallNextHookEx(null_mut(), code, msg, data) }
}

unsafe extern "system" fn window_event(
    _: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    object: i32,
    child: i32,
    _: u32,
    _: u32,
) {
    GUARD.with(|slot| {
        if let Some(g) = slot.get()
            && (event == EVENT_SYSTEM_DESKTOPSWITCH
                || (object == OBJID_WINDOW
                    && child == 0
                    && g.window.get().is_some_and(|w| w.root == hwnd as usize)))
        {
            g.invalid.store(true, Ordering::Release);
        }
    });
}

pub(super) struct Watch {
    guard: Arc<Guard>,
    serial: u64,
}

impl Watch {
    pub(super) fn start(point: (i32, i32), integrity: u32) -> Option<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let guard = Arc::new(Guard {
            point,
            window: OnceLock::new(),
            // Nonzero per-intent marker. Ordinary SendInput from this process uses zero.
            tag: (RandomState::new().hash_one(serial) as usize).max(1),
            invalid: AtomicBool::new(false),
            dispatching: Mutex::new(()),
            observed: AtomicUsize::new(0),
            held: AtomicU8::new(0),
        });
        let watch = Self {
            guard: guard.clone(),
            serial,
        };
        let (ready, ack) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("rc-drop-input".into())
            .spawn(move || {
                let _ = GUARD.with(|slot| slot.set(guard.clone()));
                // SAFETY: callbacks live in this executable for the thread's entire lifetime. Install
                // and remove on the same thread. The timer guarantees prompt teardown even when idle.
                unsafe {
                    let module = GetModuleHandleW(null());
                    let mouse = SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook), module, 0);
                    let key = SetWindowsHookExW(WH_KEYBOARD_LL, Some(key_hook), module, 0);
                    let desktop = SetWinEventHook(
                        EVENT_SYSTEM_DESKTOPSWITCH,
                        EVENT_SYSTEM_DESKTOPSWITCH,
                        null_mut(),
                        Some(window_event),
                        0,
                        0,
                        WINEVENT_OUTOFCONTEXT,
                    );
                    let target = window_at(point);
                    let destroy = target.and_then(|w| {
                        let hook = SetWinEventHook(
                            EVENT_OBJECT_DESTROY,
                            EVENT_OBJECT_DESTROY,
                            null_mut(),
                            Some(window_event),
                            w.pid,
                            w.tid,
                            WINEVENT_OUTOFCONTEXT,
                        );
                        (!hook.is_null()).then_some(hook)
                    });
                    let timer = SetTimer(null_mut(), 0, 100, None);
                    let pinned = target.is_some_and(|w| {
                        super::window_integrity(w.root as HWND)
                            .is_some_and(|il| !uipi_blocks(integrity, il))
                            && guard.window.set(w).is_ok()
                            && window_at(point) == Some(w)
                    });
                    let armed = !mouse.is_null()
                        && !key.is_null()
                        && !desktop.is_null()
                        && destroy.is_some()
                        && timer != 0
                        && pinned
                        && clear_input()
                        && !guard.invalid.load(Ordering::Acquire);
                    if ready.send(armed).is_ok() && armed {
                        let started = Instant::now();
                        let mut msg = MSG::default();
                        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                            DispatchMessageW(&msg);
                            if started.elapsed() > Duration::from_secs(3600) {
                                guard.invalid.store(true, Ordering::Release);
                            }
                            // Leave the veto hooks alive after invalidation, including when an
                            // owner input arrives between the last caller check and SendInput.
                            if guard.invalid.load(Ordering::Acquire)
                                && guard.dispatching.try_lock().is_ok()
                            {
                                break;
                            }
                        }
                    }
                    guard.invalid.store(true, Ordering::Release);
                    if timer != 0 {
                        KillTimer(null_mut(), timer);
                    }
                    if let Some(hook) = destroy {
                        UnhookWinEvent(hook);
                    }
                    if !desktop.is_null() {
                        UnhookWinEvent(desktop);
                    }
                    if !key.is_null() {
                        UnhookWindowsHookEx(key);
                    }
                    if !mouse.is_null() {
                        UnhookWindowsHookEx(mouse);
                    }
                }
            })
            .ok()?;
        ack.recv_timeout(Duration::from_millis(500))
            .ok()?
            .then_some(watch)
    }

    pub(super) fn target(&self) -> Option<u64> {
        self.guard.window.get().map(|w| w.root as u64)
    }
    pub(super) fn stamp(&self) -> Option<u64> {
        (!self.guard.invalid.load(Ordering::Acquire)).then_some(self.serial)
    }

    fn send_tagged(&self, inputs: &mut [INPUT]) -> usize {
        for input in inputs.iter_mut() {
            if input.r#type == INPUT_MOUSE {
                input.Anonymous.mi.dwExtraInfo = self.guard.tag;
            } else {
                input.Anonymous.ki.dwExtraInfo = self.guard.tag;
            }
        }
        // SAFETY: initialized INPUTs have the size and count specified. Windows inserts a
        // batch serially, without interleaving other mouse or keyboard input.
        unsafe {
            SendInput(
                inputs.len() as u32,
                inputs.as_ptr(),
                size_of::<INPUT>() as i32,
            ) as usize
        }
    }

    fn wait_observed(&self, expected: usize) -> bool {
        let start = Instant::now();
        while self.guard.observed.load(Ordering::Acquire) < expected {
            if start.elapsed() >= Duration::from_millis(250) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }

    fn dispatch(&self, target: u64, serial: u64, inputs: &mut [INPUT], paste: bool) -> bool {
        let Ok(_dispatch) = self.guard.dispatching.lock() else {
            return false;
        };
        if self.target() != Some(target)
            || self.stamp() != Some(serial)
            || !clear_input()
            || !self.guard.target_matches(paste)
        {
            return false;
        }
        let before = self.guard.observed.load(Ordering::Acquire);
        let inserted = self.send_tagged(inputs);
        // SendInput can report insertion even when our hook vetoed the edge.
        let observed = self.wait_observed(before + inserted);
        if inserted != inputs.len() || !observed {
            self.guard.invalid.store(true, Ordering::Release);
            if inserted != 0 && self.guard.held.load(Ordering::Acquire) != 0 {
                // The hook passes only releases for keys/buttons actually pressed by our batch.
                let before = self.guard.observed.load(Ordering::Acquire);
                let n = self.send_tagged(&mut [
                    mouse(0, 0, 0, MOUSEEVENTF_LEFTUP),
                    kbd(VK_V, 0, KEYEVENTF_KEYUP),
                    kbd(VK_CONTROL, 0, KEYEVENTF_KEYUP),
                ]);
                self.wait_observed(before + n);
            }
            return false;
        }
        self.stamp().is_some()
    }

    pub(super) fn click(
        &self,
        point: (i32, i32),
        abs: (i32, i32),
        target: u64,
        serial: u64,
    ) -> bool {
        if point != self.guard.point {
            return false;
        }
        self.dispatch(
            target,
            serial,
            &mut [
                mouse(
                    abs.0,
                    abs.1,
                    0,
                    MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE,
                ),
                mouse(0, 0, 0, MOUSEEVENTF_LEFTDOWN),
                mouse(0, 0, 0, MOUSEEVENTF_LEFTUP),
            ],
            false,
        )
    }

    pub(super) fn paste(&self, target: u64, serial: u64) -> bool {
        self.dispatch(
            target,
            serial,
            &mut [
                kbd(VK_CONTROL, 0, 0),
                kbd(VK_V, 0, 0),
                kbd(VK_V, 0, KEYEVENTF_KEYUP),
                kbd(VK_CONTROL, 0, KEYEVENTF_KEYUP),
            ],
            true,
        )
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.guard.invalid.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_distinguishes_hardware_viewer_and_guarded_batches() {
        let guard = Guard {
            point: (4, 5),
            window: OnceLock::new(),
            tag: 987,
            invalid: false.into(),
            dispatching: Mutex::new(()),
            observed: 0.into(),
            held: 0.into(),
        };
        assert!(
            !guard.is_tagged(true, 0),
            "other viewer injections pass through"
        );
        assert!(guard.is_tagged(true, guard.tag));
        assert!(!guard.invalid.load(Ordering::Acquire));
        assert!(
            !guard.is_tagged(false, guard.tag),
            "a marker cannot disguise hardware input"
        );
        assert!(guard.invalid.load(Ordering::Acquire));
        assert!(
            !guard.tagged_edge(true, None, 4, true),
            "suppress an unmatched V release"
        );
        guard.held.store(2, Ordering::Release);
        assert!(
            guard.tagged_edge(true, None, 2, true),
            "release Ctrl after invalidation"
        );
    }
}
