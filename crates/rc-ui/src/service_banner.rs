//! B6-SECDESK: the banner of `besidedesk agent`, the SYSTEM helper the Windows service starts in
//! the console session while a remote session runs. Same rows and buttons as the app's banner
//! (B1), in a root window of its own on the user's desktop. Only pause and end go back.
//!
//! B7-SECFIX review: a SYSTEM window on the user's desktop must not take orders from the user's
//! processes. UIPI already holds back what a medium-integrity process may send it: injected input
//! (SendInput), and every window message except a few harmless ones (no WM_TIMER, WM_COPYDATA,
//! WM_DROPFILES, custom messages; UI Automation clients cannot drive it either). On top of that the
//! data-carrying messages are refused explicitly below, should any library have allowed them,
//! and the window takes no file drops (no OLE drop target). It shows no text field, link, file
//! dialog or menu: nothing that could start a program or read a file as SYSTEM. Its only outputs
//! are "pause control" and "end session", the same buttons the local user has in the app.

use std::time::{Duration, Instant};

use eframe::egui::{self, ViewportCommand};
use rc_core::{HostCommand, SessionInfo};
use tokio::sync::{mpsc, watch};

use crate::design::widgets::Kit;
use crate::design::{self as t, DARK, LIGHT};
use crate::i18n::{self, Lang};
use crate::motion::{MotionDriver, MotionPref};
use crate::screens::banner;

struct ServiceBanner {
    sessions: watch::Receiver<Vec<SessionInfo>>,
    commands: mpsc::Sender<HostCommand>,
    lang: Lang,
    motion: MotionDriver,
    t0: Instant,
    size: egui::Vec2,
}

impl eframe::App for ServiceBanner {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        banner::note_monitors(ui.ctx(), frame);
        let now = Instant::now();
        self.motion
            .begin_frame(now.saturating_duration_since(self.t0).as_secs_f64());
        let sessions = self.sessions.borrow().clone();
        let strings = i18n::s(self.lang);
        let size = banner::size(ui, strings, &sessions, now);
        if size != self.size {
            self.size = size;
            ui.ctx().send_viewport_cmd(ViewportCommand::InnerSize(size));
        }
        let dark = ui.style().visuals.dark_mode;
        let mut k = Kit {
            p: if dark { DARK } else { LIGHT },
            dark,
            s: strings,
            m: &mut self.motion,
            keyboard_focus: false,
            interactive: true,
        };
        for c in banner::contents(ui, &mut k, &sessions, now) {
            if matches!(
                c,
                HostCommand::PauseInput { .. } | HostCommand::EndSession(_)
            ) {
                let _ = self.commands.try_send(c);
            }
        }
        // the session clock ticks; rows change at most once a second
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }
}

/// Blocks the calling thread (the agent's main thread) until the process ends.
/// `sessions`: rows from the service; `commands`: pause / end buttons back to it.
pub fn run_service_banner(
    sessions: watch::Receiver<Vec<SessionInfo>>,
    commands: mpsc::Sender<HostCommand>,
    lang: &str,
) -> eframe::Result<()> {
    let lang = Lang::from_tag(lang);
    let title = i18n::s(lang).banner_title;
    let options = eframe::NativeOptions {
        viewport: banner::builder(title, banner::INITIAL_SIZE)
            .with_icon(std::sync::Arc::new(crate::app_icon()))
            .with_drag_and_drop(false), // the app's banner takes files; this one never does
        ..Default::default()
    };
    eframe::run_native(
        "besidedesk-agent",
        options,
        Box::new(move |cc| {
            #[cfg(windows)]
            refuse_foreign_messages(cc)?;
            t::install_fonts(&cc.egui_ctx, lang);
            crate::watch_status(sessions.clone(), cc.egui_ctx.clone());
            Ok(Box::new(ServiceBanner {
                sessions,
                commands,
                lang,
                motion: MotionDriver::new(MotionPref::Full),
                t0: Instant::now(),
                size: banner::INITIAL_SIZE,
            }))
        }),
    )
}

/// WM_COPYDATA, WM_DROPFILES and WM_COPYGLOBALDATA from lower-integrity processes: off for the
/// whole process and for this window (UIPI blocks them already; this keeps it so). Fails closed:
/// no banner (and so no agent) if the window cannot be found or its filter not set.
#[cfg(windows)]
#[allow(unsafe_code)] // user32 message filter FFI
fn refuse_foreign_messages(
    w: &impl raw_window_handle::HasWindowHandle,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use raw_window_handle::RawWindowHandle;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        ChangeWindowMessageFilter, ChangeWindowMessageFilterEx, MSGFLT_DISALLOW, MSGFLT_REMOVE,
        WM_COPYDATA, WM_DROPFILES,
    };
    const WM_COPYGLOBALDATA: u32 = 0x0049; // undocumented drag-and-drop companion of WM_DROPFILES
    let RawWindowHandle::Win32(h) = w.window_handle()?.as_raw() else {
        return Err("no Win32 window".into());
    };
    let hwnd = h.hwnd.get() as windows_sys::Win32::Foundation::HWND;
    for m in [WM_COPYDATA, WM_DROPFILES, WM_COPYGLOBALDATA] {
        // SAFETY: `hwnd` is this thread's live window; no extended result is asked for.
        let ok = unsafe {
            ChangeWindowMessageFilter(m, MSGFLT_REMOVE); // best effort: not in it unless allowed
            ChangeWindowMessageFilterEx(hwnd, m, MSGFLT_DISALLOW, std::ptr::null_mut()) != 0
        };
        if !ok {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}
