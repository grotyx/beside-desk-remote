//! B9-AUTO: Settings → Remote access → Virtual display, "a host with no monitor must still show a screen".
//! Windows: the installer installs the bundled virtual display driver (VirtualDrivers/
//! Virtual-Display-Driver, MIT, signed through SignPath Foundation) and the BesideDesk service
//! turns it on only while no monitor is connected (PLAN §11.1). Nothing to click here: one status
//! line (installed, or reinstall BesideDesk). B7-VDD's winget Add/Remove is gone; its audit
//! records stay readable in History. macOS: temporary display switch. Linux: a link to docs/headless.md.

use eframe::egui::{self, Id, Rect, Ui, pos2, vec2};

use super::settings::{row, section};
use crate::design::widgets::{self as w, Kind, Kit};
use crate::design::{self as t};

/// Linux/macOS (and the guide in general): how to get a screen without a monitor.
pub const GUIDE_URL: &str =
    "https://github.com/grotyx/beside-desk-remote/blob/main/docs/headless.md";

pub struct VirtualDisplay {
    /// Windows status line; otherwise only the guide link. A field so tests can draw both.
    pub windows: bool,
    /// The device exists (read by the app through its ServicePort). None = not read yet.
    pub installed: Option<bool>,
}

pub enum DisplayOut {
    OpenGuide,
}

#[allow(clippy::derivable_impls)] // `windows` is true on Windows
impl Default for VirtualDisplay {
    fn default() -> Self {
        Self {
            windows: cfg!(windows),
            installed: None,
        }
    }
}

/// Opens a local folder in the file manager (Explorer, Finder, xdg-open), no shell.
pub fn open_folder(dir: &std::path::Path) {
    #[cfg(windows)]
    let cmd = {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        std::process::Command::new(std::path::Path::new(&root).join("explorer.exe"))
            .arg(dir)
            .spawn()
    };
    #[cfg(target_os = "macos")]
    let cmd = std::process::Command::new("/usr/bin/open").arg(dir).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let cmd = std::process::Command::new("xdg-open").arg(dir).spawn();
    if let Ok(mut child) = cmd {
        std::thread::spawn(move || child.wait()); // reap it
    }
}

/// Opens a constant URL above, or a download link from the signed update manifest (https on the
/// update feed's host), in the default browser (no shell).
pub fn open_url(url: &str) {
    open_target(url.as_ref());
}

/// Opens a web link or a local document with its associated app.
#[cfg(windows)]
pub fn open_target(target: &std::ffi::OsStr) {
    let target = target.to_owned();
    std::thread::spawn(move || match shell_open(&target) {
        Ok(()) => {}
        Err(e) => tracing::warn!("could not open a link or document: {e}"),
    });
}

#[cfg(windows)]
#[allow(unsafe_code)] // Shell and COM FFI
fn shell_open(target: &std::ffi::OsStr) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null;
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows_sys::core::w;

    let target: Vec<u16> = target.encode_wide().chain(Some(0)).collect();
    // SAFETY: The reserved pointer is null and the flags select an STA for shell extensions.
    let hresult = unsafe {
        CoInitializeEx(
            null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    if hresult < 0 {
        return Err(std::io::Error::from_raw_os_error(hresult));
    }
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        // This thread has no message loop and ends right after: wait until the open is delivered.
        fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: w!("open"),
        lpFile: target.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: Both strings are NUL-terminated and live through the call. COM is initialized here.
    let opened = match unsafe { ShellExecuteExW(&mut info) } {
        0 => Err(std::io::Error::last_os_error()),
        _ => Ok(()),
    };
    // SAFETY: Balance the successful CoInitializeEx on this thread, including S_FALSE.
    unsafe { CoUninitialize() };
    opened
}

/// Opens a web link or a local document with its associated app.
#[cfg(not(windows))]
pub fn open_target(target: &std::ffi::OsStr) {
    #[cfg(target_os = "macos")]
    let cmd = std::process::Command::new("/usr/bin/open")
        .arg(target)
        .spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let cmd = std::process::Command::new("xdg-open").arg(target).spawn();
    if let Ok(mut child) = cmd {
        std::thread::spawn(move || child.wait()); // reap it
    }
}

/// The section, drawn at `y` inside the settings scroll area. -> (bottom y, action).
pub fn show(
    ui: &mut Ui,
    k: &mut Kit,
    st: &VirtualDisplay,
    x0: f32,
    right: f32,
    y: f32,
    mac_enabled: &mut bool,
) -> (f32, Option<DisplayOut>) {
    let x = x0 + t::SP24;
    let r = right - t::SP24;
    let mut out = None;
    let y = section(ui, k, x0, right, y, k.s.vd_section, |ui, k, y| {
        if !st.windows {
            let mut y = y;
            if cfg!(target_os = "macos") {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_secs(1));
                let help = if rc_core::temporary_display_active()
                    .load(std::sync::atomic::Ordering::Acquire)
                {
                    k.s.vd_mac_active
                } else {
                    k.s.vd_mac_help
                };
                let (h, slot) = row(
                    ui,
                    k,
                    x,
                    r,
                    y,
                    k.s.vd_mac_title,
                    Some(help),
                    t::SWITCH_W,
                    t::COMPACT_H,
                );
                w::toggle(
                    ui,
                    k,
                    Id::unique("mac_virtual_display"),
                    slot,
                    mac_enabled,
                    ui.is_enabled(),
                    k.s.vd_mac_title,
                );
                y += h;
            }
            let gw = w::text_width(ui, k.s.vd_guide, t::body_medium()).max(48.0) + 32.0;
            let (h, slot) = row(
                ui,
                k,
                x,
                r,
                y,
                k.s.vd_title,
                (!cfg!(target_os = "macos")).then_some(k.s.vd_guide_help),
                gw,
                t::BUTTON_H,
            );
            if w::button(
                ui,
                k,
                Id::unique("vd_guide"),
                slot,
                k.s.vd_guide,
                Kind::Secondary,
                true,
                None,
            )
            .clicked()
            {
                out = Some(DisplayOut::OpenGuide);
            }
            return y + h;
        }
        let status = match st.installed {
            Some(false) => k.s.vd_missing,
            _ => k.s.vd_installed, // the installer always adds it; unread = not yet known
        };
        let (h, _) = row(ui, k, x, r, y, k.s.vd_title, Some(status), 0.0, 0.0);
        let node = ui.interact(
            Rect::from_min_size(pos2(x, y), vec2(r - x, h)),
            Id::unique("vd_status"),
            egui::Sense::hover(),
        );
        w::a11y(&node, k, || {
            egui::WidgetInfo::labeled(egui::Role::Label, true, status)
        });
        y + h
    });
    (y, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    #[ignore = "opens the default text viewer"]
    fn shell_opens_text_in_unicode_folder() {
        // Keep the fixture available for the viewer after the call returns.
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp/rc-ui open 한");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("document.txt");
        std::fs::write(&file, "BesideDesk open test\n").unwrap();

        std::thread::spawn(move || shell_open(file.as_os_str()))
            .join()
            .unwrap()
            .unwrap();
        assert!(shell_open(dir.join("missing.txt").as_os_str()).is_err());
    }

    /// Draws the Windows status line (on any OS) and saves a shot.
    fn ui_run(lang: crate::i18n::Lang, shot: &str, installed: Option<bool>) -> Vec<String> {
        use egui_kittest::Harness;
        use egui_kittest::kittest::Queryable;
        use egui_kittest::wgpu::{WgpuTestRenderer, create_render_state, default_wgpu_setup};
        let st = VirtualDisplay {
            windows: true,
            installed,
        };
        let mut motion = crate::motion::MotionDriver::new(crate::motion::MotionPref::Off);
        let mut fonts = false;
        let mut h = Harness::builder()
            .with_size([760.0, 320.0])
            .renderer(WgpuTestRenderer::from_render_state(create_render_state(
                default_wgpu_setup(),
                Default::default(),
            )))
            .build_ui(move |ui| {
                if !fonts {
                    crate::design::install_fonts(ui.ctx(), lang);
                    fonts = true;
                }
                let mut k = Kit {
                    p: crate::design::LIGHT,
                    dark: false,
                    s: crate::i18n::s(lang),
                    m: &mut motion,
                    keyboard_focus: false,
                    interactive: true,
                };
                let r = ui.max_rect();
                let (x0, right, y) = (r.min.x + 16.0, r.max.x - 16.0, r.min.y + 16.0);
                show(ui, &mut k, &st, x0, right, y, &mut true);
            });
        h.run_steps(2);
        // unit tests get no CARGO_TARGET_TMPDIR
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp/rc-ui-vdd");
        std::fs::create_dir_all(&dir).unwrap();
        h.render()
            .expect("offscreen render")
            .save(dir.join(format!("{shot}.png")))
            .unwrap();
        let s = crate::i18n::s(lang);
        [s.vd_installed, s.vd_missing]
            .into_iter()
            .filter(|l| h.query_by_label(l).is_some())
            .map(String::from)
            .collect()
    }

    #[test]
    fn windows_shows_one_status_line() {
        use crate::i18n::{EN, KO, Lang};
        assert_eq!(
            ui_run(Lang::En, "installed_en", Some(true)),
            [EN.vd_installed]
        );
        assert_eq!(ui_run(Lang::En, "missing_en", Some(false)), [EN.vd_missing]);
        assert_eq!(ui_run(Lang::Ko, "installed_ko", None), [KO.vd_installed]);
    }
}
