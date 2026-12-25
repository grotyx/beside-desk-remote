//! ScreenCapturer backends (plan §4.5). Owners: C1 (lib.rs, x11.rs), C2 (windows.rs),
//! M3-WAY (wayland.rs, wayland/), B9-MAC (macos.rs).
use rc_core::{MediaError, ScreenCapturer};

#[cfg(any(target_os = "macos", test))]
mod headless;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{MacView, screen_recording_allowed};

#[cfg(target_os = "linux")]
mod wayland;
mod win_util;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
mod windows_desktop;
#[cfg(target_os = "windows")]
pub use windows_desktop::{follow_input_desktop, on_user_input_desktop, set_follow_input_desktop};
#[cfg(target_os = "linux")]
mod x11;

#[cfg(target_os = "linux")]
pub use wayland::set_token_file as set_portal_token_file;
#[cfg(all(target_os = "linux", feature = "wayland"))]
pub use wayland::{EisSocket, VirtualOutput, eis as wayland_eis};

/// X11 = $DISPLAY. macOS = ScreenCaptureKit. Wayland = the portal (`wayland` feature); never X11 on a Wayland session, where
/// Xwayland shows only X clients (black on GNOME).
pub fn default_capturer() -> Result<Box<dyn ScreenCapturer>, MediaError> {
    #[cfg(target_os = "linux")]
    return match linux_backend(
        std::env::var("XDG_SESSION_TYPE").ok().as_deref(),
        cfg!(feature = "wayland"),
    )? {
        #[cfg(feature = "wayland")]
        Backend::Wayland => wayland::capturer(),
        #[cfg(not(feature = "wayland"))]
        Backend::Wayland => unreachable!("linux_backend checks the feature"),
        Backend::X11 => Ok(Box::new(x11::X11Capturer::new()?)),
    };
    #[cfg(target_os = "windows")]
    return Ok(Box::new(windows::DxgiCapturer::new()?));
    #[cfg(target_os = "macos")]
    return Ok(Box::new(macos::MacCapturer::new()?));
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    Err(MediaError::Unavailable(
        "no capture backend for this OS yet".into(),
    ))
}

/// True on a Wayland session (`XDG_SESSION_TYPE=wayland`): input then goes through [`wayland_eis`].
#[cfg(target_os = "linux")]
pub fn wayland_session() -> bool {
    is_wayland(std::env::var("XDG_SESSION_TYPE").ok().as_deref())
}

#[cfg(target_os = "linux")]
fn is_wayland(session_type: Option<&str>) -> bool {
    session_type.is_some_and(|t| t.eq_ignore_ascii_case("wayland"))
}

#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq)]
enum Backend {
    X11,
    Wayland,
}

#[cfg(target_os = "linux")]
fn linux_backend(session_type: Option<&str>, wayland_built: bool) -> Result<Backend, MediaError> {
    match (is_wayland(session_type), wayland_built) {
        (true, true) => Ok(Backend::Wayland),
        (true, false) => Err(MediaError::Unavailable(
            "Wayland session: this build has no Wayland capture (wayland feature); \
             X11 capture would be black"
                .into(),
        )),
        (false, _) => Ok(Backend::X11),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn backend_selection() {
        assert_eq!(
            linux_backend(Some("wayland"), true).unwrap(),
            Backend::Wayland
        );
        assert_eq!(
            linux_backend(Some("WAYLAND"), true).unwrap(),
            Backend::Wayland
        );
        let e = linux_backend(Some("wayland"), false).unwrap_err();
        assert!(matches!(e, MediaError::Unavailable(m) if m.contains("Wayland")));
        assert_eq!(linux_backend(Some("x11"), true).unwrap(), Backend::X11);
        assert_eq!(linux_backend(Some("tty"), false).unwrap(), Backend::X11);
        assert_eq!(linux_backend(None, true).unwrap(), Backend::X11);
    }
}
