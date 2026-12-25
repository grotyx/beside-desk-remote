//! InputInjector backends + HID keymap (plan §4.5). Owners: I1 (lib.rs, keymap.rs, x11.rs), I2 (windows.rs),
//! M3-WAY (wayland.rs), B5-WAY (xkb.rs), B9-MAC (macos.rs, mac_math.rs).
use rc_core::{DisplayId, DisplayInfo, InputError, InputInjector};

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod ime;
pub mod keymap;
mod mac_math;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::run_with_main_loop;
#[cfg(target_os = "macos")]
pub use macos::{accessibility_allowed, ask_accessibility_once};
#[cfg(target_os = "linux")]
mod wayland;
mod win_math;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "linux")]
mod x11;
#[cfg(target_os = "linux")]
mod xkb;

/// Letters, digits, Space and punctuation (HID 0x04..=0x38): keys an IME would compose.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn types_text(usage: u16) -> bool {
    (0x04..=0x38).contains(&usage)
}

/// X11 XTEST on `$DISPLAY`. A Wayland session gets an error, never XTEST: on Xwayland it would only
/// reach X clients. Wayland input comes from the portal session, through [`eis_injector`].
#[cfg(target_os = "linux")]
pub fn default_injector() -> Result<Box<dyn InputInjector>, InputError> {
    if is_wayland(std::env::var("XDG_SESSION_TYPE").ok().as_deref()) {
        return Err(InputError::Unavailable(
            "Wayland session: input needs the remote desktop portal (build with the wayland feature)"
                .into(),
        ));
    }
    Ok(Box::new(x11::X11Injector::new()?))
}

/// libei on the socket from the portal's `ConnectToEIS`. `eis` is kept alive with the injector
/// (it may own the portal session).
#[cfg(target_os = "linux")]
pub fn eis_injector(
    eis: impl std::os::fd::AsFd + Send + 'static,
) -> Result<Box<dyn InputInjector>, InputError> {
    Ok(Box::new(wayland::EiInjector::new(eis, None)?))
}

/// Map normalized input into the EIS region advertised by this Mutter stream.
#[cfg(target_os = "linux")]
pub fn mapped_eis_injector(
    eis: impl std::os::fd::AsFd + Send + 'static,
    mapping: String,
    input_allowed: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<Box<dyn InputInjector>, InputError> {
    Ok(Box::new(wayland::MappedInjector::new(
        eis,
        mapping,
        input_allowed,
    )?))
}

#[cfg(target_os = "linux")]
fn is_wayland(session_type: Option<&str>) -> bool {
    session_type.is_some_and(|t| t.eq_ignore_ascii_case("wayland"))
}
/// SendInput into the current input desktop.
#[cfg(target_os = "windows")]
pub fn default_injector() -> Result<Box<dyn InputInjector>, InputError> {
    Ok(Box::new(windows::WinInjector::default()))
}
/// CGEvent posting; needs Accessibility (the first refusal shows macOS's prompt once).
#[cfg(target_os = "macos")]
pub fn default_injector() -> Result<Box<dyn InputInjector>, InputError> {
    if !macos::accessibility_allowed() {
        macos::ask_accessibility_once();
        // Unavailable, not PermissionDenied: viewing goes on, input works once it is allowed
        return Err(InputError::Unavailable(macos::NOT_ALLOWED.into()));
    }
    Ok(Box::new(macos::MacInjector::new()?))
}
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
pub fn default_injector() -> Result<Box<dyn InputInjector>, InputError> {
    Err(InputError::Unavailable(
        "no input backend for this OS".into(),
    ))
}

/// Normalized 0..=65535 on display `id` -> virtual-desktop pixel (0 = first, 65535 = last pixel).
fn to_pixel(
    layout: &[DisplayInfo],
    id: DisplayId,
    x: u16,
    y: u16,
) -> Result<(i32, i32), InputError> {
    let d = layout
        .iter()
        .find(|d| d.id == id)
        .ok_or_else(|| InputError::Unavailable(format!("no display {id} in layout")))?;
    let scale =
        |n: u16, len: u32| ((u64::from(n) * u64::from(len.max(1) - 1) + 32767) / 65535) as i32;
    Ok((d.x + scale(x, d.width), d.y + scale(y, d.height)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disp(id: u8, x: i32, y: i32, width: u32, height: u32) -> DisplayInfo {
        DisplayInfo {
            id,
            width,
            height,
            x,
            y,
            scale_milli: 1000,
            primary: id == 0,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wayland_detection() {
        assert!(is_wayland(Some("wayland")));
        assert!(is_wayland(Some("Wayland")));
        assert!(!is_wayland(Some("x11")));
        assert!(!is_wayland(Some("tty")));
        assert!(!is_wayland(None));
    }

    #[test]
    fn pixel_mapping() {
        let l = [disp(0, 0, 0, 1920, 1080), disp(1, -1280, 100, 1280, 1024)];
        assert_eq!(to_pixel(&l, 0, 0, 0).unwrap(), (0, 0));
        assert_eq!(to_pixel(&l, 0, 65535, 65535).unwrap(), (1919, 1079));
        assert_eq!(to_pixel(&l, 0, 32768, 32768).unwrap(), (960, 540));
        assert_eq!(to_pixel(&l, 1, 0, 65535).unwrap(), (-1280, 1123));
        assert!(to_pixel(&l, 2, 0, 0).is_err());
        // every pixel of a 1920 wide display is reachable and the inverse round-trips
        for p in 0..1920u64 {
            let n = ((p * 65535 + 959) / 1919) as u16;
            assert_eq!(to_pixel(&l, 0, n, 0).unwrap().0, p as i32);
        }
    }
}
