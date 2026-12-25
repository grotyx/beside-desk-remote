//! Native drag sessions can suppress ordinary CursorMoved events. Query the viewer client area
//! when winit delivers the drop, before converting physical pixels to remote display coordinates.
use egui_winit::winit::{
    raw_window_handle::{HasWindowHandle, RawWindowHandle},
    window::Window,
};

#[cfg(target_os = "linux")]
pub(super) fn position(window: &Window) -> Option<(f64, f64)> {
    use x11rb::protocol::xproto::ConnectionExt;
    let xid = match window.window_handle().ok()?.as_raw() {
        RawWindowHandle::Xlib(h) => u32::try_from(h.window).ok()?,
        RawWindowHandle::Xcb(h) => h.window.get(),
        _ => return None,
    };
    let (conn, _) = x11rb::connect(None).ok()?;
    let p = conn.query_pointer(xid).ok()?.reply().ok()?;
    p.same_screen.then(|| (p.win_x.into(), p.win_y.into()))
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(super) fn position(window: &Window) -> Option<(f64, f64)> {
    use windows_sys::Win32::{
        Foundation::POINT, Graphics::Gdi::ScreenToClient, UI::WindowsAndMessaging::GetCursorPos,
    };
    let RawWindowHandle::Win32(h) = window.window_handle().ok()?.as_raw() else {
        return None;
    };
    let mut p = POINT::default();
    // SAFETY: the winit window owns the HWND and p is writable for both calls.
    unsafe {
        (GetCursorPos(&mut p) != 0 && ScreenToClient(h.hwnd.get() as _, &mut p) != 0)
            .then(|| (p.x.into(), p.y.into()))
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(super) fn position(window: &Window) -> Option<(f64, f64)> {
    let RawWindowHandle::AppKit(h) = window.window_handle().ok()?.as_raw() else {
        return None;
    };
    // SAFETY: winit owns this NSView for the lifetime of the borrowed window, on the UI thread.
    let view = unsafe { h.ns_view.cast::<objc2_app_kit::NSView>().as_ref() };
    let p = view.convertPoint_fromView(view.window()?.mouseLocationOutsideOfEventStream(), None);
    let p = view.convertPointToBacking(p);
    let y = if view.isFlipped() {
        p.y
    } else {
        f64::from(window.inner_size().height) - p.y
    };
    Some((p.x, y))
}
