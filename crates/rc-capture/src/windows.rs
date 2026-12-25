//! Windows capture: DXGI Desktop Duplication with cursor compositing.
//!
//! Survives desktop events (M3-WIN): a lost duplication (mode change, rotation, full-screen app,
//! GPU reset, display added/removed) is re-created on the `win_util::retry_delay` schedule; a secure
//! input desktop (UAC prompt, Ctrl+Alt+Del, lock screen) pauses capture and sets
//! `rc_core::platform_status().secure_desktop` until the user's desktop is back. The secure desktop
//! itself is captured only by the SYSTEM agent of `besidedesk service`, for a session allowed to
//! (B6-SECDESK, windows_desktop.rs); the thread then follows the input desktop.
#![allow(unsafe_code)] // D3D11 / DXGI / user32 FFI

use crate::win_util::{GIVE_UP, Rot, SECURE_POLL, retry_delay, rotate_into, rotated};
use crate::windows_desktop::{Desk, sync_thread};
use bytes::Bytes;
use rc_core::{
    CaptureEvent, CaptureOpts, CursorShape, CursorState, DisplayId, DisplayInfo, Frame, MediaError,
    PixelFormat, ScreenCapturer, normalize_px,
};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{E_FAIL, HMODULE};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
    D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_MODE_ROTATION, DXGI_MODE_ROTATION_ROTATE90,
    DXGI_MODE_ROTATION_ROTATE180, DXGI_MODE_ROTATION_ROTATE270, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_DEVICE_RESET,
    DXGI_ERROR_INVALID_CALL, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
    DXGI_OUTDUPL_POINTER_SHAPE_INFO, DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR,
    DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput1,
    IDXGIOutputDuplication, IDXGIResource,
};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForMonitor, MDT_EFFECTIVE_DPI,
    SetProcessDpiAwarenessContext,
};
use windows::core::Interface;

/// Re-enumerate this often while capturing: a display added or removed elsewhere moves the virtual
/// desktop (pointer mapping) without always costing this output its duplication.
const LAYOUT_EVERY: Duration = Duration::from_secs(2);
/// The input desktop and session lock are checked this often: Win+L on the Default desktop
/// costs no duplication, so this alone stops the picture (and input) of a just-locked PC.
const SYNC_EVERY: Duration = Duration::from_millis(250);

pub struct DxgiCapturer {
    t0: Instant,
    /// Last display wake-up (`keep_display_on`).
    woke: Option<Instant>,
    displays: Vec<DisplayInfo>,
    outputs: Vec<Output>, // index = DisplayId
    active: Option<Active>,
}

struct Output {
    adapter: IDXGIAdapter1,
    output: IDXGIOutput1,
    name: [u16; 32], // \\.\DISPLAYn: follows one monitor when indices shift
}

struct Active {
    id: DisplayId,
    name: [u16; 32],
    opts: CaptureOpts,
    dup: Option<Dup>, // None after a loss / on a secure desktop until re-created
    lost: Lost,
    layout_at: Instant,
    sync_at: Instant,
    img: Img, // last desktop image, BGRA, desktop orientation, no cursor
    dirty: bool,
    last: Option<Instant>,
    cursor: Cursor,
}

/// Re-create state while `dup` is None.
struct Lost {
    since: Instant,
    failures: u32,
    retry_at: Instant,
}

impl Lost {
    fn new(now: Instant) -> Self {
        Self {
            since: now,
            failures: 0,
            retry_at: now,
        }
    }
}

#[derive(Default)]
struct Img {
    data: Vec<u8>,
    w: u32,
    h: u32,
}

impl Img {
    fn new((w, h): (u32, u32)) -> Self {
        Self {
            data: vec![0; w as usize * h as usize * 4],
            w,
            h,
        }
    }
}

struct Dup {
    dup: IDXGIOutputDuplication,
    device: ID3D11Device,
    ctx: ID3D11DeviceContext,
    staging: Option<(ID3D11Texture2D, (u32, u32))>, // sized from the first acquired texture
    rot: Rot,
    size: (u32, u32), // desktop orientation, from the mode
}

#[derive(Default)]
struct Cursor {
    visible: bool,
    x: i32,
    y: i32,
    shape: Vec<u8>,
    info: DXGI_OUTDUPL_POINTER_SHAPE_INFO,
    /// cursor stream: changed since `cursor()` / since `next` last looked; shape to rebuild
    changed: bool,
    wake: bool,
    new_shape: bool,
    arc: Option<Arc<CursorShape>>,
}

fn os(e: windows::core::Error) -> MediaError {
    MediaError::Os(format!("DXGI: {e}"))
}

fn rot(r: DXGI_MODE_ROTATION) -> Rot {
    match r {
        DXGI_MODE_ROTATION_ROTATE90 => Rot::R90,
        DXGI_MODE_ROTATION_ROTATE180 => Rot::R180,
        DXGI_MODE_ROTATION_ROTATE270 => Rot::R270,
        _ => Rot::R0, // IDENTITY / UNSPECIFIED
    }
}

/// A session watches the screen: a monitor that went dark (a locked PC after a minute) is turned
/// on, and stays on, as if someone touched the mouse. At most every 20 s (the idle timeout is
/// at least a minute).
fn keep_display_on(woke: &mut Option<Instant>) {
    use windows::Win32::System::Power::{
        ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED, SetThreadExecutionState,
    };
    if woke.is_some_and(|t| t.elapsed() < Duration::from_secs(20)) {
        return;
    }
    // SAFETY: no pointers; resets the display and system idle timers once.
    let prev = unsafe { SetThreadExecutionState(ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED) };
    // 0 = refused: try again on the next frame instead of in 20 s
    if prev.0 != 0 {
        *woke = Some(Instant::now());
    }
}

/// Service agent only (it follows the input desktop, so this thread is on it): a session that
/// starts while the monitor is already off (a locked PC after its idle timeout) wakes it with one
/// pointer move of zero pixels, which SetThreadExecutionState alone does not do. Sent at every
/// capture start, since Windows offers no simple query for a monitor's power state; on a lit
/// display it changes nothing (the pointer stays where it is).
fn wake_display() {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_0, INPUT_MOUSE, MOUSEEVENTF_MOVE, MOUSEINPUT, SendInput,
    };
    let input = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dwFlags: MOUSEEVENTF_MOVE,
                ..Default::default()
            },
        },
    };
    // SAFETY: one initialized INPUT and its real size. A refusal (UIPI, no desktop) is ignored:
    // the session then only shows a dark screen until someone touches the PC.
    unsafe {
        SendInput(&[input], size_of::<INPUT>() as i32);
    }
}

pub(crate) fn set_secure(on: bool) {
    rc_core::platform_status()
        .send_if_modified(|s| std::mem::replace(&mut s.secure_desktop, on) != on);
}

type Outputs = (Vec<DisplayInfo>, Vec<Output>);

fn enumerate() -> windows::core::Result<Outputs> {
    // SAFETY: plain COM calls; every out value is owned by the returned interfaces.
    unsafe {
        let factory: IDXGIFactory1 = CreateDXGIFactory1()?;
        let (mut infos, mut outs) = (Vec::new(), Vec::new());
        let mut ai = 0;
        while let Ok(adapter) = factory.EnumAdapters1(ai) {
            ai += 1;
            let mut oi = 0;
            while let Ok(output) = adapter.EnumOutputs(oi) {
                oi += 1;
                let desc = output.GetDesc()?;
                if !desc.AttachedToDesktop.as_bool() || infos.len() > usize::from(DisplayId::MAX) {
                    continue;
                }
                let r = desc.DesktopCoordinates; // physical pixels (per-monitor DPI aware v2)
                let (mut dpi, mut dpi_y) = (96, 96);
                if GetDpiForMonitor(desc.Monitor, MDT_EFFECTIVE_DPI, &mut dpi, &mut dpi_y).is_err()
                {
                    dpi = 96;
                }
                infos.push(DisplayInfo {
                    id: infos.len() as DisplayId,
                    width: (r.right - r.left) as u32,
                    height: (r.bottom - r.top) as u32,
                    x: r.left,
                    y: r.top,
                    scale_milli: dpi * 1000 / 96,
                    primary: r.left == 0 && r.top == 0,
                });
                outs.push(Output {
                    adapter: adapter.clone(),
                    output: output.cast::<IDXGIOutput1>()?,
                    name: desc.DeviceName,
                });
            }
        }
        Ok((infos, outs))
    }
}

fn open(adapter: &IDXGIAdapter1, output: &IDXGIOutput1) -> windows::core::Result<Dup> {
    // SAFETY: plain COM calls with valid out pointers.
    unsafe {
        let (mut device, mut ctx) = (None, None);
        D3D11CreateDevice(
            adapter,
            D3D_DRIVER_TYPE_UNKNOWN, // required when an adapter is given
            HMODULE::default(),
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            None,
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            Some(&mut ctx),
        )?;
        let device: ID3D11Device = device.ok_or(windows::core::Error::from(E_FAIL))?;
        let ctx = ctx.ok_or(windows::core::Error::from(E_FAIL))?;
        let dup = output.DuplicateOutput(&device)?;
        let desc = dup.GetDesc();
        let rot = rot(desc.Rotation);
        // the duplicated texture is in scan-out orientation; the desktop is that rotated by `rot`
        let size = rotated((desc.ModeDesc.Width, desc.ModeDesc.Height), rot);
        Ok(Dup {
            dup,
            device,
            ctx,
            staging: None,
            rot,
            size,
        })
    }
}

impl Dup {
    /// Waits up to `ms` for a desktop or pointer update. Ok(true) = the output frame changed.
    fn acquire(
        &mut self,
        ms: u32,
        with_cursor: bool,
        cursor: &mut Cursor,
        img: &mut Img,
    ) -> windows::core::Result<bool> {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut res: Option<IDXGIResource> = None;
        // SAFETY: valid out pointers; the frame is released below on every path.
        unsafe { self.dup.AcquireNextFrame(ms, &mut info, &mut res) }?;
        let r = self.read(&info, res, with_cursor, cursor, img);
        // SAFETY: a frame is held (AcquireNextFrame succeeded).
        let released = unsafe { self.dup.ReleaseFrame() };
        let changed = r?;
        released?;
        Ok(changed)
    }

    fn read(
        &mut self,
        info: &DXGI_OUTDUPL_FRAME_INFO,
        res: Option<IDXGIResource>,
        with_cursor: bool,
        c: &mut Cursor,
        img: &mut Img,
    ) -> windows::core::Result<bool> {
        let mut changed = false;
        // pointer position and shape are in desktop orientation: composited after rotation
        if info.LastMouseUpdateTime != 0 {
            let p = info.PointerPosition;
            let now = (p.Visible.as_bool(), p.Position.x, p.Position.y);
            let moved = now != (c.visible, c.x, c.y);
            changed |= with_cursor && moved;
            c.changed |= moved;
            c.wake |= moved;
            (c.visible, c.x, c.y) = now;
        }
        if info.PointerShapeBufferSize > 0 {
            c.shape.resize(info.PointerShapeBufferSize as usize, 0);
            let mut need = 0;
            // SAFETY: the buffer holds PointerShapeBufferSize bytes.
            unsafe {
                self.dup.GetFramePointerShape(
                    info.PointerShapeBufferSize,
                    c.shape.as_mut_ptr().cast(),
                    &mut need,
                    &mut c.info,
                )
            }?;
            c.shape.truncate(need as usize);
            changed |= with_cursor;
            (c.changed, c.wake, c.new_shape) = (true, true, true);
        }
        // LastPresentTime == 0 = pointer-only update; its texture can be empty (black) right after
        // DuplicateOutput (seen on Windows 11), so only presented frames are copied.
        if info.LastPresentTime != 0 {
            let tex: ID3D11Texture2D = res.ok_or(windows::core::Error::from(E_FAIL))?.cast()?;
            let mut td = D3D11_TEXTURE2D_DESC::default();
            // SAFETY: valid out pointer.
            unsafe { tex.GetDesc(&mut td) };
            let src = (td.Width, td.Height);
            if src.0 == 0 || src.1 == 0 {
                return Ok(changed);
            }
            let staging = match &self.staging {
                Some((s, sz)) if *sz == src => s.clone(),
                _ => {
                    let desc = D3D11_TEXTURE2D_DESC {
                        Width: src.0,
                        Height: src.1,
                        MipLevels: 1,
                        ArraySize: 1,
                        Format: DXGI_FORMAT_B8G8R8A8_UNORM, // DuplicateOutput always gives BGRA8
                        SampleDesc: DXGI_SAMPLE_DESC {
                            Count: 1,
                            Quality: 0,
                        },
                        Usage: D3D11_USAGE_STAGING,
                        BindFlags: 0,
                        CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                        MiscFlags: 0,
                    };
                    let mut s = None;
                    // SAFETY: valid desc and out pointer.
                    unsafe { self.device.CreateTexture2D(&desc, None, Some(&mut s)) }?;
                    let s = s.ok_or(windows::core::Error::from(E_FAIL))?;
                    self.staging = Some((s.clone(), src));
                    s
                }
            };
            let dst = rotated(src, self.rot);
            if (img.w, img.h) != dst {
                *img = Img::new(dst);
            }
            let mut m = D3D11_MAPPED_SUBRESOURCE::default();
            // SAFETY: staging and tex have the same size and format (staging is made from tex's desc).
            unsafe {
                self.ctx.CopyResource(&staging, &tex);
                self.ctx.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut m))?;
            }
            let pitch = m.RowPitch as usize;
            let len = pitch * (src.1 as usize - 1) + src.0 as usize * 4;
            // SAFETY: a mapped w x h BGRA texture has h rows of RowPitch >= w*4 bytes.
            let data = unsafe { std::slice::from_raw_parts(m.pData.cast::<u8>(), len) };
            rotate_into(data, pitch, src, self.rot, &mut img.data);
            // SAFETY: mapped above.
            unsafe { self.ctx.Unmap(&staging, 0) };
            changed = true;
        }
        Ok(changed)
    }
}

/// DXGI shape -> premultiplied BGRA for the cursor stream. None = too large or malformed.
// shortcut: XOR (inverting) pixels become opaque black, as there is no screen under them here;
// draw them as an outline if a cursor looks wrong on dark backgrounds.
fn cursor_shape(c: &Cursor) -> Option<CursorShape> {
    let t = c.info.Type as i32;
    let mono = t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME.0;
    let (w, pitch) = (c.info.Width as usize, c.info.Pitch as usize);
    let h = if mono {
        c.info.Height / 2
    } else {
        c.info.Height
    } as usize;
    let mut out = Vec::with_capacity(w * h * 4);
    for y in 0..h {
        for x in 0..w {
            let px: [u8; 4] = if mono {
                let bit = 0x80u8 >> (x % 8);
                let and = c.shape.get(y * pitch + x / 8)? & bit != 0;
                let xor = c.shape.get((y + h) * pitch + x / 8)? & bit != 0;
                match (and, xor) {
                    (true, false) => [0; 4],
                    (false, true) => [255; 4],
                    _ => [0, 0, 0, 255],
                }
            } else {
                let p = c.shape.get(y * pitch + x * 4..y * pitch + x * 4 + 4)?;
                let a = u32::from(p[3]);
                let pm = |v: u8| (u32::from(v) * a / 255) as u8;
                if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR.0 {
                    [pm(p[0]), pm(p[1]), pm(p[2]), p[3]]
                } else if a == 0 {
                    [p[0], p[1], p[2], 255]
                } else if p[..3] == [0, 0, 0] {
                    [0; 4]
                } else {
                    [0, 0, 0, 255]
                }
            };
            out.extend_from_slice(&px);
        }
    }
    let s = CursorShape {
        width: u16::try_from(w).ok()?,
        height: u16::try_from(h).ok()?,
        hot_x: u16::try_from(c.info.HotSpot.x).ok()?,
        hot_y: u16::try_from(c.info.HotSpot.y).ok()?,
        bgra: out.into(),
    };
    s.valid().then_some(s)
}

/// DXGI pointer shapes: COLOR = straight-alpha BGRA, MASKED_COLOR = alpha 0 replace / 0xFF XOR,
/// MONOCHROME = 1 bpp AND mask over XOR mask.
fn composite_cursor(img: &mut [u8], (w, h): (u32, u32), c: &Cursor) {
    if !c.visible || c.shape.is_empty() {
        return;
    }
    let t = c.info.Type as i32;
    let mono = t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME.0;
    let ch = if mono {
        c.info.Height / 2
    } else {
        c.info.Height
    } as usize;
    let pitch = c.info.Pitch as usize;
    for cy in 0..ch {
        let y = c.y + cy as i32;
        if y < 0 || y >= h as i32 {
            continue;
        }
        for cx in 0..c.info.Width as usize {
            let x = c.x + cx as i32;
            if x < 0 || x >= w as i32 {
                continue;
            }
            let i = (y as usize * w as usize + x as usize) * 4;
            let d = &mut img[i..i + 3];
            if mono {
                let bit = 0x80u8 >> (cx % 8);
                let and = c.shape.get(cy * pitch + cx / 8);
                let xor = c.shape.get((cy + ch) * pitch + cx / 8);
                let (Some(and), Some(xor)) = (and, xor) else {
                    return;
                };
                for v in d.iter_mut() {
                    if and & bit == 0 {
                        *v = 0;
                    }
                    if xor & bit != 0 {
                        *v ^= 0xff;
                    }
                }
                continue;
            }
            let Some(s) = c.shape.get(cy * pitch + cx * 4..cy * pitch + cx * 4 + 4) else {
                return;
            };
            let a = u32::from(s[3]);
            for k in 0..3 {
                d[k] = if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR.0 {
                    ((u32::from(s[k]) * a + u32::from(d[k]) * (255 - a)) / 255) as u8
                } else if a == 0 {
                    s[k]
                } else {
                    d[k] ^ s[k]
                };
            }
        }
    }
}

impl DxgiCapturer {
    pub fn new() -> Result<Self, MediaError> {
        // Physical pixels in DesktopCoordinates and real DPI from GetDpiForMonitor need per-monitor
        // awareness v2. Fails harmlessly when already set (manifest, eframe/winit, an earlier call).
        // SAFETY: plain user32 call.
        let _ =
            unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
        let (displays, outputs) =
            enumerate().map_err(|e| MediaError::Unavailable(format!("DXGI: {e}")))?;
        if displays.is_empty() {
            return Err(MediaError::NoDisplay("DXGI: no attached outputs".into()));
        }
        Ok(Self {
            t0: Instant::now(),
            woke: None,
            displays,
            outputs,
            active: None,
        })
    }

    /// Re-enumerates; the active capture follows its monitor by device name (default if it is gone).
    /// Some(ev) = the layout changed.
    fn refresh_layout(&mut self) -> Result<Option<CaptureEvent>, MediaError> {
        let (displays, outputs) = enumerate().map_err(os)?;
        if displays.is_empty() {
            return Err(MediaError::NoDisplay("DXGI: no attached outputs".into()));
        }
        if let Some(a) = self.active.as_mut() {
            let i = outputs
                .iter()
                .position(|o| o.name == a.name)
                .or_else(|| rc_core::choose_display(&displays, None).map(|d| usize::from(d.id)))
                .unwrap_or(0);
            if outputs[i].name != a.name && a.dup.take().is_some() {
                a.lost = Lost::new(Instant::now());
            }
            (a.id, a.name) = (i as DisplayId, outputs[i].name);
        }
        let changed = displays != self.displays;
        (self.displays, self.outputs) = (displays, outputs);
        Ok(changed.then(|| CaptureEvent::DisplaysChanged(self.displays.clone())))
    }

    fn open_active(&mut self) -> Result<(), MediaError> {
        let a = self.active.as_mut().expect("capture started");
        let o = &self.outputs[usize::from(a.id)];
        let dup = open(&o.adapter, &o.output).map_err(os)?;
        // SAFETY: plain COM call on a live adapter.
        if let Ok(d) = unsafe { o.adapter.GetDesc1() } {
            let luid =
                u64::from(d.AdapterLuid.LowPart) | (u64::from(d.AdapterLuid.HighPart as u32) << 32);
            // the hardware video encoder prefers this GPU (rc-codec-mf)
            let mut m = rc_core::capture_adapters()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            m.insert(a.id, luid);
        }
        let (w, h) = dup.size;
        if w > 7680 || h > 4320 {
            return Err(MediaError::Unavailable(
                "display larger than 7680x4320".into(),
            ));
        }
        if (a.img.w, a.img.h) != (w, h) {
            a.img = Img::new((w, h)); // same size: keep the old image until the first new frame
        }
        a.dirty = false;
        a.dup = Some(dup);
        Ok(())
    }

    /// One re-create step while the duplication is gone. Some(ev) = report this event now.
    fn recover(&mut self) -> Result<Option<CaptureEvent>, MediaError> {
        let now = Instant::now();
        let a = self.active.as_mut().expect("capture started");
        if now < a.lost.retry_at {
            return Ok(None);
        }
        if sync_thread() == Desk::Paused {
            // no give-up: a lock screen may stay for hours; the session shows why it is paused
            a.lost = Lost::new(now);
            a.lost.retry_at = now + SECURE_POLL;
            return Ok(None);
        }
        let r = match self.refresh_layout() {
            Ok(None) => self.open_active().map(|()| None),
            other => other,
        };
        let a = self.active.as_mut().expect("capture started");
        match r {
            Ok(ev) => {
                if a.dup.is_some() {
                    a.lost = Lost::new(now);
                    a.layout_at = now + LAYOUT_EVERY;
                }
                Ok(ev)
            }
            // GPU reset, mode switch in progress, E_ACCESSDENIED in the middle of a desktop switch
            Err(_) if now.duration_since(a.lost.since) < GIVE_UP => {
                a.lost.failures += 1;
                a.lost.retry_at = now + retry_delay(a.lost.failures);
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

impl ScreenCapturer for DxgiCapturer {
    fn displays(&mut self) -> Result<Vec<DisplayInfo>, MediaError> {
        self.refresh_layout()?;
        Ok(self.displays.clone())
    }

    fn start(&mut self, display: DisplayId, opts: CaptureOpts) -> Result<(), MediaError> {
        self.stop();
        self.refresh_layout()?;
        let Some(o) = self.outputs.get(usize::from(display)) else {
            return Err(MediaError::NoSuchDisplay(display));
        };
        let now = Instant::now();
        self.active = Some(Active {
            id: display,
            name: o.name,
            opts,
            dup: None,
            lost: Lost::new(now),
            layout_at: now + LAYOUT_EVERY,
            sync_at: now + SYNC_EVERY,
            img: Img::default(),
            dirty: false,
            last: None,
            cursor: Cursor::default(),
        });
        if sync_thread() == Desk::Paused {
            return Ok(()); // starts paused; next() opens the duplication once the desktop is back
        }
        if crate::windows_desktop::follows() {
            wake_display();
        }
        if let Err(e) = self.open_active() {
            self.stop();
            return Err(e);
        }
        Ok(())
    }

    fn next(&mut self, timeout: Duration) -> Result<CaptureEvent, MediaError> {
        let deadline = Instant::now() + timeout;
        // not while this process pauses on a secure screen: a locked PC's monitor may sleep
        if crate::windows_desktop::follows() || !rc_core::platform_status().borrow().secure_desktop
        {
            keep_display_on(&mut self.woke);
        }
        loop {
            let Some(a) = self.active.as_mut() else {
                return Err(MediaError::Unavailable("capture not started".into()));
            };
            let now = Instant::now();
            if a.dup.is_none() {
                if let Some(ev) = self.recover()? {
                    return Ok(ev);
                }
            } else if now >= a.sync_at {
                a.sync_at = now + SYNC_EVERY;
                if sync_thread() != Desk::Same {
                    // backstop: a desktop switch normally costs the duplication (ACCESS_LOST) first
                    a.dup = None;
                    a.lost = Lost::new(now);
                    continue;
                }
                if now >= a.layout_at {
                    a.layout_at = now + LAYOUT_EVERY;
                    // a failed enumeration here is left to the duplication itself to report
                    if let Ok(Some(ev)) = self.refresh_layout() {
                        return Ok(ev);
                    }
                }
            }
            let a = self.active.as_mut().expect("checked above");
            let now = Instant::now();
            let interval = Duration::from_secs(1) / a.opts.max_fps.max(1);
            let ready = a.last.map_or(now, |t| t + interval);
            if a.dirty && now >= ready {
                a.dirty = false;
                a.last = Some(now);
                let mut data = a.img.data.clone();
                let size = (a.img.w, a.img.h);
                if a.opts.with_cursor {
                    composite_cursor(&mut data, size, &a.cursor);
                }
                return Ok(CaptureEvent::Frame(Frame {
                    display: a.id,
                    width: size.0,
                    height: size.1,
                    format: PixelFormat::Bgra8,
                    data: Bytes::from(data),
                    offsets: [0; 3],
                    strides: [size.0 * 4, 0, 0],
                    capture_ts_us: self.t0.elapsed().as_micros() as u64,
                }));
            }
            if now >= deadline {
                return Ok(CaptureEvent::Idle);
            }
            let until = if a.dirty {
                ready.min(deadline)
            } else {
                deadline
            };
            let Some(dup) = a.dup.as_mut() else {
                let wake = until.min(a.lost.retry_at.max(now));
                std::thread::sleep((wake - now).min(Duration::from_millis(100)));
                continue;
            };
            let ms = (until - now)
                .as_micros()
                .div_ceil(1000)
                .min(u128::from(u32::MAX)) as u32;
            match dup.acquire(ms, a.opts.with_cursor, &mut a.cursor, &mut a.img) {
                Ok(changed) => {
                    a.dirty |= changed;
                    // cursor stream: a pointer-only change wakes the caller (it reads `cursor()`)
                    if std::mem::take(&mut a.cursor.wake) && !a.opts.with_cursor && !a.dirty {
                        return Ok(CaptureEvent::Idle);
                    }
                }
                Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {}
                // mode change, desktop switch, full-screen app, driver reset: re-create
                Err(e)
                    if [
                        DXGI_ERROR_ACCESS_LOST,
                        DXGI_ERROR_INVALID_CALL,
                        DXGI_ERROR_DEVICE_REMOVED,
                        DXGI_ERROR_DEVICE_RESET,
                    ]
                    .contains(&e.code()) =>
                {
                    a.dup = None;
                    a.lost = Lost::new(Instant::now());
                }
                Err(e) => return Err(os(e)),
            }
        }
    }

    fn stop(&mut self) {
        if self.active.take().is_some() {
            set_secure(false); // nobody watches the desktop any more
        }
    }

    fn reports_cursor(&self) -> bool {
        true
    }

    // shortcut: on a rotated output the position is not rotated with the image; rotate it when
    // portrait monitors are tested.
    fn cursor(&mut self) -> Option<CursorState> {
        let a = self.active.as_mut()?;
        let c = &mut a.cursor;
        if a.opts.with_cursor || !std::mem::take(&mut c.changed) {
            return None;
        }
        if std::mem::take(&mut c.new_shape) {
            c.arc = cursor_shape(c).map(Arc::new);
        }
        let d = self.displays.get(usize::from(a.id))?;
        let pos = c.arc.as_ref().filter(|_| c.visible).and_then(|s| {
            let x = normalize_px(c.x + i32::from(s.hot_x), d.width)?;
            Some((x, normalize_px(c.y + i32::from(s.hot_y), d.height)?))
        });
        Some(CursorState {
            display: a.id,
            pos,
            shape: c.arc.clone(),
        })
    }
}

impl Drop for DxgiCapturer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Graphics::Dxgi::DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR;

    fn cursor(t: i32, w: u32, h: u32, pitch: u32, shape: Vec<u8>) -> Cursor {
        Cursor {
            visible: true,
            x: 1,
            y: 0,
            shape,
            info: DXGI_OUTDUPL_POINTER_SHAPE_INFO {
                Type: t as u32,
                Width: w,
                Height: h,
                Pitch: pitch,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn composites_all_shape_types() {
        let gray = || vec![0x80u8; 4 * 4];
        // COLOR: opaque red, then half-transparent blue
        let mut img = gray();
        let c = DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR.0;
        composite_cursor(
            &mut img,
            (4, 1),
            &cursor(c, 2, 1, 8, vec![0, 0, 255, 255, 255, 0, 0, 128]),
        );
        assert_eq!(&img[4..12], &[0, 0, 255, 0x80, 191, 63, 63, 0x80]);
        // MONOCHROME 2x1: AND=10, XOR=01 -> pixel0 unchanged, pixel1 black then inverted = white
        let mut img = gray();
        let m = DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME.0;
        composite_cursor(
            &mut img,
            (4, 1),
            &cursor(m, 2, 2, 1, vec![0b1000_0000, 0b0100_0000]),
        );
        assert_eq!(
            &img[4..12],
            &[0x80, 0x80, 0x80, 0x80, 0xff, 0xff, 0xff, 0x80]
        );
        // MASKED_COLOR: alpha 0 replaces, alpha 0xff XORs
        let mut img = gray();
        let k = DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR.0;
        composite_cursor(
            &mut img,
            (4, 1),
            &cursor(k, 2, 1, 8, vec![1, 2, 3, 0, 0xff, 0, 0, 0xff]),
        );
        assert_eq!(&img[4..12], &[1, 2, 3, 0x80, 0x7f, 0x80, 0x80, 0x80]);
        // clipped at the right edge, hidden cursor draws nothing
        let mut img = gray();
        let mut cur = cursor(c, 2, 1, 8, vec![0, 0, 0, 255, 0, 0, 0, 255]);
        cur.x = 3;
        composite_cursor(&mut img, (4, 1), &cur);
        assert_eq!(&img[12..16], &[0, 0, 0, 0x80]);
        cur.visible = false;
        let mut img = gray();
        composite_cursor(&mut img, (4, 1), &cur);
        assert_eq!(img, gray());
    }

    #[test]
    fn cursor_stream_shapes() {
        let c = DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR.0;
        let s = cursor_shape(&cursor(c, 2, 1, 8, vec![0, 0, 255, 255, 255, 0, 0, 128])).unwrap();
        assert_eq!((s.width, s.height), (2, 1));
        assert_eq!(&s.bgra[..], &[0, 0, 255, 255, 128, 0, 0, 128]);
        let m = DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME.0;
        let s = cursor_shape(&cursor(m, 2, 2, 1, vec![0b1000_0000, 0b0100_0000])).unwrap();
        assert_eq!(&s.bgra[..], &[0, 0, 0, 0, 255, 255, 255, 255]);
        let k = DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR.0;
        let s = cursor_shape(&cursor(k, 2, 1, 8, vec![1, 2, 3, 0, 0, 0, 0, 0xff])).unwrap();
        assert_eq!(&s.bgra[..], &[1, 2, 3, 255, 0, 0, 0, 0]);
        // truncated buffer, too large
        assert!(cursor_shape(&cursor(c, 2, 1, 8, vec![0; 7])).is_none());
        assert!(cursor_shape(&cursor(c, 300, 1, 1200, vec![0; 1200])).is_none());
    }
}
