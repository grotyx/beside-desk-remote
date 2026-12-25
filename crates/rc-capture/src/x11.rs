//! X11 capture: MIT-SHM (GetImage fallback), XFixes cursor compositing, RandR monitors,
//! XDamage-driven Idle.
#![allow(unsafe_code)] // mmap of the MIT-SHM segment

use bytes::Bytes;
use memmap2::{MmapMut, MmapOptions};
use rc_core::{
    CaptureEvent, CaptureOpts, CursorShape, CursorState, DisplayId, DisplayInfo, Frame, MediaError,
    PixelFormat, ScreenCapturer, normalize_px,
};
use std::fs::File;
use std::sync::Arc;
use std::time::{Duration, Instant};
use x11rb::NONE;
use x11rb::connection::{Connection, RequestConnection};
use x11rb::errors::ReplyOrIdError;
use x11rb::protocol::Event;
use x11rb::protocol::damage::{self, ConnectionExt as _};
use x11rb::protocol::randr::{self, ConnectionExt as _};
use x11rb::protocol::shm::{self, ConnectionExt as _};
use x11rb::protocol::xfixes::{self, ConnectionExt as _};
use x11rb::protocol::xproto::{self, ConnectionExt as _, ImageFormat, ImageOrder};
use x11rb::rust_connection::RustConnection;

pub struct X11Capturer {
    conn: RustConnection,
    root: xproto::Window,
    randr15: bool,
    damage: damage::Damage,
    shm: Option<Shm>,
    shm_ok: bool, // false after the first failed segment: use GetImage from then on
    displays: Vec<DisplayInfo>,
    /// RandR monitor name atom per display (index = DisplayId; 0 without RandR 1.5)
    names: Vec<u32>,
    active: Option<Active>,
    t0: Instant,
}

struct Shm {
    seg: shm::Seg,
    map: MmapMut,
}

struct Active {
    id: DisplayId,
    opts: CaptureOpts,
    dirty: bool,
    last: Option<Instant>,
    pointer: (i16, i16),
    /// cursor stream (with_cursor = false): shape to re-read, state changed since `cursor()`
    shape_dirty: bool,
    cursor_changed: bool,
    shape: Option<Arc<CursorShape>>,
}

impl X11Capturer {
    pub fn new() -> Result<Self, MediaError> {
        let (conn, screen) = x11rb::connect(None)
            // no X server (yet): a headless box, or the desktop has not started
            .map_err(|e| MediaError::NoDisplay(format!("X11 connect: {e}")))?;
        Self::init(conn, screen)
    }

    fn init(conn: RustConnection, screen: usize) -> Result<Self, MediaError> {
        let unavailable = |e: ReplyOrIdError| MediaError::Unavailable(format!("X11 init: {e}"));
        let setup = conn.setup();
        let s = &setup.roots[screen];
        let bpp = setup
            .pixmap_formats
            .iter()
            .find(|f| f.depth == s.root_depth)
            .map(|f| f.bits_per_pixel);
        let visual = s
            .allowed_depths
            .iter()
            .flat_map(|d| &d.visuals)
            .find(|v| v.visual_id == s.root_visual);
        let bgrx = visual.is_some_and(|v| v.red_mask == 0xff0000 && v.blue_mask == 0xff);
        if bpp != Some(32) || !bgrx || setup.image_byte_order != ImageOrder::LSB_FIRST {
            return Err(MediaError::Unavailable(
                "X11 visual is not 24-bit BGRX in 32 bpp".into(),
            ));
        }
        let root = s.root;
        let init = || -> Result<(bool, damage::Damage), ReplyOrIdError> {
            conn.xfixes_query_version(5, 0)?.reply()?;
            conn.damage_query_version(1, 1)?.reply()?;
            let mut randr15 = false;
            if conn
                .extension_information(randr::X11_EXTENSION_NAME)?
                .is_some()
            {
                let v = conn.randr_query_version(1, 5)?.reply()?;
                randr15 = (v.major_version, v.minor_version) >= (1, 5);
                let mask = randr::NotifyMask::SCREEN_CHANGE
                    | randr::NotifyMask::CRTC_CHANGE
                    | randr::NotifyMask::OUTPUT_CHANGE;
                conn.randr_select_input(root, mask)?;
            }
            conn.xfixes_select_cursor_input(root, xfixes::CursorNotifyMask::DISPLAY_CURSOR)?;
            let damage = conn.generate_id()?;
            conn.damage_create(damage, root, damage::ReportLevel::NON_EMPTY)?;
            Ok((randr15, damage))
        };
        let (randr15, damage) = init().map_err(unavailable)?;
        let mut me = Self {
            conn,
            root,
            randr15,
            damage,
            shm: None,
            shm_ok: true,
            displays: Vec::new(),
            names: Vec::new(),
            active: None,
            t0: Instant::now(),
        };
        (me.displays, me.names) = me.query_displays().map_err(unavailable)?;
        Ok(me)
    }

    fn query_displays(&self) -> Result<(Vec<DisplayInfo>, Vec<u32>), ReplyOrIdError> {
        let mut v: Vec<DisplayInfo> = Vec::new();
        let mut names = Vec::new();
        if self.randr15 {
            let monitors = self
                .conn
                .randr_get_monitors(self.root, true)?
                .reply()?
                .monitors;
            let usable = monitors.iter().filter(|m| m.width > 0 && m.height > 0);
            for (id, m) in (0..=DisplayId::MAX).zip(usable) {
                v.push(DisplayInfo {
                    id,
                    width: m.width.into(),
                    height: m.height.into(),
                    x: m.x.into(),
                    y: m.y.into(),
                    scale_milli: 1000, // X11 has no per-monitor scale
                    primary: m.primary,
                });
                names.push(m.name);
            }
        }
        if v.is_empty() {
            let g = self.conn.get_geometry(self.root)?.reply()?;
            v.push(DisplayInfo {
                id: 0,
                width: g.width.into(),
                height: g.height.into(),
                x: 0,
                y: 0,
                scale_milli: 1000,
                primary: true,
            });
            names.push(0);
        }
        if !v.iter().any(|d| d.primary) {
            v[0].primary = true;
        }
        Ok((v, names))
    }

    /// Takes a new layout. The active capture follows its monitor by name when ids shift, and
    /// uses the default display when its monitor is gone (frames then carry the new id).
    fn set_layout(&mut self, (displays, names): (Vec<DisplayInfo>, Vec<u32>)) {
        if let Some(a) = self.active.as_mut() {
            let name = self.names.get(usize::from(a.id));
            let i = names.iter().position(|n| Some(n) == name);
            let i =
                i.or_else(|| rc_core::choose_display(&displays, None).map(|d| usize::from(d.id)));
            a.id = i.unwrap_or(0) as DisplayId; // ≤ DisplayId::MAX entries
            a.dirty |= displays != self.displays;
        }
        (self.displays, self.names) = (displays, names);
    }

    fn display(&self, id: DisplayId) -> Result<DisplayInfo, MediaError> {
        let d = self.displays.iter().find(|d| d.id == id);
        let d = d.ok_or(MediaError::NoSuchDisplay(id))?;
        if d.width > 7680 || d.height > 4320 {
            return Err(MediaError::Unavailable(
                "display larger than 7680x4320".into(),
            ));
        }
        Ok(d.clone())
    }

    fn alloc_shm(&self, len: usize) -> Option<Shm> {
        let seg = self.conn.generate_id().ok()?;
        let reply = self.conn.shm_create_segment(seg, len as u32, false).ok()?;
        let file = File::from(reply.reply().ok()?.shm_fd);
        // SAFETY: the segment is shared only with the X server, which writes it only while we
        // block on a ShmGetImage reply; we read it only after that reply.
        let map = unsafe { MmapOptions::new().len(len).map_mut(&file) }.ok()?;
        Some(Shm { seg, map })
    }

    fn wait(&mut self, d: &DisplayInfo, timeout: Duration) -> Result<CaptureEvent, ReplyOrIdError> {
        let deadline = Instant::now() + timeout;
        loop {
            let Some(a) = self.active.as_mut() else {
                return Ok(CaptureEvent::Idle);
            };
            let with_cursor = a.opts.with_cursor;
            let interval = Duration::from_secs(1) / a.opts.max_fps.max(1);
            let mut monitors_changed = false;
            while let Some(ev) = self.conn.poll_for_event()? {
                match ev {
                    Event::DamageNotify(_) => a.dirty = true,
                    Event::XfixesCursorNotify(_) if with_cursor => a.dirty = true,
                    Event::XfixesCursorNotify(_) => a.shape_dirty = true,
                    Event::RandrScreenChangeNotify(_) | Event::RandrNotify(_) => {
                        monitors_changed = true;
                    }
                    _ => {}
                }
            }
            let p = self.conn.query_pointer(self.root)?.reply()?;
            let mut cursor_moved = (p.root_x, p.root_y) != a.pointer;
            if cursor_moved {
                a.pointer = (p.root_x, p.root_y);
                a.dirty |= with_cursor;
            }
            if !with_cursor && std::mem::take(&mut a.shape_dirty) {
                let c = self.conn.xfixes_get_cursor_image()?.reply()?;
                a.shape = cursor_shape(&c).map(Arc::new);
                cursor_moved = true;
            }
            cursor_moved &= !with_cursor;
            a.cursor_changed |= cursor_moved;
            if monitors_changed {
                a.dirty = true;
                let new = self.query_displays()?;
                if new.0 != self.displays || new.1 != self.names {
                    self.set_layout(new);
                    return Ok(CaptureEvent::DisplaysChanged(self.displays.clone()));
                }
                continue;
            }
            let now = Instant::now();
            let ready = a.last.map_or(now, |t| t + interval);
            if a.dirty && now >= ready {
                a.dirty = false;
                a.last = Some(now);
                return self.capture(d, with_cursor).map(CaptureEvent::Frame);
            }
            if (cursor_moved && !a.dirty) || now >= deadline {
                return Ok(CaptureEvent::Idle);
            }
            // pointer motion has no event, so poll at least every 10 ms
            let wake = if a.dirty {
                ready
            } else {
                now + interval.min(Duration::from_millis(10))
            };
            std::thread::sleep(wake.min(deadline) - now);
        }
    }

    fn capture(&mut self, d: &DisplayInfo, with_cursor: bool) -> Result<Frame, ReplyOrIdError> {
        // subtract first: damage after this point marks the next frame dirty
        self.conn.damage_subtract(self.damage, NONE, NONE)?;
        let (x, y) = (d.x as i16, d.y as i16); // all four came from X as i16/u16
        let (w, h) = (d.width as u16, d.height as u16);
        let len = d.width as usize * d.height as usize * 4;
        if self.shm_ok && self.shm.as_ref().is_none_or(|s| s.map.len() < len) {
            if let Some(old) = self.shm.take() {
                self.conn.shm_detach(old.seg)?;
            }
            self.shm = self.alloc_shm(len);
            self.shm_ok = self.shm.is_some();
        }
        let mut data = match &self.shm {
            Some(s) => {
                let z = ImageFormat::Z_PIXMAP.into();
                self.conn
                    .shm_get_image(self.root, x, y, w, h, !0, z, s.seg, 0)?
                    .reply()?;
                s.map[..len].to_vec()
            }
            None => {
                let r = self
                    .conn
                    .get_image(ImageFormat::Z_PIXMAP, self.root, x, y, w, h, !0);
                r?.reply()?.data
            }
        };
        if with_cursor {
            let c = self.conn.xfixes_get_cursor_image()?.reply()?;
            composite_cursor(&mut data, d, &c);
        }
        Ok(Frame {
            display: d.id,
            width: d.width,
            height: d.height,
            format: PixelFormat::Bgra8,
            data: Bytes::from(data),
            offsets: [0; 3],
            strides: [d.width * 4, 0, 0],
            capture_ts_us: self.t0.elapsed().as_micros() as u64,
        })
    }
}

/// XFixes image (premultiplied ARGB words) -> BGRA bytes. None = too large for the cursor stream.
fn cursor_shape(c: &xfixes::GetCursorImageReply) -> Option<CursorShape> {
    let s = CursorShape {
        width: c.width,
        height: c.height,
        hot_x: c.xhot,
        hot_y: c.yhot,
        bgra: c
            .cursor_image
            .iter()
            .flat_map(|p| p.to_le_bytes())
            .collect(),
    };
    s.valid().then_some(s)
}

/// XFixes cursor pixels are premultiplied ARGB.
fn composite_cursor(buf: &mut [u8], d: &DisplayInfo, c: &xfixes::GetCursorImageReply) {
    let ox = i32::from(c.x) - i32::from(c.xhot) - d.x;
    let oy = i32::from(c.y) - i32::from(c.yhot) - d.y;
    let (cw, ch) = (usize::from(c.width), usize::from(c.height));
    for cy in 0..ch {
        let y = oy + cy as i32;
        if y < 0 || y >= d.height as i32 {
            continue;
        }
        for cx in 0..cw {
            let x = ox + cx as i32;
            let Some(&p) = c.cursor_image.get(cy * cw + cx) else {
                return;
            };
            let a = p >> 24;
            if a == 0 || x < 0 || x >= d.width as i32 {
                continue;
            }
            let i = (y as usize * d.width as usize + x as usize) * 4;
            for (k, shift) in [0, 8, 16].into_iter().enumerate() {
                let src = (p >> shift) & 0xff;
                let dst = u32::from(buf[i + k]) * (255 - a) / 255;
                buf[i + k] = (src + dst).min(255) as u8;
            }
        }
    }
}

impl ScreenCapturer for X11Capturer {
    fn displays(&mut self) -> Result<Vec<DisplayInfo>, MediaError> {
        let new = self
            .query_displays()
            .map_err(|e| MediaError::Os(e.to_string()))?;
        self.set_layout(new);
        Ok(self.displays.clone())
    }

    fn start(&mut self, display: DisplayId, opts: CaptureOpts) -> Result<(), MediaError> {
        self.displays()?;
        self.display(display)?;
        self.active = Some(Active {
            id: display,
            opts,
            dirty: true,
            last: None,
            pointer: (i16::MIN, i16::MIN),
            shape_dirty: true,
            cursor_changed: false,
            shape: None,
        });
        Ok(())
    }

    fn next(&mut self, timeout: Duration) -> Result<CaptureEvent, MediaError> {
        let id = self.active.as_ref().map(|a| a.id);
        let id = id.ok_or_else(|| MediaError::Unavailable("capture not started".into()))?;
        let d = self.display(id)?;
        match self.wait(&d, timeout) {
            Err(ReplyOrIdError::ConnectionError(e)) => Ok(CaptureEvent::Lost(e.to_string())),
            r => r.map_err(|e| MediaError::Os(e.to_string())),
        }
    }

    fn stop(&mut self) {
        self.active = None;
    }

    fn reports_cursor(&self) -> bool {
        true
    }

    fn cursor(&mut self) -> Option<CursorState> {
        let a = self.active.as_mut()?;
        if a.opts.with_cursor || !std::mem::take(&mut a.cursor_changed) {
            return None;
        }
        let d = self.displays.iter().find(|d| d.id == a.id)?;
        let x = normalize_px(i32::from(a.pointer.0) - d.x, d.width);
        let y = normalize_px(i32::from(a.pointer.1) - d.y, d.height);
        Some(CursorState {
            display: a.id,
            pos: x.zip(y),
            shape: a.shape.clone(),
        })
    }
}
