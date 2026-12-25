//! Pure viewer geometry, all in physical pixels: video rect (fit / 100 %), pointer <-> 0..=65535.
//! No egui/winit types so tests can include this file directly.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zoom {
    /// Aspect preserved, letterbox.
    Fit,
    /// One decoded pixel = one physical pixel. Oversized pictures can be panned.
    Actual,
}

/// Video rect inside the window, physical pixels. `x`, `y` are whole pixels.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VideoRect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

pub fn video_rect(win: (u32, u32), frame: (u32, u32), zoom: Zoom) -> VideoRect {
    let (ww, wh) = (f64::from(win.0), f64::from(win.1));
    let (fw, fh) = (f64::from(frame.0.max(1)), f64::from(frame.1.max(1)));
    let (w, h) = match zoom {
        Zoom::Actual => (fw, fh),
        Zoom::Fit => {
            let s = (ww / fw).min(wh / fh);
            // min: float error must not push the rect 1 px off-window
            ((fw * s).min(ww), (fh * s).min(wh))
        }
    };
    VideoRect {
        x: ((ww - w) / 2.0).floor(),
        y: ((wh - h) / 2.0).floor(),
        w,
        h,
    }
}

/// Window point (physical px) -> display-normalized `(x, y)`. `None` in the letterbox or outside the window,
/// so such clicks are never sent. `remote` = host display size in pixels.
pub fn to_remote(
    p: (f64, f64),
    r: VideoRect,
    win: (u32, u32),
    remote: (u32, u32),
) -> Option<(u16, u16)> {
    if !(0.0..f64::from(win.0)).contains(&p.0) || !(0.0..f64::from(win.1)).contains(&p.1) {
        return None;
    }
    Some((
        axis(p.0, r.x, r.w, remote.0)?,
        axis(p.1, r.y, r.h, remote.1)?,
    ))
}

/// Picks the remote pixel under the point and returns the normalized value the host rounds back to it
/// (host: `pixel = round(n * (len - 1) / 65535)`, rc-input `to_pixel`).
fn axis(p: f64, origin: f64, len: f64, n: u32) -> Option<u16> {
    let f = (p - origin) / len;
    if !(0.0..1.0).contains(&f) {
        return None;
    }
    let n = u64::from(n.max(1));
    let px = ((f * n as f64) as u64).min(n - 1);
    if n == 1 {
        return Some(0);
    }
    Some(((px * 65535 + (n - 1) / 2) / (n - 1)) as u16)
}

/// Scroll offsets along the image, in physical pixels. Fractional offsets accumulate between frames.
#[derive(Default)]
pub struct Pan {
    pub offset: [f64; 2],
    velocity: [f64; 2],
}

pub fn pan_limits(win: (u32, u32), frame: (u32, u32)) -> [f64; 2] {
    [
        f64::from(frame.0.saturating_sub(win.0)),
        f64::from(frame.1.saturating_sub(win.1)),
    ]
}

pub fn panned_rect(win: (u32, u32), frame: (u32, u32), zoom: Zoom, offset: [f64; 2]) -> VideoRect {
    let mut rect = video_rect(win, frame, zoom);
    if zoom == Zoom::Actual {
        let [x, y] = pan_limits(win, frame);
        if x > 0.0 {
            rect.x = -offset[0].round().clamp(0.0, x);
        }
        if y > 0.0 {
            rect.y = -offset[1].round().clamp(0.0, y);
        }
    }
    rect
}

impl Pan {
    pub fn fit(&mut self, limits: [f64; 2], display_changed: bool) {
        for (i, limit) in limits.into_iter().enumerate() {
            if display_changed && self.offset[i] > limit {
                self.offset[i] = (limit / 2.0).ceil();
            }
            self.offset[i] = self.offset[i].clamp(0.0, limit);
        }
        if display_changed {
            self.stop();
        }
    }

    pub fn stop(&mut self) {
        self.velocity = [0.0; 2];
    }

    /// Returns whether some axis is moving or accelerating toward an available edge.
    pub fn advance(
        &mut self,
        limits: [f64; 2],
        win: (u32, u32),
        pointer: (f64, f64),
        scale: f64,
        dt: f64,
        ease: bool,
    ) -> bool {
        let mut moving = false;
        for (i, (p, size)) in [(pointer.0, win.0), (pointer.1, win.1)]
            .into_iter()
            .enumerate()
        {
            let size = f64::from(size);
            let edge = (24.0 * scale).min(size * 0.25);
            let target = if (0.0..size).contains(&p) {
                let left = (1.0 - p / edge).max(0.0);
                let right = (1.0 - (size - p) / edge).max(0.0);
                (right - left) * 720.0 * scale
            } else {
                0.0
            };
            if target == 0.0
                || (target < 0.0 && self.offset[i] == 0.0)
                || (target > 0.0 && self.offset[i] == limits[i])
            {
                self.velocity[i] = 0.0;
                continue;
            }
            let blend = if ease { 1.0 - (-dt * 14.0).exp() } else { 1.0 };
            self.velocity[i] += (target - self.velocity[i]) * blend;
            self.offset[i] = (self.offset[i] + self.velocity[i] * dt).clamp(0.0, limits[i]);
            moving |= if target < 0.0 {
                self.offset[i] > 0.0
            } else {
                self.offset[i] < limits[i]
            };
        }
        moving
    }
}

#[derive(Clone, Copy)]
pub struct Scrollbar {
    track: VideoRect,
    pub thumb: VideoRect,
    pub axis: usize,
    travel: f64,
    limit: f64,
}

impl Scrollbar {
    pub fn new(axis: usize, win: (u32, u32), limit: f64, offset: f64, scale: f64) -> Option<Self> {
        let [main, cross] = if axis == 0 {
            [win.0, win.1]
        } else {
            [win.1, win.0]
        };
        let (main, cross) = (f64::from(main), f64::from(cross));
        let inset = (4.0 * scale).round();
        let thickness = (6.0 * scale).round().max(1.0);
        let len = main - 2.0 * inset - thickness;
        if limit <= 0.0 || len <= 0.0 || cross < inset + thickness {
            return None;
        }
        let thumb = (len * main / (main + limit)).max(16.0 * scale).min(len);
        let travel = len - thumb;
        if travel <= 0.0 {
            return None;
        }
        let rect = |start, length| {
            let side = cross - inset - thickness;
            if axis == 0 {
                VideoRect {
                    x: start,
                    y: side,
                    w: length,
                    h: thickness,
                }
            } else {
                VideoRect {
                    x: side,
                    y: start,
                    w: thickness,
                    h: length,
                }
            }
        };
        Some(Self {
            track: rect(inset, len),
            thumb: rect(inset + travel * offset.clamp(0.0, limit) / limit, thumb),
            axis,
            travel,
            limit,
        })
    }

    pub fn grab(self, pointer: (f64, f64)) -> Option<f64> {
        if !self.thumb.contains(pointer) {
            return None;
        }
        let (p, start) = if self.axis == 0 {
            (pointer.0, self.thumb.x)
        } else {
            (pointer.1, self.thumb.y)
        };
        Some(p - start)
    }

    pub fn offset(self, pointer: (f64, f64), grab: f64) -> f64 {
        let (p, start) = if self.axis == 0 {
            (pointer.0, self.track.x)
        } else {
            (pointer.1, self.track.y)
        };
        ((p - start - grab) / self.travel).clamp(0.0, 1.0) * self.limit
    }
}

impl VideoRect {
    /// Clip before setting the GPU viewport and sample the corresponding source region.
    pub fn viewport(self, win: (u32, u32)) -> (Self, [f32; 4]) {
        let x = self.x.max(0.0);
        let y = self.y.max(0.0);
        let w = (self.x + self.w).min(f64::from(win.0)) - x;
        let h = (self.y + self.h).min(f64::from(win.1)) - y;
        (
            Self { x, y, w, h },
            [
                ((x - self.x) / self.w) as f32,
                ((y - self.y) / self.h) as f32,
                (w / self.w) as f32,
                (h / self.h) as f32,
            ],
        )
    }

    pub fn cursor(self, normalized: (u16, u16), remote: (u32, u32)) -> (f64, f64) {
        let center = |n, size: u32, extent| {
            let size = f64::from(size.max(1));
            let pixel = (f64::from(n) * (size - 1.0) / 65535.0).round();
            (pixel + 0.5) * (extent / size)
        };
        (
            self.x + center(normalized.0, remote.0, self.w),
            self.y + center(normalized.1, remote.1, self.h),
        )
    }

    pub fn contains(self, p: (f64, f64)) -> bool {
        (self.x..self.x + self.w).contains(&p.0) && (self.y..self.y + self.h).contains(&p.1)
    }
}
