//! M3 cursor stream (plan §4.2 StreamKind 4): the host pointer, drawn by the viewer over the video. (M3-IME)
use crate::DisplayId;
use bytes::Bytes;
use std::sync::Arc;

/// Largest cursor image side, in host pixels.
pub const CURSOR_MAX: u16 = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorShape {
    pub width: u16, // 1..=CURSOR_MAX
    pub height: u16,
    pub hot_x: u16, // < width
    pub hot_y: u16, // < height
    /// width * height * 4 bytes, BGRA, premultiplied alpha.
    pub bgra: Bytes,
}

impl CursorShape {
    pub fn valid(&self) -> bool {
        (1..=CURSOR_MAX).contains(&self.width)
            && (1..=CURSOR_MAX).contains(&self.height)
            && self.hot_x < self.width
            && self.hot_y < self.height
            && self.bgra.len() == usize::from(self.width) * usize::from(self.height) * 4
    }
}

/// Latest pointer state. A capturer keeps the same `Arc` until the shape changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorState {
    pub display: DisplayId,
    /// Hotspot, display-normalized 0..=65535 like `InputEvent::PointerAbs`. None = hidden or on
    /// another display.
    pub pos: Option<(u16, u16)>,
    /// None = shape unknown (nothing is drawn).
    pub shape: Option<Arc<CursorShape>>,
}

/// Pixel `p` on a `len` px axis -> 0..=65535 (inverse of the injectors' mapping). None = off the axis.
pub fn normalize_px(p: i32, len: u32) -> Option<u16> {
    if p < 0 || p as u32 >= len {
        return None;
    }
    let span = u64::from(len.max(2) - 1);
    Some(((p as u64 * 65535 + span / 2) / span).min(65535) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize() {
        assert_eq!(normalize_px(0, 1920), Some(0));
        assert_eq!(normalize_px(1919, 1920), Some(65535));
        assert_eq!(normalize_px(1920, 1920), None);
        assert_eq!(normalize_px(-1, 1920), None);
        assert_eq!(normalize_px(0, 1), Some(0));
        // matches the injector mapping (rc-input to_pixel) for every pixel
        for p in 0..1920u64 {
            let n = normalize_px(p as i32, 1920).unwrap();
            assert_eq!((u64::from(n) * 1919 + 32767) / 65535, p);
        }
    }

    #[test]
    fn shape_validation() {
        let s = |w: u16, h: u16, hx, hy, len| CursorShape {
            width: w,
            height: h,
            hot_x: hx,
            hot_y: hy,
            bgra: Bytes::from(vec![0; len]),
        };
        assert!(s(2, 3, 1, 2, 24).valid());
        assert!(!s(2, 3, 2, 0, 24).valid());
        assert!(!s(2, 3, 0, 0, 23).valid());
        assert!(!s(0, 3, 0, 0, 0).valid());
        assert!(!s(257, 1, 0, 0, 257 * 4).valid());
    }
}
