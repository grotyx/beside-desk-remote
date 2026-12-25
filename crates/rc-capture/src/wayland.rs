//! Wayland capture (M3-WAY): one xdg-desktop-portal RemoteDesktop + ScreenCast session per process,
//! frames from its PipeWire streams, its EIS socket handed to rc-input. The portal and PipeWire
//! code needs the `wayland` feature; the pure helpers here are always built so CI tests them.
#![cfg_attr(not(feature = "wayland"), allow(dead_code))]

use rc_core::{
    CURSOR_MAX, CursorShape, CursorState, DisplayId, DisplayInfo, MediaError, normalize_px,
};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

#[cfg(feature = "wayland")]
mod capturer;
#[cfg(feature = "wayland")]
mod mutter;
#[cfg(feature = "wayland")]
pub use mutter::VirtualOutput;
#[cfg(feature = "wayland")]
mod portal;
#[cfg(feature = "wayland")]
mod stream;

#[cfg(feature = "wayland")]
pub use capturer::{EisSocket, capturer, eis};

static TOKEN_FILE: OnceLock<PathBuf> = OnceLock::new();

/// Where the portal restore token lives (the profile's data dir). Unset = the permission dialog
/// shows for every new portal session. First call wins.
pub fn set_token_file(path: PathBuf) {
    let _ = TOKEN_FILE.set(path);
}

pub(crate) fn token_file() -> Option<&'static Path> {
    TOKEN_FILE.get().map(PathBuf::as_path)
}

/// Portal tokens are short ASCII ids (GNOME/KDE use UUIDs); anything else in the file is ignored.
fn valid_token(t: &str) -> bool {
    (1..=256).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_graphic())
}

pub(crate) fn load_token(path: &Path) -> Option<String> {
    let s = std::fs::read_to_string(path).ok()?;
    let t = s.trim();
    valid_token(t).then(|| t.to_owned())
}

/// Atomic replace, owner-only (0600): the token restores screen + input access without a dialog.
pub(crate) fn save_token(path: &Path, token: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if !valid_token(token) {
        return Err(std::io::Error::other("invalid portal restore token"));
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(token.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// A portal stream's (position, size), logical (compositor) pixels.
pub(crate) type Geometry = (Option<(i32, i32)>, Option<(i32, i32)>);

/// Portal streams -> (stream index, display). A stream with no usable size is left out (monitor
/// sources always have one).
pub(crate) fn displays(streams: &[Geometry]) -> Vec<(usize, DisplayInfo)> {
    let usable = streams.iter().enumerate().filter_map(|(i, (pos, size))| {
        let (w, h) = size.filter(|&(w, h)| w > 0 && h > 0)?;
        let (x, y) = pos.unwrap_or((0, 0));
        Some((i, x, y, w as u32, h as u32))
    });
    (0..=DisplayId::MAX)
        .zip(usable)
        .map(|(id, (i, x, y, width, height))| {
            let d = DisplayInfo {
                id,
                width,
                height,
                x,
                y,
                scale_milli: 1000, // the portal does not say; frames carry the physical size
                primary: id == 0,
            };
            (i, d)
        })
        .collect()
}

/// One PipeWire SHM plane (BGRx/BGRA, `stride` bytes per row from `offset`) -> tight BGRA rows.
pub(crate) fn pack(
    src: &[u8],
    offset: usize,
    stride: i32,
    width: u32,
    height: u32,
) -> Result<Vec<u8>, MediaError> {
    if width == 0 || height == 0 || width > 7680 || height > 4320 {
        return Err(MediaError::InvalidFrame("size"));
    }
    let row = width as usize * 4;
    let stride = match usize::try_from(stride) {
        Ok(0) => row,
        Ok(s) if s >= row => s,
        _ => return Err(MediaError::InvalidFrame("stride")), // negative (bottom-up) or short
    };
    let short = MediaError::InvalidFrame("buffer too short");
    let end = (height as usize - 1)
        .checked_mul(stride)
        .and_then(|n| n.checked_add(row))
        .ok_or(MediaError::InvalidFrame("stride"))?;
    let plane = src.get(offset..).and_then(|p| p.get(..end)).ok_or(short)?;
    let mut out = Vec::with_capacity(row * height as usize);
    for r in plane.chunks(stride) {
        out.extend_from_slice(&r[..row]);
    }
    Ok(out)
}

/// SPA video formats (spa/param/video/raw.h) a cursor bitmap may use; the name is the byte order.
const SPA_RGBA: u32 = 11;
const SPA_BGRA: u32 = 12;
const SPA_ARGB: u32 = 13;
const SPA_ABGR: u32 = 14;

/// One `SPA_META_Cursor`, as the compositor filled it in a buffer (stream pixels).
pub(crate) struct SpaCursor<'a> {
    /// 0 = the pointer is not on this stream
    pub(crate) id: u32,
    /// where the hotspot is
    pub(crate) position: (i32, i32),
    /// hotspot inside the bitmap
    pub(crate) hotspot: (i32, i32),
    /// None = the shape did not change
    pub(crate) bitmap: Option<SpaBitmap<'a>>,
}

/// `SPA_META_Bitmap`: `data` starts at the first row.
pub(crate) struct SpaBitmap<'a> {
    pub(crate) format: u32,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) stride: i32,
    pub(crate) data: &'a [u8],
}

/// `struct spa_meta_cursor` / `struct spa_meta_bitmap` sizes (spa/buffer/meta.h).
pub(crate) const SPA_META_CURSOR_LEN: usize = 28;
pub(crate) const SPA_META_BITMAP_LEN: usize = 20;

/// A `SPA_META_Cursor` meta region (`size` bytes, as the buffer says) -> cursor. Every offset in it
/// comes from the compositor: the bitmap header and rows are read only inside `m`.
pub(crate) fn parse_cursor_meta(m: &[u8]) -> Option<SpaCursor<'_>> {
    let u = |b: &[u8], at: usize| Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?));
    let i = |b: &[u8], at: usize| u(b, at).map(|v| v as i32);
    let id = u(m, 0)?;
    let (position, hotspot) = ((i(m, 8)?, i(m, 12)?), (i(m, 16)?, i(m, 20)?));
    let off = u(m, 24)? as usize;
    // as libspa: id 0 = invalid cursor, an offset inside the cursor header = no bitmap
    let b = (id != 0 && off >= SPA_META_CURSOR_LEN)
        .then(|| m.get(off..))
        .flatten()
        .filter(|b| b.len() >= SPA_META_BITMAP_LEN);
    let bitmap = b.map(|b| {
        let (format, width, height, stride) = (u(b, 0)?, u(b, 4)?, u(b, 8)?, i(b, 12)?);
        let data_off = u(b, 16)? as usize;
        let len = (height as usize).checked_mul(stride.unsigned_abs() as usize);
        let data = (format != 0 && data_off >= SPA_META_BITMAP_LEN)
            .then(|| b.get(data_off..)?.get(..len?))
            .flatten()
            .unwrap_or(&[]);
        Some(SpaBitmap {
            format,
            width,
            height,
            stride,
            data,
        })
    });
    Some(SpaCursor {
        id,
        position,
        hotspot,
        bitmap: bitmap.flatten(),
    })
}

/// Pointer state after cursor meta `m` on a stream of `size` pixels. A bitmap the cursor stream
/// cannot carry (empty = hidden pointer, unknown format, larger than CURSOR_MAX, short data)
/// leaves no shape, so the viewer draws nothing.
pub(crate) fn cursor_state(prev: &CursorState, m: &SpaCursor, size: (u32, u32)) -> CursorState {
    let (x, y) = m.position;
    let pos = (m.id != 0)
        .then(|| normalize_px(x, size.0).zip(normalize_px(y, size.1)))
        .flatten();
    let shape = match &m.bitmap {
        None => prev.shape.clone(),
        Some(b) => cursor_shape(b, m.hotspot).map(Arc::new),
    };
    CursorState {
        display: prev.display,
        pos,
        shape,
    }
}

/// Premultiplied RGBA-family bitmap (what GNOME and KDE send) -> BGRA cursor shape.
fn cursor_shape(b: &SpaBitmap, hot: (i32, i32)) -> Option<CursorShape> {
    let ok = |n: u32| {
        u16::try_from(n)
            .ok()
            .filter(|n| (1..=CURSOR_MAX).contains(n))
    };
    let (w, h) = (ok(b.width)?, ok(b.height)?);
    // source byte index of B, G, R, A
    let [ib, ig, ir, ia] = match b.format {
        SPA_RGBA => [2, 1, 0, 3],
        SPA_BGRA => [0, 1, 2, 3],
        SPA_ARGB => [3, 2, 1, 0],
        SPA_ABGR => [1, 2, 3, 0],
        _ => return None,
    };
    let row = usize::from(w) * 4;
    let stride = usize::try_from(b.stride).ok().filter(|&s| s >= row)?;
    let mut bgra = Vec::with_capacity(row * usize::from(h));
    for y in 0..usize::from(h) {
        let r = b.data.get(y * stride..y * stride + row)?;
        for p in r.as_chunks::<4>().0 {
            bgra.extend([p[ib], p[ig], p[ir], p[ia]]);
        }
    }
    let clamp = |v: i32, len: u16| v.clamp(0, i32::from(len) - 1) as u16;
    Some(CursorShape {
        width: w,
        height: h,
        hot_x: clamp(hot.0, w),
        hot_y: clamp(hot.1, h),
        bgra: bgra.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spa_cursor_to_state() {
        let none = CursorState {
            display: 2,
            pos: None,
            shape: None,
        };
        // 2x2 RGBA, stride 12 (4 bytes padding), hotspot out of range -> clamped
        let px = [
            1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 9, 10, 11, 12, 13, 14, 15, 16,
        ];
        let bmp = |format, stride, data| SpaBitmap {
            format,
            width: 2,
            height: 2,
            stride,
            data,
        };
        let m = SpaCursor {
            id: 1,
            position: (1919, 0),
            hotspot: (5, -1),
            bitmap: Some(bmp(SPA_RGBA, 12, &px)),
        };
        let a = cursor_state(&none, &m, (1920, 1080));
        assert_eq!((a.display, a.pos), (2, Some((65535, 0))));
        let s = a.shape.clone().unwrap();
        assert!(s.valid());
        assert_eq!((s.hot_x, s.hot_y), (1, 0));
        assert_eq!(
            &s.bgra[..],
            [3, 2, 1, 4, 7, 6, 5, 8, 11, 10, 9, 12, 15, 14, 13, 16]
        );
        // position only: the same shape Arc is kept
        let moved = SpaCursor {
            id: 1,
            position: (0, 1079),
            hotspot: (0, 0),
            bitmap: None,
        };
        let b = cursor_state(&a, &moved, (1920, 1080));
        assert_eq!(b.pos, Some((0, 65535)));
        assert!(Arc::ptr_eq(b.shape.as_ref().unwrap(), &s));
        // id 0 = off this stream; off the edge = no position either
        assert_eq!(
            cursor_state(&b, &SpaCursor { id: 0, ..moved }, (1920, 1080)).pos,
            None
        );
        let off = SpaCursor {
            id: 1,
            position: (1920, 5),
            hotspot: (0, 0),
            bitmap: None,
        };
        assert_eq!(cursor_state(&b, &off, (1920, 1080)).pos, None);
        // other byte orders
        let shape = |format| cursor_shape(&bmp(format, 8, &px[12..]), (0, 0));
        assert!(shape(SPA_RGBA).is_none(), "2 rows of 8 need 16 bytes");
        let one = |format| {
            cursor_shape(
                &SpaBitmap {
                    format,
                    width: 1,
                    height: 1,
                    stride: 4,
                    data: &[1, 2, 3, 4],
                },
                (0, 0),
            )
            .map(|s| s.bgra.to_vec())
        };
        assert_eq!(one(SPA_BGRA).unwrap(), [1, 2, 3, 4]);
        assert_eq!(one(SPA_ARGB).unwrap(), [4, 3, 2, 1]);
        assert_eq!(one(SPA_ABGR).unwrap(), [2, 3, 4, 1]);
        assert_eq!(one(8), None); // BGRx: not a cursor format
        // a hidden pointer (empty bitmap), a too large or short one: no shape
        let hidden = SpaCursor {
            id: 1,
            position: (3, 3),
            hotspot: (0, 0),
            bitmap: Some(SpaBitmap {
                format: SPA_RGBA,
                width: 0,
                height: 0,
                stride: 0,
                data: &[],
            }),
        };
        let c = cursor_state(&b, &hidden, (1920, 1080));
        assert_eq!((c.pos.is_some(), c.shape), (true, None));
        let big = vec![0; 257 * 4];
        let wide = SpaBitmap {
            format: SPA_RGBA,
            width: 257,
            height: 1,
            stride: 257 * 4,
            data: &big,
        };
        assert!(cursor_shape(&wide, (0, 0)).is_none());
        assert!(cursor_shape(&bmp(SPA_RGBA, -12, &px), (0, 0)).is_none());
        assert!(cursor_shape(&bmp(SPA_RGBA, 12, &px[..19]), (0, 0)).is_none());
    }

    #[test]
    fn cursor_meta_bounds() {
        let ne = |v: u32| v.to_ne_bytes();
        // cursor: id 1, position (10, 20), hotspot (1, 2), bitmap at 28
        let mut m: Vec<u8> = [1, 0, 10, 20, 1, 2, 28]
            .iter()
            .flat_map(|&v| ne(v))
            .collect();
        // bitmap: RGBA 1x1, stride 4, rows at 20; then one pixel
        m.extend([SPA_RGBA, 1, 1, 4, 20].iter().flat_map(|&v| ne(v)));
        m.extend([9, 8, 7, 6]);
        assert_eq!(m.len(), SPA_META_CURSOR_LEN + SPA_META_BITMAP_LEN + 4);
        let c = parse_cursor_meta(&m).unwrap();
        assert_eq!((c.id, c.position, c.hotspot), (1, (10, 20), (1, 2)));
        let b = c.bitmap.unwrap();
        assert_eq!((b.format, b.width, b.height, b.stride), (SPA_RGBA, 1, 1, 4));
        assert_eq!(b.data, [9, 8, 7, 6]);
        // rows past the meta size: no data (libspa would read past it)
        let short = parse_cursor_meta(&m[..m.len() - 1]).unwrap();
        assert!(short.bitmap.unwrap().data.is_empty());
        let set = |at: usize, v: u32| {
            let mut m = m.clone();
            m[at..at + 4].copy_from_slice(&ne(v));
            parse_cursor_meta(&m).map(|c| c.bitmap.map(|b| b.data.len()))
        };
        assert_eq!(set(24, u32::MAX), Some(None)); // bitmap header outside the meta
        assert_eq!(set(24, 8), Some(None)); // inside the cursor header
        assert_eq!(set(28 + 16, u32::MAX), Some(Some(0))); // rows outside
        assert_eq!(set(28 + 8, u32::MAX), Some(Some(0))); // height * stride far past the end
        assert_eq!(set(28 + 12, (-4i32) as u32), Some(Some(4))); // |stride| as libspa
        assert_eq!(set(0, 0), Some(None)); // id 0: no bitmap
        assert!(parse_cursor_meta(&m[..27]).is_none()); // cursor header cut
    }

    #[test]
    fn pack_strips_stride() {
        // 2x2, stride 12 (4 bytes padding per row), offset 3
        let mut src = vec![0xEE; 3];
        src.extend([
            1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 9, 10, 11, 12, 13, 14, 15, 16,
        ]);
        assert_eq!(
            pack(&src, 3, 12, 2, 2).unwrap(),
            (1..=16).collect::<Vec<u8>>()
        );
        assert_eq!(
            pack(&src[3..], 0, 0, 2, 1).unwrap(),
            [1, 2, 3, 4, 5, 6, 7, 8]
        ); // stride 0 = tight
        assert!(pack(&src, 3, 4, 2, 2).is_err()); // stride < row
        assert!(pack(&src, 4, 12, 2, 2).is_err()); // runs past the end
        assert!(pack(&src, usize::MAX, 12, 2, 2).is_err());
        assert!(pack(&src, 0, 12, 0, 2).is_err());
        assert!(pack(&src, 0, -12, 2, 2).is_err()); // negative stride = huge, rejected
    }

    #[test]
    fn streams_to_displays() {
        let s = [
            (Some((0, 0)), Some((1920, 1080))),
            (None, None), // window source without size: skipped
            (Some((1920, -200)), Some((1280, 1024))),
            (None, Some((800, 600))),
        ];
        let d = displays(&s);
        assert_eq!(d.iter().map(|(i, _)| *i).collect::<Vec<_>>(), [0, 2, 3]);
        assert_eq!(d[1].1.id, 1);
        assert_eq!((d[1].1.x, d[1].1.y, d[1].1.width), (1920, -200, 1280));
        assert_eq!((d[2].1.x, d[2].1.y), (0, 0));
        assert!(d[0].1.primary && !d[1].1.primary);
    }

    #[test]
    fn token_file_round_trip() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("rc-capture-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("portal-restore-token");
        assert_eq!(load_token(&p), None);
        save_token(&p, "3f2c9e1a-0b7d-4c55-9a8e-6d1f2b3c4d5e").unwrap();
        assert_eq!(
            load_token(&p).as_deref(),
            Some("3f2c9e1a-0b7d-4c55-9a8e-6d1f2b3c4d5e")
        );
        let mode = std::fs::metadata(&p).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        save_token(&p, "second").unwrap(); // replaces
        assert_eq!(load_token(&p).as_deref(), Some("second"));
        assert!(save_token(&p, "has space").is_err());
        assert!(save_token(&p, "").is_err());
        std::fs::write(&p, "bad\u{7f}token").unwrap();
        assert_eq!(load_token(&p), None);
        std::fs::write(&p, "x".repeat(257)).unwrap();
        assert_eq!(load_token(&p), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
