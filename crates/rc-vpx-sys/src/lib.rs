//! libvpx 1.17.0 VP9 encoder and decoder, built from the vendored source (build.rs), behind the
//! small C API of `shim/rc_vp9.c` and a safe wrapper. libvpx: BSD-3-Clause plus Google's patent
//! grant (`libvpx/LICENSE`, `libvpx/PATENTS`).
#![allow(unsafe_code)] // FFI

use std::ffi::{CStr, c_char, c_int, c_uint};
use std::ptr::NonNull;

#[repr(C)]
struct RawEnc {
    _p: [u8; 0],
}
#[repr(C)]
struct RawDec {
    _p: [u8; 0],
}
#[repr(C)]
struct RawImage {
    w: c_uint,
    h: c_uint,
    planes: [*const u8; 3],
    strides: [c_int; 3],
}

unsafe extern "C" {
    fn rc_vp9_err_str(err: c_int) -> *const c_char;
    fn rc_vp9_enc_new(
        out: *mut *mut RawEnc,
        w: c_uint,
        h: c_uint,
        kbps: c_uint,
        fps: c_uint,
        threads: c_uint,
        cpu_used: c_int,
    ) -> c_int;
    fn rc_vp9_enc_set_rate(e: *mut RawEnc, kbps: c_uint, fps: c_uint) -> c_int;
    fn rc_vp9_enc_encode(
        e: *mut RawEnc,
        planes: *const [*const u8; 3],
        strides: *const [c_int; 3],
        force_key: c_int,
        data: *mut *const u8,
        len: *mut usize,
        key: *mut c_int,
    ) -> c_int;
    fn rc_vp9_enc_free(e: *mut RawEnc);
    fn rc_vp9_dec_new(out: *mut *mut RawDec, threads: c_uint) -> c_int;
    fn rc_vp9_dec_decode(d: *mut RawDec, data: *const u8, len: usize, out: *mut RawImage) -> c_int;
    fn rc_vp9_dec_free(d: *mut RawDec);
}

/// libvpx's error text for a non-zero status.
fn check(err: c_int) -> Result<(), String> {
    if err == 0 {
        return Ok(());
    }
    // SAFETY: vpx_codec_err_to_string returns a static NUL-terminated string for any value.
    let s = unsafe { CStr::from_ptr(rc_vp9_err_str(err)) };
    Err(format!("libvpx: {}", s.to_string_lossy()))
}

/// One I420 picture: three planes with their row strides (bytes).
pub struct Planes<'a> {
    pub width: u32,
    pub height: u32,
    pub planes: [&'a [u8]; 3],
    pub strides: [usize; 3],
}

impl Planes<'_> {
    fn valid(&self) -> bool {
        let (w, h) = (self.width as usize, self.height as usize);
        let rows = [(w, h), (w / 2, h / 2), (w / 2, h / 2)];
        w > 0
            && h > 0
            && w % 2 == 0
            && h % 2 == 0
            && (0..3).all(|i| {
                let (row, n) = rows[i];
                self.strides[i] >= row
                    && self.strides[i] <= c_int::MAX as usize
                    && self.planes[i].len() >= self.strides[i] * (n - 1) + row
            })
    }
}

/// Real-time VP9 encoder for screen content, fixed frame size (a new size = a new encoder).
pub struct Encoder {
    raw: NonNull<RawEnc>,
    size: (u32, u32),
}

// SAFETY: the libvpx context is used by one thread at a time (`&mut self`); libvpx keeps no
// thread-local state for it.
unsafe impl Send for Encoder {}

impl Encoder {
    /// `threads` encoder threads (row-mt + one tile column per thread, as the width allows),
    /// `cpu_used` libvpx's speed (5..=9 in real-time mode; higher = faster).
    pub fn new(
        width: u32,
        height: u32,
        bitrate_bps: u32,
        fps: u32,
        threads: u32,
        cpu_used: i32,
    ) -> Result<Self, String> {
        if width == 0
            || height == 0
            || !width.is_multiple_of(2)
            || !height.is_multiple_of(2)
            || fps == 0
        {
            return Err("VP9 encoder: even size and fps > 0 needed".into());
        }
        let mut raw = std::ptr::null_mut();
        let kbps = (bitrate_bps / 1000).max(1);
        // SAFETY: `raw` is a valid out pointer; the shim validates nothing else we pass.
        check(unsafe { rc_vp9_enc_new(&mut raw, width, height, kbps, fps, threads, cpu_used) })?;
        let raw = NonNull::new(raw).ok_or("libvpx: no encoder")?;
        Ok(Self {
            raw,
            size: (width, height),
        })
    }

    pub fn size(&self) -> (u32, u32) {
        self.size
    }

    /// Takes effect from the next frame, without a keyframe.
    pub fn set_rate(&mut self, bitrate_bps: u32, fps: u32) -> Result<(), String> {
        let kbps = (bitrate_bps / 1000).max(1);
        // SAFETY: `raw` is a live encoder owned by `self`.
        check(unsafe { rc_vp9_enc_set_rate(self.raw.as_ptr(), kbps, fps.max(1)) })
    }

    /// Encodes one picture of the encoder's size: (frame, is keyframe), or None if libvpx gave no
    /// frame. The slice lives until the next call.
    pub fn encode(&mut self, p: &Planes, force_key: bool) -> Result<Option<(&[u8], bool)>, String> {
        if (p.width, p.height) != self.size || !p.valid() {
            return Err("VP9 encoder: picture does not match the encoder".into());
        }
        let planes = p.planes.map(<[u8]>::as_ptr);
        let strides = p.strides.map(|s| s as c_int); // ≤ c_int::MAX: checked by valid()
        let (mut data, mut len, mut key) = (std::ptr::null(), 0usize, 0);
        // SAFETY: the planes cover strides*(rows-1)+row bytes each (valid()), and libvpx only
        // reads them during this call. The out pointers are valid locals.
        check(unsafe {
            rc_vp9_enc_encode(
                self.raw.as_ptr(),
                &planes,
                &strides,
                c_int::from(force_key),
                &mut data,
                &mut len,
                &mut key,
            )
        })?;
        if len == 0 || data.is_null() {
            return Ok(None);
        }
        // SAFETY: libvpx's packet buffer stays valid until the next encode call, which needs
        // `&mut self` and so ends this borrow first.
        Ok(Some((
            unsafe { std::slice::from_raw_parts(data, len) },
            key != 0,
        )))
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        // SAFETY: created by rc_vp9_enc_new, freed once.
        unsafe { rc_vp9_enc_free(self.raw.as_ptr()) }
    }
}

/// VP9 decoder (profile 0, 8-bit 4:2:0). Frames above 3840x2160 are refused inside libvpx
/// (CONFIG_SIZE_LIMIT), before it allocates them.
pub struct Decoder {
    raw: NonNull<RawDec>,
}

// SAFETY: as for Encoder.
unsafe impl Send for Decoder {}

impl Decoder {
    pub fn new(threads: u32) -> Result<Self, String> {
        let mut raw = std::ptr::null_mut();
        // SAFETY: `raw` is a valid out pointer.
        check(unsafe { rc_vp9_dec_new(&mut raw, threads) })?;
        Ok(Self {
            raw: NonNull::new(raw).ok_or("libvpx: no decoder")?,
        })
    }

    /// One compressed frame in; the picture to show, if any. Damaged data = Err.
    pub fn decode(&mut self, data: &[u8]) -> Result<Option<Planes<'_>>, String> {
        let mut img = RawImage {
            w: 0,
            h: 0,
            planes: [std::ptr::null(); 3],
            strides: [0; 3],
        };
        // SAFETY: `data` is a valid slice for the call; `img` a valid out struct.
        check(unsafe {
            rc_vp9_dec_decode(self.raw.as_ptr(), data.as_ptr(), data.len(), &mut img)
        })?;
        if img.w == 0 || img.h == 0 {
            return Ok(None);
        }
        let (w, h) = (img.w as usize, img.h as usize);
        let rows = [h, h.div_ceil(2), h.div_ceil(2)];
        let cols = [w, w.div_ceil(2), w.div_ceil(2)];
        let mut planes: [&[u8]; 3] = [&[]; 3];
        let mut strides = [0usize; 3];
        for i in 0..3 {
            let s = usize::try_from(img.strides[i]).map_err(|_| "libvpx: negative stride")?;
            if img.planes[i].is_null() || s < cols[i] {
                return Err("libvpx: bad picture".into());
            }
            // SAFETY: libvpx's frame buffer holds `rows` rows of `stride` bytes per plane and
            // stays valid until the next decode call, which needs `&mut self`.
            planes[i] =
                unsafe { std::slice::from_raw_parts(img.planes[i], s * (rows[i] - 1) + cols[i]) };
            strides[i] = s;
        }
        Ok(Some(Planes {
            width: img.w,
            height: img.h,
            planes,
            strides,
        }))
    }
}

impl Drop for Decoder {
    fn drop(&mut self) {
        // SAFETY: created by rc_vp9_dec_new, freed once.
        unsafe { rc_vp9_dec_free(self.raw.as_ptr()) }
    }
}
