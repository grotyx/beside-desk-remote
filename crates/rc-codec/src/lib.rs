//! Video codecs and BGRA→I420 (plan §4.5). Owner: E1.
//! B10-VP9 (§12 #15): VP9 (libvpx, rc-vpx-sys) in every build. H.264 (OpenH264 + the Windows
//! Media Foundation hardware encoder) only with the off-by-default `h264` feature: private builds,
//! H.264 is patent-pooled (docs/packaging.md).

use bytes::Bytes;
use rc_core::{
    Codec, EncodedPacket, EncoderConfig, Frame, MediaError, PixelFormat, VideoDecoder, VideoEncoder,
};
use std::borrow::Cow;

#[cfg(feature = "h264")]
mod h264;
mod vp9;

/// Codecs this build encodes and decodes, in the host's order of preference: H.264 (hardware
/// encoder on Windows) only when both sides were built with `h264`, else VP9.
#[cfg(feature = "h264")]
pub const CODECS: &[Codec] = &[Codec::H264, Codec::Vp9];
#[cfg(not(feature = "h264"))]
pub const CODECS: &[Codec] = &[Codec::Vp9];

/// VP9: libvpx. H.264: `RC_ENCODER` picks the encoder (h264.rs).
pub fn make_encoder(cfg: &EncoderConfig) -> Result<Box<dyn VideoEncoder>, MediaError> {
    check_rate(cfg.bitrate_bps, cfg.fps)?;
    match cfg.codec {
        Codec::Vp9 => Ok(Box::new(vp9::Vp9Enc::new(*cfg))),
        #[cfg(feature = "h264")]
        Codec::H264 => h264::make_encoder(cfg),
        _ => Err(MediaError::Unavailable("codec not supported".into())),
    }
}

pub fn make_decoder(codec: Codec) -> Result<Box<dyn VideoDecoder>, MediaError> {
    match codec {
        Codec::Vp9 => Ok(Box::new(vp9::Vp9Dec::new()?)),
        #[cfg(feature = "h264")]
        Codec::H264 => h264::make_decoder(),
        _ => Err(MediaError::Unavailable("codec not supported".into())),
    }
}

/// Encoder input as I420: Bgra8 scaled down to the `max_*` cap (0 = none), I420 as it comes.
fn to_i420(frame: &Frame, max_w: u32, max_h: u32) -> Result<Cow<'_, Frame>, MediaError> {
    frame.validate()?;
    match frame.format {
        PixelFormat::I420 => Ok(Cow::Borrowed(frame)),
        PixelFormat::Bgra8 => Ok(Cow::Owned(bgra_to_i420_fit(frame, max_w, max_h)?)),
        PixelFormat::Nv12 => Err(MediaError::InvalidFrame("Nv12 input unsupported")),
    }
}

/// A decoded picture (Y, U, V planes from their first row) as a packed I420 Frame. SEC-AUTHZ-8:
/// the stream, not the checked header, sets the decoded size, so it must be even, within the
/// protocol max and equal to the header.
fn decoded_frame(
    pkt: &EncodedPacket,
    (w, h): (usize, usize),
    planes: [&[u8]; 3],
    strides: [usize; 3],
) -> Result<Frame, MediaError> {
    if w == 0 || h == 0 || w % 2 != 0 || h % 2 != 0 {
        return Err(MediaError::Codec(
            "decoder returned odd or empty size".into(),
        ));
    }
    let max = (rc_proto::limits::MAX_WIDTH, rc_proto::limits::MAX_HEIGHT);
    if (w as u32 > max.0 || h as u32 > max.1)
        || (w, h) != (usize::from(pkt.width), usize::from(pkt.height))
    {
        return Err(MediaError::Codec(format!(
            "decoded {w}x{h} does not match the header {}x{}",
            pkt.width, pkt.height
        )));
    }
    let (cw, ch) = (w / 2, h / 2);
    let mut out = Vec::with_capacity(w * h * 3 / 2);
    for (i, (rw, rows)) in [(w, h), (cw, ch), (cw, ch)].into_iter().enumerate() {
        for r in 0..rows {
            let row = planes[i]
                .get(r * strides[i]..r * strides[i] + rw)
                .ok_or_else(|| MediaError::Codec("short decoder plane".into()))?;
            out.extend_from_slice(row);
        }
    }
    Ok(Frame {
        display: pkt.display,
        width: w as u32,
        height: h as u32,
        format: PixelFormat::I420,
        data: Bytes::from(out),
        offsets: [0, (w * h) as u32, (w * h + cw * ch) as u32],
        strides: [w as u32, cw as u32, cw as u32],
        capture_ts_us: pkt.capture_ts_us,
    })
}

fn codec_err(e: impl std::fmt::Display) -> MediaError {
    MediaError::Codec(e.to_string())
}

fn check_rate(bitrate_bps: u32, fps: u32) -> Result<(), MediaError> {
    if fps == 0 || bitrate_bps == 0 {
        return Err(MediaError::Codec("fps and bitrate must be > 0".into()));
    }
    Ok(())
}

/// BT.709 limited range, 8-bit fixed point. Odd sizes are padded up to even by edge replication.
pub fn bgra_to_i420(src: &Frame) -> Result<Frame, MediaError> {
    bgra_to_i420_fit(src, 0, 0)
}

/// Encoded size of a `w`×`h` screen under a `max_w`×`max_h` cap (0 = no cap): aspect kept, even,
/// never upscaled. Unscaled odd sizes round up to even (edge replicated).
pub fn fit_size(w: u32, h: u32, max_w: u32, max_h: u32) -> (u32, u32) {
    let (w64, h64, mw, mh) = (
        u64::from(w),
        u64::from(h),
        u64::from(max_w),
        u64::from(max_h),
    );
    if mw == 0 || mh == 0 || (w64 <= mw && h64 <= mh) {
        return ((w + 1) & !1, (h + 1) & !1);
    }
    let (ow, oh) = if mw * h64 <= mh * w64 {
        (mw, h64 * mw / w64)
    } else {
        (w64 * mh / h64, mh)
    };
    ((ow as u32 & !1).max(2), (oh as u32 & !1).max(2))
}

/// Per output index: two source indices and the weight of the second (/256). Identity (clamped)
/// when the axis is not scaled, else bilinear at pixel centres (2:1 = a 2-pixel average).
// shortcut: bilinear aliases above 2:1 (8K -> 1080p); use an area filter if such hosts matter.
fn taps(n_out: usize, n_in: usize) -> Vec<(usize, usize, u32)> {
    (0..n_out)
        .map(|o| {
            if n_out >= n_in {
                let i = o.min(n_in - 1);
                return (i, i, 0);
            }
            let s = ((2 * o as u64 + 1) * n_in as u64 * 128 / n_out as u64).saturating_sub(128);
            let i0 = ((s >> 8) as usize).min(n_in - 1);
            (i0, (i0 + 1).min(n_in - 1), (s & 255) as u32)
        })
        .collect()
}

/// [`bgra_to_i420`] scaled down to [`fit_size`]. Row bands run on up to 8 threads (4K = 33 MB read).
pub fn bgra_to_i420_fit(src: &Frame, max_w: u32, max_h: u32) -> Result<Frame, MediaError> {
    src.validate()?;
    if src.format != PixelFormat::Bgra8 {
        return Err(MediaError::InvalidFrame("expected Bgra8"));
    }
    let (ew, eh) = fit_size(src.width, src.height, max_w, max_h);
    let (ow, oh) = (ew as usize, eh as usize);
    let (xt, yt) = (taps(ow, src.width as usize), taps(oh, src.height as usize));
    let (stride, d) = (
        src.strides[0] as usize,
        &src.data[src.offsets[0] as usize..],
    );
    // one output pixel as (r, g, b)
    let rgb = |y: (usize, usize, u32), x: (usize, usize, u32)| {
        let p = |r: usize, c: usize, k: usize| u32::from(d[r * stride + c * 4 + k]);
        let row = |r: usize, k: usize| p(r, x.0, k) * (256 - x.2) + p(r, x.1, k) * x.2;
        let v = |k| ((row(y.0, k) * (256 - y.2) + row(y.1, k) * y.2 + 32768) >> 16) as i32;
        (v(2), v(1), v(0))
    };
    let (cw, ch) = (ow / 2, oh / 2);
    let mut out = vec![0u8; ow * oh + 2 * cw * ch];
    let (yp, uv) = out.split_at_mut(ow * oh);
    let (up, vp) = uv.split_at_mut(cw * ch);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    let band = ch.div_ceil(threads); // chroma rows per thread
    let (rgb, xt, yt) = (&rgb, &xt, &yt);
    std::thread::scope(|s| {
        let bands = yp.chunks_mut(band * 2 * ow).zip(up.chunks_mut(band * cw));
        for (i, ((yb, ub), vb)) in bands.zip(vp.chunks_mut(band * cw)).enumerate() {
            s.spawn(move || {
                for j in 0..ub.len() / cw {
                    let cy = i * band + j;
                    for cx in 0..cw {
                        let (mut sr, mut sg, mut sb) = (0, 0, 0);
                        for (dx, dy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                            let (x, y) = (cx * 2 + dx, cy * 2 + dy);
                            let (r, g, b) = rgb(yt[y], xt[x]);
                            yb[(j * 2 + dy) * ow + x] =
                                (((47 * r + 157 * g + 16 * b + 128) >> 8) + 16) as u8;
                            (sr, sg, sb) = (sr + r, sg + g, sb + b);
                        }
                        let (r, g, b) = ((sr + 2) >> 2, (sg + 2) >> 2, (sb + 2) >> 2);
                        ub[j * cw + cx] =
                            (((-26 * r - 87 * g + 112 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
                        vb[j * cw + cx] =
                            (((112 * r - 102 * g - 10 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
                    }
                }
            });
        }
    });
    Ok(Frame {
        display: src.display,
        width: ew,
        height: eh,
        format: PixelFormat::I420,
        data: Bytes::from(out),
        offsets: [0, (ow * oh) as u32, (ow * oh + cw * ch) as u32],
        strides: [ow as u32, cw as u32, cw as u32],
        capture_ts_us: src.capture_ts_us,
    })
}

#[cfg(test)]
mod tests;
