//! Windows Media Foundation hardware H.264 encoder (M5, plan §4.5): NVENC / Quick Sync / AMF as
//! the OS exposes them through hardware MFTs. No FFmpeg, no LGPL: Media Foundation is part of
//! Windows. A crate of its own so it cross-checks for Windows without OpenH264's C build;
//! `rc_codec::make_encoder` wraps it with the OpenH264 fallback.
//!
//! Input is I420 (the caller converts BGRA and applies the size cap); the MFT gets NV12.

use rc_core::{EncoderConfig, Frame, MediaError, PixelFormat, VideoEncoder};

#[cfg(windows)]
mod mf;
#[cfg_attr(not(windows), allow(dead_code))]
mod nal;

/// Hardware H.264 encoder for `cfg` (bitrate and fps; the size cap is the caller's). Takes I420
/// only. The MFT opens at the first frame, at that frame's size; any error from then on means the
/// caller should continue in software.
#[cfg(windows)]
pub fn hw_encoder(cfg: &EncoderConfig) -> Result<Box<dyn VideoEncoder>, MediaError> {
    Ok(Box::new(mf::MfEncoder::new(*cfg)?))
}

#[cfg(not(windows))]
pub fn hw_encoder(_: &EncoderConfig) -> Result<Box<dyn VideoEncoder>, MediaError> {
    Err(MediaError::Unavailable(
        "hardware encoder: Windows only".into(),
    ))
}

/// Writes a validated I420 frame into `dst` as packed NV12 (stride = width, `w*h*3/2` bytes).
#[cfg_attr(not(windows), allow(dead_code))]
fn i420_to_nv12(f: &Frame, dst: &mut [u8]) -> Result<(), MediaError> {
    f.validate()?;
    let (w, h) = (f.width as usize, f.height as usize);
    if f.format != PixelFormat::I420 || dst.len() != w * h * 3 / 2 {
        return Err(MediaError::InvalidFrame(
            "NV12 copy needs I420 and a w*h*3/2 buffer",
        ));
    }
    let plane = |i: usize, r: usize| &f.data[f.offsets[i] as usize + r * f.strides[i] as usize..];
    let (y, uv) = dst.split_at_mut(w * h);
    for (r, row) in y.chunks_exact_mut(w).enumerate() {
        row.copy_from_slice(&plane(0, r)[..w]);
    }
    for (r, row) in uv.chunks_exact_mut(w).enumerate() {
        let pairs = row.as_chunks_mut::<2>().0.iter_mut();
        for ((pair, &u), &v) in pairs.zip(plane(1, r)).zip(plane(2, r)) {
            *pair = [u, v];
        }
    }
    Ok(())
}

/// Order to try hardware encoders in. `cands` = (adapter LUID, "encoder on adapter" label), listed
/// in the OS's high-performance GPU order (discrete first). Only labels containing `filter`
/// (`RC_ENCODER_ADAPTER`, case-insensitive) when any does; then the GPU driving the captured
/// display first.
#[cfg_attr(not(windows), allow(dead_code))]
fn try_order(cands: &[(u64, &str)], capture: Option<u64>, filter: &str) -> Vec<usize> {
    let filter = filter.to_lowercase();
    let all = 0..cands.len();
    let mut order: Vec<usize> = all
        .clone()
        .filter(|&i| cands[i].1.to_lowercase().contains(&filter))
        .collect();
    if order.is_empty() {
        order = all.collect(); // nothing matches: the override is ignored
    }
    order.sort_by_key(|&i| Some(cands[i].0) != capture); // stable
    order
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn capture_gpu_first_then_high_performance_order_and_filter() {
        let c = [
            (7, "NVIDIA H.264 Encoder MFT on NVIDIA GeForce RTX 5090"),
            (7, "Second NVIDIA MFT on NVIDIA GeForce RTX 5090"),
            (3, "AMDh264Encoder on AMD Radeon(TM) Graphics"),
        ];
        assert_eq!(try_order(&c, None, ""), [0, 1, 2]); // no capture GPU known: OS order
        assert_eq!(try_order(&c, Some(3), ""), [2, 0, 1]); // display on the iGPU
        assert_eq!(try_order(&c, Some(99), ""), [0, 1, 2]); // unknown LUID
        assert_eq!(try_order(&c, Some(3), "nvidia"), [0, 1]); // override beats the capture GPU
        assert_eq!(try_order(&c, None, "RADEON"), [2]);
        assert_eq!(try_order(&c, Some(3), "intel"), [2, 0, 1]); // no match: ignored
        assert!(try_order(&[], Some(3), "x").is_empty());
    }

    #[test]
    fn nv12_interleaves_chroma_and_drops_stride_padding() {
        // 4x2 I420 with padded strides: Y stride 6, U/V stride 3 (1 pad byte each)
        let (y, u, v) = (
            [1, 2, 3, 4, 99, 99, 5, 6, 7, 8, 99, 99],
            [10, 11, 99],
            [20, 21, 99],
        );
        let data: Vec<u8> = [&y[..], &u, &v].concat();
        let f = Frame {
            display: 0,
            width: 4,
            height: 2,
            format: PixelFormat::I420,
            data: Bytes::from(data),
            offsets: [0, 12, 15],
            strides: [6, 3, 3],
            capture_ts_us: 0,
        };
        let mut out = [0u8; 12];
        i420_to_nv12(&f, &mut out).unwrap();
        assert_eq!(out, [1, 2, 3, 4, 5, 6, 7, 8, 10, 20, 11, 21]);
        // wrong buffer size or format: error, no panic
        assert!(i420_to_nv12(&f, &mut [0u8; 11]).is_err());
        let bgra = Frame {
            format: PixelFormat::Bgra8,
            offsets: [0; 3],
            strides: [16, 0, 0],
            data: Bytes::from(vec![0u8; 32]),
            ..f
        };
        assert!(i420_to_nv12(&bgra, &mut out).is_err());
    }
}
