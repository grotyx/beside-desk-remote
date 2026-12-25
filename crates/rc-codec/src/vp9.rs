//! VP9 through libvpx (rc-vpx-sys): real-time, screen content, CBR, infinite GOP, keyframes on
//! request. Every build has it (§12 #15: royalty-free).

use crate::{check_rate, codec_err, decoded_frame, to_i420};
use bytes::Bytes;
use rc_core::{Codec, EncodedPacket, EncoderConfig, Frame, MediaError, VideoDecoder, VideoEncoder};
use rc_vpx_sys::Planes;

/// Half the cores (the capture, conversion and network threads need the rest), at most 8.
fn threads() -> u32 {
    let n = std::thread::available_parallelism().map_or(2, |n| n.get());
    (n / 2).clamp(1, 8) as u32
}

/// libvpx real-time speed: faster above 1080p, where 4K would otherwise not keep up.
fn speed(w: u32, h: u32) -> i32 {
    if u64::from(w) * u64::from(h) > 1920 * 1080 {
        9
    } else {
        8
    }
}

pub(crate) struct Vp9Enc {
    cfg: EncoderConfig,
    enc: Option<rc_vpx_sys::Encoder>, // made at the first frame, at its size
    seq: u64,
}

impl Vp9Enc {
    pub(crate) fn new(cfg: EncoderConfig) -> Self {
        Self {
            cfg,
            enc: None,
            seq: 0,
        }
    }
}

impl VideoEncoder for Vp9Enc {
    fn encode(
        &mut self,
        frame: &Frame,
        force_key: bool,
    ) -> Result<Option<EncodedPacket>, MediaError> {
        let i420 = &*to_i420(frame, self.cfg.width, self.cfg.height)?;
        let size = (i420.width, i420.height);
        // a new size starts a new encoder, whose first frame is a keyframe
        let enc = match &mut self.enc {
            Some(e) if e.size() == size => e,
            e => {
                let reason = if e.is_some() {
                    "encoded size changed"
                } else {
                    "initial"
                };
                let new = rc_vpx_sys::Encoder::new(
                    size.0,
                    size.1,
                    self.cfg.bitrate_bps,
                    self.cfg.fps,
                    threads(),
                    speed(size.0, size.1),
                )
                .map_err(MediaError::Codec)?;
                rc_core::diagnostics::encoder_created("VP9", reason, size, "");
                e.insert(new)
            }
        };
        let plane = |i: usize| &i420.data[i420.offsets[i] as usize..];
        let p = Planes {
            width: size.0,
            height: size.1,
            planes: [plane(0), plane(1), plane(2)],
            strides: i420.strides.map(|s| s as usize),
        };
        let Some((data, keyframe)) = enc.encode(&p, force_key).map_err(MediaError::Codec)? else {
            return Ok(None);
        };
        self.seq += 1;
        Ok(Some(EncodedPacket {
            display: frame.display,
            codec: Codec::Vp9,
            seq: self.seq - 1,
            config_epoch: 0,
            capture_ts_us: frame.capture_ts_us,
            keyframe,
            width: u16::try_from(size.0).map_err(codec_err)?,
            height: u16::try_from(size.1).map_err(codec_err)?,
            data: Bytes::copy_from_slice(data),
        }))
    }

    /// In place, no keyframe.
    fn set_rate(&mut self, bitrate_bps: u32, fps: u32) -> Result<(), MediaError> {
        check_rate(bitrate_bps, fps)?;
        (self.cfg.bitrate_bps, self.cfg.fps) = (bitrate_bps, fps);
        match &mut self.enc {
            Some(e) => e.set_rate(bitrate_bps, fps).map_err(MediaError::Codec),
            None => Ok(()),
        }
    }
}

pub(crate) struct Vp9Dec(rc_vpx_sys::Decoder);

impl Vp9Dec {
    pub(crate) fn new() -> Result<Self, MediaError> {
        Ok(Self(
            rc_vpx_sys::Decoder::new(threads().min(4)).map_err(MediaError::Codec)?,
        ))
    }
}

impl VideoDecoder for Vp9Dec {
    fn decode(&mut self, pkt: &EncodedPacket) -> Result<Option<Frame>, MediaError> {
        if pkt.data.is_empty() || pkt.codec != Codec::Vp9 {
            return Err(MediaError::Codec("empty or not a VP9 packet".into()));
        }
        let Some(p) = self.0.decode(&pkt.data).map_err(MediaError::Codec)? else {
            return Ok(None);
        };
        let size = (p.width as usize, p.height as usize);
        decoded_frame(pkt, size, p.planes, p.strides).map(Some)
    }
}
