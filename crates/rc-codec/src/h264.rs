//! H.264 (feature `h264`, private builds): OpenH264 built from source, plus the Windows Media
//! Foundation hardware encoder (rc-codec-mf). Without `nasm` at build time OpenH264 has no x86 asm
//! and encodes slower (docs/build.md).

use crate::{check_rate, codec_err, decoded_frame, to_i420};
use bytes::Bytes;
use openh264::OpenH264API;
use openh264::decoder::{Decoder, DecoderConfig};
use openh264::encoder::{
    BitRate, Encoder, EncoderConfig as H264Config, FrameRate, FrameType, IntraFramePeriod,
    RateControlMode, UsageType, VuiConfig,
};
use openh264::formats::YUVSource;
use openh264_sys2::{
    ENCODER_OPTION_BITRATE, ENCODER_OPTION_FRAME_RATE, SBitrateInfo, SPATIAL_LAYER_ALL,
};
use rc_core::{Codec, EncodedPacket, EncoderConfig, Frame, MediaError, VideoDecoder, VideoEncoder};
use std::os::raw::c_int;

/// `RC_ENCODER` picks the H.264 encoder: `auto` (default: the Windows Media Foundation hardware
/// encoder, else OpenH264), `hw` (hardware or an error) or `sw` (OpenH264). A hardware encoder that
/// fails mid-session hands over to OpenH264, starting with a keyframe.
pub(crate) fn make_encoder(cfg: &EncoderConfig) -> Result<Box<dyn VideoEncoder>, MediaError> {
    let choice = std::env::var("RC_ENCODER").unwrap_or_default();
    let (hw, reason) = match choice.as_str() {
        "sw" => (None, "initial"),
        "hw" => (Some(rc_codec_mf::hw_encoder(cfg)?), "initial"),
        _ if cfg!(windows) => match rc_codec_mf::hw_encoder(cfg) {
            Ok(hw) => (Some(hw), "initial"),
            Err(_) => (None, "hardware unavailable"),
        },
        _ => (None, "initial"),
    };
    Ok(match hw {
        Some(hw) => Box::new(Auto {
            cfg: *cfg,
            hw: Some(hw),
            sw: None,
            seq: 0,
        }),
        None => {
            let mut sw = H264Enc::new(*cfg)?;
            sw.reason = reason;
            Box::new(sw)
        }
    })
}

pub(crate) fn make_decoder() -> Result<Box<dyn VideoDecoder>, MediaError> {
    Ok(Box::new(H264Dec(
        Decoder::with_api_config(OpenH264API::from_source(), DecoderConfig::new())
            .map_err(codec_err)?,
    )))
}

/// Hardware encoder until its first error, then OpenH264 for the rest of the session.
struct Auto {
    cfg: EncoderConfig,
    hw: Option<Box<dyn VideoEncoder>>, // I420 in
    sw: Option<H264Enc>,
    seq: u64, // continuous across the switch
}

impl VideoEncoder for Auto {
    fn encode(
        &mut self,
        frame: &Frame,
        force_key: bool,
    ) -> Result<Option<EncodedPacket>, MediaError> {
        let i420 = &*to_i420(frame, self.cfg.width, self.cfg.height)?;
        let pkt = match self.hw.as_mut().map(|hw| hw.encode(i420, force_key)) {
            Some(Ok(pkt)) => pkt,
            hw_failed => {
                if matches!(hw_failed, Some(Err(_))) {
                    self.hw = None;
                }
                let sw = match &mut self.sw {
                    Some(sw) => sw,
                    None => {
                        let mut sw = H264Enc::new(self.cfg)?;
                        sw.reason = "hardware fallback";
                        self.sw.insert(sw) // its first frame is an IDR
                    }
                };
                sw.encode(i420, force_key)?
            }
        };
        Ok(pkt.map(|p| {
            self.seq += 1;
            EncodedPacket {
                seq: self.seq - 1,
                ..p
            }
        }))
    }

    fn set_rate(&mut self, bitrate_bps: u32, fps: u32) -> Result<(), MediaError> {
        check_rate(bitrate_bps, fps)?;
        (self.cfg.bitrate_bps, self.cfg.fps) = (bitrate_bps, fps);
        if let Some(Err(_)) = self.hw.as_mut().map(|hw| hw.set_rate(bitrate_bps, fps)) {
            self.hw = None;
        }
        match &mut self.sw {
            Some(sw) => sw.set_rate(bitrate_bps, fps),
            None => Ok(()),
        }
    }
}

/// View of a validated I420 `Frame` for openh264.
struct I420View<'a>(&'a Frame);

impl I420View<'_> {
    fn plane(&self, i: usize) -> &[u8] {
        &self.0.data[self.0.offsets[i] as usize..]
    }
}

impl YUVSource for I420View<'_> {
    fn dimensions(&self) -> (usize, usize) {
        (self.0.width as usize, self.0.height as usize)
    }
    fn strides(&self) -> (usize, usize, usize) {
        let s = self.0.strides;
        (s[0] as usize, s[1] as usize, s[2] as usize)
    }
    fn y(&self) -> &[u8] {
        self.plane(0)
    }
    fn u(&self) -> &[u8] {
        self.plane(1)
    }
    fn v(&self) -> &[u8] {
        self.plane(2)
    }
}

struct H264Enc {
    cfg: EncoderConfig,
    enc: Encoder,
    seq: u64,
    primed: Option<(u32, u32)>,
    pending_rate: Option<(u32, u32)>,
    reason: &'static str,
}

fn new_h264(cfg: &EncoderConfig) -> Result<Encoder, MediaError> {
    check_rate(cfg.bitrate_bps, cfg.fps)?;
    // Constrained-baseline-style stream: no B-frames; GOP infinite (period 0).
    // Camera usage without scene-change IDRs encodes desktop content 2-5x faster than
    // ScreenContentRealTime at equal or better PSNR (apps/rc/tests/perf_x11.rs). Size-limited
    // slices are the only slice mode the crate exposes that lets OpenH264 use threads (≤ 4,
    // one partition each); the size limit is set high enough not to split further.
    let c = H264Config::new()
        .usage_type(UsageType::CameraVideoRealTime)
        .scene_change_detect(false)
        .max_slice_len(1 << 20)
        .num_threads(0)
        .rate_control_mode(RateControlMode::Bitrate)
        .bitrate(BitRate::from_bps(cfg.bitrate_bps))
        .max_frame_rate(FrameRate::from_hz(cfg.fps as f32))
        // a skipped frame shows as a freeze; AIMD lowers fps and bitrate when the link is short
        .skip_frames(false)
        .vui(VuiConfig::bt709())
        .intra_frame_period(IntraFramePeriod::from_num_frames(0));
    Encoder::with_api_config(OpenH264API::from_source(), c).map_err(codec_err)
}

impl H264Enc {
    fn new(cfg: EncoderConfig) -> Result<Self, MediaError> {
        Ok(Self {
            enc: new_h264(&cfg)?,
            cfg,
            seq: 0,
            primed: None,
            pending_rate: None,
            reason: "initial",
        })
    }
}

impl VideoEncoder for H264Enc {
    fn encode(
        &mut self,
        frame: &Frame,
        force_key: bool,
    ) -> Result<Option<EncodedPacket>, MediaError> {
        let i420 = &*to_i420(frame, self.cfg.width, self.cfg.height)?;
        if force_key || self.primed.is_none() {
            self.enc.force_intra_frame();
        }
        let bs = self.enc.encode(&I420View(i420)).map_err(codec_err)?;
        if bs.frame_type() == FrameType::Skip {
            return Ok(None);
        }
        let keyframe = matches!(bs.frame_type(), FrameType::IDR | FrameType::I);
        let size = (i420.width, i420.height);
        let pkt = EncodedPacket {
            display: frame.display,
            codec: Codec::H264,
            seq: self.seq,
            config_epoch: 0,
            capture_ts_us: frame.capture_ts_us,
            keyframe,
            width: u16::try_from(i420.width).map_err(codec_err)?,
            height: u16::try_from(i420.height).map_err(codec_err)?,
            data: Bytes::from(bs.to_vec()),
        };
        self.seq += 1;
        if self.primed.replace(size) != Some(size) {
            rc_core::diagnostics::encoder_created("OpenH264", self.reason, size, "");
            self.reason = "encoded size changed";
        }
        if let Some((bps, fps)) = self.pending_rate.take() {
            self.set_rate(bps, fps)?;
        }
        Ok(Some(pkt))
    }

    /// In place once the encoder has started (no IDR: a keyframe at each AIMD step is a burst that
    /// the shrinking link then loses, so the rate falls again). Before the first output, retain
    /// the latest request. If OpenH264 rejects an in-place change, the next frame starts a new IDR.
    #[allow(unsafe_code)] // OpenH264 SetOption FFI (the crate has no safe rate change)
    fn set_rate(&mut self, bitrate_bps: u32, fps: u32) -> Result<(), MediaError> {
        check_rate(bitrate_bps, fps)?;
        if self.primed.is_none() {
            self.pending_rate = Some((bitrate_bps, fps));
            return Ok(());
        }
        if (bitrate_bps, fps) == (self.cfg.bitrate_bps, self.cfg.fps) {
            return Ok(());
        }
        let cfg = EncoderConfig {
            bitrate_bps,
            fps,
            ..self.cfg
        };
        let mut br = SBitrateInfo {
            iLayer: SPATIAL_LAYER_ALL,
            iBitrate: c_int::try_from(bitrate_bps).map_err(codec_err)?,
        };
        let mut rate = fps as f32;
        // SAFETY: the encoder has produced output. Both options read the declared type,
        // and the provided values outlive both calls.
        let in_place = unsafe {
            let api = self.enc.raw_api();
            api.set_option(ENCODER_OPTION_BITRATE, (&raw mut br).cast()) == 0
                && api.set_option(ENCODER_OPTION_FRAME_RATE, (&raw mut rate).cast()) == 0
        };
        if !in_place {
            self.enc = new_h264(&cfg)?;
            self.primed = None;
            self.reason = "in-place rate change refused";
        }
        self.cfg = cfg;
        Ok(())
    }
}

struct H264Dec(Decoder);

impl VideoDecoder for H264Dec {
    fn decode(&mut self, pkt: &EncodedPacket) -> Result<Option<Frame>, MediaError> {
        if pkt.data.is_empty() || pkt.codec != Codec::H264 {
            return Err(MediaError::Codec("empty or not an H.264 packet".into()));
        }
        let Some(yuv) = self.0.decode(&pkt.data).map_err(codec_err)? else {
            return Ok(None);
        };
        let (ys, us, _) = yuv.strides();
        let planes = [yuv.y(), yuv.u(), yuv.v()];
        decoded_frame(pkt, yuv.dimensions(), planes, [ys, us, us]).map(Some)
    }
}

#[cfg(test)]
#[path = "h264_tests.rs"]
mod tests;
