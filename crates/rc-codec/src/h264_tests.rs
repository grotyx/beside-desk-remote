//! H.264-only tests (feature `h264`); the codec-independent ones are in tests.rs.
use super::*;
use crate::tests::{CELL, barcode_frame, psnr_y, read_code};
use crate::{bgra_to_i420, make_decoder};
use rc_core::PixelFormat;

fn encoder(w: u32, h: u32) -> Box<dyn VideoEncoder> {
    crate::tests::encoder(Codec::H264, w, h)
}

fn nal_types(annexb: &[u8]) -> Vec<u8> {
    annexb
        .windows(4)
        .filter(|w| w[..3] == [0, 0, 1])
        .map(|w| w[3] & 0x1f)
        .collect()
}

#[test]
fn force_key_has_idr_sps_pps() {
    let mut enc = encoder(128, 96);
    let f = barcode_frame(128, 96, 1, 0);
    let first = enc.encode(&f, false).unwrap().unwrap();
    assert!(first.keyframe);
    let p = enc.encode(&f, false).unwrap().unwrap();
    assert!(!p.keyframe);
    assert!(!nal_types(&p.data).contains(&5));
    let k = enc.encode(&f, true).unwrap().unwrap();
    assert!(k.keyframe);
    let t = nal_types(&k.data);
    assert!(t.contains(&7) && t.contains(&8) && t.contains(&5), "{t:?}");
    // a fresh decoder starts from the forced keyframe alone
    assert!(
        make_decoder(Codec::H264)
            .unwrap()
            .decode(&k)
            .unwrap()
            .is_some()
    );
}

/// OpenH264 encodes up to 2160x3840 portrait, taller than the protocol's MAX_HEIGHT: refused.
#[test]
fn portrait_above_the_protocol_max_is_refused() {
    let tall = rc_proto::limits::MAX_HEIGHT + 16;
    let mut enc = encoder(128, tall);
    let p = enc
        .encode(&barcode_frame(128, tall as usize, 3, 0), true)
        .unwrap()
        .unwrap();
    assert!(make_decoder(Codec::H264).unwrap().decode(&p).is_err());
}

/// Stand-in for the hardware encoder: OpenH264 underneath, fails from frame `fail_at` on, or at
/// `set_rate` when `fail_rate`.
struct FlakyHw {
    inner: H264Enc,
    frames: u32,
    fail_at: u32,
    fail_rate: bool,
}

impl VideoEncoder for FlakyHw {
    fn encode(&mut self, f: &Frame, key: bool) -> Result<Option<EncodedPacket>, MediaError> {
        assert_eq!(f.format, PixelFormat::I420, "Auto hands the hardware I420");
        self.frames += 1;
        if self.frames > self.fail_at {
            return Err(MediaError::Os("device removed".into()));
        }
        self.inner.encode(f, key)
    }
    fn set_rate(&mut self, bitrate_bps: u32, fps: u32) -> Result<(), MediaError> {
        if self.fail_rate {
            return Err(MediaError::Os("refused".into()));
        }
        self.inner.set_rate(bitrate_bps, fps)
    }
}

fn auto_with(fail_at: u32, fail_rate: bool) -> Auto {
    let cfg = EncoderConfig {
        codec: Codec::H264,
        width: 320,
        height: 240,
        fps: 30,
        bitrate_bps: 1_000_000,
    };
    let inner = H264Enc::new(cfg).unwrap();
    Auto {
        cfg,
        hw: Some(Box::new(FlakyHw {
            inner,
            frames: 0,
            fail_at,
            fail_rate,
        })),
        sw: None,
        seq: 0,
    }
}

#[test]
fn hw_failure_continues_on_openh264_from_a_keyframe() {
    let mut enc = auto_with(3, false);
    let mut dec = make_decoder(Codec::H264).unwrap();
    for i in 0..6u32 {
        let code = 0x1234 ^ (i * 0x0f0f);
        let p = enc
            .encode(&barcode_frame(320, 240, code, 0), false)
            .unwrap()
            .unwrap();
        assert_eq!(
            (p.seq, p.keyframe),
            (u64::from(i), i == 0 || i == 3),
            "frame {i}"
        );
        assert_eq!(enc.hw.is_some(), i < 3);
        if i == 3 {
            // the first software packet stands alone
            let t = nal_types(&p.data);
            assert!(t.contains(&7) && t.contains(&8) && t.contains(&5), "{t:?}");
        }
        // one decoder across the switch, as in the viewer
        assert_eq!(read_code(&dec.decode(&p).unwrap().unwrap()), code);
    }
}

#[test]
fn hw_rate_refusal_hands_over_but_bad_input_does_not() {
    let mut enc = auto_with(u32::MAX, true);
    let f = barcode_frame(320, 240, 7, 0);
    assert!(enc.encode(&f, false).unwrap().unwrap().keyframe);
    // caller errors are rejected before the hardware encoder sees them
    assert!(enc.set_rate(0, 30).is_err());
    let i420 = bgra_to_i420(&f).unwrap();
    let odd = Frame {
        width: 127,
        ..i420.clone()
    };
    let nv12 = Frame {
        format: PixelFormat::Nv12,
        offsets: [0, 320 * 240, 0],
        strides: [320, 320, 0],
        ..i420
    };
    assert!(enc.encode(&odd, false).is_err() && enc.encode(&nv12, false).is_err());
    assert!(enc.hw.is_some());
    // a refused set_rate hands over; the next frame is a software IDR
    enc.set_rate(500_000, 15).unwrap();
    assert!(enc.hw.is_none());
    let p = enc.encode(&f, false).unwrap().unwrap();
    assert!(p.keyframe && p.seq == 1);
}

/// Windows with a hardware H.264 encoder only:
/// `cargo test -p rc-codec --release -- --ignored mf_ --nocapture`. Media Foundation encodes,
/// OpenH264 decodes: barcode + Y-PSNR per frame, a forced keyframe that a fresh decoder takes
/// alone, no keyframe it did not ask for (infinite GOP; one tolerated), and per-frame encode time
/// against OpenH264 at 1080p and 4K. `RC_ENCODER_ADAPTER=<substring>` picks another GPU's encoder.
#[test]
#[ignore = "needs Windows and a hardware H.264 encoder"]
fn mf_hw_encode_decodes_with_openh264() {
    use std::time::{Duration, Instant};
    if !cfg!(windows) {
        eprintln!("skipped: Windows only");
        return;
    }
    let ms =
        |d: &[Duration]| d.iter().map(Duration::as_secs_f64).sum::<f64>() * 1e3 / d.len() as f64;
    const N: usize = 300; // 10 s at 30 fps: several default GOPs
    for (w, h, bps) in [(1920, 1080, 8_000_000), (3840, 2160, 20_000_000)] {
        // 8 frames scrolled by 16 rows each, converted up front so only encoding is timed
        let frames: Vec<(u32, Frame)> = (0..8u32)
            .map(|k| {
                let code = 0x5a5a ^ (k * 0x0909);
                let mut f = barcode_frame(w, h, code, 0);
                let mut d = f.data.to_vec();
                d[CELL * w * 4..].rotate_left(k as usize * 16 * w * 4);
                f.data = Bytes::from(d);
                (code, bgra_to_i420(&f).unwrap())
            })
            .collect();
        let cfg = EncoderConfig {
            codec: Codec::H264,
            width: w as u32,
            height: h as u32,
            fps: 30,
            bitrate_bps: bps,
        };
        let mut hw = rc_codec_mf::hw_encoder(&cfg).expect("hardware encoder");
        let mut sw = H264Enc::new(cfg).unwrap();
        let mut dec = make_decoder(Codec::H264).unwrap();
        let (mut t_hw, mut t_sw) = (Vec::new(), Vec::new());
        let (mut psnr_min, mut extra_keys, mut bytes) = (f64::MAX, 0, 0);
        for i in 0..N {
            let (code, f) = &frames[i % frames.len()];
            let force = i == N / 2;
            let t = Instant::now();
            let p = hw.encode(f, force).unwrap().expect("hardware packet");
            t_hw.push(t.elapsed());
            bytes += p.data.len();
            if i == 0 || force {
                assert!(p.keyframe, "frame {i} must be a keyframe");
                let t = nal_types(&p.data);
                assert!(t.contains(&7) && t.contains(&8) && t.contains(&5), "{t:?}");
                let fresh = make_decoder(Codec::H264).unwrap().decode(&p).unwrap();
                assert!(fresh.is_some(), "frame {i} decodes alone");
            } else if p.keyframe {
                extra_keys += 1;
            }
            assert_eq!((p.width, p.height), (w as u16, h as u16));
            let out = dec.decode(&p).unwrap().expect("decoded frame");
            assert_eq!((out.width, out.height), (w as u32, h as u32));
            assert_eq!(read_code(&out), *code, "frame {i}");
            psnr_min = psnr_min.min(psnr_y(f, &out));
            if i < 20 {
                let t = Instant::now();
                sw.encode(f, false).unwrap();
                t_sw.push(t.elapsed());
            }
        }
        let mut steady = t_hw[1..].to_vec();
        steady.sort();
        let pct = |p: usize| steady[(steady.len() - 1) * p / 100].as_secs_f64() * 1e3;
        println!(
            "{w}x{h} @ {} Mb/s: hardware first frame {:.1} ms, then avg {:.2} / p95 {:.2} / max \
             {:.2} ms; OpenH264 avg {:.2} ms (first 20 frames); min Y-PSNR {psnr_min:.1} dB; \
             {extra_keys} unrequested keyframes; {:.2} Mb/s at 30 fps",
            bps / 1_000_000,
            t_hw[0].as_secs_f64() * 1e3,
            ms(&steady),
            pct(95),
            pct(100),
            ms(&t_sw),
            bytes as f64 * 8.0 * 30.0 / N as f64 / 1e6,
        );
        assert!(psnr_min >= 30.0, "Y-PSNR {psnr_min:.1} dB");
        assert!(
            extra_keys <= 1,
            "{extra_keys} unrequested keyframes: GOP not infinite"
        );
    }
}

/// A retune mid-stream keeps the stream going without a keyframe and takes effect: a busy frame
/// encodes smaller at the lower rate.
#[test]
fn set_rate_in_place_without_a_keyframe() {
    let mut enc = H264Enc::new(EncoderConfig {
        codec: Codec::H264,
        width: 320,
        height: 240,
        bitrate_bps: 8_000_000,
        fps: 30,
    })
    .unwrap();
    // noise: every frame is new detail, so the encoded size follows the target rate
    let busy = |n: u32| {
        let mut x = n.wrapping_mul(2_654_435_761) | 1;
        let data = (0..320 * 240 * 4)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect::<Vec<u8>>();
        Frame {
            data: data.into(),
            ..barcode_frame(320, 240, n, 0)
        }
    };
    assert!(enc.encode(&busy(0), false).unwrap().unwrap().keyframe);
    let size = |enc: &mut H264Enc, from: u32| -> usize {
        (from..from + 10)
            .map(|n| {
                let p = enc.encode(&busy(n), false).unwrap().unwrap();
                assert!(!p.keyframe, "no keyframe after a retune");
                p.data.len()
            })
            .sum()
    };
    let high = size(&mut enc, 1);
    enc.set_rate(300_000, 30).unwrap();
    let low = size(&mut enc, 11);
    // noise hits the top QP before 300 kbps; without the change both runs are the same size
    assert!(low * 4 < high * 3, "low {low} high {high}");
}

#[test]
fn openh264_defers_the_latest_rate_until_the_first_output() {
    let cfg = EncoderConfig {
        codec: Codec::H264,
        width: 128,
        height: 96,
        fps: 30,
        bitrate_bps: 500_000,
    };
    let mut enc = H264Enc::new(cfg).unwrap();
    enc.set_rate(350_000, 20).unwrap();
    enc.set_rate(400_000, 24).unwrap();
    assert_eq!(enc.cfg.bitrate_bps, cfg.bitrate_bps);
    assert_eq!(enc.pending_rate, Some((400_000, 24)));
    let frame = barcode_frame(128, 96, 1, 0);
    assert!(enc.encode(&frame, false).unwrap().unwrap().keyframe);
    assert_eq!((enc.cfg.bitrate_bps, enc.cfg.fps), (400_000, 24));
    assert!(enc.pending_rate.is_none());
    assert!(!enc.encode(&frame, false).unwrap().unwrap().keyframe);
}
