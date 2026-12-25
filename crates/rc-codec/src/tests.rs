// TODO: switch the local barcode generator/reader to rc-testkit (SyntheticCapturer/read_barcode).
// Every codec test runs for each codec of the build (`CODECS`); H.264-only ones are in h264_tests.rs.
use super::*;

pub(crate) const CELL: usize = 16;
const BITS: usize = 16;

pub(crate) fn encoder(codec: Codec, w: u32, h: u32) -> Box<dyn VideoEncoder> {
    make_encoder(&EncoderConfig {
        codec,
        width: w,
        height: h,
        fps: 30,
        bitrate_bps: 4_000_000,
    })
    .unwrap()
}

/// BGRA frame: smooth gradient + `BITS` black/white cells in the top row. `pad` extra bytes per row.
pub(crate) fn barcode_frame(w: usize, h: usize, code: u32, pad: usize) -> Frame {
    let stride = w * 4 + pad;
    let mut d = vec![0u8; stride * h];
    for y in 0..h {
        for x in 0..w {
            let bit = (x / CELL < BITS && y < CELL).then(|| (code >> (x / CELL)) & 1);
            let v = match bit {
                Some(b) => {
                    if b == 1 {
                        255
                    } else {
                        0
                    }
                }
                None => ((x * 100 / w) + (y * 100 / h) + 40) as u8,
            };
            let i = y * stride + x * 4;
            d[i..i + 4].copy_from_slice(&[v, v / 2 + 20, 255 - v / 2, 255]);
        }
    }
    Frame {
        display: 0,
        width: w as u32,
        height: h as u32,
        format: PixelFormat::Bgra8,
        data: Bytes::from(d),
        offsets: [0; 3],
        strides: [stride as u32, 0, 0],
        capture_ts_us: 7,
    }
}

pub(crate) fn read_code(f: &Frame) -> u32 {
    (0..BITS).fold(0, |acc, i| {
        let y = f.data[(CELL / 2) * f.strides[0] as usize + i * CELL + CELL / 2];
        acc | (u32::from(y > 128) << i)
    })
}

pub(crate) fn psnr_y(a: &Frame, b: &Frame) -> f64 {
    let n = (a.width * a.height) as usize;
    let mse = a.data[..n]
        .iter()
        .zip(&b.data[..n])
        .map(|(&p, &q)| (f64::from(p) - f64::from(q)).powi(2))
        .sum::<f64>()
        / n as f64;
    10.0 * (255.0f64 * 255.0 / mse.max(1e-9)).log10()
}

#[test]
fn every_build_has_vp9_and_h264_only_with_the_feature() {
    assert_eq!(CODECS.last(), Some(&Codec::Vp9));
    assert_eq!(CODECS.contains(&Codec::H264), cfg!(feature = "h264"));
    for &c in CODECS {
        assert!(make_decoder(c).is_ok());
    }
    if !cfg!(feature = "h264") {
        assert!(make_decoder(Codec::H264).is_err());
        let cfg = EncoderConfig {
            codec: Codec::H264,
            width: 64,
            height: 64,
            fps: 30,
            bitrate_bps: 1_000_000,
        };
        assert!(matches!(
            make_encoder(&cfg),
            Err(MediaError::Unavailable(_))
        ));
    }
}

#[test]
fn roundtrip_barcode_psnr() {
    let (w, h) = (320, 240);
    for &c in CODECS {
        let (mut enc, mut dec) = (encoder(c, w as u32, h as u32), make_decoder(c).unwrap());
        for i in 0..10u32 {
            let code = (0xA5C3 ^ (i * 0x1111)) & 0xffff;
            let src = barcode_frame(w, h, code, 0);
            let pkt = enc.encode(&src, false).unwrap().expect("packet");
            assert_eq!((pkt.keyframe, pkt.codec), (i == 0, c), "{c:?} frame {i}");
            assert_eq!(
                (pkt.width, pkt.height, pkt.seq),
                (w as u16, h as u16, u64::from(i))
            );
            let out = dec.decode(&pkt).unwrap().expect("frame");
            out.validate().unwrap();
            assert_eq!(out.capture_ts_us, 7);
            assert_eq!(read_code(&out), code, "{c:?}");
            let psnr = psnr_y(&bgra_to_i420(&src).unwrap(), &out);
            assert!(psnr >= 30.0, "{c:?} psnr {psnr}");
        }
    }
}

#[test]
fn force_key_decodes_alone() {
    for &c in CODECS {
        let mut enc = encoder(c, 320, 240);
        let f = barcode_frame(320, 240, 1, 0);
        assert!(enc.encode(&f, false).unwrap().unwrap().keyframe);
        for _ in 0..3 {
            assert!(
                !enc.encode(&f, false).unwrap().unwrap().keyframe,
                "{c:?}: GOP not infinite"
            );
        }
        let k = enc.encode(&f, true).unwrap().unwrap();
        assert!(k.keyframe, "{c:?}");
        // a fresh decoder starts from the forced keyframe alone
        let out = make_decoder(c).unwrap().decode(&k).unwrap().unwrap();
        assert_eq!(read_code(&out), 1);
    }
}

#[test]
fn corrupt_bitstream_errs_without_panic() {
    for &c in CODECS {
        let mut enc = encoder(c, 128, 96);
        let good = enc
            .encode(&barcode_frame(128, 96, 3, 0), false)
            .unwrap()
            .unwrap();
        let with = |data: Vec<u8>| EncodedPacket {
            data: Bytes::from(data),
            ..good.clone()
        };
        let mut dec = make_decoder(c).unwrap();
        assert!(
            dec.decode(&with(vec![0xde, 0xad, 0xbe, 0xef, 1, 2, 3]))
                .is_err()
        );
        assert!(dec.decode(&with(vec![])).is_err());
        // bit flips and truncation must never panic (result may be Ok or Err)
        for i in 0..good.data.len().min(300) {
            let mut d = good.data.to_vec();
            d[i] ^= 0xff;
            let _ = make_decoder(c).unwrap().decode(&with(d));
            let _ = make_decoder(c)
                .unwrap()
                .decode(&with(good.data[..i].to_vec()));
        }
        // decoder still works after errors
        assert!(dec.decode(&good).unwrap().is_some(), "{c:?}");
        // a packet labelled with another codec is refused
        for &other in CODECS.iter().filter(|&&o| o != c) {
            let p = EncodedPacket {
                codec: other,
                ..good.clone()
            };
            assert!(make_decoder(c).unwrap().decode(&p).is_err());
        }
    }
}

/// SEC-AUTHZ-8: a frame whose decoded size differs from its header (or exceeds the protocol
/// max) is refused.
#[test]
fn decoded_size_must_match_the_header() {
    for &c in CODECS {
        let mut enc = encoder(c, 128, 96);
        let p = enc
            .encode(&barcode_frame(128, 96, 3, 0), true)
            .unwrap()
            .unwrap();
        let lie = EncodedPacket {
            width: 64,
            ..p.clone()
        };
        assert!(make_decoder(c).unwrap().decode(&lie).is_err());
        let f = make_decoder(c).unwrap().decode(&p).unwrap();
        assert_eq!(f.map(|f| (f.width, f.height)), Some((128, 96)));
    }
}

/// libvpx refuses frames above 3840x2160 (CONFIG_SIZE_LIMIT): the encoder cannot make one and
/// the decoder would refuse it before allocating it.
#[test]
fn vp9_size_limit_is_the_protocol_max() {
    let (mw, mh) = (rc_proto::limits::MAX_WIDTH, rc_proto::limits::MAX_HEIGHT);
    let mut enc = encoder(Codec::Vp9, 0, 0); // no cap
    let tall = barcode_frame(128, mh as usize + 16, 3, 0);
    assert!(enc.encode(&tall, true).is_err());
    let mut enc = encoder(Codec::Vp9, 0, 0);
    let p = enc
        .encode(&barcode_frame(mw as usize, mh as usize, 3, 0), true)
        .unwrap()
        .unwrap();
    let f = make_decoder(Codec::Vp9)
        .unwrap()
        .decode(&p)
        .unwrap()
        .unwrap();
    assert_eq!((f.width, f.height), (mw, mh));
}

#[test]
fn odd_sizes_and_strides() {
    // odd BGRA + padded stride -> even I420 (edge replicated)
    let odd = barcode_frame(33, 17, 5, 12);
    let i420 = bgra_to_i420(&odd).unwrap();
    assert_eq!((i420.width, i420.height), (34, 18));
    i420.validate().unwrap();
    // padded stride gives the same pixels as unpadded
    let a = bgra_to_i420(&barcode_frame(64, 32, 9, 0)).unwrap();
    let b = bgra_to_i420(&barcode_frame(64, 32, 9, 20)).unwrap();
    assert_eq!(a.data, b.data);
    assert!(
        bgra_to_i420(&Frame {
            format: PixelFormat::I420,
            ..i420.clone()
        })
        .is_err()
    );
    for &c in CODECS {
        let mut enc = encoder(c, 33, 17);
        let pkt = enc.encode(&odd, false).unwrap().unwrap();
        assert_eq!((pkt.width, pkt.height), (34, 18));
        // a padded I420 frame encodes too
        assert!(enc.encode(&i420, false).unwrap().is_some());
        // invalid frames are rejected, not panicked on
        let zero = Frame {
            width: 0,
            ..odd.clone()
        };
        let short = Frame {
            data: Bytes::from_static(&[0; 8]),
            ..odd.clone()
        };
        let odd_i420 = Frame {
            width: 33,
            ..i420.clone()
        };
        for f in [zero, short, odd_i420] {
            assert!(enc.encode(&f, false).is_err(), "{c:?}");
        }
    }
}

#[test]
fn set_rate_keeps_working() {
    for &c in CODECS {
        let mut enc = encoder(c, 128, 96);
        let f = barcode_frame(128, 96, 1, 0);
        enc.encode(&f, false).unwrap();
        enc.set_rate(1_000_000, 15).unwrap();
        let p = enc.encode(&f, false).unwrap().unwrap();
        // both change the rate in place: no keyframe
        assert!(!p.keyframe, "{c:?}");
        assert!(enc.set_rate(0, 15).is_err());
    }
}

/// VP9: a new input size starts a new stream (keyframe), which the same decoder follows.
#[test]
fn vp9_size_change_starts_with_a_keyframe() {
    let mut enc = encoder(Codec::Vp9, 0, 0);
    let mut dec = make_decoder(Codec::Vp9).unwrap();
    for (i, (w, h)) in [(320, 240), (320, 240), (256, 128), (256, 128)]
        .into_iter()
        .enumerate()
    {
        let p = enc
            .encode(&barcode_frame(w, h, 9, 0), false)
            .unwrap()
            .unwrap();
        assert_eq!(p.keyframe, i % 2 == 0, "frame {i}");
        let f = dec.decode(&p).unwrap().unwrap();
        assert_eq!((f.width, f.height, read_code(&f)), (w as u32, h as u32, 9));
    }
}

#[test]
fn fit_size_keeps_aspect_and_even() {
    assert_eq!(fit_size(3840, 2160, 1920, 1080), (1920, 1080));
    assert_eq!(fit_size(1920, 1080, 1920, 1080), (1920, 1080));
    assert_eq!(fit_size(1280, 720, 1920, 1080), (1280, 720)); // never upscaled
    assert_eq!(fit_size(33, 17, 0, 0), (34, 18)); // no cap: odd padded
    assert_eq!(fit_size(3440, 1440, 1920, 1080), (1920, 802));
    assert_eq!(fit_size(2560, 1600, 1920, 1080), (1728, 1080));
    assert_eq!(fit_size(1080, 1920, 1920, 1080), (606, 1080)); // portrait
    assert_eq!(fit_size(7680, 4320, 3, 3), (2, 2));
}

#[test]
fn downscale_2_to_1_is_exact_on_aligned_edges() {
    // left half white, right half black, plus an odd padded stride
    let (w, h, pad) = (64, 32, 12);
    let stride = w * 4 + pad;
    let mut d = vec![0u8; stride * h];
    for y in 0..h {
        for x in 0..w / 2 {
            d[y * stride + x * 4..][..4].copy_from_slice(&[255; 4]);
        }
    }
    let src = Frame {
        data: Bytes::from(d),
        strides: [stride as u32, 0, 0],
        ..barcode_frame(w, h, 0, pad)
    };
    let f = bgra_to_i420_fit(&src, 32, 32).unwrap();
    f.validate().unwrap();
    assert_eq!((f.width, f.height), (32, 16));
    for y in 0..16 {
        let row = &f.data[y * 32..][..32];
        assert!(row[..16].iter().all(|&v| v == 235) && row[16..].iter().all(|&v| v == 16));
    }
    let chroma = &f.data[32 * 16..];
    assert!(
        chroma.iter().all(|&v| v.abs_diff(128) <= 1),
        "grey has no chroma"
    );
    // the encoder applies its config size as the cap
    for &c in CODECS {
        let pkt = encoder(c, 32, 32).encode(&src, false).unwrap().unwrap();
        assert_eq!((pkt.width, pkt.height), (32, 16));
        let out = make_decoder(c).unwrap().decode(&pkt).unwrap().unwrap();
        assert_eq!((out.width, out.height), (32, 16));
    }
}

/// Encode/decode speed and bitrate, VP9 against OpenH264 in `h264` builds (B10-VP9, PLAN):
/// `cargo test -p rc-codec --release [--features h264] -- --ignored bench_ --nocapture`.
/// Screen-like content: the barcode frame scrolled by 16 rows per frame below a static band,
/// 300 frames (10 s at 30 fps) per size; frames are converted to I420 up front.
#[test]
#[ignore = "bench: run in release with --nocapture"]
fn bench_codecs() {
    use std::time::Instant;
    const N: usize = 300;
    for (w, h, bps) in [(1920, 1080, 8_000_000), (3840, 2160, 20_000_000)] {
        let frames: Vec<Frame> = (0..8u32)
            .map(|k| {
                let mut f = barcode_frame(w, h, 0x5a5a ^ (k * 0x0909), 0);
                let mut d = f.data.to_vec();
                d[CELL * w * 4..].rotate_left(k as usize * 16 * w * 4);
                f.data = Bytes::from(d);
                bgra_to_i420(&f).unwrap()
            })
            .collect();
        for &c in CODECS {
            let cfg = EncoderConfig {
                codec: c,
                width: w as u32,
                height: h as u32,
                fps: 30,
                bitrate_bps: bps,
            };
            let (mut enc, mut dec) = (make_encoder(&cfg).unwrap(), make_decoder(c).unwrap());
            let (mut te, mut td, mut bytes, mut psnr_min) = (Vec::new(), Vec::new(), 0, f64::MAX);
            for i in 0..N {
                let f = &frames[i % frames.len()];
                let t = Instant::now();
                let p = enc.encode(f, false).unwrap().expect("packet");
                te.push(t.elapsed().as_secs_f64() * 1e3);
                bytes += p.data.len();
                let t = Instant::now();
                let out = dec.decode(&p).unwrap().expect("frame");
                td.push(t.elapsed().as_secs_f64() * 1e3);
                psnr_min = psnr_min.min(psnr_y(f, &out));
            }
            let avg = |v: &[f64]| v[1..].iter().sum::<f64>() / (v.len() - 1) as f64;
            let p95 = |v: &[f64]| {
                let mut s = v[1..].to_vec();
                s.sort_by(f64::total_cmp);
                s[s.len() * 95 / 100]
            };
            println!(
                "{c:?} {w}x{h} @ {} Mb/s: encode first {:.1} ms, avg {:.2} / p95 {:.2} ms; decode \
                 avg {:.2} / p95 {:.2} ms; {:.2} Mb/s at 30 fps; min Y-PSNR {psnr_min:.1} dB",
                bps / 1_000_000,
                te[0],
                avg(&te),
                p95(&te),
                avg(&td),
                p95(&td),
                bytes as f64 * 8.0 * 30.0 / N as f64 / 1e6,
            );
        }
    }
}
