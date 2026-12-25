use bytes::Bytes;
use rc_core::{
    CaptureEvent, CaptureOpts, DisplayId, DisplayInfo, Frame, MediaError, PixelFormat,
    ScreenCapturer,
};
use std::time::{Duration, Instant};

const BLOCK: u32 = 16;
const BITS: u32 = 80;
const MIN_WIDTH: u32 = BLOCK * BITS; // 1280

/// Moving pattern plus an 80-block barcode in the top 16 rows: bit 0..31 = seq, 32..79 = low 48 bits of
/// `capture_ts_us` (LSB first). White block = 1, luma > 128 threshold. width >= 1280, even sizes.
pub struct SyntheticCapturer {
    w: u32,
    h: u32,
    interval: Duration,
    format: PixelFormat,
    run: Option<(Instant, Instant, u32)>, // origin, next due, seq
}

impl SyntheticCapturer {
    pub fn new(w: u32, h: u32, fps: u32, format: PixelFormat) -> Self {
        assert!(
            w >= MIN_WIDTH && h >= BLOCK && w.is_multiple_of(2) && h.is_multiple_of(2) && fps > 0,
            "SyntheticCapturer needs width >= 1280, height >= 16, even sizes, fps > 0"
        );
        Self {
            w,
            h,
            interval: Duration::from_secs(1) / fps,
            format,
            run: None,
        }
    }

    fn make_frame(&self, seq: u32, ts_us: u64) -> Frame {
        let (w, h) = (self.w as usize, self.h as usize);
        let bits = u128::from(seq) | (u128::from(ts_us & ((1 << 48) - 1)) << 32);
        let luma = |x: usize, y: usize| -> u8 {
            if y < BLOCK as usize {
                return if (bits >> (x / BLOCK as usize)) & 1 == 1 {
                    255
                } else {
                    0
                };
            }
            // diagonal stripes drifting with seq; kept away from the 0/255 extremes.
            (32 + ((x + y + seq as usize * 7) % 192)) as u8
        };
        let (data, offsets, strides) = match self.format {
            PixelFormat::Bgra8 => {
                let mut d = Vec::with_capacity(w * h * 4);
                for y in 0..h {
                    for x in 0..w {
                        let l = luma(x, y);
                        d.extend_from_slice(&[l, l, l, 255]);
                    }
                }
                (d, [0; 3], [self.w * 4, 0, 0])
            }
            PixelFormat::I420 | PixelFormat::Nv12 => {
                let mut d = Vec::with_capacity(w * h * 3 / 2);
                for y in 0..h {
                    for x in 0..w {
                        d.push(luma(x, y));
                    }
                }
                d.resize(w * h * 3 / 2, 128);
                if self.format == PixelFormat::I420 {
                    let q = (w * h / 4) as u32;
                    let o = [0, (w * h) as u32, (w * h) as u32 + q];
                    (d, o, [self.w, self.w / 2, self.w / 2])
                } else {
                    (d, [0, (w * h) as u32, 0], [self.w, self.w, 0])
                }
            }
        };
        Frame {
            display: 0,
            width: self.w,
            height: self.h,
            format: self.format,
            data: Bytes::from(data),
            offsets,
            strides,
            capture_ts_us: ts_us,
        }
    }
}

impl ScreenCapturer for SyntheticCapturer {
    fn displays(&mut self) -> Result<Vec<DisplayInfo>, MediaError> {
        Ok(vec![DisplayInfo {
            id: 0,
            width: self.w,
            height: self.h,
            x: 0,
            y: 0,
            scale_milli: 1000,
            primary: true,
        }])
    }

    fn start(&mut self, display: DisplayId, _opts: CaptureOpts) -> Result<(), MediaError> {
        if display != 0 {
            return Err(MediaError::NoSuchDisplay(display));
        }
        let now = Instant::now();
        self.run = Some((now, now, 0));
        Ok(())
    }

    /// Always has a new frame at each 1/fps tick; a timeout shorter than the wait returns `Idle`.
    fn next(&mut self, timeout: Duration) -> Result<CaptureEvent, MediaError> {
        let Some((origin, due, seq)) = self.run else {
            return Err(MediaError::Unavailable("capturer not started".into()));
        };
        let wait = due.saturating_duration_since(Instant::now());
        if wait > timeout {
            std::thread::sleep(timeout);
            return Ok(CaptureEvent::Idle);
        }
        std::thread::sleep(wait);
        let ts = origin.elapsed().as_micros() as u64;
        self.run = Some((origin, (due + self.interval).max(Instant::now()), seq + 1));
        Ok(CaptureEvent::Frame(self.make_frame(seq, ts)))
    }

    fn stop(&mut self) {
        self.run = None;
    }
}

/// Reads the barcode back from a raw or decoded frame (luma > 128, mean of each block's centre 8x8).
pub fn read_barcode(frame: &Frame) -> Option<(u32, u64)> {
    frame.validate().ok()?;
    if frame.width < MIN_WIDTH || frame.height < BLOCK {
        return None;
    }
    let data = &frame.data;
    let stride = frame.strides[0] as usize;
    let base = frame.offsets[0] as usize;
    let bpp = if frame.format == PixelFormat::Bgra8 {
        4
    } else {
        1
    };
    let mut bits = 0u128;
    for i in 0..BITS as usize {
        let (x0, y0) = (i * BLOCK as usize + 4, 4);
        let mut sum = 0u32;
        for y in y0..y0 + 8 {
            for x in x0..x0 + 8 {
                // Bgra8: G channel approximates luma on this grey barcode.
                sum += u32::from(data[base + y * stride + x * bpp + usize::from(bpp == 4)]);
            }
        }
        if sum / 64 > 128 {
            bits |= 1 << i;
        }
    }
    Some((bits as u32, (bits >> 32) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn barcode_round_trip_all_formats() {
        for fmt in [PixelFormat::Bgra8, PixelFormat::I420, PixelFormat::Nv12] {
            let mut c = SyntheticCapturer::new(1280, 64, 1000, fmt);
            assert_eq!(c.displays().unwrap().len(), 1);
            c.start(
                0,
                CaptureOpts {
                    max_fps: 1000,
                    with_cursor: false,
                },
            )
            .unwrap();
            let mut last = None;
            for want in 0..5u32 {
                let CaptureEvent::Frame(f) = c.next(Duration::from_secs(1)).unwrap() else {
                    panic!("expected frame");
                };
                f.validate().unwrap();
                let (seq, ts) = read_barcode(&f).unwrap();
                assert_eq!(seq, want);
                assert_eq!(ts, f.capture_ts_us);
                assert!(last.is_none_or(|l| ts >= l));
                last = Some(ts);
            }
        }
    }

    #[test]
    fn idle_and_errors() {
        let mut c = SyntheticCapturer::new(1280, 32, 10, PixelFormat::I420);
        assert!(c.next(Duration::ZERO).is_err());
        assert!(
            c.start(
                1,
                CaptureOpts {
                    max_fps: 10,
                    with_cursor: false
                }
            )
            .is_err()
        );
        c.start(
            0,
            CaptureOpts {
                max_fps: 10,
                with_cursor: false,
            },
        )
        .unwrap();
        assert!(matches!(
            c.next(Duration::from_millis(1)).unwrap(),
            CaptureEvent::Frame(_)
        ));
        assert!(matches!(
            c.next(Duration::from_millis(1)).unwrap(),
            CaptureEvent::Idle
        ));
        c.stop();
        assert!(c.next(Duration::ZERO).is_err());
    }

    #[test]
    fn barcode_survives_noise_and_rejects_small() {
        let mut c = SyntheticCapturer::new(1280, 32, 100, PixelFormat::I420);
        c.start(
            0,
            CaptureOpts {
                max_fps: 100,
                with_cursor: false,
            },
        )
        .unwrap();
        let CaptureEvent::Frame(f) = c.next(Duration::from_secs(1)).unwrap() else {
            panic!()
        };
        let mut d = f.data.to_vec();
        for v in d.iter_mut().take(1280 * 16) {
            *v = if *v > 128 { 200 } else { 50 }; // lossy-codec-like level shift
        }
        let g = Frame {
            data: d.into(),
            ..f.clone()
        };
        assert_eq!(read_barcode(&g), read_barcode(&f));
        assert!(read_barcode(&Frame { width: 640, ..f }).is_none());
    }
}
