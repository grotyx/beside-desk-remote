use crate::{InputError, InputInjector, MediaError};
use bytes::Bytes;
use std::time::Duration;

pub type DisplayId = u8;

/// physical pixel, virtual desktop 좌표
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayInfo {
    pub id: DisplayId,
    pub width: u32,
    pub height: u32,
    pub x: i32,
    pub y: i32,
    pub scale_milli: u32, // 1000 = 100 %
    pub primary: bool,
}

/// Physical bounds used to recognize a monitor across enumerations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DisplayGeometry {
    pub width: u32,
    pub height: u32,
    pub x: i32,
    pub y: i32,
}

impl DisplayInfo {
    pub fn geometry(&self) -> DisplayGeometry {
        DisplayGeometry {
            width: self.width,
            height: self.height,
            x: self.x,
            y: self.y,
        }
    }
}

impl DisplayGeometry {
    pub fn find(self, displays: &[DisplayInfo]) -> Option<&DisplayInfo> {
        if let Some(exact) = displays.iter().find(|d| d.geometry() == self) {
            return Some(exact);
        }
        let mut same_size = displays
            .iter()
            .filter(|d| (d.width, d.height) == (self.width, self.height));
        if let Some(first) = same_size.next()
            && same_size.next().is_none()
        {
            return Some(first);
        }
        let landscape = self.width >= self.height;
        let mut same_origin = displays
            .iter()
            .filter(|d| (d.x, d.y) == (self.x, self.y) && (d.width >= d.height) == landscape);
        let first = same_origin.next()?;
        same_origin.next().is_none().then_some(first)
    }
}

pub fn choose_display(
    displays: &[DisplayInfo],
    preferred: Option<DisplayGeometry>,
) -> Option<&DisplayInfo> {
    preferred.and_then(|g| g.find(displays)).or_else(|| {
        displays.iter().max_by_key(|d| {
            (
                d.width >= d.height,
                d.primary,
                u64::from(d.width) * u64::from(d.height),
                std::cmp::Reverse(d.id),
            )
        })
    })
}

#[cfg(test)]
mod display_tests {
    use super::*;

    #[test]
    fn policy_and_remembered_geometry_survive_renumbering() {
        let display = |id, width, height, x, primary| DisplayInfo {
            id,
            width,
            height,
            x,
            y: 0,
            scale_milli: 1000,
            primary,
        };
        let portrait = display(0, 1080, 1920, 0, true);
        let wide = display(1, 1920, 1080, 1080, false);
        let larger = display(2, 2560, 1440, 3000, false);
        let remembered = Some(portrait.geometry());
        let ds = [portrait.clone(), wide.clone(), larger.clone()];
        assert_eq!(choose_display(&ds, None), Some(&larger));
        assert_eq!(choose_display(&ds, remembered), Some(&portrait));
        assert_eq!(choose_display(&ds[1..], remembered), Some(&larger));
        assert_eq!(choose_display(&ds[..1], None), Some(&portrait));
        let moved = display(7, 1080, 1920, -1080, false);
        assert_eq!(
            choose_display(&[wide.clone(), moved.clone()], remembered),
            Some(&moved)
        );
        let duplicate = display(8, 1080, 1920, 1920, false);
        assert_eq!(
            choose_display(&[duplicate, wide.clone(), moved], remembered),
            Some(&wide)
        );
        let primary = display(9, 1280, 720, 0, true);
        assert_eq!(
            choose_display(&[larger.clone(), primary.clone()], None),
            Some(&primary)
        );
        assert_eq!(
            choose_display(&[display(5, 2560, 1440, 5560, false), larger.clone()], None),
            Some(&larger)
        );

        let remembered = wide.geometry();
        let resized = display(3, 1600, 900, wide.x, false);
        let rotated = display(3, 900, 1600, wide.x, false);
        let same_origin = display(4, 1440, 900, wide.x, false);
        for (layout, expected) in [
            (vec![primary.clone(), resized.clone()], Some(resized.id)),
            (vec![primary.clone(), rotated], None),
            (vec![resized.clone(), same_origin], None),
            (vec![resized, display(7, 1920, 1080, 3000, false)], Some(7)),
        ] {
            assert_eq!(remembered.find(&layout).map(|d| d.id), expected);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Bgra8,
    I420,
    Nv12,
}

/// CPU frame. plane i 는 data[offsets[i]..] 에서 strides[i] 간격. 안 쓰는 plane 은 0.
#[derive(Clone, Debug)]
pub struct Frame {
    pub display: DisplayId,
    pub width: u32,
    pub height: u32,
    pub format: PixelFormat,
    pub data: Bytes,
    pub offsets: [u32; 3],
    pub strides: [u32; 3],
    pub capture_ts_us: u64, // host monotonic µs (origin = capturer start)
}

impl Frame {
    /// 1..=7680x4320, I420/NV12 는 짝수 크기, plane 범위 ⊂ data, 곱셈 overflow 검사.
    pub fn validate(&self) -> Result<(), MediaError> {
        let (w, h) = (self.width, self.height);
        if !(1..=7680).contains(&w) || !(1..=4320).contains(&h) {
            return Err(MediaError::InvalidFrame("size out of range"));
        }
        // (row bytes, rows) per plane; None = plane must be unused (offset and stride 0).
        let planes: [Option<(u32, u32)>; 3] = match self.format {
            PixelFormat::Bgra8 => [Some((w * 4, h)), None, None],
            PixelFormat::I420 | PixelFormat::Nv12 if w % 2 != 0 || h % 2 != 0 => {
                return Err(MediaError::InvalidFrame("odd size for 4:2:0"));
            }
            PixelFormat::I420 => [Some((w, h)), Some((w / 2, h / 2)), Some((w / 2, h / 2))],
            PixelFormat::Nv12 => [Some((w, h)), Some((w, h / 2)), None],
        };
        let len = self.data.len() as u64;
        for (i, plane) in planes.iter().enumerate() {
            let (off, stride) = (u64::from(self.offsets[i]), u64::from(self.strides[i]));
            let Some((row, rows)) = plane.map(|(r, n)| (u64::from(r), u64::from(n))) else {
                if off != 0 || stride != 0 {
                    return Err(MediaError::InvalidFrame("unused plane not zero"));
                }
                continue;
            };
            if stride < row {
                return Err(MediaError::InvalidFrame("stride < row bytes"));
            }
            // all inputs < 2^32 and rows <= 4320, so u64 cannot overflow.
            let end = off + stride * (rows - 1) + row;
            if end > len {
                return Err(MediaError::InvalidFrame("plane out of bounds"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u8)]
pub enum Codec {
    H264 = 1, // 2 = H265, 3 = AV1 번호만 예약
    Vp9 = 4,  // B10-VP9: 기본(공개) build 의 codec
}

#[derive(Clone, Debug)]
pub struct EncodedPacket {
    pub display: DisplayId,
    pub codec: Codec,
    pub seq: u64,
    pub config_epoch: u32, // encoder 는 0. rc-host VideoSender 가 매긴다
    pub capture_ts_us: u64,
    pub keyframe: bool, // H.264: IDR + SPS/PPS, VP9: key frame
    pub width: u16,
    pub height: u16,
    pub data: Bytes, // frame 1개: H.264 Annex-B access unit / VP9 frame
}

#[derive(Clone, Copy, Debug)]
pub struct CaptureOpts {
    pub max_fps: u32,
    pub with_cursor: bool, // M1: with_cursor = true (영상에 합성)
}

#[derive(Debug)]
pub enum CaptureEvent {
    Frame(Frame),
    Idle,
    DisplaysChanged(Vec<DisplayInfo>),
    Lost(String),
}

/// 생성한 thread 에서만 쓴다(X11/DXGI thread affinity). 그래서 Sync 아님.
pub trait ScreenCapturer: Send {
    fn displays(&mut self) -> Result<Vec<DisplayInfo>, MediaError>;
    fn start(&mut self, display: DisplayId, opts: CaptureOpts) -> Result<(), MediaError>;
    /// 최대 timeout 동안 block. 이전 frame 이후 변화 없으면 Idle.
    fn next(&mut self, timeout: Duration) -> Result<CaptureEvent, MediaError>;
    fn stop(&mut self);
    /// M3 cursor stream (M3-IME): true = started with `with_cursor = false`, this capturer reports
    /// the pointer through [`Self::cursor`] and the host sends it on its own stream. false = the
    /// host keeps the cursor in the video (fallback).
    fn reports_cursor(&self) -> bool {
        false
    }
    /// Pointer state if it changed since the last call. `next` returns early when it changes.
    fn cursor(&mut self) -> Option<crate::CursorState> {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncoderConfig {
    pub codec: Codec,
    /// Largest encoded size: bigger Bgra8 frames are scaled down to fit (aspect kept). 0 = no cap.
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_bps: u32,
}

pub trait VideoEncoder: Send {
    /// B-frame 없음, 무한 GOP, force_key 또는 첫 frame 이면 IDR. 입력 Bgra8 / I420.
    fn encode(
        &mut self,
        frame: &Frame,
        force_key: bool,
    ) -> Result<Option<EncodedPacket>, MediaError>;
    fn set_rate(&mut self, bitrate_bps: u32, fps: u32) -> Result<(), MediaError>;
}

pub trait VideoDecoder: Send {
    /// 출력 I420. 손상 bitstream 은 Err (panic 금지).
    fn decode(&mut self, pkt: &EncodedPacket) -> Result<Option<Frame>, MediaError>;
}

pub type CapturerFactory =
    Box<dyn Fn() -> Result<Box<dyn ScreenCapturer>, MediaError> + Send + Sync>;
pub type EncoderFactory =
    Box<dyn Fn(&EncoderConfig) -> Result<Box<dyn VideoEncoder>, MediaError> + Send + Sync>;
pub type DecoderFactory =
    Box<dyn Fn(Codec) -> Result<Box<dyn VideoDecoder>, MediaError> + Send + Sync>;
pub type InjectorFactory =
    Box<dyn Fn() -> Result<Box<dyn InputInjector>, InputError> + Send + Sync>;

#[cfg(test)]
mod tests {
    use super::*;

    fn i420(w: u32, h: u32, len: usize) -> Frame {
        Frame {
            display: 0,
            width: w,
            height: h,
            format: PixelFormat::I420,
            data: Bytes::from(vec![0; len]),
            offsets: [0, w * h, w * h + w * h / 4],
            strides: [w, w / 2, w / 2],
            capture_ts_us: 0,
        }
    }

    #[test]
    fn validate() {
        assert!(i420(64, 32, 64 * 32 * 3 / 2).validate().is_ok());
        assert!(i420(64, 32, 64 * 32 * 3 / 2 - 1).validate().is_err());
        assert!(i420(63, 32, 63 * 32 * 2).validate().is_err());
        assert!(i420(0, 32, 0).validate().is_err());
        let mut f = i420(64, 32, 64 * 32 * 3 / 2);
        f.strides[1] = 31;
        assert!(f.validate().is_err());
        let bgra = Frame {
            format: PixelFormat::Bgra8,
            offsets: [0; 3],
            strides: [u32::MAX, 0, 0],
            ..i420(7680, 4320, 16)
        };
        assert!(bgra.validate().is_err()); // huge stride must not overflow
        let ok = Frame {
            strides: [4, 0, 0],
            ..bgra.clone()
        };
        assert!(
            Frame {
                width: 1,
                height: 4,
                ..ok.clone()
            }
            .validate()
            .is_ok()
        );
        assert!(
            Frame {
                strides: [4, 1, 0],
                width: 1,
                height: 4,
                ..ok
            }
            .validate()
            .is_err()
        );
    }
}
