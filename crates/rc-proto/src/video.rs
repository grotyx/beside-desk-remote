//! Video frame stream: `preface(Video)` | VideoHeader 32 bytes LE | payload | FIN.
use crate::{ProtoError, limits};

pub const VIDEO_HEADER_LEN: usize = 32;

pub mod video_flags {
    pub const KEY: u8 = 1;
    pub const REFRESH: u8 = 2;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoHeader {
    pub codec: u8,
    pub flags: u8,
    pub display: u8,
    pub config_epoch: u32,
    pub seq: u64,
    pub capture_ts_us: u64,
    pub width: u16,
    pub height: u16,
    pub payload_len: u32,
}

impl VideoHeader {
    /// offset 표 그대로 (§4.2), out[0] = version 1
    pub fn write(&self, out: &mut [u8; VIDEO_HEADER_LEN]) {
        out[0] = 1;
        out[1] = self.codec;
        out[2] = self.flags;
        out[3] = self.display;
        out[4..8].copy_from_slice(&self.config_epoch.to_le_bytes());
        out[8..16].copy_from_slice(&self.seq.to_le_bytes());
        out[16..24].copy_from_slice(&self.capture_ts_us.to_le_bytes());
        out[24..26].copy_from_slice(&self.width.to_le_bytes());
        out[26..28].copy_from_slice(&self.height.to_le_bytes());
        out[28..32].copy_from_slice(&self.payload_len.to_le_bytes());
    }

    /// version≠1 / codec 이 H264(1)·VP9(4) 아님 / 정의 안 된 flag bit / width·height 0 또는 한도 초과 / payload_len 0 또는 > 8 MiB = BadVideoHeader
    pub fn parse(b: &[u8; VIDEO_HEADER_LEN]) -> Result<Self, ProtoError> {
        let bad = ProtoError::BadVideoHeader;
        let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().expect("4 bytes"));
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"));
        let h = VideoHeader {
            codec: b[1],
            flags: b[2],
            display: b[3],
            config_epoch: u32_at(4),
            seq: u64_at(8),
            capture_ts_us: u64_at(16),
            width: u16_at(24),
            height: u16_at(26),
            payload_len: u32_at(28),
        };
        if b[0] != 1 {
            return Err(bad("version"));
        }
        if crate::codec_from_wire(h.codec.into()).is_none() {
            return Err(bad("codec"));
        }
        if h.flags & !(video_flags::KEY | video_flags::REFRESH) != 0 {
            return Err(bad("flags"));
        }
        if h.width == 0
            || u32::from(h.width) > limits::MAX_WIDTH
            || h.height == 0
            || u32::from(h.height) > limits::MAX_HEIGHT
        {
            return Err(bad("size"));
        }
        if h.payload_len == 0 || h.payload_len as usize > limits::VIDEO_PAYLOAD {
            return Err(bad("payload_len"));
        }
        Ok(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN: VideoHeader = VideoHeader {
        codec: 1,
        flags: video_flags::KEY,
        display: 0,
        config_epoch: 1,
        seq: 42,
        capture_ts_us: 1_000_000,
        width: 1280,
        height: 720,
        payload_len: 1000,
    };
    const GOLDEN_HEX: &str =
        "01010100 01000000 2a00000000000000 40420f0000000000 0005 d002 e8030000";

    fn golden_bytes() -> [u8; 32] {
        let hex: String = GOLDEN_HEX.split_whitespace().collect();
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn golden_header() {
        let mut out = [0u8; 32];
        GOLDEN.write(&mut out);
        assert_eq!(out, golden_bytes());
        assert_eq!(VideoHeader::parse(&out).unwrap(), GOLDEN);
    }

    #[test]
    fn header_rejects() {
        let reject = |f: &dyn Fn(&mut [u8; 32])| {
            let mut b = golden_bytes();
            f(&mut b);
            assert!(matches!(
                VideoHeader::parse(&b),
                Err(ProtoError::BadVideoHeader(_))
            ));
        };
        reject(&|b| b[0] = 2); // version
        reject(&|b| b[1] = 2); // codec (H265: reserved, not defined)
        reject(&|b| b[1] = 0);
        reject(&|b| b[2] = 4); // undefined flag bit
        reject(&|b| b[24..26].copy_from_slice(&0u16.to_le_bytes()));
        reject(&|b| b[24..26].copy_from_slice(&3841u16.to_le_bytes()));
        reject(&|b| b[26..28].copy_from_slice(&2161u16.to_le_bytes()));
        reject(&|b| b[28..32].copy_from_slice(&0u32.to_le_bytes()));
        reject(&|b| b[28..32].copy_from_slice(&(8 * 1024 * 1024 + 1u32).to_le_bytes()));
        let mut b = golden_bytes();
        b[2] = video_flags::KEY | video_flags::REFRESH;
        b[24..26].copy_from_slice(&3840u16.to_le_bytes());
        b[26..28].copy_from_slice(&2160u16.to_le_bytes());
        b[28..32].copy_from_slice(&(8 * 1024 * 1024u32).to_le_bytes());
        assert!(VideoHeader::parse(&b).is_ok());
        b[1] = 4; // VP9
        assert_eq!(VideoHeader::parse(&b).unwrap().codec, 4);
    }
}
