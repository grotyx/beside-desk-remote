//! UDP probe (47809): 인증·상태 없음. 요청이 응답보다 크다 (증폭 방지).
//! request (128) = "RCP1" | nonce[16] | 0 x 108
//! reply   (56)  = "RCR1" | nonce[16] | proto_version u16 LE | quic_port u16 LE | device_id[32]
use rc_core::DeviceId;

pub const REQ_LEN: usize = 128;
pub const REP_LEN: usize = 56;
const REQ_MAGIC: &[u8; 4] = b"RCP1";
const REP_MAGIC: &[u8; 4] = b"RCR1";

pub fn request(nonce: [u8; 16]) -> [u8; REQ_LEN] {
    let mut out = [0u8; REQ_LEN];
    out[..4].copy_from_slice(REQ_MAGIC);
    out[4..20].copy_from_slice(&nonce);
    out
}

/// len != 128 또는 magic 불일치 = None (응답 안 함)
pub fn parse_request(b: &[u8]) -> Option<[u8; 16]> {
    if b.len() != REQ_LEN || &b[..4] != REQ_MAGIC {
        return None;
    }
    b[4..20].try_into().ok()
}

pub fn reply(nonce: [u8; 16], quic_port: u16, id: &DeviceId) -> [u8; REP_LEN] {
    let mut out = [0u8; REP_LEN];
    out[..4].copy_from_slice(REP_MAGIC);
    out[4..20].copy_from_slice(&nonce);
    out[20..22].copy_from_slice(&(crate::PROTO_VERSION as u16).to_le_bytes());
    out[22..24].copy_from_slice(&quic_port.to_le_bytes());
    out[24..].copy_from_slice(&id.0);
    out
}

/// -> (proto_version, quic_port, device_id). 길이·magic·nonce 불일치 = None
pub fn parse_reply(b: &[u8], nonce: &[u8; 16]) -> Option<(u16, u16, DeviceId)> {
    if b.len() != REP_LEN || &b[..4] != REP_MAGIC || &b[4..20] != nonce {
        return None;
    }
    let ver = u16::from_le_bytes([b[20], b[21]]);
    let port = u16::from_le_bytes([b[22], b[23]]);
    Some((ver, port, DeviceId(b[24..].try_into().ok()?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: [u8; 16] = [0x11; 16];

    #[test]
    fn golden_request() {
        let r = request(NONCE);
        assert_eq!(&r[..4], b"RCP1");
        assert_eq!(&r[4..20], &NONCE);
        assert!(r[20..].iter().all(|&b| b == 0));
        assert_eq!(parse_request(&r), Some(NONCE));
        assert_eq!(parse_request(&r[..127]), None);
        assert_eq!(parse_request(&[r.as_slice(), &[0]].concat()), None);
        let mut bad = r;
        bad[3] = b'2';
        assert_eq!(parse_request(&bad), None);
    }

    #[test]
    fn golden_reply() {
        let id = DeviceId([0xab; 32]);
        let r = reply(NONCE, 47810, &id);
        let mut want = b"RCR1".to_vec();
        want.extend_from_slice(&NONCE);
        want.extend_from_slice(&[0x01, 0x00, 0xc2, 0xba]); // version 1, port 47810 = 0xbac2
        want.extend_from_slice(&[0xab; 32]);
        assert_eq!(r.as_slice(), want.as_slice());
        assert_eq!(parse_reply(&r, &NONCE), Some((1, 47810, id)));
        assert_eq!(parse_reply(&r, &[0x22; 16]), None);
        assert_eq!(parse_reply(&r[..55], &NONCE), None);
        const { assert!(REQ_LEN > REP_LEN) }; // anti-amplification
    }
}
