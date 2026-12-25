//! Loss-tolerant system audio datagrams, used only after opus_v1 negotiation.

pub const MAX_OPUS_BYTES: usize = 240;
pub const AUDIO_DATAGRAM_BYTES: usize = 9 + MAX_OPUS_BYTES;
const KIND: u8 = 1;

pub fn encode_audio(epoch: u32, seq: u32, opus: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(9 + opus.len());
    bytes.push(KIND);
    bytes.extend(epoch.to_be_bytes());
    bytes.extend(seq.to_be_bytes());
    bytes.extend(opus);
    bytes
}

pub fn decode_audio(bytes: &[u8]) -> Option<(u32, u32, &[u8])> {
    if !(10..=AUDIO_DATAGRAM_BYTES).contains(&bytes.len()) || bytes[0] != KIND {
        return None;
    }
    let epoch = u32::from_be_bytes(bytes[1..5].try_into().ok()?);
    let seq = u32::from_be_bytes(bytes[5..9].try_into().ok()?);
    (epoch != 0).then_some((epoch, seq, &bytes[9..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_layout_and_bounds() {
        let bytes = encode_audio(0x01020304, 0x05060708, &[0xff]);
        assert_eq!(bytes, [1, 1, 2, 3, 4, 5, 6, 7, 8, 255]);
        assert_eq!(
            decode_audio(&bytes),
            Some((0x01020304, 0x05060708, &[255][..]))
        );
        assert!(decode_audio(&bytes[..9]).is_none());
        assert!(decode_audio(&encode_audio(0, 0, &[255])).is_none());
        assert!(decode_audio(&encode_audio(1, 0, &[0; 241])).is_none());
    }
}
