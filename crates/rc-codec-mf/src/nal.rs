//! H.264 output fixes, so a hardware MFT's access units meet the `EncodedPacket` contract (Annex-B,
//! a keyframe carries SPS + PPS + IDR) whatever the vendor emits.

const START: [u8; 4] = [0, 0, 0, 1];

/// NAL units of an Annex-B buffer, without start codes. Bytes before the first start code are
/// skipped; trailing zeros of a unit belong to the next 4-byte start code.
pub fn nal_units(au: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new(); // index just past each 00 00 01
    let mut i = 0;
    while i + 3 <= au.len() {
        if au[i..i + 3] == [0, 0, 1] {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut out = Vec::with_capacity(starts.len());
    for (k, &s) in starts.iter().enumerate() {
        let mut nal = &au[s..starts.get(k + 1).map_or(au.len(), |&n| n - 3)];
        while let [rest @ .., 0] = nal {
            nal = rest;
        }
        if !nal.is_empty() {
            out.push(nal);
        }
    }
    out
}

/// One encoder output in Annex-B form: unchanged when it starts with a 4-byte start code, else
/// read as 4-byte big-endian length-prefixed units (AVCC) when they cover it exactly, else
/// unchanged when it starts with a 3-byte start code (a 256..=511-byte AVCC unit looks like one).
pub fn to_annexb(data: Vec<u8>) -> Result<Vec<u8>, &'static str> {
    if data.starts_with(&START) {
        return Ok(data);
    }
    let mut out = Vec::with_capacity(data.len() + 16);
    let mut rest = data.as_slice();
    while let Some((len, tail)) = rest.split_first_chunk::<4>() {
        let n = u32::from_be_bytes(*len) as usize;
        if n == 0 || n > tail.len() {
            break;
        }
        out.extend_from_slice(&START);
        out.extend_from_slice(&tail[..n]);
        rest = &tail[n..];
    }
    match (
        rest.is_empty() && !out.is_empty(),
        data.starts_with(&[0, 0, 1]),
    ) {
        (true, _) => Ok(out),
        (false, true) => Ok(data),
        (false, false) => Err("neither Annex-B nor AVCC"),
    }
}

/// True when the Annex-B buffer holds a coded slice (NAL types 1..=5): a whole picture is in.
pub fn has_slice(au: &[u8]) -> bool {
    nal_units(au)
        .iter()
        .any(|n| (1..=5).contains(&(n[0] & 0x1f)))
}

/// The last SPS and PPS seen, put in front of an IDR access unit that comes without them.
#[derive(Default)]
pub struct ParamSets {
    sps: Vec<u8>,
    pps: Vec<u8>,
}

impl ParamSets {
    /// Caches SPS/PPS from an Annex-B access unit (or a sequence header). Returns the unit, with
    /// the cached SPS + PPS in front when it is an IDR without them, and whether it is a keyframe.
    pub fn complete(&mut self, au: Vec<u8>) -> Result<(Vec<u8>, bool), &'static str> {
        let (mut sps, mut pps, mut idr) = (false, false, false);
        for n in nal_units(&au) {
            match n[0] & 0x1f {
                7 => {
                    self.sps = n.to_vec();
                    sps = true;
                }
                8 => {
                    self.pps = n.to_vec();
                    pps = true;
                }
                5 => idr = true,
                _ => {}
            }
        }
        if !idr || (sps && pps) {
            return Ok((au, idr));
        }
        if self.sps.is_empty() || self.pps.is_empty() {
            return Err("IDR without SPS/PPS");
        }
        let mut out = Vec::with_capacity(au.len() + self.sps.len() + self.pps.len() + 8);
        for ps in [&self.sps, &self.pps] {
            out.extend_from_slice(&START);
            out.extend_from_slice(ps);
        }
        out.extend_from_slice(&au);
        Ok((out, true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPS: &[u8] = &[0x67, 0x42, 0xc0, 0x1f];
    const PPS: &[u8] = &[0x68, 0xce, 0x3c, 0x80];
    const IDR: &[u8] = &[0x65, 0x88, 0x84, 0x00, 0x21]; // ends in a non-zero byte
    const P: &[u8] = &[0x41, 0x9a, 0x02];
    const AUD: &[u8] = &[0x09, 0xf0];

    fn annexb(units: &[&[u8]]) -> Vec<u8> {
        units
            .iter()
            .flat_map(|u| [&START[..], u].concat())
            .collect()
    }

    fn avcc(units: &[&[u8]]) -> Vec<u8> {
        let len = |u: &[u8]| (u.len() as u32).to_be_bytes();
        units
            .iter()
            .flat_map(|u| [&len(u)[..], u].concat())
            .collect()
    }

    #[test]
    fn nal_units_split_3_and_4_byte_start_codes() {
        let mut b = vec![0xff]; // junk before the first start code is skipped
        b.extend_from_slice(&[0, 0, 1]);
        b.extend_from_slice(SPS);
        b.extend_from_slice(&[0, 0, 0, 1]); // its leading zero is not part of SPS
        b.extend_from_slice(PPS);
        b.extend_from_slice(&[0, 0, 1]); // empty unit at the end
        assert_eq!(nal_units(&b), vec![SPS, PPS]);
        assert!(nal_units(&[]).is_empty() && nal_units(&[0, 0]).is_empty());
    }

    #[test]
    fn avcc_becomes_annexb_and_annexb_is_kept() {
        let units: &[&[u8]] = &[AUD, SPS, PPS, IDR];
        assert_eq!(to_annexb(avcc(units)).unwrap(), annexb(units));
        assert_eq!(to_annexb(annexb(units)).unwrap(), annexb(units));
        let three = [&[0u8, 0, 1][..], P].concat();
        assert_eq!(to_annexb(three.clone()).unwrap(), three);
        // a 300-byte AVCC unit starts 00 00 01 2c: still read as AVCC
        let big = [&[0x41u8][..], &[7; 299]].concat();
        assert_eq!(to_annexb(avcc(&[&big])).unwrap(), annexb(&[&big]));
        // malformed: overlong, zero length, trailing bytes, empty
        let mut bad = avcc(&[P]);
        bad[3] += 1;
        assert!(to_annexb(bad).is_err());
        assert!(to_annexb(vec![0, 0, 0, 0, 0x41]).is_err());
        let mut tail = avcc(&[P]);
        tail.push(7);
        assert!(to_annexb(tail).is_err());
        assert!(to_annexb(Vec::new()).is_err());
    }

    #[test]
    fn idr_gets_cached_param_sets_and_keyframe_flag() {
        let mut ps = ParamSets::default();
        // an IDR before any SPS/PPS cannot be made decodable
        assert!(ps.complete(annexb(&[IDR])).is_err());
        // a sequence header alone seeds the cache and is not a keyframe
        let (_, key) = ps.complete(annexb(&[SPS, PPS])).unwrap();
        assert!(!key);
        // an IDR with its own SPS/PPS is unchanged
        let full = annexb(&[AUD, SPS, PPS, IDR]);
        assert_eq!(ps.complete(full.clone()).unwrap(), (full, true));
        // a bare IDR gets SPS + PPS in front
        let (au, key) = ps.complete(annexb(&[AUD, IDR])).unwrap();
        assert!(key);
        assert_eq!(au, annexb(&[SPS, PPS, AUD, IDR]));
        // a P slice is unchanged and not a keyframe
        assert_eq!(ps.complete(annexb(&[P])).unwrap(), (annexb(&[P]), false));
    }

    #[test]
    fn has_slice_needs_a_vcl_unit() {
        assert!(!has_slice(&annexb(&[AUD, SPS, PPS])));
        assert!(has_slice(&annexb(&[SPS, PPS, IDR])));
        assert!(has_slice(&annexb(&[P])));
        assert!(!has_slice(&[]));
    }
}
