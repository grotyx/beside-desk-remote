use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

/// Ed25519 public key = iroh EndpointId. transport 가 암호학적으로 인증한 값만 담는다.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeviceId(pub [u8; 32]);

impl DeviceId {
    /// SHA-256(id) 앞 8 bytes, 대문자 hex 4자리 x 4 그룹. 예 "A42F 91C8 07DE 33B1"
    pub fn fingerprint(&self) -> String {
        let h = Sha256::digest(self.0);
        h[..8]
            .chunks(2)
            .map(|c| format!("{:02X}{:02X}", c[0], c[1]))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, ..] = self.0;
        write!(f, "DeviceId({a:02x}{b:02x}{c:02x}{d:02x}…)")
    }
}

impl FromStr for DeviceId {
    type Err = ParseIdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.as_bytes();
        if s.len() != 64 {
            return Err(ParseIdError);
        }
        let mut out = [0u8; 32];
        for (o, pair) in out.iter_mut().zip(s.chunks(2)) {
            let pair = std::str::from_utf8(pair).map_err(|_| ParseIdError)?;
            // from_str_radix accepts a leading '+', so check digits first.
            if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ParseIdError);
            }
            *o = u8::from_str_radix(pair, 16).map_err(|_| ParseIdError)?;
        }
        Ok(DeviceId(out))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid id")]
pub struct ParseIdError;

/// 9자리 숫자 ID (M2 directory 가 배정). 비밀이 아니다.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct ShortId(u32);

impl ShortId {
    pub const MIN: u32 = 100_000_000;
    pub const MAX: u32 = 999_999_999;
    pub fn new(v: u32) -> Option<Self> {
        (Self::MIN..=Self::MAX).contains(&v).then_some(Self(v))
    }
    pub fn get(self) -> u32 {
        self.0
    }
    /// 공백·하이픈 무시, 정확히 9자리 ASCII 숫자만
    pub fn parse(s: &str) -> Option<Self> {
        let digits: String = s
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        if digits.len() != 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Self::new(digits.parse().ok()?)
    }
}

/// "123 456 789" (3자리 x 3 그룹, 공백 구분)
impl fmt::Display for ShortId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.0;
        write!(
            f,
            "{:03} {:03} {:03}",
            v / 1_000_000,
            v / 1_000 % 1_000,
            v % 1_000
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct SessionId(pub [u8; 16]);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_text_forms() {
        let id = DeviceId([0xa4; 32]);
        let s = id.to_string();
        assert_eq!(s, "a4".repeat(32));
        assert_eq!(s.parse::<DeviceId>().unwrap(), id);
        assert_eq!(s.to_uppercase().parse::<DeviceId>().unwrap(), id);
        assert_eq!(format!("{id:?}"), "DeviceId(a4a4a4a4…)");
        assert!("+4".repeat(32).parse::<DeviceId>().is_err());
        assert!("a4".repeat(31).parse::<DeviceId>().is_err());
        let fp = DeviceId([0; 32]).fingerprint();
        // SHA-256 of 32 zero bytes = 66687aadf862bd77...
        assert_eq!(fp, "6668 7AAD F862 BD77");
    }

    #[test]
    fn short_id() {
        let id = ShortId::parse(" 123-456 789 ").unwrap();
        assert_eq!(id.get(), 123_456_789);
        assert_eq!(id.to_string(), "123 456 789");
        assert_eq!(
            ShortId::new(100_000_007).unwrap().to_string(),
            "100 000 007"
        );
        assert!(ShortId::parse("012345678").is_none()); // < MIN
        assert!(ShortId::parse("12345678").is_none());
        assert!(ShortId::parse("1234567890").is_none());
        assert!(ShortId::parse("12345678a").is_none());
        assert!(ShortId::parse("١٢٣٤٥٦٧٨٩").is_none()); // non-ASCII digits
    }
}
