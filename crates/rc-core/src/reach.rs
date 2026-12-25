//! M2.5: reaching a host without any server — router port mapping state and the connection code.

use crate::DeviceId;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Router port mapping (UPnP-IGD / NAT-PMP / PCP) as the host sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PortMapState {
    /// Setting off, or incoming off: no mapping is held.
    #[default]
    Off,
    /// Asking the router.
    Pending,
    /// The router forwards this public address to us.
    Mapped(SocketAddr),
    /// The router mapped, but its own outside address is CGNAT / private (double NAT):
    /// unreachable from the internet without Tailscale.
    Cgnat(SocketAddr),
    /// No gateway, or a gateway that speaks none of UPnP / NAT-PMP / PCP.
    NoGateway,
    Failed(String),
}

/// What a host can hand a viewer to dial it directly: its key and up to [`ConnectCode::MAX_ADDRS`]
/// QUIC addresses. The key is the pin: a code with forged addresses still only reaches this key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectCode {
    pub device_id: DeviceId,
    pub addrs: Vec<SocketAddr>,
}

/// UI view of [`PortMapState`] + the current code (None while incoming is off).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostReach {
    pub code: Option<ConnectCode>,
    pub mapping: PortMapState,
}

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32
const CHECK_LEN: usize = 4;
const GROUP: usize = 5;
const MAX_TEXT: usize = 400;

impl ConnectCode {
    /// Text prefix; the digit is the format version.
    pub const PREFIX: &'static str = "rc1-";
    pub const MAX_ADDRS: usize = 4;

    /// Dialable unicast with a port. Link-local v6 is out (a code has no scope id).
    pub fn addr_ok(a: &SocketAddr) -> bool {
        let ip_ok = match a.ip() {
            IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast(),
            IpAddr::V6(v6) => {
                !v6.is_unspecified()
                    && !v6.is_multicast()
                    && !v6.is_unicast_link_local()
                    && v6.to_ipv4_mapped().is_none()
            }
        };
        a.port() != 0 && ip_ok
    }

    /// True when `s` is meant as a code (so it is never read as a host name).
    pub fn looks_like(s: &str) -> bool {
        s.trim()
            .get(..Self::PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(Self::PREFIX))
    }

    /// `rc1-` + Crockford base32 of `id | (tag ip port)* | check`, in groups of 5.
    /// Addresses failing [`Self::addr_ok`] are skipped; at most `MAX_ADDRS` are kept.
    pub fn encode(&self) -> String {
        let mut b = self.device_id.0.to_vec();
        for a in self
            .addrs
            .iter()
            .filter(|a| Self::addr_ok(a))
            .take(Self::MAX_ADDRS)
        {
            match a.ip() {
                IpAddr::V4(v4) => {
                    b.push(4);
                    b.extend(v4.octets());
                }
                IpAddr::V6(v6) => {
                    b.push(6);
                    b.extend(v6.octets());
                }
            }
            b.extend(a.port().to_be_bytes());
        }
        let c = check(&b);
        b.extend(c);
        let text = base32(&b);
        let groups: Vec<&str> = text
            .as_bytes()
            .chunks(GROUP)
            .map(|g| std::str::from_utf8(g).unwrap_or_default())
            .collect();
        format!("{}{}", Self::PREFIX, groups.join("-"))
    }

    /// Strict: prefix, alphabet, checksum, address count and every address are checked.
    /// Case, `-` and whitespace are ignored; Crockford's O→0, I/L→1 are accepted.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.len() > MAX_TEXT || !Self::looks_like(s) {
            return None;
        }
        let body: String = s[Self::PREFIX.len()..]
            .chars()
            .filter(|c| *c != '-' && !c.is_whitespace())
            .collect();
        let b = unbase32(&body)?;
        let (payload, c) = b.split_at_checked(b.len().checked_sub(CHECK_LEN)?)?;
        if payload.len() < 32 || check(payload) != c {
            return None;
        }
        let device_id = DeviceId(payload[..32].try_into().ok()?);
        let mut rest = &payload[32..];
        let mut addrs = Vec::new();
        while let Some((&tag, r)) = rest.split_first() {
            let n = match tag {
                4 => 4,
                6 => 16,
                _ => return None,
            };
            let (ip, r) = r.split_at_checked(n)?;
            let (port, r) = r.split_at_checked(2)?;
            let ip = match n {
                4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(ip).ok()?)),
                _ => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(ip).ok()?)),
            };
            let a = SocketAddr::new(ip, u16::from_be_bytes([port[0], port[1]]));
            if !Self::addr_ok(&a) || addrs.len() == Self::MAX_ADDRS {
                return None;
            }
            addrs.push(a);
            rest = r;
        }
        Some(Self { device_id, addrs })
    }
}

fn check(payload: &[u8]) -> [u8; CHECK_LEN] {
    let h = Sha256::new()
        .chain_update(b"rc connect code v1")
        .chain_update(payload)
        .finalize();
    let mut c = [0; CHECK_LEN];
    c.copy_from_slice(&h[..CHECK_LEN]);
    c
}

fn base32(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0);
    for &x in b {
        acc = (acc << 8) | u32::from(x);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Padding bits must be zero and the length canonical (one text per byte string).
fn unbase32(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let c = match c.to_ascii_uppercase() {
            b'O' => b'0',
            b'I' | b'L' => b'1',
            c => c,
        };
        let v = ALPHABET.iter().position(|&a| a == c)? as u32;
        acc = ((acc << 5) | v) & 0xFFFF;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (bits < 5 && acc & ((1 << bits) - 1) == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(addrs: &[&str]) -> ConnectCode {
        ConnectCode {
            device_id: DeviceId([7; 32]),
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn round_trip() {
        for c in [
            code(&[]),
            code(&["203.0.113.9:47810"]),
            code(&[
                "203.0.113.9:47810",
                "[2001:db8::5]:47810",
                "192.168.0.4:47810",
                "100.101.102.103:41641",
            ]),
        ] {
            let s = c.encode();
            assert!(s.starts_with("rc1-"), "{s}");
            assert_eq!(ConnectCode::parse(&s), Some(c.clone()));
            // case, spacing and Crockford look-alikes do not matter
            let messy = format!("  RC1-{}\n", s[4..].to_lowercase().replace('-', " - "));
            assert_eq!(ConnectCode::parse(&messy), Some(c.clone()));
            let alike = format!("rc1-{}", s[4..].replacen('1', "l", 3).replacen('0', "o", 3));
            assert_eq!(ConnectCode::parse(&alike), Some(c.clone()));
        }
        assert!(ConnectCode::looks_like(" RC1-abc"));
        assert!(!ConnectCode::looks_like("rc2-abc"));
    }

    #[test]
    fn corruption_is_caught() {
        let s = code(&["203.0.113.9:47810"]).encode();
        let body = &s[4..];
        for i in (0..body.len()).filter(|i| body.as_bytes()[*i] != b'-') {
            let mut b = body.as_bytes().to_vec();
            b[i] = if b[i] == b'2' { b'3' } else { b'2' };
            let bad = format!("rc1-{}", String::from_utf8(b).unwrap());
            assert_eq!(ConnectCode::parse(&bad), None, "{bad}");
        }
        assert_eq!(ConnectCode::parse(&s[..s.len() - 1]), None); // truncated
        assert_eq!(ConnectCode::parse(&format!("{s}0")), None); // extra char
        assert_eq!(ConnectCode::parse(&format!("{s}U")), None); // U is not Crockford
        assert_eq!(ConnectCode::parse(&s.replacen("rc1-", "rc2-", 1)), None);
        assert_eq!(ConnectCode::parse("rc1-"), None);
        assert_eq!(
            ConnectCode::parse(&format!("rc1-{}", "0".repeat(500))),
            None
        );
    }

    /// Hand-built payloads with a valid checksum: the address rules hold at the trust boundary.
    #[test]
    fn bad_addresses_rejected() {
        let raw = |addrs: &[(u8, &[u8], u16)]| {
            let mut b = vec![7u8; 32];
            for (tag, ip, port) in addrs {
                b.push(*tag);
                b.extend(*ip);
                b.extend(port.to_be_bytes());
            }
            let c = check(&b);
            b.extend(c);
            format!("rc1-{}", base32(&b))
        };
        let v4 = [203, 0, 113, 9];
        assert!(ConnectCode::parse(&raw(&[(4, &v4, 47810)])).is_some());
        assert!(ConnectCode::parse(&raw(&[(4, &v4, 0)])).is_none()); // port 0
        assert!(ConnectCode::parse(&raw(&[(4, &[0, 0, 0, 0], 1)])).is_none()); // unspecified
        assert!(ConnectCode::parse(&raw(&[(4, &[224, 0, 0, 1], 1)])).is_none()); // multicast
        assert!(ConnectCode::parse(&raw(&[(4, &[255; 4], 1)])).is_none()); // broadcast
        let mut ll = [0u8; 16];
        ll[..2].copy_from_slice(&[0xfe, 0x80]);
        assert!(ConnectCode::parse(&raw(&[(6, &ll, 1)])).is_none()); // link-local v6
        let mut mapped = [0u8; 16];
        mapped[10..].copy_from_slice(&[0xff, 0xff, 1, 2, 3, 4]);
        assert!(ConnectCode::parse(&raw(&[(6, &mapped, 1)])).is_none());
        assert!(ConnectCode::parse(&raw(&[(5, &v4, 1)])).is_none()); // unknown tag
        let five = [(4u8, &v4[..], 1u16); 5];
        assert!(ConnectCode::parse(&raw(&five)).is_none()); // too many
        assert!(ConnectCode::parse(&raw(&five[..4])).is_some());
        // truncated address (checksum still valid)
        let mut b = vec![7u8; 32];
        b.extend([4, 1, 2]);
        let c = check(&b);
        b.extend(c);
        assert!(ConnectCode::parse(&format!("rc1-{}", base32(&b))).is_none());
        // short device id
        let b = [1u8; 31];
        let mut v = b.to_vec();
        v.extend(check(&b));
        assert!(ConnectCode::parse(&format!("rc1-{}", base32(&v))).is_none());
    }

    #[test]
    fn encode_drops_bad_and_extra_addrs() {
        let c = code(&[
            "0.0.0.0:1",
            "1.2.3.4:0",
            "[fe80::1]:5",
            "1.1.1.1:1",
            "1.1.1.2:1",
            "1.1.1.3:1",
            "1.1.1.4:1",
            "1.1.1.5:1",
        ]);
        let back = ConnectCode::parse(&c.encode()).unwrap();
        assert_eq!(
            back.addrs,
            code(&["1.1.1.1:1", "1.1.1.2:1", "1.1.1.3:1", "1.1.1.4:1"]).addrs
        );
    }
}
