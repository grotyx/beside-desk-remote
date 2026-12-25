//! rc-directory wire schema v1 (frozen in docs/plan/M2-directory.md). Shared by the server and the client.

use crate::DeviceId;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Domain-separation prefix of the signed register message.
pub const REGISTER_CONTEXT: &[u8] = b"rc-directory/v1/register\0";
/// Accepted |server clock - ts|.
pub const TS_WINDOW: Duration = Duration::from_secs(120);
/// Hosts re-register this often.
pub const HEARTBEAT: Duration = Duration::from_secs(60);
/// A host is online while its last register is younger than this (3 missed heartbeats).
pub const ONLINE_TTL: Duration = Duration::from_secs(180);
pub const MAX_RELAY_URL: usize = 256;

/// `POST /v1/register` body. `device_id` = 64 hex, `sig` = 128 hex (Ed25519 over [`register_message`]).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    pub device_id: String,
    pub relay_url: String,
    pub ts: u64,
    pub sig: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterResponse {
    pub short_id: u32,
}

/// `GET /v1/lookup/{short_id}` 200 body. Only online hosts are returned.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LookupResponse {
    pub device_id: String,
    pub relay_url: String,
}

/// Every non-200 body: `{"error": "<code>"}`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

/// `REGISTER_CONTEXT || device_id (32) || ts (u64 LE) || len(relay_url) (u32 LE) || relay_url (UTF-8)`
pub fn register_message(device_id: &DeviceId, relay_url: &str, ts: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(REGISTER_CONTEXT.len() + 44 + relay_url.len());
    m.extend_from_slice(REGISTER_CONTEXT);
    m.extend_from_slice(&device_id.0);
    m.extend_from_slice(&ts.to_le_bytes());
    m.extend_from_slice(&(relay_url.len() as u32).to_le_bytes());
    m.extend_from_slice(relay_url.as_bytes());
    m
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Exactly `N` bytes of hex (either case).
pub fn from_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.as_bytes();
    if s.len() != 2 * N || !s.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; N];
    for (o, p) in out.iter_mut().zip(s.chunks(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_layout() {
        let m = register_message(&DeviceId([7; 32]), "https://r", 0x0102);
        let n = REGISTER_CONTEXT.len();
        assert_eq!(&m[..n], b"rc-directory/v1/register\0");
        assert_eq!(&m[n..n + 32], &[7; 32]);
        assert_eq!(&m[n + 32..n + 40], &[2, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&m[n + 40..n + 44], &[9, 0, 0, 0]);
        assert_eq!(&m[n + 44..], b"https://r");
        assert_eq!(from_hex::<2>(&to_hex(&[0xab, 0x01])), Some([0xab, 0x01]));
        assert_eq!(from_hex::<2>("+b01"), None);
        assert_eq!(from_hex::<2>("ab0"), None);
    }
}
