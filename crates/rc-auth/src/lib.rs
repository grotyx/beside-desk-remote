//! Auth (sans-I/O): transcript, SPAKE2 OTP, OtpManager, RateLimiter (plan §4.3, §4.5). Owner: A1.
//! M4: OPAQUE unattended password (opaque.rs).

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use rand_core::{CryptoRng, OsRng, RngCore};
use rc_core::{DeviceId, OtpView};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

mod opaque;
pub use opaque::{
    HostPassword, MAX_PASSWORD_BYTES, MIN_PASSWORD_CHARS, ViewerPassword, password_ok,
    unattended_record,
};

pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-rc-auth-v1";
/// Copy of `rc_proto::ALPN` (rc-auth must not depend on rc-proto, plan §3); a test asserts they match.
const ALPN: &[u8] = b"rc/1";

fn lp(h: &mut Sha256, x: &[u8]) {
    h.update((x.len() as u32).to_le_bytes());
    h.update(x);
}

/// C = SHA-256( lp("rc-auth-v1") ‖ lp(ALPN) ‖ viewer_id ‖ host_id ‖ lp(client_hello) ‖ lp(server_hello) ),
/// hellos = exact frame body bytes sent/received. E (exporter) is attached later.
pub struct Transcript {
    c: [u8; 32],
    e: Option<[u8; 32]>,
    viewer: [u8; 32],
    host: [u8; 32],
}

impl Transcript {
    pub fn new(
        viewer: &DeviceId,
        host: &DeviceId,
        client_hello: &[u8],
        server_hello: &[u8],
    ) -> Self {
        let mut h = Sha256::new();
        lp(&mut h, b"rc-auth-v1");
        lp(&mut h, ALPN);
        h.update(viewer.0);
        h.update(host.0);
        lp(&mut h, client_hello);
        lp(&mut h, server_hello);
        Transcript {
            c: h.finalize().into(),
            e: None,
            viewer: viewer.0,
            host: host.0,
        }
    }
    /// = C
    pub fn context(&self) -> [u8; 32] {
        self.c
    }
    pub fn with_exporter(self, e: [u8; 32]) -> Self {
        Transcript { e: Some(e), ..self }
    }

    /// T = SHA-256( lp("rc-auth-v1/T") ‖ C ‖ E ‖ lp(msg_a) ‖ lp(msg_b) ). No exporter = fail closed.
    fn t(&self, msg_a: &[u8], msg_b: &[u8]) -> Result<[u8; 32], AuthError> {
        let e = self.e.ok_or(AuthError::BadInput)?;
        let mut h = Sha256::new();
        lp(&mut h, b"rc-auth-v1/T");
        h.update(self.c);
        h.update(e);
        lp(&mut h, msg_a);
        lp(&mut h, msg_b);
        Ok(h.finalize().into())
    }

    fn ids(&self) -> (Identity, Identity) {
        (Identity::new(&self.viewer), Identity::new(&self.host))
    }
}

/// Confirm values from K and T (plan §4.3). Key material is zeroized on drop.
struct Confirms {
    viewer: [u8; 32],
    host: [u8; 32],
}

fn prk_and_confirms(k: &[u8], t: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Confirms) {
    let (prk, hk) = Hkdf::<Sha256>::extract(Some(t), k);
    let prk = Zeroizing::new(<[u8; 32]>::from(prk));
    let mac = |info: &[u8]| -> [u8; 32] {
        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(info, &mut key[..])
            .expect("32 bytes is a valid HKDF-SHA256 length");
        let mut m =
            <Hmac<Sha256> as KeyInit>::new_from_slice(&key[..]).expect("HMAC takes any key length");
        m.update(t);
        m.finalize().into_bytes().into()
    };
    let c = Confirms {
        viewer: mac(b"rc viewer confirm"),
        host: mac(b"rc host confirm"),
    };
    (prk, c)
}

fn ct_eq32(a: &[u8; 32], b: &[u8]) -> bool {
    b.len() == 32 && bool::from(a.ct_eq(b))
}

fn ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

enum ViewerState {
    /// msg_a sent, waiting for msg_b
    Started(Box<Spake2<Ed25519Group>>, Vec<u8>),
    /// viewer_confirm sent, waiting for host_confirm
    Confirmed([u8; 32]),
    /// a step failed or was replayed: every later call fails
    Failed,
}

/// Viewer (SPAKE2 side A). Steps must come in order; anything else fails closed.
pub struct ViewerOtp {
    t: Transcript,
    state: ViewerState,
}

impl ViewerOtp {
    /// -> (state, msg_a)
    pub fn start(otp: &str, t: Transcript) -> Result<(Self, Vec<u8>), AuthError> {
        Self::start_with_rng(otp, t, OsRng)
    }

    fn start_with_rng(
        otp: &str,
        t: Transcript,
        rng: impl CryptoRng + RngCore,
    ) -> Result<(Self, Vec<u8>), AuthError> {
        if !ascii_digits(otp) || t.e.is_none() {
            return Err(AuthError::BadInput);
        }
        let (a, b) = t.ids();
        let (s, msg_a) =
            Spake2::<Ed25519Group>::start_a_with_rng(&Password::new(otp.as_bytes()), &a, &b, rng);
        let state = ViewerState::Started(Box::new(s), msg_a.clone());
        Ok((ViewerOtp { t, state }, msg_a))
    }

    /// -> viewer_confirm
    pub fn on_msg_b(&mut self, msg_b: &[u8]) -> Result<[u8; 32], AuthError> {
        let ViewerState::Started(s, msg_a) =
            std::mem::replace(&mut self.state, ViewerState::Failed)
        else {
            return Err(AuthError::BadMessage);
        };
        // BadSide (msg_a reflected back), wrong length or a bad point all land here.
        let k = Zeroizing::new(s.finish(msg_b).map_err(|_| AuthError::BadMessage)?);
        let t = self.t.t(&msg_a, msg_b)?;
        let (_prk, c) = prk_and_confirms(&k, &t);
        self.state = ViewerState::Confirmed(c.host);
        Ok(c.viewer)
    }

    pub fn on_host_confirm(self, c: &[u8]) -> Result<(), AuthError> {
        match self.state {
            ViewerState::Confirmed(want) if ct_eq32(&want, c) => Ok(()),
            ViewerState::Confirmed(_) => Err(AuthError::ConfirmMismatch),
            _ => Err(AuthError::BadMessage),
        }
    }
}

/// Host (SPAKE2 side B). Verifies viewer_confirm before revealing host_confirm.
pub struct HostOtp {
    viewer_confirm: [u8; 32],
    host_confirm: [u8; 32],
}

impl HostOtp {
    /// -> (state, msg_b)
    pub fn respond(
        otp: &OtpSecret,
        t: Transcript,
        msg_a: &[u8],
    ) -> Result<(Self, Vec<u8>), AuthError> {
        Self::respond_with_rng(otp, t, msg_a, OsRng)
    }

    fn respond_with_rng(
        otp: &OtpSecret,
        t: Transcript,
        msg_a: &[u8],
        rng: impl CryptoRng + RngCore,
    ) -> Result<(Self, Vec<u8>), AuthError> {
        if !ascii_digits(&otp.0) || t.e.is_none() {
            return Err(AuthError::BadInput);
        }
        let (a, b) = t.ids();
        let (s, msg_b) =
            Spake2::<Ed25519Group>::start_b_with_rng(&Password::new(otp.0.as_bytes()), &a, &b, rng);
        let k = Zeroizing::new(s.finish(msg_a).map_err(|_| AuthError::BadMessage)?);
        let tt = t.t(msg_a, &msg_b)?;
        let (_prk, c) = prk_and_confirms(&k, &tt);
        let h = HostOtp {
            viewer_confirm: c.viewer,
            host_confirm: c.host,
        };
        Ok((h, msg_b))
    }

    /// -> host_confirm
    pub fn on_viewer_confirm(self, c: &[u8]) -> Result<[u8; 32], AuthError> {
        if ct_eq32(&self.viewer_confirm, c) {
            Ok(self.host_confirm)
        } else {
            Err(AuthError::ConfirmMismatch)
        }
    }
}

/// 공백·하이픈 제거, 선행 0 보존
pub fn normalize_otp(input: &str, digits: u8) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(input.len()));
    for ch in input.chars() {
        if ch.is_whitespace() || ch == '-' {
            continue;
        }
        if !ch.is_ascii_digit() {
            return None;
        }
        out.push(ch);
    }
    (out.len() == digits as usize).then_some(out)
}

pub struct OtpSecret(Zeroizing<String>);

impl fmt::Debug for OtpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpSecret(<redacted>)")
    }
}

/// generation + secret 사본
pub struct OtpLease {
    generation: u64,
    secret: OtpSecret,
}

impl OtpLease {
    /// The OTP to feed into [`HostOtp::respond`].
    pub fn secret(&self) -> &OtpSecret {
        &self.secret
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl fmt::Debug for OtpLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpLease")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

pub struct OtpPolicy {
    pub digits: u8,       // 8
    pub ttl: Duration,    // 5 min
    pub max_failures: u8, // 3
}

struct ActiveOtp {
    code: Zeroizing<String>,
    generation: u64,
    expires_at: Instant,
    failures: u8,
    busy: bool,
}

pub struct OtpManager {
    p: OtpPolicy,
    generation: u64,
    cur: Option<ActiveOtp>,
}

impl OtpManager {
    /// 처음엔 OTP 없음
    pub fn new(p: OtpPolicy) -> Self {
        OtpManager {
            p,
            generation: 0,
            cur: None,
        }
    }

    /// 이전 OTP 즉시 무효
    pub fn rotate(&mut self, now: Instant) -> OtpView {
        self.generation += 1;
        let mut code = Zeroizing::new(String::with_capacity(self.p.digits as usize));
        let mut b = [0u8; 1];
        while code.len() < self.p.digits as usize {
            OsRng.fill_bytes(&mut b);
            if b[0] < 250 {
                code.push(char::from(b'0' + b[0] % 10)); // 250 = 25×10: no modulo bias
            }
        }
        self.cur = Some(ActiveOtp {
            code,
            generation: self.generation,
            expires_at: now + self.p.ttl,
            failures: 0,
            busy: false,
        });
        self.current(now).expect("just rotated")
    }

    pub fn current(&self, now: Instant) -> Option<OtpView> {
        let a = self.cur.as_ref().filter(|a| now < a.expires_at)?;
        Some(OtpView {
            code: a.code.clone(),
            generation: a.generation,
            expires_at: a.expires_at,
        })
    }

    /// Busy | Expired
    pub fn begin_attempt(&mut self, now: Instant) -> Result<OtpLease, AuthError> {
        let Some(a) = self.cur.as_mut().filter(|a| now < a.expires_at) else {
            self.cur = None;
            return Err(AuthError::Expired);
        };
        if a.busy {
            return Err(AuthError::Busy);
        }
        a.busy = true;
        Ok(OtpLease {
            generation: a.generation,
            secret: OtpSecret(a.code.clone()),
        })
    }

    /// ok = 소진, 실패 3회 = 폐기. -> false = the lease's OTP was rotated or discarded since
    /// `begin_attempt`: the attempt must not succeed (the user replaced that OTP).
    pub fn finish_attempt(&mut self, l: OtpLease, ok: bool, now: Instant) -> bool {
        let _ = now;
        let Some(a) = self.cur.as_mut().filter(|a| a.generation == l.generation) else {
            return false; // lease of a rotated or discarded OTP
        };
        a.busy = false;
        if !ok {
            a.failures = a.failures.saturating_add(1);
        }
        if ok || a.failures >= self.p.max_failures {
            self.cur = None;
        }
        true
    }
}

pub struct RatePolicy {
    pub base: Duration, // 1 s
    pub max: Duration,  // 15 min
}

/// OTP is host-wide; unattended passwords use the pinned device key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum LimitKey {
    Host,
    Peer(DeviceId),
}

/// Peer keys kept at once (`LimitKey::Host` is never dropped). Bounds memory under key floods.
pub const MAX_LIMIT_KEYS: usize = 4096;

pub struct RateLimiter {
    p: RatePolicy,
    fails: HashMap<LimitKey, (u32, Instant, bool)>,
}

impl RateLimiter {
    pub fn new(p: RatePolicy) -> Self {
        RateLimiter {
            p,
            fails: HashMap::new(),
        }
    }

    /// Err = retry_after. Delay after n consecutive failures = min(base·2^(n-1), max).
    pub fn check(&self, k: &LimitKey, now: Instant) -> Result<(), Duration> {
        let Some(&(n, last, _)) = self.fails.get(k) else {
            return Ok(());
        };
        let mult = 1u32.checked_shl(n - 1).unwrap_or(u32::MAX);
        let delay = self.p.base.saturating_mul(mult).min(self.p.max);
        let until = last + delay;
        if now < until {
            Err(until - now)
        } else {
            Ok(())
        }
    }

    /// Also reports whether this is the first refusal in the current backoff window.
    pub fn check_refusal(&mut self, k: &LimitKey, now: Instant) -> Result<(), (Duration, bool)> {
        self.check(k, now).map_err(|delay| {
            let (_, _, reported) = self.fails.get_mut(k).expect("backoff entry exists");
            (delay, !std::mem::replace(reported, true))
        })
    }

    /// Local OTP replacement or a successful attempt resets consecutive failures.
    pub fn record(&mut self, k: &LimitKey, ok: bool, now: Instant) {
        if ok {
            self.fails.remove(k);
        } else {
            if self.fails.len() >= MAX_LIMIT_KEYS && !self.fails.contains_key(k) {
                self.prune(now);
            }
            let e = self.fails.entry(k.clone()).or_insert((0, now, false));
            *e = (e.0.saturating_add(1), now, false);
        }
    }

    /// Runs only when the table is full, so it costs O(1) amortized per new key.
    /// 1. Forget Peer keys whose last failure is `max` old (their delay has long passed).
    /// 2. Still full = a flood of fresh keys: drop the older half of them. Host is always kept,
    ///    so a flood can never reset the host-wide backoff.
    fn prune(&mut self, now: Instant) {
        let max = self.p.max;
        self.fails
            .retain(|k, e| *k == LimitKey::Host || now.saturating_duration_since(e.1) < max);
        if self.fails.len() < MAX_LIMIT_KEYS {
            return;
        }
        let mut lasts: Vec<Instant> = self
            .fails
            .iter()
            .filter(|(k, _)| **k != LimitKey::Host)
            .map(|(_, e)| e.1)
            .collect();
        let mid = lasts.len() / 2;
        let cut = *lasts.select_nth_unstable(mid).1;
        self.fails.retain(|k, e| *k == LimitKey::Host || e.1 > cut);
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("bad auth message")]
    BadMessage,
    #[error("confirm mismatch")]
    ConfirmMismatch,
    #[error("otp expired")]
    Expired,
    #[error("otp busy")]
    Busy,
    #[error("bad input")]
    BadInput,
    #[error("crypto failure")]
    Crypto,
}

#[cfg(test)]
mod tests;
