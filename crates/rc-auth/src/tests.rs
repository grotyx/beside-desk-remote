//! Unit tests: they need the seeded-RNG constructors and `OtpSecret`'s private field.
use super::*;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use rc_core::Clock;
use std::sync::Mutex;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn arr(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}
fn secret(s: &str) -> OtpSecret {
    OtpSecret(Zeroizing::new(s.to_string()))
}
fn dev(b: u8) -> DeviceId {
    DeviceId([b; 32])
}
fn tr(v: u8, h: u8, ch: &[u8], sh: &[u8], e: u8) -> Transcript {
    Transcript::new(&dev(v), &dev(h), ch, sh).with_exporter([e; 32])
}
fn honest() -> Transcript {
    tr(1, 2, b"client hello", b"server hello", 7)
}

/// Full handshake; Err = the step that failed.
fn run(v: Transcript, h: Transcript, v_otp: &str, h_otp: &str) -> Result<(), AuthError> {
    let (mut vs, msg_a) = ViewerOtp::start(v_otp, v)?;
    let (hs, msg_b) = HostOtp::respond(&secret(h_otp), h, &msg_a)?;
    let vc = vs.on_msg_b(&msg_b)?;
    let hc = hs.on_viewer_confirm(&vc)?;
    vs.on_host_confirm(&hc)
}

#[test]
fn spake2_vectors_from_s2_spike() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../tests/vectors.json")).unwrap();
    let cases = doc["otp"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let i = |k: &str| case["inputs"][k].as_str().unwrap();
        let o = |k: &str| case["outputs"][k].as_str().unwrap();
        let accept = case["expect"] == "accept";
        assert_eq!(unhex(i("alpn")), ALPN, "{name}");
        let mk = |p: &str, e: &str| {
            Transcript::new(
                &DeviceId(arr(i(&format!("{p}viewer_id")))),
                &DeviceId(arr(i(&format!("{p}host_id")))),
                &unhex(i(&format!("{p}client_hello"))),
                &unhex(i(&format!("{p}server_hello"))),
            )
            .with_exporter(arr(i(e)))
        };
        let (tv, th) = (mk("", "exporter_viewer"), mk("host_", "exporter_host"));
        assert_eq!(tv.context(), arr(o("C")), "{name} C");
        let (msg_a, msg_b) = (unhex(o("msg_a")), unhex(o("msg_b")));
        assert_eq!(
            tv.t(&msg_a, &msg_b).unwrap(),
            arr(o("T_viewer")),
            "{name} T_viewer"
        );
        assert_eq!(
            th.t(&msg_a, &msg_b).unwrap(),
            arr(o("T_host")),
            "{name} T_host"
        );
        let (prk, _) = prk_and_confirms(&unhex(o("K_viewer")), &arr(o("T_viewer")));
        assert_eq!(*prk, arr(o("PRK_viewer")), "{name} PRK");

        let seed = |k: &str| ChaCha20Rng::from_seed(arr(i(k)));
        let (mut vs, a) =
            ViewerOtp::start_with_rng(i("otp"), tv, seed("spake2_seed_viewer")).unwrap();
        assert_eq!(a, msg_a, "{name} msg_a");
        let (hs, b) =
            HostOtp::respond_with_rng(&secret(i("host_otp")), th, &a, seed("spake2_seed_host"))
                .unwrap();
        assert_eq!(b, msg_b, "{name} msg_b");
        let vc = vs.on_msg_b(&b).unwrap();
        assert_eq!(vc, arr(o("viewer_confirm")), "{name} viewer_confirm");
        assert_eq!(case["outputs"]["host_accepts_viewer_confirm"], accept);
        match hs.on_viewer_confirm(&vc) {
            Ok(hc) => {
                assert!(accept, "{name} must reject");
                assert_eq!(hc, arr(o("host_confirm_host_side")), "{name} host_confirm");
                vs.on_host_confirm(&hc).unwrap();
            }
            Err(e) => {
                assert!(!accept, "{name} must accept");
                assert!(matches!(e, AuthError::ConfirmMismatch));
            }
        }
    }
}

#[test]
fn honest_handshake_with_os_rng() {
    run(honest(), honest(), "01234567", "01234567").unwrap();
}

#[test]
fn transcript_binding_negatives() {
    let rej = |v: Transcript, h: Transcript, vo: &str, ho: &str| {
        assert!(matches!(run(v, h, vo, ho), Err(AuthError::ConfirmMismatch)));
    };
    let (ch, sh) = (&b"client hello"[..], &b"server hello"[..]);
    rej(honest(), honest(), "12345678", "12345679"); // wrong OTP
    rej(honest(), tr(1, 2, ch, sh, 8), "12345678", "12345678"); // PAKE relayed between two connections
    rej(honest(), tr(1, 3, ch, sh, 7), "12345678", "12345678"); // host id swapped
    rej(honest(), tr(3, 2, ch, sh, 7), "12345678", "12345678"); // viewer id swapped
    rej(honest(), tr(2, 1, ch, sh, 7), "12345678", "12345678"); // ids reversed
    rej(
        honest(),
        tr(1, 2, b"client hellp", sh, 7),
        "12345678",
        "12345678",
    ); // client_hello 1 byte
    rej(
        honest(),
        tr(1, 2, ch, b"server hellp", 7),
        "12345678",
        "12345678",
    ); // server_hello 1 byte (e.g. method downgrade)
}

#[test]
fn no_exporter_or_bad_otp_input_fails_closed() {
    let bare = || Transcript::new(&dev(1), &dev(2), b"c", b"s");
    assert!(matches!(
        ViewerOtp::start("12345678", bare()),
        Err(AuthError::BadInput)
    ));
    let (_, msg_a) = ViewerOtp::start("12345678", honest()).unwrap();
    assert!(matches!(
        HostOtp::respond(&secret("12345678"), bare(), &msg_a),
        Err(AuthError::BadInput)
    ));
    for bad in ["", "1234 5678", "abcdefgh"] {
        assert!(matches!(
            ViewerOtp::start(bad, honest()),
            Err(AuthError::BadInput)
        ));
        assert!(matches!(
            HostOtp::respond(&secret(bad), honest(), &msg_a),
            Err(AuthError::BadInput)
        ));
    }
}

#[test]
fn replay_and_out_of_order_messages_fail() {
    let otp = "12345678";
    // session 1 completes
    let (mut v1, a1) = ViewerOtp::start(otp, honest()).unwrap();
    let (h1, b1) = HostOtp::respond(&secret(otp), honest(), &a1).unwrap();
    let vc1 = v1.on_msg_b(&b1).unwrap();
    let hc1 = h1.on_viewer_confirm(&vc1).unwrap();
    v1.on_host_confirm(&hc1).unwrap();
    // msg_b replayed into the same viewer kills that session
    let (mut v0, a0) = ViewerOtp::start(otp, honest()).unwrap();
    let (h0, b0) = HostOtp::respond(&secret(otp), honest(), &a0).unwrap();
    let vc0 = v0.on_msg_b(&b0).unwrap();
    assert!(matches!(v0.on_msg_b(&b0), Err(AuthError::BadMessage)));
    let hc0 = h0.on_viewer_confirm(&vc0).unwrap();
    assert!(matches!(
        v0.on_host_confirm(&hc0),
        Err(AuthError::BadMessage)
    ));

    // session 2 on a new connection (new exporter): replayed msg_a + viewer_confirm
    let new = || tr(1, 2, b"client hello", b"server hello", 9);
    let (h2, _) = HostOtp::respond(&secret(otp), new(), &a1).unwrap();
    assert!(matches!(
        h2.on_viewer_confirm(&vc1),
        Err(AuthError::ConfirmMismatch)
    ));
    // replayed msg_b + host_confirm towards a new viewer
    let (mut v2, _) = ViewerOtp::start(otp, new()).unwrap();
    let _ = v2.on_msg_b(&b1).unwrap();
    assert!(matches!(
        v2.on_host_confirm(&hc1),
        Err(AuthError::ConfirmMismatch)
    ));

    // host_confirm before msg_b (incomplete handshake)
    let (v3, _) = ViewerOtp::start(otp, honest()).unwrap();
    assert!(matches!(
        v3.on_host_confirm(&hc1),
        Err(AuthError::BadMessage)
    ));
    // after a failed step every later step fails
    let (mut v4, _) = ViewerOtp::start(otp, honest()).unwrap();
    assert!(v4.on_msg_b(b"garbage").is_err());
    assert!(matches!(v4.on_msg_b(&b1), Err(AuthError::BadMessage)));
    assert!(matches!(
        v4.on_host_confirm(&hc1),
        Err(AuthError::BadMessage)
    ));
}

#[test]
fn wrong_role_and_malformed_messages_fail() {
    let otp = "12345678";
    let (mut v, a) = ViewerOtp::start(otp, honest()).unwrap();
    // viewer fed its own (side A) message
    assert!(matches!(v.on_msg_b(&a), Err(AuthError::BadMessage)));
    // host fed a side B message
    let (_, b) = HostOtp::respond(&secret(otp), honest(), &a).unwrap();
    assert!(matches!(
        HostOtp::respond(&secret(otp), honest(), &b),
        Err(AuthError::BadMessage)
    ));
    for m in [&[][..], &a[..32], &[0x42; 34][..]] {
        assert!(matches!(
            HostOtp::respond(&secret(otp), honest(), m),
            Err(AuthError::BadMessage)
        ));
    }
    // viewer_confirm reflected back as host_confirm
    let (mut v, a) = ViewerOtp::start(otp, honest()).unwrap();
    let (h, b) = HostOtp::respond(&secret(otp), honest(), &a).unwrap();
    let vc = v.on_msg_b(&b).unwrap();
    assert!(matches!(
        v.on_host_confirm(&vc),
        Err(AuthError::ConfirmMismatch)
    ));
    // confirm of the wrong length
    assert!(matches!(
        h.on_viewer_confirm(&vc[..31]),
        Err(AuthError::ConfirmMismatch)
    ));
}

#[test]
fn normalize_otp_rules() {
    let n = |s| normalize_otp(s, 8).map(|z| z.to_string());
    assert_eq!(n("1234 5678").as_deref(), Some("12345678"));
    assert_eq!(n(" 0012-3456\t").as_deref(), Some("00123456"));
    assert_eq!(n("1234567"), None);
    assert_eq!(n("123456789"), None);
    assert_eq!(n("1234567a"), None);
    assert_eq!(n("１２３４５６７８"), None); // full-width digits are not ASCII
}

fn policy() -> OtpPolicy {
    OtpPolicy {
        digits: 8,
        ttl: Duration::from_secs(300),
        max_failures: 3,
    }
}

#[test]
fn otp_manager_lifecycle() {
    let t0 = Instant::now();
    let mut m = OtpManager::new(policy());
    assert!(m.current(t0).is_none());
    assert!(matches!(m.begin_attempt(t0), Err(AuthError::Expired)));

    let v = m.rotate(t0);
    assert_eq!(v.code.len(), 8);
    assert!(v.code.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(v.generation, 1);
    assert_eq!(v.expires_at, t0 + Duration::from_secs(300));

    // one attempt at a time
    let l = m.begin_attempt(t0).unwrap();
    assert_eq!(*l.secret().0, *v.code);
    assert!(matches!(m.begin_attempt(t0), Err(AuthError::Busy)));
    // success consumes it (single use)
    m.finish_attempt(l, true, t0);
    assert!(m.current(t0).is_none());
    assert!(matches!(m.begin_attempt(t0), Err(AuthError::Expired)));

    // TTL
    let v2 = m.rotate(t0);
    assert_eq!(v2.generation, 2);
    assert!(
        m.current(v2.expires_at - Duration::from_millis(1))
            .is_some()
    );
    assert!(m.current(v2.expires_at).is_none());
    assert!(matches!(
        m.begin_attempt(v2.expires_at),
        Err(AuthError::Expired)
    ));
}

#[test]
fn otp_discarded_after_three_failures() {
    let t0 = Instant::now();
    let mut m = OtpManager::new(policy());
    m.rotate(t0);
    for _ in 0..2 {
        let l = m.begin_attempt(t0).unwrap();
        m.finish_attempt(l, false, t0);
        assert!(m.current(t0).is_some());
    }
    let l = m.begin_attempt(t0).unwrap();
    m.finish_attempt(l, false, t0);
    assert!(m.current(t0).is_none());
    assert!(matches!(m.begin_attempt(t0), Err(AuthError::Expired)));
}

#[test]
fn rotate_invalidates_old_otp_and_leases() {
    let t0 = Instant::now();
    let mut m = OtpManager::new(policy());
    m.rotate(t0);
    let old = m.begin_attempt(t0).unwrap();
    let v = m.rotate(t0);
    // new OTP is free immediately; the stale lease cannot consume or fail it
    let l = m.begin_attempt(t0).unwrap();
    assert_eq!(l.generation(), v.generation);
    assert!(!m.finish_attempt(old, true, t0), "stale lease: not current");
    assert!(m.current(t0).is_some());
    assert!(m.finish_attempt(l, false, t0));
    assert_eq!(m.current(t0).unwrap().generation, v.generation);
}

#[test]
fn lease_secret_drives_a_real_handshake() {
    let t0 = Instant::now();
    let mut m = OtpManager::new(policy());
    let view = m.rotate(t0);
    let typed = format!("{}-{}", &view.code[..4], &view.code[4..]);
    let otp = normalize_otp(&typed, 8).unwrap();
    let l = m.begin_attempt(t0).unwrap();
    let (mut vs, a) = ViewerOtp::start(&otp, honest()).unwrap();
    let (hs, b) = HostOtp::respond(l.secret(), honest(), &a).unwrap();
    let hc = hs.on_viewer_confirm(&vs.on_msg_b(&b).unwrap()).unwrap();
    vs.on_host_confirm(&hc).unwrap();
    m.finish_attempt(l, true, t0);
    assert!(m.current(t0).is_none());
}

#[test]
fn otp_never_in_debug_or_display() {
    let t0 = Instant::now();
    let mut m = OtpManager::new(policy());
    let v = m.rotate(t0);
    let code = v.code.to_string();
    let l = m.begin_attempt(t0).unwrap();
    let errs = [
        AuthError::BadMessage,
        AuthError::ConfirmMismatch,
        AuthError::Expired,
        AuthError::Busy,
        AuthError::BadInput,
        AuthError::Crypto,
    ];
    let mut out = vec![
        format!("{v:?}"),
        format!("{l:?}"),
        format!("{:?}", l.secret()),
    ];
    for e in &errs {
        out.push(format!("{e:?} {e}"));
    }
    for s in out {
        assert!(!s.contains(&code), "OTP leaked in {s:?}");
    }
}

struct TestClock {
    base: Instant,
    off: Mutex<Duration>,
}
impl TestClock {
    fn new() -> Self {
        TestClock {
            base: Instant::now(),
            off: Mutex::new(Duration::ZERO),
        }
    }
    fn advance(&self, d: Duration) {
        *self.off.lock().unwrap() += d;
    }
}
impl Clock for TestClock {
    fn now(&self) -> Instant {
        self.base + *self.off.lock().unwrap()
    }
    fn unix_ms(&self) -> u64 {
        self.off.lock().unwrap().as_millis() as u64
    }
}

#[test]
fn rate_limiter_backoff_with_fake_clock() {
    let clk = TestClock::new();
    let s = Duration::from_secs;
    let mut r = RateLimiter::new(RatePolicy {
        base: s(1),
        max: s(900),
    });
    let (host, a, b) = (
        LimitKey::Host,
        LimitKey::Peer(dev(1)),
        LimitKey::Peer(dev(2)),
    );
    assert_eq!(r.check(&host, clk.now()), Ok(()));
    // min(2^(n-1) s, 15 min)
    for want in [1u64, 2, 4, 8, 16, 32, 64, 128, 256, 512, 900, 900] {
        r.record(&host, false, clk.now());
        assert_eq!(r.check(&host, clk.now()), Err(s(want)));
        clk.advance(s(want) - Duration::from_millis(1));
        assert_eq!(r.check(&host, clk.now()), Err(Duration::from_millis(1)));
        clk.advance(Duration::from_millis(1));
        assert_eq!(r.check(&host, clk.now()), Ok(()));
    }
    // per target: other keys are untouched
    assert_eq!(r.check(&a, clk.now()), Ok(()));
    r.record(&a, false, clk.now());
    assert_eq!(r.check(&a, clk.now()), Err(s(1)));
    assert_eq!(r.check(&b, clk.now()), Ok(()));
    // only success resets
    r.record(&host, true, clk.now());
    r.record(&host, false, clk.now());
    assert_eq!(r.check(&host, clk.now()), Err(s(1)));
    // huge failure counts do not overflow
    for _ in 0..100 {
        r.record(&b, false, clk.now());
    }
    assert_eq!(r.check(&b, clk.now()), Err(s(900)));
}

#[test]
fn rate_limiter_stays_bounded_under_key_flood() {
    let clk = TestClock::new();
    let s = Duration::from_secs;
    let mut r = RateLimiter::new(RatePolicy {
        base: s(1),
        max: s(900),
    });
    for _ in 0..5 {
        r.record(&LimitKey::Host, false, clk.now());
    }
    let early = LimitKey::Peer(dev(1));
    r.record(&early, false, clk.now());
    for i in 0..100_000u32 {
        clk.advance(Duration::from_millis(1));
        let mut key = [0; 32];
        key[..4].copy_from_slice(&(i + 100).to_le_bytes());
        r.record(&LimitKey::Peer(DeviceId(key)), false, clk.now());
        assert!(
            r.fails.len() <= MAX_LIMIT_KEYS + 1,
            "{i}: {}",
            r.fails.len()
        );
    }
    // the host-wide backoff survives the flood (5 failures = 16 s from the last one)
    assert!(r.check(&LimitKey::Host, clk.now()).is_ok());
    assert_eq!(r.fails[&LimitKey::Host].0, 5);
    // the newest keys are still limited
    let mut key = [0; 32];
    key[..4].copy_from_slice(&100_099u32.to_le_bytes());
    let last = LimitKey::Peer(DeviceId(key));
    assert_eq!(r.check(&last, clk.now()), Err(s(1)));
    // keys idle for `max` are forgotten first, so fresh keys are not halved away
    clk.advance(s(900));
    for i in 0..MAX_LIMIT_KEYS as u32 - 1 {
        let mut key = [0; 32];
        key[..4].copy_from_slice(&(0x0b00_0000 + i).to_le_bytes());
        r.record(&LimitKey::Peer(DeviceId(key)), false, clk.now());
    }
    assert_eq!(r.fails.len(), MAX_LIMIT_KEYS);
    assert!(!r.fails.contains_key(&early));
}
