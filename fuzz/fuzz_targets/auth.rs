#![no_main]
//! Auth messages from the peer: SPAKE2 (both sides) and the host's OPAQUE steps (KE1, KE3).
//! The viewer's KE2 step is left out: a parsable KE2 runs the 64 MiB Argon2 KSF every time.
use libfuzzer_sys::fuzz_target;
use rc_auth::{HostOtp, HostPassword, OtpManager, OtpPolicy, Transcript, ViewerOtp};
use rc_core::DeviceId;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

fn t() -> Transcript {
    Transcript::new(&DeviceId([1; 32]), &DeviceId([2; 32]), b"ch", b"sh").with_exporter([9; 32])
}

fn record() -> &'static [u8] {
    static R: OnceLock<Vec<u8>> = OnceLock::new();
    R.get_or_init(|| {
        rc_auth::unattended_record("correct horse")
            .unwrap()
            .to_vec()
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, msg)) = data.split_first() else {
        return;
    };
    let (a, b) = msg.split_at(msg.len() / 2);
    match sel % 4 {
        0 => {
            let (mut v, _) = ViewerOtp::start("12345678", t()).unwrap();
            if v.on_msg_b(a).is_ok() {
                assert!(
                    v.on_host_confirm(b).is_err(),
                    "random host confirm accepted"
                );
            }
        }
        1 => {
            let mut m = OtpManager::new(OtpPolicy {
                digits: 8,
                ttl: Duration::from_secs(60),
                max_failures: 3,
            });
            m.rotate(Instant::now());
            let lease = m.begin_attempt(Instant::now()).unwrap();
            if let Ok((h, _)) = HostOtp::respond(lease.secret(), t(), a) {
                assert!(
                    h.on_viewer_confirm(b).is_err(),
                    "random viewer confirm accepted"
                );
            }
        }
        2 => {
            if let Ok((h, _)) = HostPassword::respond(record(), t(), a) {
                assert!(h.on_ke3(b).is_err(), "random KE3 accepted");
            }
        }
        _ => {
            // a corrupted keystore record must fail closed, not panic
            let _ = HostPassword::respond(msg, t(), a);
        }
    }
});
