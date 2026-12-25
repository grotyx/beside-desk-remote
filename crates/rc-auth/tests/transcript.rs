//! Frozen transcript-hash vector C (plan §4.3). A1 extends vectors.json with E/T/confirm once SPAKE2 lands.
use rc_auth::Transcript;
use rc_core::DeviceId;
use sha2::{Digest, Sha256};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn id(s: &str) -> DeviceId {
    DeviceId(unhex(s).try_into().unwrap())
}

#[test]
fn context_matches_spec_formula_with_wire_alpn() {
    let lp = |h: &mut Sha256, x: &[u8]| {
        h.update((x.len() as u32).to_le_bytes());
        h.update(x);
    };
    let (v, hst) = (DeviceId([1; 32]), DeviceId([2; 32]));
    let mut h = Sha256::new();
    lp(&mut h, b"rc-auth-v1");
    lp(&mut h, rc_proto::ALPN);
    h.update(v.0);
    h.update(hst.0);
    lp(&mut h, b"client");
    lp(&mut h, b"server");
    let want: [u8; 32] = h.finalize().into();
    assert_eq!(
        Transcript::new(&v, &hst, b"client", b"server").context(),
        want
    );
}

#[test]
fn frozen_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    for t in v["transcript"].as_array().unwrap() {
        let s = |k: &str| t[k].as_str().unwrap();
        let c = Transcript::new(
            &id(s("viewer_id")),
            &id(s("host_id")),
            &unhex(s("client_hello")),
            &unhex(s("server_hello")),
        )
        .context();
        assert_eq!(c.to_vec(), unhex(s("c")), "vector {}", s("name"));
    }
    // 1-byte change in a hello changes C
    let a = Transcript::new(&DeviceId([1; 32]), &DeviceId([2; 32]), b"x", b"y").context();
    let b = Transcript::new(&DeviceId([1; 32]), &DeviceId([2; 32]), b"x", b"z").context();
    assert_ne!(a, b);
    // swapping ids changes C
    let c = Transcript::new(&DeviceId([2; 32]), &DeviceId([1; 32]), b"x", b"y").context();
    assert_ne!(a, c);
}
