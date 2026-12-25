#![no_main]
use libfuzzer_sys::fuzz_target;
use rc_proto::probe;

fuzz_target!(|data: &[u8]| {
    if let Some(nonce) = probe::parse_request(data) {
        assert_eq!(data.len(), probe::REQ_LEN);
        assert_eq!(&probe::request(nonce)[..20], &data[..20]);
    }
    let _ = probe::parse_reply(data, &[0; 16]);
});
