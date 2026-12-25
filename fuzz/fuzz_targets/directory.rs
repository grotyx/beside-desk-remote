#![no_main]
//! rc-directory: the server's request handling and the client's reading of its answers.
use libfuzzer_sys::fuzz_target;
use rc_core::directory::{ErrorResponse, LookupResponse, RegisterResponse, from_hex};
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, body)) = data.split_first() else {
        return;
    };
    // client (rc-transport directory.rs): the same parse steps as `lookup` / `register` / `call`
    if let Ok(r) = serde_json::from_slice::<LookupResponse>(body) {
        let _ = from_hex::<32>(&r.device_id);
    }
    if let Ok(r) = serde_json::from_slice::<RegisterResponse>(body) {
        let _ = rc_core::ShortId::new(r.short_id);
    }
    let _ = serde_json::from_slice::<ErrorResponse>(body);
    // server
    let dir = rc_directory::Directory::open(Path::new(":memory:")).unwrap();
    let ip = [203, 0, 113, sel].into();
    let now = rc_directory::unix_now();
    let (code, reply) = dir.register(ip, body, now);
    assert!(code == 200 || serde_json::from_str::<ErrorResponse>(&reply).is_ok());
    if let Ok(s) = std::str::from_utf8(body) {
        let (code, reply) = dir.lookup(ip, s, now);
        assert!(code == 200 || serde_json::from_str::<ErrorResponse>(&reply).is_ok());
    }
});
