#![no_main]
//! Peer or user text read as structure: file names, connect codes, directory hex/ids.
use libfuzzer_sys::fuzz_target;
use rc_core::directory::from_hex;
use rc_core::{ConnectCode, ShortId};
use rc_proto::limits::FILE_NAME_BYTES;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let t = rc_proto::sanitize_label(s);
    assert!(!t.chars().any(char::is_control));
    if let Some(n) = rc_transfer::sanitize_file_name(s) {
        assert!(!n.is_empty() && n.len() <= FILE_NAME_BYTES);
        assert!(!n.contains(['/', '\\']) && n != "." && n != "..");
        assert_eq!(rc_transfer::sanitize_file_name(&n).as_deref(), Some(&*n));
    }
    if let Some(c) = ConnectCode::parse(s) {
        assert!(c.addrs.len() <= ConnectCode::MAX_ADDRS);
        assert_eq!(ConnectCode::parse(&c.encode()), Some(c));
    }
    if let Some(id) = ShortId::parse(s) {
        assert_eq!(ShortId::parse(&id.to_string()), Some(id));
    }
    if let Some(b) = from_hex::<32>(s) {
        assert_eq!(rc_core::directory::to_hex(&b), s.to_ascii_lowercase());
    }
});
