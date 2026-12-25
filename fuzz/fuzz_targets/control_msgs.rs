#![no_main]
//! Every message a peer can send, through the validators the host and viewer run on it.
use libfuzzer_sys::fuzz_target;
use rc_proto::control::Body;
use rc_proto::limits::{FILE_NAME_BYTES, LABEL_CHARS, MAX_DISPLAYS, NOTICE_CHARS};
use rc_proto::*;

fn text(s: &str, max: usize) {
    let t = sanitize_text(s, max);
    assert!(t.chars().count() <= max);
    assert!(!t.chars().any(char::is_control));
    assert_eq!(sanitize_text(&t, max), t, "idempotent");
}

fn displays(ds: &[Display]) {
    for d in ds.iter().take(MAX_DISPLAYS + 1) {
        if let Ok(c) = display_to_core(d) {
            assert_eq!(display_to_core(&display_from_core(&c)).unwrap(), c);
        }
    }
}

fn file_name(raw: &str) {
    if let Some(n) = rc_transfer::sanitize_file_name(raw) {
        assert!(!n.is_empty() && n.len() <= FILE_NAME_BYTES);
        assert!(!n.contains(['/', '\\']) && n != "." && n != "..");
        assert_eq!(rc_transfer::sanitize_file_name(&n).as_deref(), Some(&*n));
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(c) = decode::<Control>(data) {
        match c.body {
            Some(Body::ClientHello(h)) => {
                text(&h.viewer_label, LABEL_CHARS);
                let _ = perms_from_wire(h.want_permissions);
            }
            Some(Body::SessionGrant(g)) => {
                text(&g.host_label, LABEL_CHARS);
                displays(&g.displays);
                let p = perms_from_wire(g.permissions);
                assert_eq!(p, p.normalize());
            }
            Some(Body::DisplayList(d)) => displays(&d.displays),
            Some(Body::Notice(n)) => text(&n.text, NOTICE_CHARS),
            Some(Body::PermissionChange(p)) => drop(perms_from_wire(p.permissions)),
            Some(Body::PermissionRequest(p)) => drop(perms_from_wire(p.permissions)),
            Some(Body::FileOffer(o)) => file_name(&o.name),
            _ => {}
        }
    }
    if let Ok(m) = decode::<CursorMsg>(data)
        && let Ok(c) = cursor_to_core(&m, None)
        && let Some(s) = &c.shape
    {
        assert!(s.valid());
        // what the viewer keeps must re-encode to the same state
        let back = decode::<CursorMsg>(&encode(&cursor_from_core(&c, true))).unwrap();
        assert_eq!(cursor_to_core(&back, None).unwrap(), c);
    }
    let _ = decode::<ClipboardText>(data);
    let _ = decode::<FileData>(data);
    let _ = decode::<InputMsg>(data).map(|m| input_to_core(&m));
});
