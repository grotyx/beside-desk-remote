#![no_main]
use libfuzzer_sys::fuzz_target;
use rc_proto::{VIDEO_HEADER_LEN, VideoHeader};

fuzz_target!(|data: &[u8]| {
    let Ok(b) = <[u8; VIDEO_HEADER_LEN]>::try_from(data) else {
        return;
    };
    if let Ok(h) = VideoHeader::parse(&b) {
        // an accepted header must survive write -> parse unchanged
        let mut out = [0u8; VIDEO_HEADER_LEN];
        h.write(&mut out);
        let h2 = VideoHeader::parse(&out).expect("re-parse of written header");
        assert_eq!(
            (h.seq, h.payload_len, h.width, h.height),
            (h2.seq, h2.payload_len, h2.width, h2.height)
        );
    }
});
