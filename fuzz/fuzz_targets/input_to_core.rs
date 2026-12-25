#![no_main]
use libfuzzer_sys::fuzz_target;
use rc_proto::{InputMsg, decode, input_from_core, input_to_core};

fuzz_target!(|data: &[u8]| {
    let Ok(m) = decode::<InputMsg>(data) else {
        return;
    };
    if let Ok(ev) = input_to_core(&m) {
        // a validated event must re-encode to something that validates to the same event
        let back = input_to_core(&input_from_core(&ev, m.seq)).expect("round trip");
        assert_eq!(ev, back);
    }
});
