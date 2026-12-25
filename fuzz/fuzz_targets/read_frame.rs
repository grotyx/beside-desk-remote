#![no_main]
use libfuzzer_sys::fuzz_target;

const MAX: usize = 4096;

fuzz_target!(|data: &[u8]| {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut r = data;
    // Must not panic or allocate more than MAX; Ok bodies respect the cap.
    if let Ok(Some(b)) = rt.block_on(rc_proto::read_frame(&mut r, MAX)) {
        assert!(b.len() <= MAX);
    }
});
