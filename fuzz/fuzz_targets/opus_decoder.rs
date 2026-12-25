#![no_main]

use libfuzzer_sys::fuzz_target;
use rc_audio::{Decoder, FRAME_SAMPLES, MAX_PACKET_BYTES};

fuzz_target!(|data: &[u8]| {
    let mut decoder = Decoder::new().expect("decoder allocation");
    let mut pcm = [0.0; FRAME_SAMPLES];
    let _ = decoder.decode(data, &mut pcm);
    for packet in data.chunks(MAX_PACKET_BYTES) {
        let _ = decoder.decode(packet, &mut pcm);
        decoder.conceal(&mut pcm).expect("20 ms concealment");
    }
});
