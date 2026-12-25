//! Minimal raw bindings to the vendored libopus.
#![allow(unsafe_code)]

pub enum OpusEncoder {}
pub enum OpusDecoder {}
pub const OPUS_APPLICATION_AUDIO: i32 = 2049;

unsafe extern "C" {
    pub fn opus_encoder_create(
        rate: i32,
        channels: i32,
        application: i32,
        error: *mut i32,
    ) -> *mut OpusEncoder;
    pub fn opus_encoder_destroy(encoder: *mut OpusEncoder);
    pub fn rc_opus_configure(encoder: *mut OpusEncoder) -> i32;
    pub fn opus_encode_float(
        encoder: *mut OpusEncoder,
        pcm: *const f32,
        frame_size: i32,
        packet: *mut u8,
        max_bytes: i32,
    ) -> i32;
    pub fn opus_decoder_create(rate: i32, channels: i32, error: *mut i32) -> *mut OpusDecoder;
    pub fn opus_decoder_destroy(decoder: *mut OpusDecoder);
    pub fn rc_opus_decoder_reset(decoder: *mut OpusDecoder) -> i32;
    pub fn opus_packet_get_nb_samples(packet: *const u8, len: i32, rate: i32) -> i32;
    pub fn opus_decode_float(
        decoder: *mut OpusDecoder,
        packet: *const u8,
        len: i32,
        pcm: *mut f32,
        frame_size: i32,
        fec: i32,
    ) -> i32;
}
