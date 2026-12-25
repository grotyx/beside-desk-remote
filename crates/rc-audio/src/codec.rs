#![allow(unsafe_code)]

use std::ptr::{self, NonNull};

use rc_opus_sys as opus;

use crate::{AudioError, FRAME_SAMPLES, MAX_PACKET_BYTES, SAMPLE_RATE};

const FRAME: i32 = 960;
const RATE: i32 = SAMPLE_RATE as i32;
const STEREO: i32 = 2;

pub struct Encoder(NonNull<opus::OpusEncoder>);

// SAFETY: The encoder owns its state and only accesses it through exclusive references.
unsafe impl Send for Encoder {}

impl Encoder {
    pub fn new() -> Result<Self, AudioError> {
        let mut status = 0;
        // SAFETY: status is writable and the parameters describe a supported Opus mode.
        let state = unsafe {
            opus::opus_encoder_create(RATE, STEREO, opus::OPUS_APPLICATION_AUDIO, &mut status)
        };
        let encoder = Self(NonNull::new(state).ok_or(AudioError::Codec(status))?);
        // SAFETY: encoder owns a live Opus encoder.
        let status = unsafe { opus::rc_opus_configure(encoder.0.as_ptr()) };
        if status != 0 {
            return Err(AudioError::Codec(status));
        }
        Ok(encoder)
    }

    pub fn encode(&mut self, pcm: &[f32], packet: &mut [u8]) -> Result<usize, AudioError> {
        if pcm.len() != FRAME_SAMPLES || packet.is_empty() {
            return Err(AudioError::InvalidFrame);
        }
        let mut normalized = [0.0; FRAME_SAMPLES];
        for (out, &input) in normalized.iter_mut().zip(pcm) {
            *out = finite(input);
        }
        let limit = packet.len().min(MAX_PACKET_BYTES);
        // SAFETY: All pointers refer to live buffers of the advertised size.
        let size = unsafe {
            opus::opus_encode_float(
                self.0.as_ptr(),
                normalized.as_ptr(),
                FRAME,
                packet.as_mut_ptr(),
                limit as i32,
            )
        };
        match size {
            ..0 => Err(AudioError::Codec(size)),
            0 => Err(AudioError::InvalidFrame),
            _ if size as usize <= limit => Ok(size as usize),
            _ => Err(AudioError::InvalidFrame),
        }
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        // SAFETY: This is the sole owner of the live encoder.
        unsafe { opus::opus_encoder_destroy(self.0.as_ptr()) };
    }
}

pub struct Decoder(NonNull<opus::OpusDecoder>);

// SAFETY: The decoder owns its state and only accesses it through exclusive references.
unsafe impl Send for Decoder {}

impl Decoder {
    pub fn new() -> Result<Self, AudioError> {
        let mut status = 0;
        // SAFETY: status is writable and the parameters describe a supported Opus mode.
        let state = unsafe { opus::opus_decoder_create(RATE, STEREO, &mut status) };
        Ok(Self(NonNull::new(state).ok_or(AudioError::Codec(status))?))
    }

    pub fn decode(
        &mut self,
        packet: &[u8],
        pcm: &mut [f32; FRAME_SAMPLES],
    ) -> Result<(), AudioError> {
        if !valid_duration(packet) {
            pcm.fill(0.0);
            return Err(AudioError::InvalidFrame);
        }
        self.decode_inner(packet.as_ptr(), packet.len() as i32, pcm)
    }

    pub fn conceal(&mut self, pcm: &mut [f32; FRAME_SAMPLES]) -> Result<(), AudioError> {
        self.decode_inner(ptr::null(), 0, pcm)
    }

    pub(crate) fn reset(&mut self) {
        // SAFETY: self exclusively owns a live decoder. RESET_STATE has no additional arguments.
        unsafe { opus::rc_opus_decoder_reset(self.0.as_ptr()) };
    }

    fn decode_inner(
        &mut self,
        packet: *const u8,
        len: i32,
        pcm: &mut [f32; FRAME_SAMPLES],
    ) -> Result<(), AudioError> {
        // SAFETY: The caller passes a live packet of len bytes or the PLC sentinel (null, 0).
        // pcm holds FRAME stereo samples. The decoder is live and exclusively owned.
        let size = unsafe {
            opus::opus_decode_float(self.0.as_ptr(), packet, len, pcm.as_mut_ptr(), FRAME, 0)
        };
        if size != FRAME {
            pcm.fill(0.0);
            return Err(if size < 0 {
                AudioError::Codec(size)
            } else {
                AudioError::InvalidFrame
            });
        }
        for sample in pcm {
            *sample = finite(*sample);
        }
        Ok(())
    }
}

impl Drop for Decoder {
    fn drop(&mut self) {
        // SAFETY: This is the sole owner of the live decoder.
        unsafe { opus::opus_decoder_destroy(self.0.as_ptr()) };
    }
}

pub(crate) fn valid_duration(packet: &[u8]) -> bool {
    if packet.is_empty() || packet.len() > MAX_PACKET_BYTES {
        return false;
    }
    // SAFETY: packet points to a nonempty buffer of the stated length.
    unsafe { opus::opus_packet_get_nb_samples(packet.as_ptr(), packet.len() as i32, RATE) == FRAME }
}

pub(crate) fn finite(sample: f32) -> f32 {
    if sample.is_finite() {
        sample.clamp(-1.0, 1.0)
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_rate_round_trip_and_invalid_packets() {
        let mut encoder = Encoder::new().unwrap();
        let mut decoder = Decoder::new().unwrap();
        let input =
            std::array::from_fn::<_, FRAME_SAMPLES, _>(|i| ((i / 2) as f32 * 0.15).sin() * 0.25);
        let mut packet = [0; MAX_PACKET_BYTES];
        let mut output = [0.0; FRAME_SAMPLES];
        for _ in 0..3 {
            let size = encoder.encode(&input, &mut packet).unwrap();
            assert_eq!(size, 160);
            decoder.decode(&packet[..size], &mut output).unwrap();
        }
        assert!(output.iter().any(|sample| sample.abs() > 0.1));
        assert_eq!(
            decoder.decode(&[], &mut output),
            Err(AudioError::InvalidFrame)
        );
        assert_eq!(
            decoder.decode(&[0xff, 0x3f], &mut output),
            Err(AudioError::InvalidFrame)
        );
        assert_eq!(output, [0.0; FRAME_SAMPLES]);
    }
}
