//! System output capture and remote audio playback at 48 kHz, interleaved stereo.

pub mod fake;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;
#[cfg(any(target_os = "linux", windows))]
mod worker;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
use windows as platform;

mod role;
pub use role::RoleLock;

pub const SAMPLE_RATE: u32 = 48_000;
pub const CHANNELS: usize = 2;
pub const FRAME_SAMPLES: usize = 960 * CHANNELS;
pub const MAX_PACKET_BYTES: usize = 240;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AudioError {
    #[error("system audio is unsupported")]
    Unsupported,
    #[error("system audio is already in use")]
    Busy,
    #[error("another audio worker in this process still holds the role")]
    RolePending,
    #[error("the interactive desktop is temporarily unavailable for capture")]
    DesktopPaused,
    #[error("system audio device is unavailable")]
    NoDevice,
    #[error("system audio device changed")]
    DeviceChanged,
    #[error("system audio capture was denied or stopped by the user")]
    Denied,
    #[error("invalid audio frame or packet")]
    InvalidFrame,
    #[error("audio codec error {0}")]
    Codec(i32),
}

pub type CaptureSink = Box<dyn FnMut(&[f32]) + Send>;
pub type OutputSource = Box<dyn FnMut(&mut [f32]) + Send>;
pub type OnEnd = Box<dyn FnOnce(AudioError) + Send>;

/// A running capture. Dropping it stops callbacks.
pub trait Capture: Send {
    /// Stops capture and returns a terminal error discovered during native teardown.
    fn finish(self: Box<Self>) -> Result<(), AudioError> {
        drop(self);
        Ok(())
    }
}

/// A running output. Dropping it stops callbacks.
pub trait Output: Send {}

/// Captures the default system output. Callbacks may receive partial frames.
/// A device change ends this handle. Reopen after rechecking authorization.
pub fn capture(sink: CaptureSink, on_end: OnEnd) -> Result<Box<dyn Capture>, AudioError> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    return platform::capture(sink, on_end);
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        drop((sink, on_end));
        Err(AudioError::Unsupported)
    }
}

/// Plays on the default system output. The callback must fill the whole slice.
/// A device change ends this handle. Reopen after rechecking authorization.
pub fn output(source: OutputSource, on_end: OnEnd) -> Result<Box<dyn Output>, AudioError> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    return platform::output(source, on_end);
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        drop((source, on_end));
        Err(AudioError::Unsupported)
    }
}

mod codec;
pub use codec::{Decoder, Encoder};

mod player;
pub use player::Player;
