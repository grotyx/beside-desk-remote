use crate::DisplayId;

#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    #[error("capture output belongs to another session")]
    Busy,
    #[error("display inventory unavailable: {0}")]
    DisplayInventory(String),
    #[error("media unavailable: {0}")]
    Unavailable(String), // DISPLAY 없음 등
    #[error("media permission denied: {0}")]
    PermissionDenied(String), // TCC·portal
    #[error("no such display {0}")]
    NoSuchDisplay(DisplayId),
    #[error("invalid frame: {0}")]
    InvalidFrame(&'static str),
    #[error("codec: {0}")]
    Codec(String),
    #[error("os: {0}")]
    Os(String),
    /// B5-HEADLESS: no monitor attached (or all off). Not fatal: the host waits for one.
    #[error("no display connected: {0}")]
    NoDisplay(String),
}

#[derive(Debug, thiserror::Error)]
pub enum InputError {
    #[error("input unavailable: {0}")]
    Unavailable(String),
    #[error("input permission denied: {0}")]
    PermissionDenied(String),
    #[error("unmapped key usage {0:#06x}")]
    Unmapped(u16),
    #[error("os: {0}")]
    Os(String),
}

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("bind: {0}")]
    Bind(String),
    #[error("dial: {0}")]
    Dial(String),
    #[error("host key mismatch")]
    HostKeyMismatch,
    #[error("closed ({code}): {reason}")]
    Closed { code: u32, reason: String },
    #[error("timeout")]
    Timeout,
    #[error("not supported: {0}")]
    NotSupported(&'static str),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}
