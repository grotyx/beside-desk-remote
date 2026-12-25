//! Host OS conditions that capture/input backends report and rc-host forwards (plan §8 M3, M3-WIN).
//!
//! One per process: a secure desktop (UAC, Ctrl+Alt+Del, lock screen) or an elevated foreground
//! window is OS session state, not a property of one capturer, so it is kept out of the
//! ScreenCapturer / InputInjector traits.
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlatformStatus {
    /// The input desktop is not the user's desktop: capture and input pause until it returns.
    pub secure_desktop: bool,
    /// Bumped once per foreground window that runs with higher integrity than this process
    /// (UIPI drops input sent to it).
    pub input_blocked: u64,
}

/// Backends write with `send_modify`; rc-host sessions `subscribe`.
pub fn platform_status() -> &'static watch::Sender<PlatformStatus> {
    static S: OnceLock<watch::Sender<PlatformStatus>> = OnceLock::new();
    S.get_or_init(|| watch::Sender::new(PlatformStatus::default()))
}

/// B9-MAC (macOS TCC): host permissions this process lacks, from the capture/input backends'
/// preflight checks (which never prompt). Home tells the user what to allow in System Settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MissingPermissions {
    pub screen_recording: bool,
    pub accessibility: bool,
}

/// Backends write with `send_if_modified`; Home reads it.
pub fn missing_permissions() -> &'static watch::Sender<MissingPermissions> {
    static S: OnceLock<watch::Sender<MissingPermissions>> = OnceLock::new();
    S.get_or_init(|| watch::Sender::new(MissingPermissions::default()))
}

/// B8-MF2 (Windows): LUID of the GPU that drives each display, as `LowPart | HighPart << 32`, set
/// by the DXGI capturer when it opens the display. The hardware video encoder prefers that GPU.
pub fn capture_adapters() -> &'static Mutex<HashMap<crate::DisplayId, u64>> {
    static M: OnceLock<Mutex<HashMap<crate::DisplayId, u64>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// Scoped Mac display status for the local Settings screen.
pub fn temporary_display_active() -> &'static std::sync::atomic::AtomicBool {
    static ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    &ACTIVE
}
