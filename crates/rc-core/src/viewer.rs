use crate::{
    CloseReason, DeviceId, DisplayId, DisplayInfo, Frame, InputEvent, PathKind, Permissions,
    SessionId, TransferInfo,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ConnectPhase {
    Dialing,
    Authenticating,
    AwaitingConsent { expires_in: Duration },
    Active,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum QualityPreset {
    #[default]
    Auto = 0,
    Responsive = 1,
    Balanced = 2,
    Sharp = 3,
}

/// Shortcut conventions used by the viewer or reported by a host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyboardFamily {
    Mac,
    WindowsLinux,
}

impl KeyboardFamily {
    pub const fn local() -> Option<Self> {
        if cfg!(target_os = "macos") {
            Some(Self::Mac)
        } else if cfg!(any(target_os = "windows", target_os = "linux")) {
            Some(Self::WindowsLinux)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ViewPreferences {
    pub display: Option<crate::DisplayGeometry>,
    pub quality: QualityPreset,
    pub actual_size: bool,
    pub sound: SoundPreferences,
    pub forward_system_shortcuts: bool,
    pub translate_shortcuts: bool,
}

impl Default for ViewPreferences {
    fn default() -> Self {
        Self {
            display: None,
            quality: QualityPreset::default(),
            actual_size: false,
            sound: SoundPreferences::default(),
            forward_system_shortcuts: true,
            translate_shortcuts: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SoundPreferences {
    pub muted: bool,
    pub volume: u8,
}

impl Default for SoundPreferences {
    fn default() -> Self {
        Self {
            muted: false,
            volume: 75,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoundStatus {
    Ready,
    Playing,
    Stopped,
    Busy,
    Unavailable,
    Denied,
    Congested,
    Paused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardFileFailure {
    Transfer,
    ClipboardChanged,
    Publish,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardSkipReason {
    UnsupportedType,
    InvalidName,
    Unreadable,
    DropInProgress,
    InvalidRemoteList,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardFileStatus {
    pub seq: u64,
    pub direction: crate::DataDirection,
    pub roots: u32,
    pub bytes: u64,
    pub done: u64,
    pub state: crate::TransferState,
    pub failure: Option<ClipboardFileFailure>,
}

pub enum ViewerCommand {
    SelectDisplay(DisplayId),
    SetQuality(QualityPreset),
    RequestPermissions(Permissions),
    SetSound {
        preferences: SoundPreferences,
        retry: bool,
    },
    Close,
    /// Try the original app from an automatically selected service that cannot report its desktop.
    ReturnToApp,
    /// M4: offer a file to the host (needs FILE_VIEWER_TO_HOST).
    SendFile(std::path::PathBuf),
    SendFiles(Vec<std::path::PathBuf>),
    DropFiles {
        paths: Vec<std::path::PathBuf>,
        at: crate::DropPoint,
    },
    /// M4: cancel a transfer in either direction.
    CancelTransfer(u32),
    CancelClipboardFiles {
        direction: crate::DataDirection,
        seq: u64,
    },
    /// B6-SECDESK: Ctrl+Alt+Del on the host (only after `ViewerEvent::SecureDesktop`).
    SecureAttention,
}

#[derive(Clone, Debug)]
pub enum ViewerEvent {
    Phase(ConnectPhase),
    Granted {
        session: SessionId,
        permissions: Permissions,
        host_label: String,
        host_keyboard: Option<KeyboardFamily>,
        host_fingerprint: String,
        displays: Vec<DisplayInfo>,
        active: DisplayId,
        /// `SessionGrant.service_host`: the sign-in service's key on that machine, if it said.
        service_host: Option<DeviceId>,
        /// The host proved the code or password in this handshake.
        credential_verified: bool,
        screen_drop: bool,
        preferences: Option<(DeviceId, ViewPreferences)>,
        capture_preferences: bool,
        sound_supported: bool,
    },
    PermissionsChanged(Permissions),
    Sound(SoundStatus),
    DisplaysChanged(Vec<DisplayInfo>),
    Notice(String),
    CancelRejected,
    /// SEC-AUTHZ-7: a Notice the host sent (`text` sanitized). The UI shows its own text for
    /// known codes and marks anything else as coming from the remote computer.
    HostNotice {
        code: u32,
        text: String,
    },
    /// M4: a file transfer was added or changed.
    Transfer(TransferInfo),
    /// B5-HEADLESS: the host has no monitor attached; video starts when one appears.
    NoDisplay,
    /// Local clipboard file selection exceeded batch limits; nothing was sent.
    ClipFilesOverLimit,
    ClipboardFiles(ClipboardFileStatus),
    ClipFilesSkipped(ClipboardSkipReason),
    /// B6-SECDESK (right after `Granted`): the host shows its sign-in screen, lock screen and UAC
    /// prompts to this session and takes Ctrl+Alt+Del.
    SecureDesktop,
    /// B9-SIGNIN: the session goes on at the Windows sign-in screen service at `target` (the
    /// typed address with the service port), which has its own host key. `locked` = the app's
    /// session was running and the PC locked; false = no app answered (nobody signed in).
    SignInService {
        target: String,
        locked: bool,
    },
    ServiceDesktop {
        normal: bool,
    },
    /// The user can ask to return when automatic return is unavailable.
    ReturnToAppAvailable(bool),
    ReturnToAppFailed {
        reason: CloseReason,
        detail: Option<String>,
    },
    /// The original app granted a session after an automatic sign-in service handoff.
    ReturnedToApp,
    /// A sign-in dial or handoff has no trusted service key.
    ServiceKeyUnknown,
    Closed(CloseReason), // 항상 마지막 event
}

#[derive(Clone, Debug, Default)]
pub struct ViewerStats {
    pub rtt: Duration,
    pub path: Option<PathKind>,
    pub fps: f32,
    pub bitrate_bps: u32,
    pub decode_us: u32,
    pub dropped: u32,
}

/// UI 쪽
pub struct ViewerHandle {
    pub frames: watch::Receiver<Option<Arc<Frame>>>, // 최신 decoded I420 frame 만
    /// UI 는 try_send. pointer move 는 frame 당 1개로 합친다.
    /// key/button 이 Full 이면 세션을 닫는다 (stuck key 방지)
    pub input: mpsc::Sender<InputEvent>,
    pub commands: mpsc::Sender<ViewerCommand>,
    /// Latest clipboard send and receive switches. None uses the session defaults.
    pub clipboard_sync: watch::Sender<Option<(bool, bool)>>,
    pub cancel_rejected: watch::Receiver<u64>,
    pub events: mpsc::Receiver<ViewerEvent>,
    pub stats: watch::Receiver<ViewerStats>,
    /// M3: host pointer from the cursor stream. None = no stream (the cursor is in the video).
    pub cursor: watch::Receiver<Option<crate::CursorState>>,
}

/// rc-viewer (또는 fake) 쪽
pub struct ViewerSide {
    pub frames: watch::Sender<Option<Arc<Frame>>>,
    pub input: mpsc::Receiver<InputEvent>,
    pub commands: mpsc::Receiver<ViewerCommand>,
    pub clipboard_sync: watch::Receiver<Option<(bool, bool)>>,
    pub cancel_rejected: watch::Sender<u64>,
    pub events: mpsc::Sender<ViewerEvent>,
    pub stats: watch::Sender<ViewerStats>,
    pub cursor: watch::Sender<Option<crate::CursorState>>,
}

/// 용량: input 1024, commands 32, events 64. frames·stats 는 watch.
pub fn viewer_channels() -> (ViewerHandle, ViewerSide) {
    let (frames_tx, frames_rx) = watch::channel(None);
    let (input_tx, input_rx) = mpsc::channel(1024);
    let (cmd_tx, cmd_rx) = mpsc::channel(32);
    let (clip_tx, clip_rx) = watch::channel(None);
    let (cancel_tx, cancel_rx) = watch::channel(0);
    let (ev_tx, ev_rx) = mpsc::channel(64);
    let (stats_tx, stats_rx) = watch::channel(ViewerStats::default());
    let (cursor_tx, cursor_rx) = watch::channel(None);
    (
        ViewerHandle {
            frames: frames_rx,
            input: input_tx,
            commands: cmd_tx,
            clipboard_sync: clip_tx,
            cancel_rejected: cancel_rx,
            events: ev_rx,
            stats: stats_rx,
            cursor: cursor_rx,
        },
        ViewerSide {
            frames: frames_tx,
            input: input_rx,
            commands: cmd_rx,
            clipboard_sync: clip_rx,
            cancel_rejected: cancel_tx,
            events: ev_tx,
            stats: stats_tx,
            cursor: cursor_tx,
        },
    )
}

/// Home 의 연결 sheet → apps/rc 가 `rc view` 프로세스를 띄운다. Debug 구현 금지 (otp).
pub struct ConnectRequest {
    pub target: String,
    /// The OTP, or the host's unattended password when `unattended`.
    pub otp: Zeroizing<String>,
    pub want: Permissions,
    pub label: String,
    /// M4-UNAT: `rc view --unattended` (the host must pin this viewer and have it turned on).
    pub unattended: bool,
    /// The host's device ID when this viewer remembers it (`rc view --expect`).
    pub expect: Option<DeviceId>,
    /// B11-TAILACL: offer only the host's Tailscale rule (`rc view --tailnet-rule`): the GUI's
    /// one-click connect to a tailnet device. No Pinned, so a remembered host never asks its user.
    pub tailnet_rule_only: bool,
}
