use crate::{DataDirection, DeviceId, PathKind, Permissions, SessionId, TransferState};
use std::net::SocketAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AuthKind {
    Otp,
    Pinned,
    Password,
    PinnedPassword,
    /// §12 #11 B: pinned device + tailnet path + whois login match, no password.
    PinnedTailnet,
    /// B11-TAILACL: a Tailscale access rule of this host (tailnet path + whois), no OTP.
    Tailnet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CloseReason {
    LocalClose,
    Denied,
    ConsentTimeout,
    AuthFailed,
    RateLimited {
        retry_after_ms: u64,
    },
    Busy,
    VersionMismatch,
    Policy,
    Kicked,
    PermissionViolation,
    ProtocolError,
    Timeout,
    Network,
    HostKeyMismatch,
    Shutdown,
    /// B11-TAILACL (viewer): the host needs a one-time password and none was typed. Refused
    /// before any OTP attempt or consent prompt.
    OtpRequired,
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(tag = "type")]
pub enum AuditEvent {
    SignInCheck {
        peer: DeviceId,
        addr: Option<SocketAddr>,
        node_id: String,
        allowed: bool,
    },
    AuthAttempt {
        peer: DeviceId,
        addr: Option<SocketAddr>,
        path: PathKind,
        method: AuthKind,
        ok: bool,
    },
    RateLimited {
        peer: DeviceId,
        addr: Option<SocketAddr>,
        retry_after_ms: u64,
    },
    Consent {
        peer: DeviceId,
        requested: Permissions,
        granted: Option<Permissions>,
    },
    SessionStart {
        session: SessionId,
        peer: DeviceId,
        permissions: Permissions,
        path: PathKind,
    },
    PermissionChange {
        session: SessionId,
        permissions: Permissions,
    },
    SessionEnd {
        session: SessionId,
        reason: CloseReason,
    },
    OtpRotated {
        generation: u64,
    },
    ProtocolViolation {
        peer: DeviceId,
        detail: &'static str,
    },
    /// M2: host pinned a viewer (consent "remember"), or a viewer recorded a host after a granted
    /// session (TOFU). `label` = the viewer's self-claimed label / the viewer's dial target.
    PinAdded {
        peer: DeviceId,
        label: String,
    },
    /// M2: a pin (host side) or known host (viewer side) was removed locally.
    PinRemoved {
        peer: DeviceId,
    },
    /// M2 viewer: the host at `target` presented a key other than the pinned one; refused before auth.
    HostKeyMismatch {
        target: String,
        expected: DeviceId,
    },
    /// M4: clipboard text or PNG crossed the session. Never the content itself.
    Clipboard {
        session: SessionId,
        direction: DataDirection,
        bytes: u64,
    },
    /// Clipboard file batch started (`Active`, before sending or accepting) or ended. Counts and
    /// bytes only, never paths or file names.
    ClipboardFiles {
        #[serde(skip_serializing_if = "Option::is_none")]
        kind: Option<&'static str>,
        session: SessionId,
        direction: DataDirection,
        roots: u32,
        dirs: u32,
        files: u32,
        bytes: u64,
        state: TransferState,
    },
    /// M4: a file transfer started (`Active`, before any byte is written or sent) or ended.
    FileTransfer {
        session: SessionId,
        direction: DataDirection,
        name: String,
        size: u64,
        state: TransferState,
    },
    /// M4: unattended access turned on (or its password changed) / off, locally.
    UnattendedChanged {
        enabled: bool,
    },
    /// B6-PERMS: the host's local user changed what a remembered device gets without asking.
    AccessChanged {
        peer: DeviceId,
        permissions: Permissions,
        secure_desktop: bool,
        /// §12 #11: the Tailscale login unattended is bound to (None = no Tailscale rule).
        tailnet_login: Option<String>,
        tailnet_no_password: bool,
    },
    /// B6-SECDESK: the host's input desktop switched while a session follows it (`secure` = the
    /// sign-in screen, lock screen or a UAC prompt is now shown to the viewer).
    DesktopSwitch {
        session: SessionId,
        secure: bool,
    },
    /// B6-SECDESK: the viewer sent Ctrl+Alt+Del (SendSAS), logged before it is sent.
    SecureAttention {
        session: SessionId,
    },
    /// B9-AUTO: the Windows installer installed (`install`) or removed the bundled virtual display
    /// driver (`besidedesk display-driver`, the service's audit log). B7-VDD wrote it before its
    /// winget run; old records stay readable.
    VirtualDisplay {
        install: bool,
    },
    /// B11-TAILACL: the host's local user changed the Tailscale access rules (the whole new set).
    TailnetRulesChanged {
        rules: crate::TailnetRules,
    },
    /// B11-TAILACL: a Tailscale access rule let this connection in without a one-time password
    /// (in place of its AuthAttempt). Node, login: the host's own whois of the observed address.
    TailnetAdmitted {
        peer: DeviceId,
        addr: Option<SocketAddr>,
        node_id: String,
        node_name: String,
        login: String,
        rule: crate::TailnetRuleKind,
        mode: crate::TailnetMode,
        /// What `Allow` grants without asking; None for `Ask` (the consent prompt decides).
        permissions: Option<Permissions>,
    },
    /// B11-TAILACL: an "Allow" rule bound a node to a viewer key: its first admission, or the
    /// host's user accepted another key from it (`previous`).
    TailnetKeyBound {
        node_id: String,
        node_name: String,
        key: DeviceId,
        previous: Option<DeviceId>,
    },
    /// The preceding pin or node binding attempt did not persist, or was rolled back.
    AdmissionWriteReverted {
        peer: DeviceId,
        node_id: Option<String>,
    },
    /// `besidedesk service setup` failed (`error`) and changed none of the service's devices,
    /// rules and settings; records of that attempt written just before this one did not happen.
    ServiceSetupFailed {
        error: String,
    },
    /// B11-TAILACL: the host's local user removed a node's bound key (the next "Allow" admission
    /// from it binds a key again).
    TailnetKeyForgotten {
        node_id: String,
        key: DeviceId,
    },
}

#[derive(Debug, thiserror::Error)]
#[error("audit append failed: {0}")]
pub struct AuditError(pub String);

pub trait AuditSink: Send + Sync + 'static {
    /// fsync 까지 끝나야 Ok. host 는 spawn_blocking 으로 호출. Err 이면 새 세션·권한 확대 거절.
    fn append(&self, ev: AuditEvent) -> Result<(), AuditError>;
}
