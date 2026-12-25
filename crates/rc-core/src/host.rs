use crate::{
    DeviceId, DisplayId, DisplayInfo, EncodedPacket, InputError, InputEvent, MediaError, PathKind,
    Permissions, SessionId, ShortId, TailnetIdentity, TransferList,
};
use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

pub struct ConsentRequest {
    pub request_id: [u8; 16],
    pub peer: DeviceId,
    pub fingerprint: String,
    pub claimed_label: String, // 상대 자칭. sanitize 후. UI 는 "(상대가 입력한 이름)" 으로 표시
    pub rebind: bool,
    pub first_seen: bool, // pin 없음 → 사기 경고 + 허용 버튼 3초 지연
    pub path: PathKind,
    pub tailnet: Option<TailnetIdentity>,
    pub requested: Permissions,
    pub suggested: Permissions, // 기본 체크 = (VIEW | pin 의 접근 프로필) & requested   (결정 #9, §12 #10)
    pub expires_in: Duration,   // 60 s
    /// Already granted in a running session: non-empty = the viewer asks for more, not a new connection.
    pub current: Permissions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsentDecision {
    Deny,
    Grant {
        permissions: Permissions,
        remember: bool,
    },
}

#[async_trait::async_trait]
pub trait ConsentPrompt: Send + Sync + 'static {
    /// 창 닫기·Escape·만료 = Deny. host 는 결과를 requested 와 교집합 후 normalize.
    async fn ask(&self, req: ConsentRequest) -> ConsentDecision;
}

pub trait PinLookup: Send + Sync + 'static {
    fn is_pinned(&self, peer: &DeviceId) -> bool;
    /// B6-PERMS: the access profile of a pinned device, normalized. None = not pinned.
    fn access(&self, peer: &DeviceId) -> Option<crate::DeviceAccess> {
        self.is_pinned(peer).then(crate::DeviceAccess::default)
    }
}

/// M1: pin 없음.
pub struct NoPins;

impl PinLookup for NoPins {
    fn is_pinned(&self, _peer: &DeviceId) -> bool {
        false
    }
}

/// Debug 는 손으로 구현하고 code 를 출력하지 않는다 (Zeroizing 의 Debug 는 내용을 출력함)
#[derive(Clone)]
pub struct OtpView {
    pub code: Zeroizing<String>,
    pub generation: u64,
    pub expires_at: Instant,
}

impl fmt::Debug for OtpView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpView")
            .field("code", &"<redacted>")
            .field("generation", &self.generation)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub id: SessionId,
    pub peer: DeviceId,
    pub label: String,
    pub fingerprint: String,
    pub permissions: Permissions,
    pub path: PathKind,
    pub started_at: Instant,
    pub input_paused: bool,
    /// M4: file transfers of this session (finished ones stay until the session ends).
    pub transfers: TransferList,
    /// B5-HEADLESS: capture found no monitor; the session waits for one (Home shows a warning).
    pub no_display: bool,
    pub sharing_sound: bool,
}

#[derive(Clone)]
pub struct HostStatus {
    pub device_id: DeviceId,
    pub short_id: Option<ShortId>, // M2
    pub listen_addrs: Vec<SocketAddr>,
    pub incoming_enabled: bool,
    pub otp: Option<OtpView>, // None = 만료·소진 → UI 는 "새 비밀번호 발급"
    pub sessions: Vec<SessionInfo>,
    pub last_error: Option<String>,
    /// Incremented when a host clipboard file selection exceeds batch limits (for a UI toast).
    pub clip_over_limit: u64,
}

pub enum HostCommand {
    RotateOtp,
    InitializeOtp,
    SetIncoming(bool),
    PauseInput {
        session: SessionId,
        paused: bool,
    },
    ReducePermissions {
        session: SessionId,
        keep: Permissions,
    }, // 축소만. 확대는 원격 요청 + 동의
    EndSession(SessionId),
    /// The service agent stopped responding. End with a reconnectable timeout.
    MediaTimeout(SessionId),
    Shutdown,
    /// Listener rotation must leave an established or in-progress connection alone.
    ShutdownIfIdle(tokio::sync::oneshot::Sender<bool>),
    /// M2: directory registration result (None = not registered / paused). Shown as "내 ID".
    SetShortId(Option<ShortId>),
    /// M4: offer a file to the session's viewer (needs FILE_HOST_TO_VIEWER).
    SendFile {
        session: SessionId,
        path: std::path::PathBuf,
    },
    /// M4: cancel a transfer in either direction.
    CancelTransfer {
        session: SessionId,
        id: u32,
    },
    /// M4 (local UI only): Some = turn unattended access on with this password (or change it),
    /// None = off. Refused while a session is active. The reply carries the result.
    SetUnattended {
        password: Option<Zeroizing<String>>,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    /// M4 (local UI only): the user revoked this device's pin (already removed from the store):
    /// audit it and end its sessions.
    RevokeDevice(DeviceId),
    /// B6-PERMS (local UI only): change what a remembered device gets without asking. Refused
    /// while any session is active; the host stores and audits it. The reply carries the result.
    SetAccess {
        peer: DeviceId,
        access: crate::DeviceAccess,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    /// B11-TAILACL (local UI only): replace the Tailscale access rules. Refused while any session
    /// is active; the host stores and audits them. The reply carries the result.
    SetTailnetRules {
        rules: crate::TailnetRules,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    /// B11-TAILACL (local UI only): forget the viewer key bound to a tailnet node. Refused while
    /// any session is active; audited.
    ForgetTailnetKey {
        node_id: String,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
}

#[derive(Clone)]
pub struct HostHandle {
    pub commands: mpsc::Sender<HostCommand>,
    pub status: watch::Receiver<HostStatus>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoStart {
    /// B10-VP9: the session's negotiated codec (host policy: unused, the session sets it).
    pub codec: crate::Codec,
    pub display: DisplayId,
    pub max_width: u32,
    pub max_height: u32,
    pub fps: u32,
    pub bitrate_bps: u32,
}

#[derive(Clone, Copy, Debug)]
pub enum VideoCtl {
    SetRate { bitrate_bps: u32, fps: u32 },
    ForceKeyframe,
    Stop,
}

/// host 세션이 보는 capture/encode/input. M1 = rc_host::LocalMedia, M3 = IPC proxy.
#[async_trait::async_trait]
pub trait MediaBackend: Send + Sync + 'static {
    /// Select session-owned media after VIEW consent, before probing input or displays.
    async fn authorized_view(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn MediaBackend>>, MediaError> {
        Ok(None)
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>, MediaError>;
    /// bounded(2). 받는 쪽이 밀리면 LocalMedia 는 인코딩 전에 frame 을 버린다.
    async fn start_video(
        &self,
        cfg: VideoStart,
    ) -> Result<mpsc::Receiver<EncodedPacket>, MediaError>;
    async fn video_ctl(&self, ctl: VideoCtl) -> Result<(), MediaError>;
    async fn inject(&self, ev: InputEvent) -> Result<(), InputError>;
    async fn release_all(&self) -> Result<(), InputError>;
    /// Optional write-only clipboard bridge for the sign-in service.
    fn service_clipboard(
        self: std::sync::Arc<Self>,
    ) -> Option<std::sync::Arc<dyn crate::Clipboard>> {
        None
    }
    /// Requires an owner-only activity source and guarded, target-specific input dispatch.
    fn supports_guarded_drop(&self) -> bool {
        false
    }
    /// Dispose of the matching watch without releasing unrelated viewer input.
    async fn cancel_drop(&self, _target: u64, _activity: crate::PointerActivity) {}

    /// Capture the target identity and owner activity when the gesture arrives.
    async fn begin_drop(&self, _at: crate::DropPoint) -> Option<(u64, crate::PointerActivity)> {
        None
    }
    /// Dispatch to the original target only if the target and physical activity still match.
    async fn click_drop(
        &self,
        _at: crate::DropPoint,
        _target: u64,
        _activity: crate::PointerActivity,
    ) -> bool {
        false
    }
    /// Submit the chord only while the same target owns focus and owner activity is unchanged.
    async fn paste_drop(&self, _target: u64, _activity: crate::PointerActivity) -> bool {
        false
    }
    /// false = 이 host 는 화면만 보여 줄 수 있다(예: ScreenCast 만 있는 Wayland portal, 제어를 거절한
    /// portal dialog). host 는 INPUT 을 grant 하지 않는다(plan §11). 동의 후에만 부른다: Wayland 에서는
    /// 여기서 system dialog 가 뜰 수 있다. (M3-WAY 추가)
    async fn input_supported(&self) -> bool {
        true
    }
    /// A scoped backend can permanently suspend control after its output changes.
    fn input_suspended(&self) -> bool {
        false
    }
    /// A session-owned display whose ID stays stable across topology changes.
    fn stable_display(&self) -> Option<crate::DisplayId> {
        None
    }
    /// M3 cursor stream (M3-IME): pointer updates of the video started last. None = the cursor is
    /// drawn into the video. Called after `start_video`.
    async fn cursor(&self) -> Option<watch::Receiver<Option<crate::CursorState>>> {
        None
    }
    /// B6-SECDESK: `true` = follow the input desktop onto the Windows secure desktop (sign-in
    /// screen, lock screen, UAC prompt) and capture/inject there. Returns whether this backend now
    /// follows it; only the SYSTEM agent behind `besidedesk service` can. rc-host asks only for a
    /// session the policy allows (unattended + allowed) and turns it off when the last such
    /// session ends (other sessions get no frame of the secure desktop meanwhile).
    async fn secure_desktop(&self, _follow: bool) -> bool {
        false
    }
    /// B6-SECDESK: Ctrl+Alt+Del (SendSAS from the service). Only where `secure_desktop` follows.
    async fn send_sas(&self) -> Result<(), InputError> {
        Err(InputError::Unavailable(
            "Ctrl+Alt+Del needs the BesideDesk service".into(),
        ))
    }
    /// B7-SECFIX: `true` = input runs as SYSTEM (the service's agent), so UIPI does not keep it
    /// away from elevated windows: rc-host then takes only sessions that may follow the secure
    /// desktop (refused with Policy, audited, otherwise).
    fn secure_sessions_only(&self) -> bool {
        false
    }
    /// B9 F-MEDIA: the last session ended. Drops what sessions left behind (the injector with its
    /// X11 / EIS connection and portal session) and re-arms capture after the host user stopped
    /// sharing (`displays` / `start_video` fail with PermissionDenied until then).
    async fn session_end(&self) {}
}

#[cfg(test)]
mod tests {
    #[test]
    fn otp_debug_hides_code() {
        let v = super::OtpView {
            code: "01234567".to_string().into(),
            generation: 1,
            expires_at: std::time::Instant::now(),
        };
        assert!(!format!("{v:?}").contains("01234567"));
    }
}
