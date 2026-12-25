//! Schema source of truth: these Rust structs ARE the protocol (no `.proto`).
//! Never reuse a field number; reserve removed ones in a comment.

use prost::{Enumeration, Message, Oneof};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum AuthMethod {
    Unspecified = 0,
    Otp = 1,
    Pinned = 2,
    Password = 3,
    PinnedPassword = 4,
    /// B6-PERMS (§12 #11 B): pinned device whose Tailscale login the host's whois confirms; no
    /// auth steps. Only if the host's user allowed it for this device.
    PinnedTailnet = 5,
    /// B11-TAILACL (§12 #16): a Tailscale access rule of the host (tailnet path + its own whois).
    /// Carries no secret; offered on every connection. Old hosts ignore it.
    Tailnet = 6,
    /// A bound Allow rule only. Never binds a new key or asks for local consent.
    TailnetSilent = 7,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum ByeReason {
    Unspecified = 0,
    Denied = 1,
    Busy = 2,
    Version = 3,
    Policy = 4,
    Kicked = 5,
    PermissionViolation = 6,
    Shutdown = 7,
    Timeout = 8,
    ProtocolError = 9,
    ConsentTimeout = 10,
    /// B11-TAILACL: this host needs a one-time password and the viewer offered none. Sent before
    /// any OTP attempt or consent prompt, only to a viewer that offered `Tailnet`.
    OtpRequired = 11,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum CodecId {
    Unspecified = 0,
    H264 = 1,
    // 2 = H265, 3 = AV1 reserved (rc_core::Codec numbers)
    Vp9 = 4,
}

#[derive(Clone, PartialEq, Message)]
pub struct Control {
    #[prost(
        oneof = "control::Body",
        tags = "1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 20, 21, 22, 23, 30, 31, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50"
    )]
    pub body: Option<control::Body>,
}

pub mod control {
    use super::*;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Body {
        #[prost(message, tag = "1")]
        ClientHello(ClientHello),
        #[prost(message, tag = "2")]
        ServerHello(ServerHello),
        #[prost(message, tag = "3")]
        AuthStep(AuthStep),
        #[prost(message, tag = "4")]
        AuthResult(AuthResult),
        #[prost(message, tag = "5")]
        ConsentPending(ConsentPending),
        #[prost(message, tag = "6")]
        SessionGrant(SessionGrant),
        #[prost(message, tag = "7")]
        Bye(Bye),
        #[prost(message, tag = "10")]
        DisplayList(DisplayList),
        #[prost(message, tag = "11")]
        SelectDisplay(SelectDisplay),
        #[prost(message, tag = "12")]
        VideoPrefs(VideoPrefs),
        #[prost(message, tag = "13")]
        VideoFeedback(VideoFeedback),
        #[prost(message, tag = "14")]
        RequestKeyframe(RequestKeyframe),
        #[prost(message, tag = "20")]
        PermissionRequest(PermissionRequest),
        #[prost(message, tag = "21")]
        PermissionChange(PermissionChange),
        #[prost(message, tag = "22")]
        Notice(Notice),
        /// B6-SECDESK viewer→host: Ctrl+Alt+Del. Honoured only with `SessionGrant.secure_desktop`.
        #[prost(message, tag = "23")]
        SecureAttention(SecureAttention),
        #[prost(message, tag = "30")]
        Ping(Ping),
        #[prost(message, tag = "31")]
        Pong(Pong),
        // M4 file transfer (either direction; ids: viewer odd, host even)
        #[prost(message, tag = "40")]
        FileOffer(FileOffer),
        #[prost(message, tag = "41")]
        FileAccept(FileAccept),
        #[prost(message, tag = "42")]
        FileCancel(FileCancel),
        #[prost(message, tag = "43")]
        FileDone(FileDone),
        #[prost(message, tag = "44")]
        ClipboardFiles(ClipboardFiles),
        #[prost(message, tag = "45")]
        ClipboardFilesCancel(ClipboardFilesCancel),
        #[prost(message, tag = "46")]
        ClipboardDirs(ClipboardDirs),
        /// Captures host activity before the viewer enumerates the dropped paths.
        #[prost(message, tag = "47")]
        DropBegin(DropBegin),
        /// Authenticated sign-in service status. Older viewers ignore this tag.
        #[prost(message, tag = "48")]
        ServiceDesktop(ServiceDesktop),
        #[prost(message, tag = "49")]
        AudioListen(AudioListen),
        #[prost(message, tag = "50")]
        AudioState(AudioState),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct ServiceDesktop {
    #[prost(bool, tag = "1")]
    pub normal: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct ClientHello {
    #[prost(uint32, tag = "1")]
    pub version_min: u32,
    #[prost(uint32, tag = "2")]
    pub version_max: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub nonce: Vec<u8>, // 정확히 32
    #[prost(enumeration = "AuthMethod", repeated, tag = "4")]
    pub methods: Vec<i32>, // 1..=4 개
    #[prost(uint32, tag = "5")]
    pub want_permissions: u32,
    #[prost(string, tag = "6")]
    pub viewer_label: String, // ≤ 64 chars
    /// B10-VP9: the viewer's decoders. Empty (older viewers) = H.264 only. The host picks the
    /// first codec of its own order the viewer has, or ends with Bye{Version}.
    #[prost(enumeration = "CodecId", repeated, tag = "7")]
    pub codecs: Vec<i32>,
    /// The viewer takes ClipboardImage streams. Older viewers leave it false: the host sends
    /// them text only.
    #[prost(bool, tag = "8")]
    pub clip_image: bool,
    /// The viewer syncs clipboard file lists (`ClipboardFiles` + `FileOffer.clip_seq`). Older
    /// viewers leave it false: text/PNG only.
    #[prost(bool, tag = "9")]
    pub clip_files: bool,
    /// Expanded file limits and chunked clipboard manifests. Absent selects the legacy limits.
    #[prost(bool, tag = "10")]
    pub transfer_limits_v2: bool,
    #[prost(bool, tag = "11")]
    pub screen_drop: bool,
    /// Optional capture preferences. Older hosts ignore these tags.
    #[prost(message, optional, tag = "12")]
    pub preferred_display: Option<Display>,
    #[prost(uint32, tag = "13")]
    pub initial_quality: u32,
    #[prost(bool, tag = "14")]
    pub opus_v1: bool,
}

/// host 이름·OS 정보는 인증 전에 보내지 않는다
#[derive(Clone, PartialEq, Message)]
pub struct ServerHello {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub nonce: Vec<u8>, // nonce 정확히 32
    #[prost(enumeration = "AuthMethod", tag = "3")]
    pub method: i32, // ClientHello.methods 중 하나
    #[prost(uint32, tag = "4")]
    pub retry_after_ms: u32, // > 0 ⇒ rate limit, host 가 닫는다
    #[prost(bool, tag = "5")]
    pub opus_v1: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct AudioListen {
    #[prost(bool, tag = "1")]
    pub enabled: bool,
    #[prost(uint64, tag = "2")]
    pub generation: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct AudioState {
    /// Generation 0 with NoDevice reports stalled capture cleanup before a sound re-grant.
    #[prost(uint64, tag = "1")]
    pub generation: u64,
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    #[prost(enumeration = "AudioStatus", tag = "3")]
    pub status: i32,
    /// A Paused host cannot currently verify the desktop lock state and will check again.
    #[prost(bool, tag = "4")]
    pub lock_state_unknown: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Enumeration)]
#[repr(i32)]
pub enum AudioStatus {
    Unknown = 0,
    Playing = 1,
    Stopped = 2,
    Busy = 3,
    NoDevice = 4,
    Denied = 5,
    Congested = 6,
    Paused = 7,
}

/// rc-auth 의 불투명 bytes
#[derive(Clone, PartialEq, Message)]
pub struct AuthStep {
    #[prost(bytes = "vec", tag = "1")]
    pub payload: Vec<u8>,
}

/// 실패 사유 구분 없음
#[derive(Clone, PartialEq, Message)]
pub struct AuthResult {
    #[prost(bool, tag = "1")]
    pub ok: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct ConsentPending {
    #[prost(uint32, tag = "1")]
    pub expires_in_ms: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Display {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(uint32, tag = "2")]
    pub width: u32,
    #[prost(uint32, tag = "3")]
    pub height: u32,
    #[prost(int32, tag = "4")]
    pub x: i32,
    #[prost(int32, tag = "5")]
    pub y: i32,
    #[prost(uint32, tag = "6")]
    pub scale_milli: u32,
    #[prost(bool, tag = "7")]
    pub primary: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Enumeration)]
#[repr(i32)]
pub enum HostKeyboard {
    Unspecified = 0,
    Mac = 1,
    WindowsLinux = 2,
}

impl From<rc_core::KeyboardFamily> for HostKeyboard {
    fn from(family: rc_core::KeyboardFamily) -> Self {
        match family {
            rc_core::KeyboardFamily::Mac => Self::Mac,
            rc_core::KeyboardFamily::WindowsLinux => Self::WindowsLinux,
        }
    }
}

impl HostKeyboard {
    pub fn family(self) -> Option<rc_core::KeyboardFamily> {
        match self {
            Self::Unspecified => None,
            Self::Mac => Some(rc_core::KeyboardFamily::Mac),
            Self::WindowsLinux => Some(rc_core::KeyboardFamily::WindowsLinux),
        }
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct SessionGrant {
    #[prost(uint32, tag = "1")]
    pub permissions: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub session_id: Vec<u8>, // 정확히 16
    #[prost(string, tag = "3")]
    pub host_label: String,
    #[prost(message, repeated, tag = "4")]
    pub displays: Vec<Display>, // ≤ 16
    #[prost(uint32, tag = "5")]
    pub active_display: u32,
    /// B10-VP9: exactly the codec the host picked (older hosts: [H264]).
    #[prost(enumeration = "CodecId", repeated, tag = "6")]
    pub codecs: Vec<i32>,
    /// B6-SECDESK: this session sees the host's secure desktop (sign-in, lock screen, UAC) and
    /// may send `SecureAttention`. Older hosts leave it false.
    #[prost(bool, tag = "7")]
    pub secure_desktop: bool,
    /// Both sides sync clipboard images: the host takes them and the viewer offered
    /// `ClientHello.clip_image`. Older hosts leave it false: the viewer sends text only.
    #[prost(bool, tag = "8")]
    pub clip_image: bool,
    /// The device id of the Windows sign-in service on this machine (32 bytes; empty = none or
    /// an older host): the viewer expects that key at the service's port instead of trusting
    /// whatever answers there first. Ignored when the viewer already remembers a key there.
    #[prost(bytes = "vec", tag = "9")]
    pub service_host: Vec<u8>,
    /// Both sides sync clipboard file lists (`ClientHello.clip_files` and host support). Older
    /// hosts leave it false: text/PNG only.
    #[prost(bool, tag = "10")]
    pub clip_files: bool,
    /// Expanded file limits and chunked clipboard manifests. Absent selects the legacy limits.
    #[prost(bool, tag = "11")]
    pub transfer_limits_v2: bool,
    #[prost(bool, tag = "12")]
    pub screen_drop: bool,
    /// Service accepts explicit screen drops only. Suppress ordinary clipboard polling and file offers.
    #[prost(bool, tag = "13")]
    pub screen_drop_only: bool,
    #[prost(bool, tag = "14")]
    pub capture_preferences: bool,
    /// A hint for viewer shortcut translation. Older hosts omit it.
    #[prost(enumeration = "HostKeyboard", optional, tag = "15")]
    pub host_keyboard: Option<i32>,
}

/// Ctrl+Alt+Del (the secure attention sequence). No fields.
#[derive(Clone, PartialEq, Message)]
pub struct SecureAttention {}

#[derive(Clone, PartialEq, Message)]
pub struct Bye {
    #[prost(enumeration = "ByeReason", tag = "1")]
    pub reason: i32,
    #[prost(uint32, tag = "2")]
    pub retry_after_ms: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct DisplayList {
    #[prost(message, repeated, tag = "1")]
    pub displays: Vec<Display>,
    #[prost(uint32, tag = "2")]
    pub active: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct SelectDisplay {
    #[prost(uint32, tag = "1")]
    pub display: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct VideoPrefs {
    #[prost(uint32, tag = "1")]
    pub max_width: u32,
    #[prost(uint32, tag = "2")]
    pub max_height: u32,
    #[prost(uint32, tag = "3")]
    pub max_fps: u32,
    #[prost(uint32, tag = "4")]
    pub quality: u32, // QualityPreset 숫자
}

/// 250 ms 마다
#[derive(Clone, PartialEq, Message)]
pub struct VideoFeedback {
    #[prost(uint64, tag = "1")]
    pub last_seq: u64,
    #[prost(uint32, tag = "2")]
    pub decode_us: u32,
    /// frames lost or undecodable since the previous VideoFeedback (per interval, not cumulative)
    #[prost(uint32, tag = "3")]
    pub dropped: u32,
    #[prost(uint32, tag = "4")]
    pub queue_ms: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct RequestKeyframe {}

/// viewer→host 확대 요청
#[derive(Clone, PartialEq, Message)]
pub struct PermissionRequest {
    #[prost(uint32, tag = "1")]
    pub permissions: u32,
}

/// host→viewer 현재 grant 전체
#[derive(Clone, PartialEq, Message)]
pub struct PermissionChange {
    #[prost(uint32, tag = "1")]
    pub permissions: u32,
}

/// code: 1 INPUT_PAUSED, 2 CAPTURE_PAUSED(잠금·UAC), 3 DISPLAY_REMOVED, 4 HOST_PERMISSION_MISSING,
/// 5 NO_DISPLAY (`notice_code`)
#[derive(Clone, PartialEq, Message)]
pub struct Notice {
    #[prost(uint32, tag = "1")]
    pub code: u32,
    #[prost(string, tag = "2")]
    pub text: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Ping {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(uint64, tag = "2")]
    pub t_us: u64,
}

/// t_us echo
#[derive(Clone, PartialEq, Message)]
pub struct Pong {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(uint64, tag = "2")]
    pub t_us: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct InputMsg {
    #[prost(uint64, tag = "1")]
    pub seq: u64, // 1 부터 증가, 역행·중복 = 폐기
    #[prost(oneof = "input_msg::Ev", tags = "2, 3, 4, 5, 6, 7")]
    pub ev: Option<input_msg::Ev>,
}

pub mod input_msg {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Ev {
        #[prost(message, tag = "2")]
        PointerAbs(super::PointerAbs),
        #[prost(message, tag = "3")]
        Button(super::Button),
        #[prost(message, tag = "4")]
        Scroll(super::Scroll),
        #[prost(message, tag = "5")]
        Key(super::Key),
        #[prost(string, tag = "6")]
        Text(String),
        #[prost(message, tag = "7")]
        ReleaseAll(super::ReleaseAll),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct PointerAbs {
    #[prost(uint32, tag = "1")]
    pub display: u32,
    #[prost(uint32, tag = "2")]
    pub x: u32,
    #[prost(uint32, tag = "3")]
    pub y: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Button {
    #[prost(uint32, tag = "1")]
    pub button: u32,
    #[prost(bool, tag = "2")]
    pub down: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct Scroll {
    #[prost(sint32, tag = "1")]
    pub dx: i32,
    #[prost(sint32, tag = "2")]
    pub dy: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Key {
    #[prost(uint32, tag = "1")]
    pub usage: u32,
    #[prost(bool, tag = "2")]
    pub down: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct ReleaseAll {}

// ── M4 data (schema frozen at M4 start, plan §4.2 table)
// Clipboard stream (kind 5, uni, sender → receiver, one per change):
//   preface | frame(ClipboardText) | FIN.  text ≤ limits::CLIPBOARD_BYTES UTF-8.
// File stream (kind 6, uni, sender → receiver, one per accepted offer):
//   preface | frame(FileData) | raw bytes offset..size | FIN.
// Control: sender FileOffer → receiver FileAccept{offset} (or FileCancel) → stream → receiver FileDone.
// FileCancel from either side at any time. Ids are chosen by the sender: viewer odd, host even.

#[derive(Clone, PartialEq, Message)]
pub struct ClipboardText {
    #[prost(string, tag = "1")]
    pub text: String,
    /// Shared with ClipboardImage.seq, per direction, from 1; only between image-capable peers
    /// (0 = unset: older peers neither send nor read it). The receiver drops one older than the
    /// newest it received (a text can overtake a big image).
    #[prost(uint64, tag = "2")]
    pub seq: u64,
}

// ClipboardImage stream (kind 7, same shape as kind 5, only when the grant has clip_image):
//   preface | frame(ClipboardImage) | FIN.  png ≤ limits::CLIPBOARD_IMAGE_BYTES,
//   width × height ≤ limits::CLIPBOARD_IMAGE_PIXELS (checked from the header before decoding).
#[derive(Clone, PartialEq, Message)]
pub struct ClipboardImage {
    #[prost(bytes = "vec", tag = "1")]
    pub png: Vec<u8>,
    /// See ClipboardText.seq.
    #[prost(uint64, tag = "2")]
    pub seq: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ClipboardFiles {
    /// Shared with ClipboardText.seq and ClipboardImage.seq (newest wins).
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    /// Top-level entry names placed on the OS clipboard once staged.
    #[prost(string, repeated, tag = "2")]
    pub roots: Vec<String>,
    /// Every directory in the batch as a '/'-separated relative path (preserves empty folders).
    #[prost(string, repeated, tag = "3")]
    pub dirs: Vec<String>,
    /// Regular files to follow as `FileOffer`s with `clip_seq == seq`.
    #[prost(uint32, tag = "4")]
    pub files: u32,
    /// Total byte size of the `files` regular files.
    #[prost(uint64, tag = "5")]
    pub bytes: u64,
    /// Viewer-to-host only. Absent for a regular clipboard copy.
    #[prost(message, optional, tag = "6")]
    pub drop_at: Option<DropAt>,
}

/// Sender aborted an active `ClipboardFiles` batch (e.g. before its `FileOffer`s went out).
#[derive(Clone, PartialEq, Message)]
pub struct ClipboardFilesCancel {
    #[prost(uint64, tag = "1")]
    pub seq: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct FileOffer {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(string, tag = "2")]
    pub name: String, // file name (or relative path when clip_seq != 0); receiver sanitizes again
    #[prost(uint64, tag = "3")]
    pub size: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub blake3: Vec<u8>, // 정확히 32, whole file
    /// Folder transfer: this file's path "root/sub/name" ('/' only); the receiver sanitizes every
    /// component and saves under a new folder of its own for `folder`. Empty = a single file.
    /// Older receivers ignore it and save `name` flat in their receive folder.
    #[prost(string, tag = "5")]
    pub path: String,
    /// The sender's id for one sent folder (nonzero with `path`): its files share one root folder.
    #[prost(uint32, tag = "6")]
    pub folder: u32,
    /// Nonzero = file belongs to `ClipboardFiles { seq: clip_seq }` (`name` is its relative path).
    /// 0 = ordinary panel/banner transfer.
    #[prost(uint64, tag = "7")]
    pub clip_seq: u64,
}

/// offset = bytes of a matching partial file the receiver already has (resume), else 0.
#[derive(Clone, PartialEq, Message)]
pub struct FileAccept {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(uint64, tag = "2")]
    pub offset: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct FileCancel {
    #[prost(uint32, tag = "1")]
    pub id: u32,
}

/// ok = the received file matched its BLAKE3 and was saved.
#[derive(Clone, PartialEq, Message)]
pub struct FileDone {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(bool, tag = "2")]
    pub ok: bool,
}

/// First frame of a File stream.
#[derive(Clone, PartialEq, Message)]
pub struct FileData {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(uint64, tag = "2")]
    pub offset: u64,
}

/// Consecutive pieces of one large clipboard manifest. Only the final piece carries the manifest header.
#[derive(Clone, PartialEq, Message)]
pub struct ClipboardDirs {
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    #[prost(uint32, tag = "2")]
    pub offset: u32,
    #[prost(string, repeated, tag = "3")]
    pub dirs: Vec<String>,
    #[prost(message, optional, tag = "4")]
    pub manifest: Option<ClipboardFiles>,
}

#[derive(Clone, Copy, PartialEq, Message)]
pub struct DropAt {
    #[prost(uint32, tag = "1")]
    pub display: u32,
    #[prost(uint32, tag = "2")]
    pub x: u32,
    #[prost(uint32, tag = "3")]
    pub y: u32,
}

#[derive(Clone, Copy, PartialEq, Message)]
pub struct DropBegin {
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    #[prost(message, optional, tag = "2")]
    pub at: Option<DropAt>,
}
