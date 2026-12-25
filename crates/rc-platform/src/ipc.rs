//! Service ⇄ agent and admin ⇄ service pipe messages (B6-SECDESK). Same framing as the wire
//! (`u32 LE length | protobuf`, rc-proto), local only: never versioned against other builds (the
//! service and the agent are the same exe). Never reuse a field number.

use prost::{Message, Oneof};
use rc_core::{
    DeviceId, DisplayId, EncodedPacket, MediaError, PathKind, Permissions, SessionId, SessionInfo,
};
use rc_proto::ProtoError;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::{Zeroize, Zeroizing};

/// Largest pipe message: one encoded frame plus fields.
pub const MAX_MSG: usize = rc_proto::limits::VIDEO_PAYLOAD + 1024;
/// Admin requests carry a password only.
pub const MAX_ADMIN_MSG: usize = 4 * 1024;

#[derive(Clone, PartialEq, Message)]
pub struct Empty {}

/// Service → agent. `id` != 0 asks for a reply carrying the same id.
#[derive(Clone, PartialEq, Message)]
pub struct ToAgent {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(
        oneof = "to_agent::Msg",
        tags = "2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15"
    )]
    pub msg: Option<to_agent::Msg>,
}

pub mod to_agent {
    use super::*;
    #[derive(Clone, PartialEq, Oneof)]
    pub enum Msg {
        #[prost(message, tag = "2")]
        Displays(Empty),
        #[prost(message, tag = "3")]
        StartVideo(StartVideo),
        #[prost(message, tag = "4")]
        VideoCtl(VideoCtl),
        #[prost(message, tag = "5")]
        Input(rc_proto::InputMsg),
        #[prost(message, tag = "6")]
        ReleaseAll(Empty),
        /// Follow the input desktop onto the secure desktop (policy decided by the service).
        #[prost(bool, tag = "7")]
        Follow(bool),
        /// Banner rows (sent every second while a session runs).
        #[prost(message, tag = "8")]
        Sessions(Sessions),
        #[prost(message, tag = "9")]
        InputSupported(InputProbe),
        #[prost(message, tag = "10")]
        BeginDrop(DropRequest),
        #[prost(message, tag = "11")]
        ClickDrop(DropRequest),
        #[prost(uint64, tag = "12")]
        PasteDrop(u64),
        #[prost(uint64, tag = "15")]
        CancelDrop(u64),
        #[prost(message, tag = "13")]
        DropClipboardSnapshot(Empty),
        #[prost(message, tag = "14")]
        PublishDropFiles(PublishDropFiles),
    }
}

/// Older agents see the original empty probe and answer Supported(bool).
#[derive(Clone, PartialEq, Message)]
pub struct InputProbe {
    #[prost(bool, tag = "1")]
    pub capabilities: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct InputCapabilities {
    #[prost(bool, tag = "1")]
    pub input: bool,
    #[prost(bool, tag = "2")]
    pub guarded_drop: bool,
}

#[derive(Clone, Copy, PartialEq, Message)]
pub struct DropClipboardStamp {
    #[prost(uint64, tag = "1")]
    pub logon: u64,
    #[prost(uint32, tag = "2")]
    pub sequence: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PublishDropFiles {
    #[prost(message, optional, tag = "1")]
    pub expected: Option<DropClipboardStamp>,
    #[prost(string, repeated, tag = "2")]
    pub paths: Vec<String>,
}

/// The service allocates a unique token. The associated native target and physical-input
/// snapshot stay with the agent which captured them, and are lost when its pipe closes.
#[derive(Clone, PartialEq, Message)]
pub struct DropRequest {
    #[prost(uint64, tag = "1")]
    pub token: u64,
    #[prost(message, optional, tag = "2")]
    pub at: Option<rc_proto::DropAt>,
}

#[derive(Clone, PartialEq, Message)]
pub struct StartVideo {
    #[prost(uint32, tag = "1")]
    pub display: u32,
    #[prost(uint32, tag = "2")]
    pub max_width: u32,
    #[prost(uint32, tag = "3")]
    pub max_height: u32,
    #[prost(uint32, tag = "4")]
    pub fps: u32,
    #[prost(uint32, tag = "5")]
    pub bitrate_bps: u32,
    /// B10-VP9: rc_core::Codec number (CodecId); same exe on both ends.
    #[prost(uint32, tag = "6")]
    pub codec: u32,
}

/// kind: 1 SetRate, 2 ForceKeyframe, 3 Stop.
#[derive(Clone, PartialEq, Message)]
pub struct VideoCtl {
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(uint32, tag = "2")]
    pub bitrate_bps: u32,
    #[prost(uint32, tag = "3")]
    pub fps: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Sessions {
    #[prost(message, repeated, tag = "1")]
    pub sessions: Vec<Session>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Session {
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>, // 16
    #[prost(bytes = "vec", tag = "2")]
    pub peer: Vec<u8>, // 32
    #[prost(string, tag = "3")]
    pub label: String,
    #[prost(uint32, tag = "4")]
    pub permissions: u32,
    #[prost(uint32, tag = "5")]
    pub path: u32,
    #[prost(uint64, tag = "6")]
    pub elapsed_ms: u64,
    #[prost(bool, tag = "7")]
    pub input_paused: bool,
}

/// Agent → service. `id` = the request this answers (0 = unsolicited).
#[derive(Clone, PartialEq, Message)]
pub struct FromAgent {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(oneof = "from_agent::Msg", tags = "2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12")]
    pub msg: Option<from_agent::Msg>,
}

pub mod from_agent {
    use super::*;
    #[derive(Clone, PartialEq, Oneof)]
    pub enum Msg {
        #[prost(message, tag = "2")]
        Displays(rc_proto::DisplayList),
        #[prost(message, tag = "3")]
        Error(Error),
        /// start_video ok; `true` = the cursor comes as Cursor messages.
        #[prost(bool, tag = "4")]
        Started(bool),
        #[prost(message, tag = "5")]
        Packet(Packet),
        /// The video started last ended (capture lost); the service ends its stream too.
        #[prost(message, tag = "6")]
        VideoEnded(Empty),
        #[prost(message, tag = "7")]
        Platform(Platform),
        #[prost(message, tag = "8")]
        Cursor(rc_proto::CursorMsg),
        /// The banner's buttons (pause input / end); the service allows only those.
        #[prost(message, tag = "9")]
        Command(Command),
        #[prost(bool, tag = "10")]
        Supported(bool),
        #[prost(message, tag = "11")]
        InputCapabilities(InputCapabilities),
        #[prost(message, tag = "12")]
        DropClipboardStamp(DropClipboardStamp),
    }
}

/// kind: 1 NoDisplay, 2 NoSuchDisplay(display), 3 Unavailable, else Os.
#[derive(Clone, PartialEq, Message)]
pub struct Error {
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(string, tag = "2")]
    pub text: String,
    #[prost(uint32, tag = "3")]
    pub display: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Packet {
    #[prost(uint32, tag = "1")]
    pub display: u32,
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    #[prost(uint64, tag = "3")]
    pub capture_ts_us: u64,
    #[prost(bool, tag = "4")]
    pub keyframe: bool,
    #[prost(uint32, tag = "5")]
    pub width: u32,
    #[prost(uint32, tag = "6")]
    pub height: u32,
    #[prost(bytes = "bytes", tag = "7")]
    pub data: bytes::Bytes,
    #[prost(uint32, tag = "8")]
    pub codec: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Platform {
    #[prost(bool, tag = "1")]
    pub secure_desktop: bool,
    #[prost(uint64, tag = "2")]
    pub input_blocked: u64,
}

/// kind: 1 pause input, 2 resume input, 3 end session.
#[derive(Clone, PartialEq, Message)]
pub struct Command {
    #[prost(bytes = "vec", tag = "1")]
    pub session: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub kind: u32,
}

/// Elevated CLI → service (admin pipe): turn the service's unattended access on with this
/// password, turn it off, or manage signed updates.
#[derive(Clone, PartialEq, Message)]
pub struct AdminRequest {
    #[prost(string, tag = "1")]
    pub password: String,
    #[prost(bool, tag = "2")]
    pub off: bool,
    #[prost(enumeration = "AdminUpdate", tag = "3")]
    pub update: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum AdminUpdate {
    Unspecified = 0,
    Install = 1,
    AutomaticOn = 2,
    AutomaticOff = 3,
}

/// B7-SECFIX: the password is wiped when the request goes (move it out with `mem::take`).
impl Drop for AdminRequest {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// Empty error = done.
#[derive(Clone, PartialEq, Message)]
pub struct AdminReply {
    #[prost(string, tag = "1")]
    pub error: String,
}

pub async fn send<W: AsyncWrite + Unpin, M: Message>(w: &mut W, m: &M) -> Result<(), ProtoError> {
    rc_proto::write_frame(w, &rc_proto::encode(m)).await
}

/// `send` for the admin pipe: the encoded password is wiped once written.
pub async fn send_admin<W: AsyncWrite + Unpin>(
    w: &mut W,
    m: &AdminRequest,
) -> Result<(), ProtoError> {
    rc_proto::write_frame(w, &Zeroizing::new(rc_proto::encode(m))).await
}

/// `recv` for the admin pipe: the frame holding the password is wiped once decoded.
pub async fn recv_admin<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Option<AdminRequest>, ProtoError> {
    let Some(b) = rc_proto::read_frame(r, MAX_ADMIN_MSG).await? else {
        return Ok(None);
    };
    let b = Zeroizing::new(Vec::from(b)); // the frame's own buffer (unique: no copy)
    rc_proto::decode(&b).map(Some)
}

/// Ok(None) = clean end of the pipe.
pub async fn recv<R: AsyncRead + Unpin, M: Message + Default>(
    r: &mut R,
    max: usize,
) -> Result<Option<M>, ProtoError> {
    match rc_proto::read_frame(r, max).await? {
        Some(b) => rc_proto::decode(&b).map(Some),
        None => Ok(None),
    }
}

pub fn error_to_wire(e: &MediaError) -> Error {
    let (kind, display) = match e {
        MediaError::NoDisplay(_) => (1, 0),
        MediaError::NoSuchDisplay(d) => (2, u32::from(*d)),
        MediaError::Unavailable(_) => (3, 0),
        _ => (0, 0),
    };
    Error {
        kind,
        text: e.to_string(),
        display,
    }
}

pub fn error_from_wire(e: &Error) -> MediaError {
    match e.kind {
        1 => MediaError::NoDisplay(e.text.clone()),
        2 => MediaError::NoSuchDisplay(DisplayId::try_from(e.display).unwrap_or(DisplayId::MAX)),
        3 => MediaError::Unavailable(e.text.clone()),
        _ => MediaError::Os(e.text.clone()),
    }
}

pub fn packet_to_wire(p: &EncodedPacket) -> Packet {
    Packet {
        display: p.display.into(),
        seq: p.seq,
        capture_ts_us: p.capture_ts_us,
        keyframe: p.keyframe,
        width: p.width.into(),
        height: p.height.into(),
        data: p.data.clone(),
        codec: p.codec as u32,
    }
}

/// None = out of range (a broken agent); the frame is dropped.
pub fn packet_from_wire(p: Packet) -> Option<EncodedPacket> {
    Some(EncodedPacket {
        display: p.display.try_into().ok()?,
        codec: rc_proto::codec_from_wire(i32::try_from(p.codec).ok()?)?,
        seq: p.seq,
        config_epoch: 0, // VideoSender numbers epochs
        capture_ts_us: p.capture_ts_us,
        keyframe: p.keyframe,
        width: p.width.try_into().ok()?,
        height: p.height.try_into().ok()?,
        data: p.data,
    })
}

fn path_to_wire(p: PathKind) -> u32 {
    match p {
        PathKind::Lan => 1,
        PathKind::Direct => 2,
        PathKind::Relay => 3,
        PathKind::Tailnet => 4,
        PathKind::Memory => 5,
    }
}

fn path_from_wire(p: u32) -> PathKind {
    match p {
        1 => PathKind::Lan,
        2 => PathKind::Direct,
        3 => PathKind::Relay,
        4 => PathKind::Tailnet,
        _ => PathKind::Memory,
    }
}

/// Banner row; the banner shows no file transfers (a service session has none).
pub fn session_to_wire(s: &SessionInfo, now: Instant) -> Session {
    Session {
        id: s.id.0.to_vec(),
        peer: s.peer.0.to_vec(),
        label: s.label.clone(),
        permissions: s.permissions.bits(),
        path: path_to_wire(s.path),
        elapsed_ms: now.saturating_duration_since(s.started_at).as_millis() as u64,
        input_paused: s.input_paused,
    }
}

pub fn session_from_wire(s: &Session, now: Instant) -> Option<SessionInfo> {
    let peer = DeviceId(s.peer.as_slice().try_into().ok()?);
    let elapsed = Duration::from_millis(s.elapsed_ms.min(u64::from(u32::MAX)));
    Some(SessionInfo {
        id: SessionId(s.id.as_slice().try_into().ok()?),
        peer,
        label: rc_proto::sanitize_label(&s.label),
        fingerprint: peer.fingerprint(),
        permissions: Permissions::from_bits_truncate(s.permissions),
        path: path_from_wire(s.path),
        started_at: now.checked_sub(elapsed).unwrap_or(now),
        input_paused: s.input_paused,
        transfers: Default::default(),
        no_display: false,
        sharing_sound: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::{Codec, DisplayInfo};

    #[tokio::test]
    async fn framing_round_trip_and_limits() {
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        let m = ToAgent {
            id: 7,
            msg: Some(to_agent::Msg::Input(rc_proto::input_from_core(
                &rc_core::InputEvent::Key {
                    usage: 4,
                    down: true,
                },
                0,
            ))),
        };
        send(&mut a, &m).await.unwrap();
        let f = ToAgent {
            id: 0,
            msg: Some(to_agent::Msg::Follow(true)),
        };
        send(&mut a, &f).await.unwrap();
        assert_eq!(recv::<_, ToAgent>(&mut b, MAX_MSG).await.unwrap(), Some(m));
        assert_eq!(recv::<_, ToAgent>(&mut b, MAX_MSG).await.unwrap(), Some(f));
        // a frame above the limit is refused before it is read
        let big = AdminRequest {
            password: "x".repeat(MAX_ADMIN_MSG),
            off: false,
            update: 0,
        };
        send(&mut a, &big).await.unwrap();
        assert!(recv_admin(&mut b).await.is_err());
        let (mut a, mut b) = tokio::io::duplex(64);
        let req = AdminRequest {
            password: "pw".into(),
            off: false,
            update: 0,
        };
        send_admin(&mut a, &req).await.unwrap();
        assert_eq!(recv_admin(&mut b).await.unwrap(), Some(req));
        // clean end
        let (mut a, mut b) = tokio::io::duplex(64);
        drop(std::mem::replace(&mut a, tokio::io::duplex(1).0));
        assert_eq!(recv::<_, FromAgent>(&mut b, MAX_MSG).await.unwrap(), None);
        // garbage is an error, not a panic
        let (mut a, mut b) = tokio::io::duplex(64);
        rc_proto::write_frame(&mut a, &[0xff, 0xff, 0xff])
            .await
            .unwrap();
        assert!(recv::<_, FromAgent>(&mut b, MAX_MSG).await.is_err());
    }

    #[test]
    fn conversions() {
        let p = EncodedPacket {
            display: 1,
            codec: Codec::Vp9,
            seq: 9,
            config_epoch: 3,
            capture_ts_us: 77,
            keyframe: true,
            width: 1920,
            height: 1080,
            data: bytes::Bytes::from_static(b"au"),
        };
        let back = packet_from_wire(packet_to_wire(&p)).unwrap();
        assert_eq!(
            (back.display, back.seq, back.width, back.height),
            (1, 9, 1920, 1080)
        );
        assert!(back.keyframe && back.data == p.data && back.config_epoch == 0);
        assert_eq!(back.codec, Codec::Vp9);
        let mut w = packet_to_wire(&p);
        w.width = 70_000;
        assert!(packet_from_wire(w).is_none(), "out of range");
        let mut w = packet_to_wire(&p);
        w.codec = 0;
        assert!(packet_from_wire(w).is_none(), "no codec");

        for e in [
            MediaError::NoDisplay("x".into()),
            MediaError::NoSuchDisplay(4),
            MediaError::Unavailable("y".into()),
            MediaError::Os("z".into()),
        ] {
            let back = error_from_wire(&error_to_wire(&e));
            assert_eq!(
                std::mem::discriminant(&back),
                std::mem::discriminant(&e),
                "{e}"
            );
        }

        let now = Instant::now();
        let s = SessionInfo {
            id: SessionId([5; 16]),
            peer: DeviceId([1; 32]),
            label: "viewer".into(),
            fingerprint: String::new(),
            permissions: Permissions::VIEW | Permissions::INPUT,
            path: PathKind::Tailnet,
            started_at: now - Duration::from_secs(65),
            input_paused: true,
            transfers: Default::default(),
            no_display: false,
            sharing_sound: false,
        };
        let back = session_from_wire(&session_to_wire(&s, now), now).unwrap();
        assert_eq!(
            (back.id, back.peer, back.permissions),
            (s.id, s.peer, s.permissions)
        );
        assert_eq!((back.path, back.input_paused), (PathKind::Tailnet, true));
        assert_eq!(back.fingerprint, s.peer.fingerprint());
        assert_eq!(now - back.started_at, Duration::from_secs(65));
        let mut bad = session_to_wire(&s, now);
        bad.id.pop();
        assert!(session_from_wire(&bad, now).is_none());

        let d = DisplayInfo {
            id: 2,
            width: 800,
            height: 600,
            x: -800,
            y: 0,
            scale_milli: 1500,
            primary: false,
        };
        let w = rc_proto::display_from_core(&d);
        assert_eq!(rc_proto::display_to_core(&w).unwrap(), d);
    }
}
