//! Wire schema (prost derive, no `.proto`), framing, preface, video header, probe packet, limits (plan §4.2).

mod audio;
mod clipboard;
pub use audio::*;
mod convert;
mod cursor;
mod msg;
pub mod probe;
mod video;

pub use clipboard::*;
pub use convert::*;
pub use cursor::*;
pub use msg::*;
pub use video::*;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const ALPN: &[u8] = b"rc/1";
pub const PROTO_VERSION: u32 = 1;
/// Exclusive ClientHello version for an admission-only sign-in service check.
/// The high bit distinguishes check versions from session protocol versions.
pub const SERVICE_CHECK_VERSION: u32 = 0x8000_0001;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamKind {
    Control = 1,
    Input = 2,
    Video = 3,
    Cursor = 4,
    Clipboard = 5,
    File = 6,
    /// Clipboard image (PNG). Sent only to a peer that announced `clip_image`; older peers
    /// reset it as an unknown kind.
    ClipboardImage = 7,
}

/// 모든 stream 의 첫 4 bytes = "RC" | kind | version(1)
pub fn preface(kind: StreamKind) -> [u8; 4] {
    [b'R', b'C', kind as u8, 1]
}

/// magic·version 불일치 = BadPreface, 1..=7 밖 = UnknownKind
pub fn parse_preface(b: [u8; 4]) -> Result<StreamKind, ProtoError> {
    let [b'R', b'C', kind, 1] = b else {
        return Err(ProtoError::BadPreface);
    };
    Ok(match kind {
        1 => StreamKind::Control,
        2 => StreamKind::Input,
        3 => StreamKind::Video,
        4 => StreamKind::Cursor,
        5 => StreamKind::Clipboard,
        6 => StreamKind::File,
        7 => StreamKind::ClipboardImage,
        k => return Err(ProtoError::UnknownKind(k)),
    })
}

pub mod limits {
    use std::time::Duration;
    pub const PREAUTH_MSG: usize = 4 * 1024;
    pub const CONTROL_MSG: usize = 1024 * 1024;
    pub const INPUT_MSG: usize = 4 * 1024;
    pub const VIDEO_PAYLOAD: usize = 8 * 1024 * 1024;
    pub const LABEL_CHARS: usize = 64;
    /// B5-HEADLESS: Notice text shown by the viewer (a 64-char cap cut sentences mid-word).
    pub const NOTICE_CHARS: usize = 256;
    pub const TEXT_INPUT_BYTES: usize = 1024;
    pub const MAX_DISPLAYS: usize = 16;
    pub const MAX_PREAUTH_CONNS: usize = 4;
    pub const MAX_WIDTH: u32 = 3840;
    pub const MAX_HEIGHT: u32 = 2160;
    pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    pub const CONSENT_TIMEOUT: Duration = Duration::from_secs(60);
    pub const PING_INTERVAL: Duration = Duration::from_secs(2);
    pub const PEER_TIMEOUT: Duration = Duration::from_secs(6);
    pub const VIDEO_IN_FLIGHT: usize = 2;
    pub const VIDEO_DEADLINE: Duration = Duration::from_millis(150);
    pub const REORDER_WINDOW: Duration = Duration::from_millis(100);
    pub const KEYFRAME_REQ_MIN_INTERVAL: Duration = Duration::from_millis(500);
    pub const FEEDBACK_INTERVAL: Duration = Duration::from_millis(250);
    // M4 data (plan decision #25: clipboard text 1 MiB; the file numbers are not in the plan)
    pub const CLIPBOARD_BYTES: usize = 1024 * 1024;
    /// ClipboardText frame: text + prost overhead.
    pub const CLIPBOARD_MSG: usize = CLIPBOARD_BYTES + 16;
    /// Clipboard image, PNG bytes. Checked before decoding, like the pixel count.
    pub const CLIPBOARD_IMAGE_BYTES: usize = 16 * 1024 * 1024;
    /// ClipboardImage frame: PNG + prost overhead.
    pub const CLIPBOARD_IMAGE_MSG: usize = CLIPBOARD_IMAGE_BYTES + 16;
    /// width × height from the PNG header (8K UHD; RGBA ≈ 133 MB): decompression-bomb guard.
    pub const CLIPBOARD_IMAGE_PIXELS: u64 = 7680 * 4320;
    /// Reading one image stream (16 MiB needs ~30 s at 5 Mbit/s).
    pub const CLIPBOARD_IMAGE_TIMEOUT: Duration = Duration::from_secs(60);
    pub const FILE_DATA_MSG: usize = 64;
    pub const FILE_MAX_BYTES: u64 = 64 * 1024 * 1024 * 1024;
    /// File name after sanitizing, UTF-8 bytes (leaves room for the partial-file suffix in 255).
    pub const FILE_NAME_BYTES: usize = 200;
    /// Unfinished transfers per direction per session.
    pub const MAX_TRANSFERS: usize = 16;
    /// Folder transfer, per sent folder: files, bytes, path ("root/sub/name") bytes and
    /// components. The sender refuses a larger folder up front (counting its subfolders as
    /// files too); the receiver checks every offer.
    pub const FOLDER_MAX_FILES: u64 = 1_000_000;
    pub const FOLDER_MAX_BYTES: u64 = FILE_MAX_BYTES;
    pub const FOLDER_PATH_BYTES: usize = 1024;
    pub const FOLDER_MAX_DEPTH: usize = 32;
    /// Root folders one session may create in the receive folder.
    pub const MAX_FOLDERS: usize = 64;
    /// Clipboard file batch limits (per copy).
    pub const CLIP_FILES_MAX_ROOTS: usize = 1024;
    pub const CLIP_FILES_MAX_ENTRIES: usize = 1_000_000;
    pub const CLIP_FILES_MAX_DEPTH: usize = 32;
    pub const CLIP_FILES_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;
    pub const CLIP_FILES_PATH_BYTES: usize = 4096;
    /// Aggregate path bytes per queued batch, independent of payload bytes and entry count.
    pub const TRANSFER_PATH_BUDGET: usize = 64 * 1024 * 1024;
    /// Aggregate staging quota (active reservations + retained published batches) per staging dir.
    pub const CLIP_STAGE_QUOTA_BYTES: u64 = 8 * 1024 * 1024 * 1024;
    /// Receiver idle deadline without accepted offers or byte progress on a pending batch.
    pub const CLIP_FILES_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
}

pub mod close_code {
    pub const NORMAL: u32 = 0;
    pub const PROTOCOL: u32 = 1;
    pub const AUTH: u32 = 2;
    pub const POLICY: u32 = 3;
    pub const TIMEOUT: u32 = 4;
    pub const SHUTDOWN: u32 = 5;
}

pub mod reset_code {
    pub const VIDEO_DEADLINE: u32 = 0x10;
    pub const REVOKED: u32 = 0x11;
    pub const UNKNOWN_KIND: u32 = 0x12;
}

/// Notice.code values (msg.rs lists 1–4).
pub mod notice_code {
    /// Capture paused: the host shows a secure screen (lock screen, UAC) or capture failed.
    pub const CAPTURE_PAUSED: u32 = 2;
    /// B5-HEADLESS: the host has no monitor attached; it keeps retrying capture.
    pub const NO_DISPLAY: u32 = 5;
    /// Clipboard file selection on the host exceeded batch limits; nothing was sent.
    pub const CLIP_FILES_OVER_LIMIT: u32 = 6;
    pub const SESSION_FILE_LIMIT: u32 = 9;
    pub const DROP_UNAVAILABLE: u32 = 8;
    pub const DROP_CLIPBOARD_ONLY: u32 = 7;
}

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("message too large: {len} > {max}")]
    TooLarge { len: usize, max: usize },
    #[error("decode: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("bad preface")]
    BadPreface,
    #[error("unknown stream kind {0}")]
    UnknownKind(u8),
    #[error("bad video header: {0}")]
    BadVideoHeader(&'static str),
    #[error("invalid field: {0}")]
    Invalid(&'static str),
    #[error("unexpected message: {0}")]
    Unexpected(&'static str),
}

/// `u32 LE 길이 | body`. 길이 > max 이면 할당·읽기 전에 Err(TooLarge). 길이 prefix 전 EOF = Ok(None).
pub async fn read_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
) -> Result<Option<bytes::Bytes>, ProtoError> {
    let mut len = [0u8; 4];
    // Clean EOF only before the first prefix byte; EOF inside the prefix is an error.
    if r.read(&mut len[..1]).await? == 0 {
        return Ok(None);
    }
    r.read_exact(&mut len[1..]).await?;
    let len = u32::from_le_bytes(len) as usize;
    if len > max {
        return Err(ProtoError::TooLarge { len, max });
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(Some(body.into()))
}

pub async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    body: &[u8],
) -> Result<(), ProtoError> {
    let len = u32::try_from(body.len()).map_err(|_| ProtoError::TooLarge {
        len: body.len(),
        max: u32::MAX as usize,
    })?;
    w.write_all(&len.to_le_bytes()).await?;
    w.write_all(body).await?;
    Ok(())
}

pub fn encode<M: prost::Message>(m: &M) -> Vec<u8> {
    m.encode_to_vec()
}

pub fn decode<M: prost::Message + Default>(b: &[u8]) -> Result<M, ProtoError> {
    Ok(M::decode(b)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_drop_round_trip_and_legacy_absence() {
        let at = rc_core::DropPoint {
            display: 3,
            x: 65535,
            y: 1234,
        };
        let manifest = ClipboardFiles {
            seq: 9,
            drop_at: Some(at.into()),
            ..Default::default()
        };
        let wire = decode::<ClipboardFiles>(&encode(&manifest)).unwrap();
        assert_eq!(wire.drop_at.unwrap().try_into(), Ok(at));
        // Original ClipboardFiles containing only field 1 (seq).
        assert_eq!(
            decode::<ClipboardFiles>(&[0x08, 0x09]).unwrap().drop_at,
            None
        );
        let legacy = decode::<SessionGrant>(&[]).unwrap();
        assert!(!legacy.screen_drop && !legacy.screen_drop_only);
        assert!(
            rc_core::DropPoint::try_from(DropAt {
                x: 65536,
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn host_keyboard_is_compatible_with_legacy_grants_in_both_directions() {
        #[derive(Clone, PartialEq, prost::Message)]
        struct LegacyGrant {
            #[prost(uint32, tag = "1")]
            permissions: u32,
            #[prost(bytes = "vec", tag = "2")]
            session_id: Vec<u8>,
            #[prost(bool, tag = "14")]
            capture_preferences: bool,
        }

        let legacy = LegacyGrant {
            permissions: 3,
            session_id: vec![2; 16],
            capture_preferences: true,
        };
        let mut current: SessionGrant = decode(&encode(&legacy)).unwrap();
        assert_eq!(current.host_keyboard, None);
        assert_eq!(current.host_keyboard().family(), None);
        for kind in [
            HostKeyboard::Mac as i32,
            HostKeyboard::WindowsLinux as i32,
            99,
        ] {
            current.host_keyboard = Some(kind);
            let wire = encode(&current);
            assert_eq!(decode::<LegacyGrant>(&wire).unwrap(), legacy);
            let read = decode::<SessionGrant>(&wire).unwrap();
            assert_eq!(read.host_keyboard, Some(kind));
            assert_eq!(
                read.host_keyboard().family(),
                match kind {
                    1 => Some(rc_core::KeyboardFamily::Mac),
                    2 => Some(rc_core::KeyboardFamily::WindowsLinux),
                    _ => None,
                }
            );
        }
    }

    #[test]
    fn preface_golden() {
        assert_eq!(preface(StreamKind::Control), *b"RC\x01\x01");
        assert_eq!(preface(StreamKind::Video), [0x52, 0x43, 0x03, 0x01]);
        for k in [
            StreamKind::Control,
            StreamKind::Input,
            StreamKind::Video,
            StreamKind::Cursor,
            StreamKind::Clipboard,
            StreamKind::File,
            StreamKind::ClipboardImage,
        ] {
            assert_eq!(parse_preface(preface(k)).unwrap(), k);
        }
        assert!(matches!(
            parse_preface(*b"RC\x08\x01"),
            Err(ProtoError::UnknownKind(8))
        ));
        assert!(matches!(
            parse_preface(*b"RC\x00\x01"),
            Err(ProtoError::UnknownKind(0))
        ));
        assert!(matches!(
            parse_preface(*b"RC\x01\x02"),
            Err(ProtoError::BadPreface)
        ));
        assert!(matches!(
            parse_preface(*b"rc\x01\x01"),
            Err(ProtoError::BadPreface)
        ));
    }

    #[tokio::test]
    async fn frame_eof_and_limits() {
        // EOF before prefix = None
        assert!(read_frame(&mut &b""[..], 16).await.unwrap().is_none());
        // EOF inside prefix = Io error
        assert!(matches!(
            read_frame(&mut &[1u8, 0][..], 16).await,
            Err(ProtoError::Io(_))
        ));
        // EOF inside body = Io error
        assert!(matches!(
            read_frame(&mut &[3u8, 0, 0, 0, 9][..], 16).await,
            Err(ProtoError::Io(_))
        ));
        // over limit rejected from the prefix alone (no body present, so nothing was read or allocated)
        let r = read_frame(&mut &u32::MAX.to_le_bytes()[..], limits::PREAUTH_MSG).await;
        assert!(
            matches!(r, Err(ProtoError::TooLarge { len, max }) if len == u32::MAX as usize && max == 4096)
        );
        let r = read_frame(&mut &4097u32.to_le_bytes()[..], limits::PREAUTH_MSG).await;
        assert!(matches!(r, Err(ProtoError::TooLarge { len: 4097, .. })));
        // exactly max is fine, empty body is fine
        let mut buf = Vec::new();
        write_frame(&mut buf, &[7; 16]).await.unwrap();
        write_frame(&mut buf, &[]).await.unwrap();
        let mut r = &buf[..];
        assert_eq!(read_frame(&mut r, 16).await.unwrap().unwrap(), &[7; 16][..]);
        assert_eq!(read_frame(&mut r, 16).await.unwrap().unwrap(), &[][..]);
        assert!(read_frame(&mut r, 16).await.unwrap().is_none());
    }

    proptest::proptest! {
        #[test]
        fn frame_round_trip(bodies in proptest::collection::vec(proptest::collection::vec(proptest::num::u8::ANY, 0..2048), 0..8)) {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let mut buf = Vec::new();
                for b in &bodies {
                    write_frame(&mut buf, b).await.unwrap();
                }
                let mut r = &buf[..];
                for b in &bodies {
                    let got = read_frame(&mut r, 2048).await.unwrap().unwrap();
                    assert_eq!(&got[..], &b[..]);
                }
                assert!(read_frame(&mut r, 2048).await.unwrap().is_none());
            });
        }
    }
}

#[cfg(test)]
mod data_tests {
    use super::*;
    use control::Body;

    fn rt(b: Body) {
        let m = Control { body: Some(b) };
        assert_eq!(decode::<Control>(&encode(&m)).unwrap(), m);
    }

    #[test]
    fn data_messages_round_trip() {
        rt(Body::FileOffer(FileOffer {
            id: 3,
            name: "보고서 (1).pdf".into(),
            size: 1 << 40,
            blake3: vec![7; 32],
            path: "사진/2024/보고서 (1).pdf".into(),
            folder: 5,
            clip_seq: 9,
        }));
        rt(Body::ClipboardFiles(ClipboardFiles {
            drop_at: None,
            seq: 42,
            roots: vec!["보고서.pdf".into(), "사진".into()],
            dirs: vec!["사진".into(), "사진/빈폴더".into()],
            files: 1,
            bytes: 1234,
        }));
        rt(Body::ClipboardFilesCancel(ClipboardFilesCancel { seq: 42 }));
        rt(Body::FileAccept(FileAccept {
            id: 4,
            offset: 12345,
        }));
        rt(Body::FileCancel(FileCancel { id: u32::MAX }));
        rt(Body::FileDone(FileDone { id: 1, ok: true }));
        let d = FileData { id: 9, offset: 7 };
        assert_eq!(decode::<FileData>(&encode(&d)).unwrap(), d);
        let max = FileData {
            id: u32::MAX,
            offset: u64::MAX,
        };
        assert!(encode(&max).len() <= limits::FILE_DATA_MSG);
        let c = ClipboardText {
            text: "x".repeat(limits::CLIPBOARD_BYTES),
            seq: u64::MAX,
        };
        let b = encode(&c);
        assert!(b.len() <= limits::CLIPBOARD_MSG);
        assert_eq!(decode::<ClipboardText>(&b).unwrap(), c);
        let i = ClipboardImage {
            png: vec![0; limits::CLIPBOARD_IMAGE_BYTES],
            seq: u64::MAX,
        };
        assert!(encode(&i).len() <= limits::CLIPBOARD_IMAGE_MSG);
        // invalid UTF-8 in a string field is a decode error, not a lossy string
        assert!(decode::<ClipboardText>(&[0x0a, 0x02, 0xff, 0xfe]).is_err());
    }

    #[test]
    fn unknown_control_tag_is_none_for_old_peers() {
        // tag 51, length-delimited, empty: a newer peer's message decodes as `body: None`
        assert_eq!(decode::<Control>(&[0x9a, 0x03, 0x00]).unwrap().body, None);
    }
}
