//! M3 cursor stream schema + conversion (M3-IME). Schema frozen with M3.
//! Cursor stream (kind 4, uni, host → viewer, one per video run, needs VIEW):
//!   preface | frame(CursorMsg) | frame(CursorMsg) | …   (latest state wins; no FIN while video runs)
//! `shape` is sent when it changed; the first message of a stream carries it.
use crate::{ProtoError, limits};
use prost::Message;
use rc_core::{CURSOR_MAX, CursorShape, CursorState};
use std::sync::Arc;

#[derive(Clone, PartialEq, Message)]
pub struct CursorMsg {
    #[prost(uint32, tag = "1")]
    pub display: u32,
    #[prost(bool, tag = "2")]
    pub visible: bool,
    #[prost(uint32, tag = "3")]
    pub x: u32, // hotspot, display-normalized 0..=65535
    #[prost(uint32, tag = "4")]
    pub y: u32,
    #[prost(message, optional, tag = "5")]
    pub shape: Option<CursorImage>,
}

#[derive(Clone, PartialEq, Message)]
pub struct CursorImage {
    #[prost(uint32, tag = "1")]
    pub width: u32, // 1..=256
    #[prost(uint32, tag = "2")]
    pub height: u32,
    #[prost(uint32, tag = "3")]
    pub hot_x: u32,
    #[prost(uint32, tag = "4")]
    pub hot_y: u32,
    #[prost(bytes = "bytes", tag = "5")]
    pub bgra: bytes::Bytes, // width * height * 4, premultiplied alpha
}

/// Largest CursorMsg frame: a 256x256 BGRA image + fields.
pub const CURSOR_MSG: usize = CURSOR_MAX as usize * CURSOR_MAX as usize * 4 + 64;
const _: () = assert!(CURSOR_MSG <= limits::VIDEO_PAYLOAD);

/// `with_shape` = the shape changed since the last message on this stream.
pub fn cursor_from_core(c: &CursorState, with_shape: bool) -> CursorMsg {
    let (x, y) = c.pos.unwrap_or_default();
    CursorMsg {
        display: c.display.into(),
        visible: c.pos.is_some() && c.shape.is_some(),
        x: x.into(),
        y: y.into(),
        shape: c
            .shape
            .as_ref()
            .filter(|_| with_shape)
            .map(|s| CursorImage {
                width: s.width.into(),
                height: s.height.into(),
                hot_x: s.hot_x.into(),
                hot_y: s.hot_y.into(),
                bgra: s.bgra.clone(),
            }),
    }
}

/// `last` = the shape from earlier messages on this stream (kept when `m.shape` is absent).
pub fn cursor_to_core(
    m: &CursorMsg,
    last: Option<&Arc<CursorShape>>,
) -> Result<CursorState, ProtoError> {
    let bad = ProtoError::Invalid;
    let u16_of = |v: u32, what| u16::try_from(v).map_err(|_| bad(what));
    let shape = match &m.shape {
        Some(s) => {
            let s = CursorShape {
                width: u16_of(s.width, "cursor: width")?,
                height: u16_of(s.height, "cursor: height")?,
                hot_x: u16_of(s.hot_x, "cursor: hotspot")?,
                hot_y: u16_of(s.hot_y, "cursor: hotspot")?,
                bgra: s.bgra.clone(),
            };
            if !s.valid() {
                return Err(bad("cursor: shape"));
            }
            Some(Arc::new(s))
        }
        None => last.cloned(),
    };
    let pos = (u16_of(m.x, "cursor: x")?, u16_of(m.y, "cursor: y")?);
    Ok(CursorState {
        display: u8::try_from(m.display).map_err(|_| bad("cursor: display"))?,
        pos: m.visible.then_some(pos),
        shape,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_ranges() {
        let shape = Arc::new(CursorShape {
            width: 256,
            height: 256,
            hot_x: 255,
            hot_y: 0,
            bgra: vec![7; 256 * 256 * 4].into(),
        });
        let c = CursorState {
            display: 2,
            pos: Some((65535, 0)),
            shape: Some(shape.clone()),
        };
        let m = cursor_from_core(&c, true);
        assert!(m.encoded_len() <= CURSOR_MSG);
        let back = crate::decode::<CursorMsg>(&crate::encode(&m)).unwrap();
        assert_eq!(cursor_to_core(&back, None).unwrap(), c);
        // position-only update keeps the earlier shape
        let moved = CursorState {
            pos: Some((1, 2)),
            ..c.clone()
        };
        let m = cursor_from_core(&moved, false);
        assert!(m.shape.is_none());
        assert_eq!(cursor_to_core(&m, Some(&shape)).unwrap(), moved);
        let hidden = CursorState { pos: None, ..c };
        let m = cursor_from_core(&hidden, false);
        assert!(!m.visible);
        assert_eq!(cursor_to_core(&m, Some(&shape)).unwrap(), hidden);

        let bad = |f: &dyn Fn(&mut CursorMsg)| {
            let mut m = cursor_from_core(&moved, true);
            f(&mut m);
            cursor_to_core(&m, None).is_err()
        };
        assert!(!bad(&|_| {}));
        assert!(bad(&|m| m.display = 256));
        assert!(bad(&|m| m.x = 65536));
        assert!(bad(&|m| m.shape.as_mut().unwrap().width = 257));
        assert!(bad(&|m| m.shape.as_mut().unwrap().hot_y = 256));
        assert!(bad(&|m| m.shape.as_mut().unwrap().bgra.truncate(5)));
        assert!(bad(&|m| m.shape.as_mut().unwrap().width = 0));
    }
}
