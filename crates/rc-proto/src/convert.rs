//! wire <-> rc-core. 범위 검사 실패 = ProtoError::Invalid
use crate::input_msg::Ev;
use crate::{Button, Display, InputMsg, Key, PointerAbs, ProtoError, ReleaseAll, Scroll, limits};
use rc_core::{Codec, DisplayInfo, InputEvent, MouseButton, Permissions};

pub fn input_to_core(m: &InputMsg) -> Result<InputEvent, ProtoError> {
    let u16_of = |v: u32, what| u16::try_from(v).map_err(|_| ProtoError::Invalid(what));
    Ok(
        match m.ev.as_ref().ok_or(ProtoError::Invalid("input: empty"))? {
            Ev::PointerAbs(p) => InputEvent::PointerAbs {
                display: u8::try_from(p.display)
                    .map_err(|_| ProtoError::Invalid("input: display"))?,
                x: u16_of(p.x, "input: x")?,
                y: u16_of(p.y, "input: y")?,
            },
            Ev::Button(b) => InputEvent::Button {
                button: match b.button {
                    1 => MouseButton::Left,
                    2 => MouseButton::Right,
                    3 => MouseButton::Middle,
                    4 => MouseButton::Back,
                    5 => MouseButton::Forward,
                    _ => return Err(ProtoError::Invalid("input: button")),
                },
                down: b.down,
            },
            Ev::Scroll(s) => InputEvent::Scroll { dx: s.dx, dy: s.dy },
            Ev::Key(k) => InputEvent::Key {
                usage: u16_of(k.usage, "input: usage")?,
                down: k.down,
            },
            Ev::Text(t) if t.len() > limits::TEXT_INPUT_BYTES => {
                return Err(ProtoError::Invalid("input: text too long"));
            }
            Ev::Text(t) => InputEvent::Text(t.clone()),
            Ev::ReleaseAll(_) => InputEvent::ReleaseAll,
        },
    )
}

pub fn input_from_core(ev: &InputEvent, seq: u64) -> InputMsg {
    let ev = match ev {
        InputEvent::PointerAbs { display, x, y } => Ev::PointerAbs(PointerAbs {
            display: (*display).into(),
            x: (*x).into(),
            y: (*y).into(),
        }),
        InputEvent::Button { button, down } => Ev::Button(Button {
            button: *button as u32,
            down: *down,
        }),
        InputEvent::Scroll { dx, dy } => Ev::Scroll(Scroll { dx: *dx, dy: *dy }),
        InputEvent::Key { usage, down } => Ev::Key(Key {
            usage: (*usage).into(),
            down: *down,
        }),
        InputEvent::Text(t) => Ev::Text(t.clone()),
        InputEvent::ReleaseAll => Ev::ReleaseAll(ReleaseAll {}),
    };
    InputMsg { seq, ev: Some(ev) }
}

/// id 는 u8, 크기는 Frame 한도(1..=7680x4320), scale_milli > 0.
pub fn display_to_core(d: &Display) -> Result<DisplayInfo, ProtoError> {
    if !(1..=7680).contains(&d.width) || !(1..=4320).contains(&d.height) {
        return Err(ProtoError::Invalid("display: size"));
    }
    if d.scale_milli == 0 {
        return Err(ProtoError::Invalid("display: scale"));
    }
    Ok(DisplayInfo {
        id: u8::try_from(d.id).map_err(|_| ProtoError::Invalid("display: id"))?,
        width: d.width,
        height: d.height,
        x: d.x,
        y: d.y,
        scale_milli: d.scale_milli,
        primary: d.primary,
    })
}

pub fn display_from_core(d: &DisplayInfo) -> Display {
    Display {
        id: d.id.into(),
        width: d.width,
        height: d.height,
        x: d.x,
        y: d.y,
        scale_milli: d.scale_milli,
        primary: d.primary,
    }
}

/// `CodecId` (and the video header's codec byte, same numbers) -> Codec. None = not defined.
pub fn codec_from_wire(id: i32) -> Option<Codec> {
    match crate::CodecId::try_from(id).ok()? {
        crate::CodecId::H264 => Some(Codec::H264),
        crate::CodecId::Vp9 => Some(Codec::Vp9),
        crate::CodecId::Unspecified => None,
    }
}

pub fn perms_from_wire(bits: u32) -> Permissions {
    Permissions::from_bits_truncate(bits).normalize()
}

/// 제어문자·bidi override 제거, 64 chars 로 자름
pub fn sanitize_label(s: &str) -> String {
    sanitize_text(s, limits::LABEL_CHARS)
}

/// `sanitize_label` with its own cap (B5-HEADLESS: Notice text is a sentence, not a name).
/// Whitespace runs (line breaks, U+2028/2029 too) become one space; control and format (Cf:
/// bidi, zero-width, soft hyphen, BOM, tag) characters are dropped (SEC-AUTHZ-5).
pub fn sanitize_text(s: &str, max_chars: usize) -> String {
    use unicode_properties::{GeneralCategory as G, UnicodeGeneralCategory};
    let shown = |c: &char| {
        !c.is_control()
            && !matches!(
                c.general_category(),
                G::Format | G::LineSeparator | G::ParagraphSeparator
            )
    };
    s.split_whitespace()
        .map(|w| w.chars().filter(shown).collect::<String>())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_chars)
        .collect()
}

impl From<rc_core::DropPoint> for crate::DropAt {
    fn from(p: rc_core::DropPoint) -> Self {
        Self {
            display: p.display.into(),
            x: p.x.into(),
            y: p.y.into(),
        }
    }
}

impl TryFrom<crate::DropAt> for rc_core::DropPoint {
    type Error = std::num::TryFromIntError;
    fn try_from(p: crate::DropAt) -> Result<Self, Self::Error> {
        Ok(Self {
            display: p.display.try_into()?,
            x: p.x.try_into()?,
            y: p.y.try_into()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_text_is_not_cut_at_the_label_cap() {
        let t =
            "Paused: the remote PC shows a secure screen (UAC prompt, lock screen or Ctrl+Alt+Del)";
        assert_eq!(sanitize_text(t, limits::NOTICE_CHARS), t);
        assert_eq!(sanitize_label(t).chars().count(), limits::LABEL_CHARS);
        assert_eq!(sanitize_text("a\u{202E}b\nc", 2), "ab");
    }

    #[test]
    fn input_round_trip_and_ranges() {
        let evs = [
            InputEvent::PointerAbs {
                display: 3,
                x: 65535,
                y: 0,
            },
            InputEvent::Button {
                button: MouseButton::Forward,
                down: true,
            },
            InputEvent::Scroll { dx: -120, dy: 240 },
            InputEvent::Key {
                usage: 0xE7,
                down: false,
            },
            InputEvent::Text("한글".into()),
            InputEvent::ReleaseAll,
        ];
        for (i, ev) in evs.iter().enumerate() {
            let m = input_from_core(ev, i as u64 + 1);
            let m: InputMsg = crate::decode(&crate::encode(&m)).unwrap();
            assert_eq!(&input_to_core(&m).unwrap(), ev);
        }
        let bad = |ev| {
            input_to_core(&InputMsg {
                seq: 1,
                ev: Some(ev),
            })
            .is_err()
        };
        assert!(bad(Ev::PointerAbs(PointerAbs {
            display: 256,
            x: 0,
            y: 0
        })));
        assert!(bad(Ev::PointerAbs(PointerAbs {
            display: 0,
            x: 65536,
            y: 0
        })));
        assert!(bad(Ev::Button(Button {
            button: 0,
            down: true
        })));
        assert!(bad(Ev::Key(Key {
            usage: 0x1_0000,
            down: true
        })));
        assert!(bad(Ev::Text("a".repeat(1025))));
        assert!(!bad(Ev::Text("a".repeat(1024))));
        assert!(input_to_core(&InputMsg { seq: 1, ev: None }).is_err());
    }

    #[test]
    fn display_round_trip() {
        let d = DisplayInfo {
            id: 1,
            width: 2560,
            height: 1440,
            x: -2560,
            y: 0,
            scale_milli: 1500,
            primary: true,
        };
        assert_eq!(display_to_core(&display_from_core(&d)).unwrap(), d);
        assert!(
            display_to_core(&Display {
                id: 300,
                ..display_from_core(&d)
            })
            .is_err()
        );
        assert!(
            display_to_core(&Display {
                width: 0,
                ..display_from_core(&d)
            })
            .is_err()
        );
    }

    #[test]
    fn codec_numbers_match_the_core_enum() {
        for c in [Codec::H264, Codec::Vp9] {
            assert_eq!(codec_from_wire(c as i32), Some(c));
        }
        assert_eq!(codec_from_wire(0), None);
        assert_eq!(codec_from_wire(2), None); // H265: reserved
        assert_eq!(crate::CodecId::Vp9 as i32, Codec::Vp9 as i32);
    }

    #[test]
    fn labels_and_perms() {
        assert_eq!(sanitize_label("a\u{202E}b\nc\u{2066}d\u{0}"), "ab cd");
        assert_eq!(sanitize_label(&"가".repeat(100)).chars().count(), 64);
        assert_eq!(perms_from_wire(u32::MAX), Permissions::all());
        assert_eq!(
            perms_from_wire(Permissions::INPUT.bits()),
            Permissions::empty()
        );
    }
}
