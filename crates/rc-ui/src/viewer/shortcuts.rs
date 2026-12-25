//! Pair physical shortcut edges before they reach AppKit.
#[derive(Clone, Copy, Default)]
pub(super) struct Modifiers {
    pub cmd: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
}

pub(super) const ESC: u16 = 0x35;

impl Modifiers {
    pub(super) fn from_flags(flags: u64) -> Self {
        // Device-independent Quartz modifier flags.
        Self {
            shift: flags & (1 << 17) != 0,
            ctrl: flags & (1 << 18) != 0,
            alt: flags & (1 << 19) != 0,
            cmd: flags & (1 << 20) != 0,
        }
    }

    pub(super) fn escape(self) -> bool {
        self.cmd && self.ctrl && self.alt && !self.shift
    }

    pub(super) fn takes(self, code: u16) -> bool {
        match code {
            // App/window switching, including the reverse direction.
            0x30 | 0x32 => self.cmd && !self.ctrl && !self.alt,
            // Spotlight and Quit. Ctrl+Cmd+Q (Lock Screen) stays local.
            0x31 | 0x0c => self.cmd && !self.ctrl && !self.alt && !self.shift,
            // Hide and minimize, including their Option variants.
            0x04 | 0x2e => self.cmd && !self.ctrl && !self.shift,
            // Screenshot shortcuts: 3, 4, 5.
            0x14 | 0x15 | 0x17 => self.cmd && self.shift && !self.alt,
            ESC => self.cmd && self.alt && !self.shift,
            // Spaces and Mission Control.
            0x7b..=0x7e => self.ctrl && !self.cmd && !self.alt && !self.shift,
            _ => false,
        }
    }
}

/// Low byte is the device-specific sides in USB HID order. The next four bits
/// record the aggregate flags in case Quartz leaves the sides unspecified.
#[derive(Clone, Copy)]
pub(super) struct CapturedModifiers(pub(super) u16);

impl CapturedModifiers {
    pub(super) fn from_flags(flags: u64) -> Self {
        let m = Modifiers::from_flags(flags);
        // NX_DEVICE*KEYMASK in IOKit/hidsystem/IOLLEvent.h, grouped by HID usage.
        let groups = [
            (m.ctrl, 0x01, 0x2000),
            (m.shift, 0x02, 0x04),
            (m.alt, 0x20, 0x40),
            (m.cmd, 0x08, 0x10),
        ];
        let mut bits = 0;
        for (i, (held, left, right)) in groups.into_iter().enumerate() {
            if held {
                bits |= 1 << (i + 8);
                bits |= u16::from(flags & left != 0) << i;
                bits |= u16::from(flags & right != 0) << (i + 4);
            }
        }
        Self(bits)
    }

    pub(super) fn missing(self, tracked: u8) -> u8 {
        let mut missing = self.0 as u8 & !tracked;
        for i in 0..4 {
            let sides = 0x11 << i;
            if self.0 & (1 << (i + 8)) != 0 && (self.0 as u8 | tracked) & sides == 0 {
                missing |= 1 << i; // Quartz reported a modifier without a side.
            }
        }
        missing
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Decision {
    Pass,
    Drop,
    Forward,
    Pause,
}

/// One bit per captured virtual key. No event objects or history.
#[derive(Default)]
pub(super) struct Pairing {
    captured: u128,
    muted: u128,
}

impl Pairing {
    pub(super) fn pending(&self) -> bool {
        self.captured | self.muted != 0
    }

    pub(super) fn deactivate(&mut self) {
        self.muted |= std::mem::take(&mut self.captured);
    }

    pub(super) fn decide(
        &mut self,
        active: bool,
        code: u16,
        mods: Modifiers,
        down: bool,
        repeat: bool,
    ) -> Decision {
        use Decision::*;
        let Some(bit) = 1u128.checked_shl(code.into()) else {
            return Pass;
        };
        let captured = self.captured & bit != 0;
        let muted = self.muted & bit != 0;
        if !down {
            self.captured &= !bit;
            self.muted &= !bit;
            return if captured && active {
                Forward
            } else if captured || muted {
                Drop
            } else {
                Pass
            };
        }
        if repeat {
            return if captured || muted { Drop } else { Pass };
        }
        // A new physical down starts a fresh pair even after an interruption missed an up.
        self.captured &= !bit;
        self.muted &= !bit;
        if !active || !mods.takes(code) {
            return Pass;
        }
        if code == ESC && mods.escape() {
            self.muted |= bit;
            Pause
        } else {
            self.captured |= bit;
            Forward
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision::*, *};

    const CMD: Modifiers = Modifiers {
        cmd: true,
        ctrl: false,
        alt: false,
        shift: false,
    };
    const PLAIN: Modifiers = Modifiers { cmd: false, ..CMD };

    #[test]
    fn captures_system_shortcuts_and_leaves_editing_keys_alone() {
        let mut pairs = Pairing::default();
        for code in [0x30, 0x32, 0x31, 0x0c, 0x04, 0x2e] {
            assert_eq!(pairs.decide(true, code, CMD, true, false), Forward);
            assert_eq!(pairs.decide(true, code, PLAIN, false, false), Forward);
        }
        for code in [0x14, 0x15, 0x17] {
            assert_eq!(pairs.decide(true, code, CMD, true, false), Pass);
            assert_eq!(
                pairs.decide(true, code, Modifiers { shift: true, ..CMD }, true, false),
                Forward
            );
        }
        for code in 0x7b..=0x7e {
            assert_eq!(
                pairs.decide(
                    true,
                    code,
                    Modifiers {
                        ctrl: true,
                        ..PLAIN
                    },
                    true,
                    false
                ),
                Forward
            );
        }
        for code in [0x08, 0x09] {
            assert_eq!(pairs.decide(true, code, CMD, true, false), Pass);
        }
        assert_eq!(
            pairs.decide(true, 0x0c, Modifiers { ctrl: true, ..CMD }, true, false),
            Pass
        );
        assert!(pairs.pending());
    }

    #[test]
    fn down_decides_both_edges_and_repeat() {
        let mut pairs = Pairing::default();
        assert_eq!(pairs.decide(false, 0x30, CMD, true, false), Pass);
        assert_eq!(pairs.decide(true, 0x30, CMD, true, true), Pass);
        assert_eq!(pairs.decide(true, 0x30, CMD, false, false), Pass);
        assert_eq!(pairs.decide(true, 0x30, CMD, true, false), Forward);
        pairs.deactivate();
        assert_eq!(pairs.decide(false, 0x30, PLAIN, true, true), Drop);
        assert_eq!(pairs.decide(true, 0x30, PLAIN, false, false), Drop);
        assert!(!pairs.pending());
    }

    #[test]
    fn local_escape_has_its_own_pair() {
        let mut pairs = Pairing::default();
        let force_quit = Modifiers { alt: true, ..CMD };
        assert_eq!(pairs.decide(true, ESC, force_quit, true, false), Forward);
        assert_eq!(pairs.decide(true, ESC, PLAIN, false, false), Forward);
        assert_eq!(
            pairs.decide(
                true,
                ESC,
                Modifiers {
                    ctrl: true,
                    ..force_quit
                },
                true,
                false
            ),
            Pause
        );
        assert_eq!(pairs.decide(true, ESC, PLAIN, false, false), Drop);
    }
}
