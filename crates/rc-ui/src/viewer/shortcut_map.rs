//! Map viewer input to host HID usages. A physical key and its host usage are tracked separately.
use std::collections::BTreeMap;

use rc_core::{InputEvent, KeyboardFamily};

#[cfg(any(target_os = "macos", test))]
use super::shortcuts::CapturedModifiers;

const FIRST_MODIFIER: u16 = 0xe0;
const CONTROL: u8 = 0b0001_0001;
const SHIFT: u8 = 0b0010_0010;
const OPTION: u8 = 0b0100_0100;
const COMMAND: u8 = 0b1000_1000;
const LEFT_OPTION: u8 = 0b0000_0100;
const LEFT_COMMAND: u16 = 0xe3;
const TAB: u16 = 0x2b;
const SPACE: u16 = 0x2c;
const Q: u16 = 0x14;
const F4: u16 = 0x3d;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Direction {
    ToWindowsLinux,
    ToMac,
}

impl Direction {
    pub(super) fn between(
        viewer: Option<KeyboardFamily>,
        host: Option<KeyboardFamily>,
    ) -> Option<Self> {
        use KeyboardFamily::{Mac, WindowsLinux};
        match (viewer, host) {
            (Some(Mac), Some(WindowsLinux)) => Some(Self::ToWindowsLinux),
            (Some(WindowsLinux), Some(Mac)) => Some(Self::ToMac),
            _ => None,
        }
    }

    fn source_modifier(self) -> u8 {
        match self {
            Self::ToWindowsLinux => COMMAND,
            Self::ToMac => CONTROL,
        }
    }
}

#[derive(Default)]
pub(super) struct ShortcutMap {
    physical_mods: u8,
    host_mods: u8,
    // Keep the policy for a held Command or Control, including its opposite-side key.
    direction: Option<Direction>,
    translated_mods: u8,
    switching: bool,
    #[cfg(any(target_os = "macos", test))]
    recovered_mods: u8,
    keys: BTreeMap<u16, Option<u16>>,
}

impl ShortcutMap {
    pub(super) fn is_down(&self, usage: u16) -> bool {
        if let Some(bit) = modifier_bit(usage) {
            self.physical_mods & bit != 0
        } else {
            self.keys.contains_key(&usage)
        }
    }

    pub(super) fn translating_modifier(&self) -> bool {
        self.direction.is_some()
    }

    pub(super) fn shortcut_held(&self) -> bool {
        self.physical_mods & !SHIFT != 0
    }

    pub(super) fn switching(&self) -> bool {
        self.switching
    }

    fn host_shortcut_modifiers(&self) -> impl Iterator<Item = u16> + Clone + use<> {
        modifier_usages(self.host_mods & !SHIFT)
    }

    pub(super) fn ime_edges(
        &self,
        changes: Vec<InputEvent>,
    ) -> impl Iterator<Item = InputEvent> + use<> {
        // Cmd already flushed the known spelling. Late changes must never release
        // switcher Alt or send text or replacement keys into the switcher.
        (!self.switching && !changes.is_empty())
            .then(|| {
                let mods = self.host_shortcut_modifiers();
                mods.clone()
                    .map(|usage| key(usage, false))
                    .chain(changes)
                    .chain(mods.map(|usage| key(usage, true)))
            })
            .into_iter()
            .flatten()
    }

    pub(super) fn release_all(&mut self) {
        *self = Self::default();
    }

    pub(super) fn key(
        &mut self,
        usage: u16,
        down: bool,
        direction: Option<Direction>,
    ) -> Vec<InputEvent> {
        let mut edges = Vec::new();
        if let Some(bit) = modifier_bit(usage) {
            if down
                && let Some(direction) = direction
                && bit & direction.source_modifier() != 0
                && self.physical_mods & direction.source_modifier() == 0
            {
                self.direction = Some(direction);
            }
            if down {
                self.physical_mods |= bit;
                if bit & OPTION != 0 && self.direction == Some(Direction::ToMac) {
                    self.translated_mods = CONTROL;
                }
            } else {
                self.physical_mods &= !bit;
                #[cfg(any(target_os = "macos", test))]
                {
                    self.recovered_mods &= !bit;
                }
            }
            if self
                .direction
                .is_some_and(|mode| self.physical_mods & mode.source_modifier() == 0)
            {
                self.exit_switcher(&mut edges);
                self.direction = None;
                self.translated_mods = 0;
            }
            self.sync_modifiers(&mut edges);
        } else if down {
            if !self.keys.contains_key(&usage) {
                let host = self.map_press(usage, &mut edges);
                if let Some(host) = host
                    && !self.keys.values().any(|mapped| *mapped == Some(host))
                {
                    edges.push(key(host, true));
                }
                self.keys.insert(usage, host);
            }
        } else if let Some(Some(host)) = self.keys.remove(&usage)
            && !self.keys.values().any(|mapped| *mapped == Some(host))
        {
            edges.push(key(host, false));
        }
        edges
    }

    #[cfg(any(target_os = "macos", test))]
    pub(super) fn captured_down(
        &mut self,
        usage: u16,
        modifiers: CapturedModifiers,
        direction: Option<Direction>,
        still_held: impl Fn(u16) -> bool,
    ) -> Vec<InputEvent> {
        let missing = modifiers.missing(self.physical_mods);
        let mut temporary = 0;
        let mut edges = Vec::new();
        for modifier in modifier_usages(missing) {
            edges.extend(self.key(modifier, true, direction));
            let bit = 1 << (modifier - FIRST_MODIFIER);
            if still_held(modifier) {
                self.recovered_mods |= bit;
            } else {
                temporary |= bit;
            }
        }
        edges.extend(self.key(usage, true, direction));
        for modifier in modifier_usages(temporary) {
            edges.extend(self.key(modifier, false, direction));
        }
        edges
    }

    #[cfg(any(target_os = "macos", test))]
    pub(super) fn release_recovered(
        &mut self,
        still_held: impl Fn(u16) -> bool,
    ) -> Vec<InputEvent> {
        modifier_usages(self.recovered_mods)
            .filter(|&usage| !still_held(usage))
            .flat_map(|usage| self.key(usage, false, None))
            .collect()
    }

    pub(super) fn pointer(&mut self) -> Vec<InputEvent> {
        let mut edges = Vec::new();
        match self.direction {
            Some(Direction::ToWindowsLinux) if self.switching => {
                self.set_host_modifiers(LEFT_OPTION, &mut edges);
            }
            Some(Direction::ToWindowsLinux) => {
                self.translated_mods = CONTROL;
                self.sync_modifiers(&mut edges);
            }
            Some(Direction::ToMac) if self.physical_mods & OPTION == 0 => {
                self.map_control(COMMAND, &mut edges);
            }
            _ => {}
        }
        edges
    }

    fn sync_modifiers(&mut self, edges: &mut Vec<InputEvent>) {
        let physical = self.physical_mods;
        let mut host = physical;
        match self.direction {
            Some(Direction::ToWindowsLinux) if self.switching => {
                host = LEFT_OPTION | (physical & SHIFT);
            }
            Some(Direction::ToWindowsLinux) => {
                host = (physical & !COMMAND)
                    | on_sides(physical & COMMAND, self.translated_mods & CONTROL);
                if self.translated_mods == OPTION {
                    host |= LEFT_OPTION;
                }
            }
            Some(Direction::ToMac) => {
                let target = if self.translated_mods == 0 && physical & OPTION != 0 {
                    CONTROL
                } else {
                    self.translated_mods
                };
                host = (physical & !CONTROL) | on_sides(physical & CONTROL, target);
            }
            _ => {}
        }
        self.set_host_modifiers(host, edges);
    }

    fn set_host_modifiers(&mut self, host: u8, edges: &mut Vec<InputEvent>) {
        edges.extend(modifier_usages(self.host_mods & !host).map(|usage| key(usage, false)));
        edges.extend(modifier_usages(host & !self.host_mods).map(|usage| key(usage, true)));
        self.host_mods = host;
    }

    fn exit_switcher(&mut self, edges: &mut Vec<InputEvent>) {
        if self.switching {
            self.switching = false;
            self.set_host_modifiers(self.host_mods & !LEFT_OPTION, edges);
        }
    }

    fn map_press(&mut self, usage: u16, edges: &mut Vec<InputEvent>) -> Option<u16> {
        match self.direction {
            Some(Direction::ToWindowsLinux) => {
                let other_mods = self.physical_mods & !COMMAND;
                let switch_tab = usage == TAB && other_mods & !SHIFT == 0;
                let navigate = self.switching && matches!(usage, 0x29 | 0x4a | 0x4d | 0x4f..=0x52);
                if !switch_tab && !navigate {
                    self.exit_switcher(edges);
                }
                self.switching = switch_tab || navigate;
                let (mods, mapped) = match usage {
                    _ if self.switching => (0, Some(usage)),
                    Q if other_mods == 0 => (OPTION, Some(F4)),
                    SPACE if other_mods == 0 => (0, None),
                    _ => (CONTROL, Some(usage)),
                };
                self.translated_mods = mods;
                self.sync_modifiers(edges);
                if mapped.is_none() {
                    edges.extend([key(LEFT_COMMAND, true), key(LEFT_COMMAND, false)]);
                }
                mapped
            }
            Some(Direction::ToMac) => {
                let mods = match usage {
                    _ if self.physical_mods & OPTION != 0 => CONTROL,
                    TAB | SPACE | 0x3a..=0x45 | 0x68..=0x73 => CONTROL, // F1–F24
                    0x4f | 0x50 | 0x2a | 0x4c => OPTION, // Right/Left, Backspace/Delete
                    _ => COMMAND,
                };
                self.map_control(mods, edges);
                Some(usage)
            }
            None => Some(usage),
        }
    }

    fn map_control(&mut self, mods: u8, edges: &mut Vec<InputEvent>) {
        if self.direction == Some(Direction::ToMac) {
            self.translated_mods = mods;
            self.sync_modifiers(edges);
        }
    }
}

fn on_sides(source: u8, target: u8) -> u8 {
    (if source & 0x0f != 0 { target & 0x0f } else { 0 })
        | (if source & 0xf0 != 0 { target & 0xf0 } else { 0 })
}

fn modifier_bit(usage: u16) -> Option<u8> {
    1u8.checked_shl(u32::from(usage.checked_sub(FIRST_MODIFIER)?))
}

fn modifier_usages(mask: u8) -> impl Iterator<Item = u16> + Clone {
    (0..8)
        .filter(move |bit| mask & (1 << bit) != 0)
        .map(|bit| FIRST_MODIFIER + bit)
}

fn key(usage: u16, down: bool) -> InputEvent {
    InputEvent::Key { usage, down }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TO_PC: Option<Direction> = Some(Direction::ToWindowsLinux);
    const TO_MAC: Option<Direction> = Some(Direction::ToMac);
    const LCTRL: u16 = 0xe0;
    const RCTRL: u16 = 0xe4;
    const LSHIFT: u16 = 0xe1;
    const RSHIFT: u16 = 0xe5;
    const LALT: u16 = 0xe2;
    const RALT: u16 = 0xe6;
    const LCMD: u16 = 0xe3;
    const RCMD: u16 = 0xe7;
    const C: u16 = 0x06;
    const V: u16 = 0x19;

    #[test]
    fn chord_table_in_both_release_orders() {
        let mut cases = Vec::new();
        for (cmd, ctrl) in [(LCMD, LCTRL), (RCMD, RCTRL)] {
            for usage in [C, V, 0x1b, 0x1d, 0x04, 0x16, 0x09, 0x17, 0x1a, 0x0b, 0x10] {
                cases.push((TO_PC, cmd, usage, ctrl, usage));
            }
            cases.extend([(TO_PC, cmd, TAB, LALT, TAB), (TO_PC, cmd, Q, LALT, F4)]);
            for usage in [C, V, 0x1b, 0x1d, 0x04, 0x16, 0x09, 0x17, 0x1a] {
                cases.push((TO_MAC, ctrl, usage, cmd, usage));
            }
            for usage in [TAB, SPACE]
                .into_iter()
                .chain(0x3a..=0x45)
                .chain(0x68..=0x73)
            {
                cases.push((TO_MAC, ctrl, usage, ctrl, usage));
            }
        }
        for (ctrl, alt) in [(LCTRL, LALT), (RCTRL, RALT)] {
            for usage in [0x4f, 0x50, 0x2a, 0x4c] {
                cases.push((TO_MAC, ctrl, usage, alt, usage));
            }
        }
        for (mode, modifier, physical, host_modifier, host_key) in cases {
            for modifier_first in [false, true] {
                let mut map = ShortcutMap::default();
                assert!(map.key(modifier, true, mode).is_empty());
                assert_eq!(
                    map.key(physical, true, mode),
                    [key(host_modifier, true), key(host_key, true)],
                    "{mode:?} {modifier:x}+{physical:x}"
                );
                let (first, second) = if modifier_first {
                    ((modifier, host_modifier), (physical, host_key))
                } else {
                    ((physical, host_key), (modifier, host_modifier))
                };
                assert_eq!(map.key(first.0, false, mode), [key(first.1, false)]);
                assert_eq!(map.key(second.0, false, mode), [key(second.1, false)]);
            }
        }
    }

    #[test]
    fn command_alone_and_spotlight_never_leave_super_held() {
        for cmd in [LCMD, RCMD] {
            for modifier_first in [false, true] {
                let mut map = ShortcutMap::default();
                assert!(map.key(cmd, true, TO_PC).is_empty());
                assert!(map.key(cmd, false, TO_PC).is_empty());
                assert!(map.key(cmd, true, TO_PC).is_empty());
                assert_eq!(
                    map.key(SPACE, true, TO_PC),
                    [key(LCMD, true), key(LCMD, false)]
                );
                assert!(map.key(SPACE, true, TO_PC).is_empty());
                for usage in if modifier_first {
                    [cmd, SPACE]
                } else {
                    [SPACE, cmd]
                } {
                    assert!(map.key(usage, false, TO_PC).is_empty());
                }
            }
        }
    }

    #[test]
    fn switcher_holds_left_alt_through_multiple_tabs_and_shift() {
        for (cmd, shift) in [(LCMD, LSHIFT), (RCMD, RSHIFT)] {
            let mut map = ShortcutMap::default();
            assert!(map.key(cmd, true, TO_PC).is_empty());
            assert_eq!(map.key(TAB, true, TO_PC), [key(LALT, true), key(TAB, true)]);
            assert_eq!(map.key(TAB, false, TO_PC), [key(TAB, false)]);
            assert_eq!(map.key(shift, true, TO_PC), [key(shift, true)]);
            assert_eq!(map.key(TAB, true, TO_PC), [key(TAB, true)]);
            assert_eq!(map.key(TAB, false, TO_PC), [key(TAB, false)]);
            assert_eq!(map.key(shift, false, TO_PC), [key(shift, false)]);
            assert_eq!(map.key(cmd, false, TO_PC), [key(LALT, false)]);
        }
        let mut map = ShortcutMap::default();
        assert!(map.key(LCMD, true, TO_PC).is_empty());
        assert!(map.key(RCMD, true, TO_PC).is_empty());
        assert_eq!(map.key(TAB, true, TO_PC), [key(LALT, true), key(TAB, true)]);
        assert!(map.key(LCMD, false, TO_PC).is_empty());
        assert_eq!(map.key(TAB, false, TO_PC), [key(TAB, false)]);
        assert_eq!(map.key(RCMD, false, TO_PC), [key(LALT, false)]);
    }

    #[test]
    fn captured_shortcut_recovers_missing_modifier_edges() {
        let right_command = CapturedModifiers::from_flags((1 << 20) | 0x10);
        let mut map = ShortcutMap::default();
        assert_eq!(
            map.captured_down(C, right_command, TO_PC, |usage| usage == RCMD),
            [key(RCTRL, true), key(C, true)]
        );
        assert_eq!(map.key(C, false, TO_PC), [key(C, false)]);
        // The real release reaches the same right-side modifier.
        assert_eq!(map.key(RCMD, false, TO_PC), [key(RCTRL, false)]);
        assert!(map.release_recovered(|_| false).is_empty());

        let unspecified = CapturedModifiers::from_flags(1 << 20);
        // Command was already up by the time the captured key reached the viewer.
        assert_eq!(
            map.captured_down(TAB, unspecified, TO_PC, |_| false),
            [key(LALT, true), key(TAB, true), key(LALT, false)]
        );
        assert!(!map.is_down(LCMD));
        assert_eq!(map.key(TAB, false, TO_PC), [key(TAB, false)]);

        assert_eq!(map.key(RCMD, true, None), [key(RCMD, true)]);
        assert_eq!(
            map.captured_down(C, unspecified, None, |_| false),
            [key(C, true)]
        );
        assert_eq!(map.key(C, false, None), [key(C, false)]);
        assert_eq!(map.key(RCMD, false, None), [key(RCMD, false)]);
    }

    #[test]
    fn captured_modifier_releases_when_winit_only_reports_aggregate_flags() {
        let right_command_and_shift = CapturedModifiers::from_flags((1 << 20) | (1 << 17) | 0x14);
        let mut map = ShortcutMap::default();
        assert_eq!(
            map.captured_down(TAB, right_command_and_shift, TO_PC, |_| true),
            [key(RSHIFT, true), key(LALT, true), key(TAB, true)]
        );
        assert_eq!(
            map.release_recovered(|usage| usage == RSHIFT),
            [key(LALT, false)]
        );
        assert_eq!(map.key(TAB, false, TO_PC), [key(TAB, false)]);
        assert_eq!(map.key(RSHIFT, false, TO_PC), [key(RSHIFT, false)]);
        assert!(map.release_recovered(|_| false).is_empty());
    }

    #[test]
    fn a_new_chord_exits_the_switcher_before_its_own_mapping() {
        for (next, expected) in [
            (C, vec![key(LCTRL, true), key(C, true)]),
            (SPACE, vec![key(LCMD, true), key(LCMD, false)]),
            (Q, vec![key(LALT, true), key(F4, true)]),
        ] {
            let mut map = ShortcutMap::default();
            map.key(LCMD, true, TO_PC);
            map.key(TAB, true, TO_PC);
            map.key(TAB, false, TO_PC);
            assert_eq!(
                map.key(next, true, TO_PC),
                [vec![key(LALT, false)], expected].concat()
            );
            assert!(!map.switching());
        }
    }

    #[test]
    fn special_command_mappings_only_take_their_documented_modifiers() {
        for other in [LCTRL, LALT, LSHIFT] {
            for usage in [Q, SPACE, TAB] {
                if usage == TAB && other == LSHIFT {
                    continue; // covered by the reverse switcher test
                }
                let mut map = ShortcutMap::default();
                map.key(RCMD, true, TO_PC);
                assert_eq!(map.key(other, true, TO_PC), [key(other, true)]);
                assert_eq!(
                    map.key(usage, true, TO_PC),
                    [key(RCTRL, true), key(usage, true)]
                );
                assert!(!map.switching());
            }
        }
    }

    #[test]
    fn switcher_navigation_and_pointer_keep_alt_without_control() {
        let mut map = ShortcutMap::default();
        map.key(LCMD, true, TO_PC);
        map.key(TAB, true, TO_PC);
        map.key(TAB, false, TO_PC);
        assert!(map.key(LCTRL, true, TO_PC).is_empty());
        for navigation in [0x29, 0x4a, 0x4d, 0x4f, 0x50, 0x51, 0x52] {
            assert_eq!(map.key(navigation, true, TO_PC), [key(navigation, true)]);
            assert_eq!(map.key(navigation, false, TO_PC), [key(navigation, false)]);
            assert!(map.switching());
        }
        assert_eq!(map.key(LSHIFT, true, TO_PC), [key(LSHIFT, true)]);
        assert_eq!(map.pointer(), [key(LSHIFT, false)]);
        assert!(map.pointer().is_empty());
        assert_eq!(map.key(LSHIFT, false, TO_PC), []);
        assert_eq!(map.key(LCTRL, false, TO_PC), []);
        assert_eq!(map.key(LCMD, false, TO_PC), [key(LALT, false)]);
    }

    #[test]
    fn late_ime_replacements_leave_the_switcher_untouched() {
        let mut map = ShortcutMap::default();
        let replacements = vec![
            key(0x2a, true),
            key(0x2a, false),
            InputEvent::Text("한".into()),
        ];
        map.key(LCMD, true, TO_PC);
        assert_eq!(
            map.ime_edges(replacements.clone()).collect::<Vec<_>>(),
            replacements
        );
        map.key(TAB, true, TO_PC);
        map.key(TAB, false, TO_PC);
        assert!(map.ime_edges(replacements.clone()).next().is_none());
        assert_eq!(map.key(LCMD, false, TO_PC), [key(LALT, false)]);
        assert_eq!(
            map.ime_edges(replacements.clone()).collect::<Vec<_>>(),
            replacements
        );
    }

    #[test]
    fn pointer_translates_command_and_control_on_both_sides() {
        for (ctrl, cmd) in [(LCTRL, LCMD), (RCTRL, RCMD)] {
            let mut map = ShortcutMap::default();
            assert!(map.key(ctrl, true, TO_MAC).is_empty());
            // The same modifier preparation precedes button and wheel edges.
            assert_eq!(map.pointer(), [key(cmd, true)]);
            assert!(map.pointer().is_empty());
            assert_eq!(map.key(ctrl, false, TO_MAC), [key(cmd, false)]);

            assert!(map.key(cmd, true, TO_PC).is_empty());
            assert_eq!(map.pointer(), [key(ctrl, true)]);
            assert!(map.pointer().is_empty());
            assert_eq!(map.key(cmd, false, TO_PC), [key(ctrl, false)]);
        }
    }

    #[test]
    fn control_alt_pointer_keeps_original_modifiers_on_mac() {
        let mut map = ShortcutMap::default();
        assert!(map.key(LCTRL, true, TO_MAC).is_empty());
        assert_eq!(map.pointer(), [key(LCMD, true)]);
        assert_eq!(
            map.key(RALT, true, TO_MAC),
            [key(LCMD, false), key(LCTRL, true), key(RALT, true)]
        );
        assert!(map.pointer().is_empty());
        assert_eq!(map.key(C, true, TO_MAC), [key(C, true)]);
    }

    #[test]
    fn control_alt_and_native_modifiers_keep_their_usages() {
        for (ctrl, alt, win) in [(LCTRL, LALT, LCMD), (RCTRL, RALT, RCMD)] {
            for (first, second) in [(ctrl, alt), (alt, ctrl)] {
                let mut map = ShortcutMap::default();
                let mut modifier_edges = map.key(first, true, TO_MAC);
                modifier_edges.extend(map.key(second, true, TO_MAC));
                assert_eq!(modifier_edges.len(), 2);
                assert!(modifier_edges.contains(&key(ctrl, true)));
                assert!(modifier_edges.contains(&key(alt, true)));
                assert_eq!(map.key(C, true, TO_MAC), [key(C, true)]);
                assert_eq!(map.key(C, false, TO_MAC), [key(C, false)]);
                assert_eq!(map.key(ctrl, false, TO_MAC), [key(ctrl, false)]);
                assert_eq!(map.key(alt, false, TO_MAC), [key(alt, false)]);
                assert_eq!(map.key(win, true, TO_MAC), [key(win, true)]);
                assert_eq!(map.key(win, false, TO_MAC), [key(win, false)]);
            }
            let mut map = ShortcutMap::default();
            assert_eq!(map.key(ctrl, true, TO_PC), [key(ctrl, true)]);
            assert_eq!(map.key(C, true, TO_PC), [key(C, true)]);
            assert_eq!(map.key(C, false, TO_PC), [key(C, false)]);
            assert_eq!(map.key(ctrl, false, TO_PC), [key(ctrl, false)]);
        }
    }

    #[test]
    fn option_changes_leave_held_edges_paired_and_release_all_resets_the_map() {
        let mut map = ShortcutMap::default();
        assert!(map.key(LCMD, true, TO_PC).is_empty());
        assert_eq!(map.key(Q, true, TO_PC), [key(LALT, true), key(F4, true)]);
        assert_eq!(map.key(LCMD, false, None), [key(LALT, false)]);
        // A new unmapped F4 shares the held host usage until both keys are up.
        assert!(map.key(F4, true, None).is_empty());
        assert!(map.key(Q, false, None).is_empty());
        assert_eq!(map.key(F4, false, None), [key(F4, false)]);
        assert_eq!(map.key(LCMD, true, None), [key(LCMD, true)]);
        assert_eq!(map.key(C, true, TO_PC), [key(C, true)]);
        assert_eq!(map.key(C, false, TO_PC), [key(C, false)]);
        assert_eq!(map.key(LCMD, false, TO_PC), [key(LCMD, false)]);

        // Unrelated modifiers do not delay the new setting.
        assert_eq!(map.key(LSHIFT, true, None), [key(LSHIFT, true)]);
        assert!(map.key(LCMD, true, TO_PC).is_empty());
        assert_eq!(map.key(TAB, true, TO_PC), [key(LALT, true), key(TAB, true)]);
        assert_eq!(map.key(TAB, false, None), [key(TAB, false)]);
        assert_eq!(map.key(LCMD, false, None), [key(LALT, false)]);
        assert_eq!(map.key(LSHIFT, false, None), [key(LSHIFT, false)]);

        assert!(map.key(RCTRL, true, TO_MAC).is_empty());
        assert_eq!(map.key(V, true, TO_MAC), [key(RCMD, true), key(V, true)]);
        assert_eq!(map.host_shortcut_modifiers().collect::<Vec<_>>(), [RCMD]);
        map.release_all();
        assert!(!map.shortcut_held());
        assert!(map.host_shortcut_modifiers().next().is_none());
        assert!(map.key(V, false, TO_MAC).is_empty());
        assert!(map.key(RCTRL, false, TO_MAC).is_empty());
        assert_eq!(map.key(V, true, TO_MAC), [key(V, true)]);
    }

    #[test]
    fn same_family_or_unknown_preserves_physical_edges() {
        use KeyboardFamily::{Mac, WindowsLinux};
        for (viewer, host) in [
            (Some(Mac), Some(Mac)),
            (Some(WindowsLinux), Some(WindowsLinux)),
            (Some(Mac), None),
            (None, Some(Mac)),
        ] {
            let mode = Direction::between(viewer, host);
            assert_eq!(mode, None);
            let mut map = ShortcutMap::default();
            for (usage, down) in [(LCMD, true), (Q, true), (LCMD, false), (Q, false)] {
                assert_eq!(map.key(usage, down, mode), [key(usage, down)]);
            }
        }
    }
}
