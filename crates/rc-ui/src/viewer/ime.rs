//! IME while controlling the host (M3-IME, plan decision #13). Composition happens locally; the
//! committed string goes out as `InputEvent::Text` pieces of ≤ 1 KiB. A Hangul syllable being
//! composed is also typed on the host right away and replaced (Backspace + new text) as it
//! changes, so the last syllable shows before the next key; other scripts' preedit (pinyin,
//! romaji) stays a local overlay. Composition keys stay local. A Hangul commit can also forward
//! its Enter to the host.

use egui_winit::winit::event::Ime as WinitIme;
use egui_winit::winit::keyboard::{Key, NamedKey};
use rc_core::InputEvent;

/// rc_proto::limits::TEXT_INPUT_BYTES (rc-ui does not depend on rc-proto).
pub const TEXT_INPUT_BYTES: usize = 1024;
/// HID Return and Keypad Enter.
const ENTER: [u16; 2] = [0x28, 0x58];
const BACKSPACE: u16 = 0x2A;

#[derive(Default)]
pub struct Ime {
    /// Current composition (empty = none).
    pub preedit: String,
    /// Hangul preedit already typed on the host.
    sent: String,
    /// What the host should show at the end of this event batch (ibus and Windows clear the
    /// preedit right before the commit; waiting for the batch end skips that erase and retype).
    want: String,
    /// Non-Hangul commits consume Return when the IME also forwards the key.
    committed_other: bool,
    /// AppKit reported a Return press while winit emitted the Hangul commit. A matching
    /// winit release can complete the pair if winit suppressed the press.
    commit_return: Option<u16>,
}

impl Ime {
    /// Returns what to send now: Backspaces over the typed preedit that changed, then the new text
    /// split at char boundaries into ≤ 1 KiB pieces.
    pub fn on_event(&mut self, ev: &WinitIme) -> Vec<InputEvent> {
        match ev {
            WinitIme::Preedit(t, _) => {
                if !t.is_empty() {
                    self.commit_return = None;
                }
                self.preedit.clone_from(t);
                self.want = if hangul(t) { t.clone() } else { String::new() };
                vec![]
            }
            WinitIme::Commit(t) => {
                self.preedit.clear();
                self.commit_return = None;
                self.committed_other = !hangul(t);
                let out = self.replace(t);
                (self.sent, self.want) = (String::new(), String::new());
                out
            }
            WinitIme::Enabled => vec![],
            WinitIme::Disabled => {
                self.commit_return = None;
                // what the host already shows stays there, as if committed
                self.preedit.clear();
                (self.sent, self.want) = (String::new(), String::new());
                vec![]
            }
        }
    }

    /// The preedit to draw locally: only what is not already typed on the host.
    pub fn overlay(&self) -> &str {
        if hangul(&self.preedit) {
            ""
        } else {
            &self.preedit
        }
    }

    fn replace(&mut self, target: &str) -> Vec<InputEvent> {
        let keep = self
            .sent
            .chars()
            .zip(target.chars())
            .take_while(|(a, b)| a == b)
            .count();
        let mut out = Vec::new();
        for _ in keep..self.sent.chars().count() {
            out.push(InputEvent::Key {
                usage: BACKSPACE,
                down: true,
            });
            out.push(InputEvent::Key {
                usage: BACKSPACE,
                down: false,
            });
        }
        let rest: String = target.chars().skip(keep).collect();
        out.extend(split(&rest).into_iter().map(InputEvent::Text));
        self.sent = target.to_owned();
        out
    }

    /// true = keep this key press from the host.
    pub fn swallow(&mut self, usage: u16, logical_key: &Key) -> bool {
        if is_modifier(usage) {
            return false;
        }
        // Windows reports VK_PROCESSKEY even before the first preedit arrives. A real
        // forwarded key takes precedence over recovering an IME-consumed Return on key-up.
        if matches!(logical_key, Key::Named(NamedKey::Process)) {
            if !ENTER.contains(&usage) {
                self.commit_return = None;
            }
            return true;
        }
        self.commit_return = None;
        !self.preedit.is_empty()
            || (usage == BACKSPACE && !self.sent.is_empty() && self.want.is_empty())
            || (self.committed_other && ENTER.contains(&usage))
    }

    pub fn observed_press(&mut self, usage: u16) {
        if !is_modifier(usage) {
            self.commit_return = None;
        }
    }

    #[cfg(any(target_os = "macos", test))]
    pub fn expect_macos_return_release(&mut self, usage: u16, committed: &str) {
        if ENTER.contains(&usage) && hangul(committed) {
            self.commit_return = Some(usage);
        }
    }

    pub fn released(&mut self, usage: u16, sent_down: bool) -> Vec<InputEvent> {
        if self.commit_return == Some(usage) {
            self.commit_return = None;
            if !sent_down {
                return tap(usage).into();
            }
        }
        vec![]
    }

    /// Flush the current spelling before a modifier or shortcut. An empty preedit can be
    /// the first half of a commit, so preserve the spelling already on the host then.
    pub fn before_shortcut(&mut self) -> Vec<InputEvent> {
        self.commit_return = None;
        if self.want.is_empty() {
            return vec![];
        }
        self.end_batch()
    }

    /// End of a winit event batch: brings the host's copy of the preedit up to date.
    pub fn end_batch(&mut self) -> Vec<InputEvent> {
        self.committed_other = false;
        if self.want == self.sent {
            return vec![];
        }
        let want = std::mem::take(&mut self.want);
        let out = self.replace(&want);
        self.want = want;
        out
    }
}

fn tap(usage: u16) -> [InputEvent; 2] {
    [
        InputEvent::Key { usage, down: true },
        InputEvent::Key { usage, down: false },
    ]
}

pub fn is_modifier(usage: u16) -> bool {
    (0xE0..=0xE7).contains(&usage)
}

pub fn switches_ime(key: &Key) -> bool {
    matches!(
        key,
        Key::Named(
            NamedKey::HangulMode
                | NamedKey::HanjaMode
                | NamedKey::KanaMode
                | NamedKey::KanjiMode
                | NamedKey::Eisu
                | NamedKey::Hiragana
                | NamedKey::Katakana
                | NamedKey::HiraganaKatakana
        )
    )
}

/// AppKit calls the IME inside keyDown, and winit suppresses that KeyboardInput after
/// a commit. The current event gives us the physical key before that callback returns.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(super) fn macos_commit_key(window: &egui_winit::winit::window::Window) -> Option<u16> {
    use egui_winit::winit::keyboard::PhysicalKey;
    use egui_winit::winit::platform::scancode::PhysicalKeyExtScancode;
    use egui_winit::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use objc2_app_kit::{NSEventType, NSView};

    let RawWindowHandle::AppKit(handle) = window.window_handle().ok()?.as_raw() else {
        return None;
    };
    // SAFETY: winit owns this NSView for the lifetime of the borrowed window, on the UI thread.
    let view = unsafe { handle.ns_view.cast::<NSView>().as_ref() };
    let window = view.window()?;
    let event = window.currentEvent()?;
    if event.r#type() != NSEventType::KeyDown || event.windowNumber() != window.windowNumber() {
        return None;
    }
    if event.isARepeat() {
        return None;
    }
    let PhysicalKey::Code(code) = PhysicalKey::from_scancode(u32::from(event.keyCode())) else {
        return None;
    };
    let usage = super::keymap::hid_usage(code)?;
    ENTER.contains(&usage).then_some(usage)
}

/// Hangul syllables and jamo only (what a Korean IME shows while composing).
fn hangul(t: &str) -> bool {
    !t.is_empty()
        && t.chars().all(|c| {
            matches!(c, '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{AC00}'..='\u{D7A3}')
        })
}

fn split(t: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in t.chars() {
        if cur.len() + c.len_utf8() > TEXT_INPUT_BYTES {
            out.push(std::mem::take(&mut cur));
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPACE: u16 = 0x2C;
    const H: u16 = 0x0B; // the key that types ㅎ on a Korean 2-set layout

    fn text(s: &str) -> InputEvent {
        InputEvent::Text(s.into())
    }
    fn bs(n: usize) -> Vec<InputEvent> {
        (0..n)
            .flat_map(|_| {
                [
                    InputEvent::Key {
                        usage: BACKSPACE,
                        down: true,
                    },
                    InputEvent::Key {
                        usage: BACKSPACE,
                        down: false,
                    },
                ]
            })
            .collect()
    }
    fn pre(s: &str) -> WinitIme {
        WinitIme::Preedit(s.into(), Some((0, 0)))
    }
    /// One winit event batch: the events, then the batch end.
    fn batch(ime: &mut Ime, evs: &[WinitIme]) -> Vec<InputEvent> {
        let mut out: Vec<InputEvent> = evs.iter().flat_map(|e| ime.on_event(e)).collect();
        out.extend(ime.end_batch());
        out
    }

    /// 두벌식 "한" then Enter: the host sees each step and the forwarded Return.
    #[test]
    fn hangul_composition_is_typed_live() {
        let mut ime = Ime::default();
        let letter = Key::Character("g".into());
        let enter = Key::Named(NamedKey::Enter);
        let space = Key::Character(" ".into());
        assert!(ime.on_event(&WinitIme::Enabled).is_empty());
        assert!(
            ime.swallow(H, &Key::Named(NamedKey::Process)),
            "the first jamo press stays local before preedit arrives"
        );
        assert!(
            !ime.swallow(H, &letter),
            "the same physical key in English mode reaches the host"
        );
        assert_eq!(batch(&mut ime, &[pre("ㅎ")]), [text("ㅎ")]);
        assert!(
            ime.swallow(H, &letter),
            "keys during composition never reach the host"
        );
        assert_eq!(
            batch(&mut ime, &[pre("하")]),
            [bs(1), vec![text("하")]].concat()
        );
        assert_eq!(
            batch(&mut ime, &[pre("한")]),
            [bs(1), vec![text("한")]].concat()
        );
        assert_eq!(ime.overlay(), "", "the host shows it; no local overlay");
        // ibus/Windows: empty preedit right before the commit costs nothing
        let mut commit = ime.on_event(&pre(""));
        commit.extend(ime.on_event(&WinitIme::Commit("한".into())));
        assert!(commit.is_empty(), "{commit:?}");
        assert!(!ime.swallow(0x28, &enter));
        assert!(ime.released(0x28, true).is_empty());
        assert!(
            !ime.swallow(SPACE, &space),
            "a space after the commit is typed"
        );
        assert!(ime.end_batch().is_empty());
        assert!(!ime.swallow(0x28, &enter), "a later Enter is a normal key");

        // 하 + ㄴ + ㅏ: "한" splits into committed "하" and a new "나"
        batch(&mut ime, &[pre("한")]);
        assert_eq!(
            batch(&mut ime, &[WinitIme::Commit("하".into()), pre("나")]),
            [bs(1), vec![text("하"), text("나")]].concat()
        );
        assert!(ime.swallow(SPACE, &space));
        // Backspace through the composition removes it from the host
        assert_eq!(batch(&mut ime, &[pre("")]), bs(1));
        assert!(!ime.swallow(H, &letter));

        batch(&mut ime, &[pre("ㄱ")]);
        ime.on_event(&WinitIme::Disabled);
        assert!(ime.preedit.is_empty() && !ime.swallow(H, &letter));
        assert!(ime.end_batch().is_empty(), "what the host shows stays");
    }

    #[test]
    fn macos_return_completion_waits_for_the_matching_release_across_batches() {
        let mut ime = Ime::default();
        ime.on_event(&WinitIme::Commit("한".into()));
        ime.expect_macos_return_release(0x28, "한");
        assert!(ime.end_batch().is_empty());
        assert!(ime.released(0x58, false).is_empty());
        assert_eq!(ime.released(0x28, false), tap(0x28));
        assert!(ime.released(0x28, false).is_empty());
        // The next physical Enter goes through as a regular press. No second tap on its release.
        assert!(!ime.swallow(0x28, &Key::Named(NamedKey::Enter)));
        assert!(ime.released(0x28, true).is_empty());
    }

    #[test]
    fn commits_from_other_keys_and_non_hangul_candidate_selection_never_make_a_return() {
        let mut ime = Ime::default();
        ime.on_event(&WinitIme::Commit("한".into()));
        ime.expect_macos_return_release(SPACE, "한");
        assert!(ime.released(0x28, false).is_empty());
        ime.on_event(&WinitIme::Commit("你好".into()));
        ime.expect_macos_return_release(0x28, "你好");
        assert!(ime.swallow(0x28, &Key::Named(NamedKey::Enter)));
        assert!(ime.released(0x28, false).is_empty());
    }

    #[test]
    fn modifier_passes_and_pending_syllable_is_sent_before_it() {
        let mut ime = Ime::default();
        ime.on_event(&pre("한"));
        assert!(!ime.swallow(0xE0, &Key::Named(NamedKey::Control)));
        assert_eq!(ime.before_shortcut(), [text("한")]);
        assert!(ime.on_event(&WinitIme::Commit("한".into())).is_empty());
        assert!(switches_ime(&Key::Named(NamedKey::HangulMode)));
    }

    #[test]
    fn other_scripts_send_only_the_commit() {
        let mut ime = Ime::default();
        assert!(batch(&mut ime, &[pre("nihao")]).is_empty());
        assert_eq!(ime.overlay(), "nihao");
        assert_eq!(
            batch(&mut ime, &[WinitIme::Commit("你好".into())]),
            [text("你好")]
        );
    }

    #[test]
    fn long_commit_splits_at_char_boundaries() {
        let mut ime = Ime::default();
        let t = "가".repeat(400); // 1200 bytes
        let parts: Vec<String> = ime
            .on_event(&WinitIme::Commit(t.clone()))
            .into_iter()
            .map(|e| match e {
                InputEvent::Text(s) => s,
                e => panic!("{e:?}"),
            })
            .collect();
        assert!(parts.iter().all(|p| p.len() <= TEXT_INPUT_BYTES));
        assert_eq!(parts.concat(), t);
        assert_eq!(parts.len(), 2);
        assert!(ime.on_event(&WinitIme::Commit(String::new())).is_empty());
    }
}
