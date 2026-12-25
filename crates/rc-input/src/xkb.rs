//! IME text on Wayland: characters -> evdev key + modifier keys, looked up in the XKB keymap the
//! EIS keyboard sends. libxkbcommon is loaded at run time (xkbcommon-dl); every Wayland desktop
//! ships it. Owner: B5-WAY.
//!
//! libei cannot change the keymap (X11 borrows a free keycode instead), so only characters the
//! host's active layout can type are typed. Hangul syllables, CJK ideographs and emoji usually
//! cannot: Korean layouts carry jamo and a Hangul toggle key, never composed syllables.
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::os::raw::c_char;

use xkbcommon_dl::{self as x, xkb_context, xkb_keymap, xkb_state};

/// One character: hold `mods` (evdev codes, in order), tap `key`, release `mods` in reverse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stroke {
    pub(crate) mods: Vec<u32>,
    pub(crate) key: u32,
}

const SHIFT_L: u32 = 0xFFE1;
const LEVEL3: u32 = 0xFE03; // ISO_Level3_Shift (AltGr)
/// Modifier keys tried, fewest first: a character reachable without a modifier never gets one.
const COMBOS: [&[u32]; 4] = [&[], &[SHIFT_L], &[LEVEL3], &[SHIFT_L, LEVEL3]];

/// The keys that type `text`, and how many characters the table lacks (skipped, never replaced).
/// Newline types Return and tab types Tab; other control characters are dropped, as on X11.
pub(crate) fn plan<'a>(text: &str, table: &'a HashMap<char, Stroke>) -> (Vec<&'a Stroke>, usize) {
    let (mut out, mut missing) = (Vec::new(), 0);
    for c in text.chars() {
        let c = match c {
            '\n' => '\r', // Return's keysym maps to U+000D
            '\t' => '\t',
            c if c.is_control() => continue,
            c => c,
        };
        match table.get(&c) {
            Some(s) => out.push(s),
            None => missing += 1,
        }
    }
    (out, missing)
}

/// Owns the libxkbcommon objects of one lookup.
struct Xkb {
    f: &'static x::XkbCommon,
    ctx: *mut xkb_context,
    km: *mut xkb_keymap,
    st: *mut xkb_state,
}

impl Drop for Xkb {
    fn drop(&mut self) {
        // SAFETY: each pointer is null or owned by this struct; unref accepts null.
        unsafe {
            (self.f.xkb_state_unref)(self.st);
            (self.f.xkb_keymap_unref)(self.km);
            (self.f.xkb_context_unref)(self.ctx);
        }
    }
}

impl Xkb {
    /// The one keysym of evdev+8 keycode `kc` in the current state, 0 if none or several.
    fn sym(&self, kc: u32) -> u32 {
        // SAFETY: `st` is a live state.
        unsafe { (self.f.xkb_state_key_get_one_sym)(self.st, kc) }
    }

    /// Fresh state: layout `group`, `locked` modifiers (Caps/Num Lock), then `keys` held down.
    fn reset(&mut self, group: u32, locked: u32, keys: &[u32]) -> Result<(), String> {
        // SAFETY: `km` is a live keymap; the old state is released before it is replaced.
        unsafe {
            (self.f.xkb_state_unref)(self.st);
            self.st = (self.f.xkb_state_new)(self.km);
            if self.st.is_null() {
                return Err("xkb_state_new failed".into());
            }
            (self.f.xkb_state_update_mask)(self.st, 0, 0, locked, 0, 0, group);
            for &k in keys {
                (self.f.xkb_state_update_key)(self.st, k, x::xkb_key_direction::XKB_KEY_DOWN);
            }
        }
        Ok(())
    }
}

/// Every character the keymap text `keymap` types in layout `group` with `locked` modifiers.
/// Err = libxkbcommon missing or the keymap does not compile.
pub(crate) fn char_table(
    keymap: &[u8],
    group: u32,
    locked: u32,
) -> Result<HashMap<char, Stroke>, String> {
    let f = x::xkbcommon_option().ok_or("libxkbcommon is not installed")?;
    let text = keymap.strip_suffix(&[0]).unwrap_or(keymap); // fds usually carry the C string's NUL
    // SAFETY: plain libxkbcommon calls; `text` outlives the call that reads it, results are checked.
    let mut k = unsafe {
        let ctx = (f.xkb_context_new)(x::xkb_context_flags::XKB_CONTEXT_NO_DEFAULT_INCLUDES);
        let km = if ctx.is_null() {
            std::ptr::null_mut()
        } else {
            (f.xkb_keymap_new_from_buffer)(
                ctx,
                text.as_ptr() as *const c_char,
                text.len(),
                x::xkb_keymap_format::XKB_KEYMAP_FORMAT_TEXT_V1,
                x::xkb_keymap_compile_flags::XKB_KEYMAP_COMPILE_NO_FLAGS,
            )
        };
        Xkb {
            f,
            ctx,
            km,
            st: std::ptr::null_mut(),
        }
    };
    if k.km.is_null() {
        return Err("the compositor's keymap does not compile".into());
    }
    // SAFETY: `km` is a live keymap.
    let (lo, hi) = unsafe {
        (
            (f.xkb_keymap_min_keycode)(k.km),
            (f.xkb_keymap_max_keycode)(k.km),
        )
    };
    let keycodes = lo.max(8)..=hi.min(8 + 0xFFFF);
    k.reset(group, locked, &[])?;
    let find = |k: &Xkb, sym| keycodes.clone().find(|&kc| k.sym(kc) == sym);
    let (shift, level3) = (find(&k, SHIFT_L), find(&k, LEVEL3));
    let mut table = HashMap::new();
    for combo in COMBOS {
        let keys: Option<Vec<u32>> = combo
            .iter()
            .map(|&m| if m == SHIFT_L { shift } else { level3 })
            .collect();
        let Some(keys) = keys else { continue }; // that modifier key is not on the keymap
        k.reset(group, locked, &keys)?;
        for kc in keycodes.clone() {
            // SAFETY: pure function on a keysym.
            let cp = unsafe { (f.xkb_keysym_to_utf32)(k.sym(kc)) };
            if let Some(c) = char::from_u32(cp).filter(|&c| c != '\0') {
                table.entry(c).or_insert_with(|| Stroke {
                    mods: keys.iter().map(|m| m - 8).collect(),
                    key: kc - 8,
                });
            }
        }
    }
    Ok(table)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A complete, include-free keymap like the ones compositors send (evdev keycodes + 8).
    pub(crate) const KEYMAP: &str = r#"xkb_keymap {
xkb_keycodes "t" { minimum = 8; maximum = 255;
  <AE01> = 10; <AC01> = 38; <LFSH> = 50; <RALT> = 108; <RTRN> = 36; <SPCE> = 65; <TAB> = 23; };
xkb_types "t" {
  virtual_modifiers LevelThree;
  type "ONE_LEVEL" { modifiers = none; level_name[Level1] = "Any"; };
  type "TWO_LEVEL" { modifiers = Shift; map[Shift] = Level2;
    level_name[Level1] = "Base"; level_name[Level2] = "Shift"; };
  type "ALPHABETIC" { modifiers = Shift+Lock; map[Shift] = Level2; map[Lock] = Level2;
    level_name[Level1] = "Base"; level_name[Level2] = "Caps"; };
  type "FOUR_LEVEL" { modifiers = Shift+LevelThree; map[Shift] = Level2;
    map[LevelThree] = Level3; map[Shift+LevelThree] = Level4;
    level_name[Level1] = "1"; level_name[Level2] = "2"; level_name[Level3] = "3"; level_name[Level4] = "4"; };
};
xkb_compatibility "t" {
  virtual_modifiers LevelThree;
  interpret Shift_L { action = SetMods(modifiers = Shift); };
  interpret ISO_Level3_Shift { virtualModifier = LevelThree; action = SetMods(modifiers = LevelThree); };
};
xkb_symbols "t" {
  key <AE01> { [ 1, exclam ] };
  key <AC01> { type = "FOUR_LEVEL", [ a, A, ae, AE ] };
  key <LFSH> { [ Shift_L ] };
  key <RALT> { type = "ONE_LEVEL", [ ISO_Level3_Shift ] };
  key <RTRN> { [ Return ] };
  key <SPCE> { [ space ] };
  key <TAB> { [ Tab ] };
  modifier_map Shift { <LFSH> };
  modifier_map Mod5 { <RALT> };
};
};
"#;

    fn st(mods: &[u32], key: u32) -> Stroke {
        Stroke {
            mods: mods.to_vec(),
            key,
        }
    }

    #[test]
    fn plan_skips_what_the_table_lacks() {
        let t = HashMap::from([('a', st(&[], 30)), ('\r', st(&[], 28)), ('\t', st(&[], 15))]);
        let (keys, missing) = plan("a한\n\u{7}\tb", &t);
        assert_eq!(keys, [&t[&'a'], &t[&'\r'], &t[&'\t']]);
        assert_eq!(missing, 2); // 한 and b, never some other key; BEL is dropped silently
    }

    #[test]
    fn keymap_lookup() {
        if x::xkbcommon_option().is_none() {
            eprintln!("libxkbcommon not installed: skipped");
            return;
        }
        let mut nul = KEYMAP.as_bytes().to_vec();
        nul.push(0);
        let t = char_table(&nul, 0, 0).unwrap();
        // evdev = keycode - 8; Shift_L = 42, AltGr = 100
        assert_eq!(t[&'a'], st(&[], 30));
        assert_eq!(t[&'A'], st(&[42], 30));
        assert_eq!(t[&'æ'], st(&[100], 30));
        assert_eq!(t[&'Æ'], st(&[42, 100], 30));
        assert_eq!(t[&'1'], st(&[], 2));
        assert_eq!(t[&'!'], st(&[42], 2));
        assert_eq!(t[&' '], st(&[], 57));
        assert_eq!(t[&'\r'], st(&[], 28));
        assert_eq!(t[&'\t'], st(&[], 15));
        assert!(!t.contains_key(&'한'));
        assert!(char_table(b"xkb_keymap { nonsense", 0, 0).is_err());
    }
}
