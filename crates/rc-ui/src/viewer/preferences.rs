//! Batch view preference writes while the profile lock is busy.
use rc_core::{DeviceId, DisplayGeometry, QualityPreset, ViewPreferences};
use std::collections::VecDeque;
use std::io;
use std::sync::mpsc::Receiver;

pub(super) enum Change {
    Display(DisplayGeometry, bool), // initialize only if unset
    Quality(QualityPreset),
    ActualSize(bool),
    Sound(rc_core::SoundPreferences),
    ShortcutTranslation(bool),
    #[cfg(target_os = "macos")]
    SystemShortcuts(bool),
}

#[derive(Default)]
pub(super) struct Patch {
    display: Option<(DisplayGeometry, bool)>,
    quality: Option<QualityPreset>,
    actual_size: Option<bool>,
    sound: Option<rc_core::SoundPreferences>,
    shortcut_translation: Option<bool>,
    #[cfg(target_os = "macos")]
    system_shortcuts: Option<bool>,
}

impl Patch {
    fn merge(&mut self, change: Change) {
        match change {
            Change::Display(geometry, if_unset) => {
                if !if_unset || self.display.is_none_or(|(_, was_if_unset)| was_if_unset) {
                    self.display = Some((geometry, if_unset));
                }
            }
            Change::Quality(quality) => self.quality = Some(quality),
            Change::ActualSize(actual_size) => self.actual_size = Some(actual_size),
            Change::Sound(sound) => self.sound = Some(sound),
            Change::ShortcutTranslation(on) => self.shortcut_translation = Some(on),
            #[cfg(target_os = "macos")]
            Change::SystemShortcuts(on) => self.system_shortcuts = Some(on),
        }
    }

    pub(super) fn apply(&self, prefs: &mut ViewPreferences) {
        if let Some((geometry, if_unset)) = self.display
            && (!if_unset || prefs.display.is_none())
        {
            prefs.display = Some(geometry);
        }
        if let Some(quality) = self.quality {
            prefs.quality = quality;
        }
        if let Some(sound) = self.sound {
            prefs.sound = sound;
        }
        #[cfg(target_os = "macos")]
        if let Some(on) = self.system_shortcuts {
            prefs.forward_system_shortcuts = on;
        }
        if let Some(on) = self.shortcut_translation {
            prefs.translate_shortcuts = on;
        }
        if let Some(actual_size) = self.actual_size {
            prefs.actual_size = actual_size;
        }
    }
}

pub(super) fn write_pending(
    writes: Receiver<(DeviceId, Change)>,
    mut write: impl FnMut(DeviceId, &Patch) -> io::Result<()>,
    mut failed: impl FnMut(),
) {
    let mut pending = VecDeque::<(DeviceId, Patch, bool)>::new();
    loop {
        let first = if pending.is_empty() {
            let Ok(first) = writes.recv() else { return };
            Some(first)
        } else {
            None
        };
        for (host, change) in first.into_iter().chain(writes.try_iter()) {
            if let Some((_, patch, _)) = pending.iter_mut().find(|(id, ..)| *id == host) {
                patch.merge(change);
            } else {
                let mut patch = Patch::default();
                patch.merge(change);
                pending.push_back((host, patch, false));
            }
        }
        let (host, patch, retried) = pending.pop_front().expect("queued preferences");
        match write(host, &patch) {
            Ok(()) => {}
            // shortcut: retry one lock timeout, use a shared profile writer if contention persists.
            Err(e) if e.kind() == io::ErrorKind::TimedOut && !retried => {
                pending.push_front((host, patch, true));
            }
            Err(_) => failed(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_retry_merges_latest_fields_per_host_and_reports_final_failure() {
        let (tx, rx) = std::sync::mpsc::channel();
        let a = DeviceId([1; 32]);
        let b = DeviceId([2; 32]);
        tx.send((a, Change::Quality(QualityPreset::Responsive)))
            .unwrap();
        tx.send((a, Change::ActualSize(true))).unwrap();
        let mut tx = Some(tx);
        let mut attempted = Vec::new();
        let mut failed = 0;
        write_pending(
            rx,
            |host, patch| {
                let mut prefs = ViewPreferences::default();
                patch.apply(&mut prefs);
                attempted.push((host, prefs.quality, prefs.actual_size));
                if let Some(tx) = tx.take() {
                    tx.send((a, Change::Quality(QualityPreset::Balanced)))
                        .unwrap();
                    tx.send((a, Change::Quality(QualityPreset::Sharp))).unwrap();
                    tx.send((b, Change::ActualSize(true))).unwrap();
                }
                if host == a {
                    Err(io::ErrorKind::TimedOut.into())
                } else {
                    Ok(())
                }
            },
            || failed += 1,
        );
        assert_eq!(
            attempted,
            [
                (a, QualityPreset::Responsive, true),
                (a, QualityPreset::Sharp, true),
                (b, QualityPreset::Auto, true),
            ]
        );
        assert_eq!(failed, 1);
    }
}
