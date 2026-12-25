use egui_winit::winit::{
    event::{ElementState, Ime, WindowEvent},
    keyboard::{Key, KeyCode, NamedKey, PhysicalKey},
};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

const LIMIT: u64 = 256 * 1024;

pub(super) struct Trace {
    file: File,
    left: u64,
    active_batch: bool,
}

impl Trace {
    pub(super) fn open(data: &Path) -> Option<Self> {
        if std::env::var_os("RC_IME_TRACE").as_deref()? != "1" {
            return None;
        }
        std::fs::create_dir_all(data).ok()?;
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(data.join("ime-trace.log")).ok()?;
        file.try_lock().ok()?;
        file.set_len(0).ok()?;
        Some(Self {
            file,
            left: LIMIT,
            active_batch: false,
        })
    }

    pub(super) fn event(&mut self, event: &WindowEvent) {
        if let Some(kind) = kind(event) {
            self.record(kind);
            self.active_batch = true;
        }
    }

    pub(super) fn end_batch(&mut self) {
        if std::mem::take(&mut self.active_batch) {
            self.record("batch end");
        }
    }

    fn record(&mut self, kind: &str) {
        let bytes = kind.len() as u64 + 1;
        if bytes <= self.left {
            self.left -= bytes;
            let _ = writeln!(self.file, "{kind}");
        }
    }
}

fn kind(event: &WindowEvent) -> Option<&'static str> {
    Some(match event {
        WindowEvent::Focused(true) => "focus gained",
        WindowEvent::Focused(false) => "focus lost",
        WindowEvent::Ime(Ime::Enabled) => "ime enabled",
        WindowEvent::Ime(Ime::Disabled) => "ime disabled",
        WindowEvent::Ime(Ime::Preedit(..)) => "ime preedit",
        WindowEvent::Ime(Ime::Commit(_)) => "ime commit",
        WindowEvent::KeyboardInput { event, .. } => {
            let enter = matches!(
                event.physical_key,
                PhysicalKey::Code(KeyCode::Enter | KeyCode::NumpadEnter)
            );
            let space = event.physical_key == PhysicalKey::Code(KeyCode::Space);
            let process = event.logical_key == Key::Named(NamedKey::Process);
            match (enter, space, process, event.state) {
                (true, _, true, ElementState::Pressed) => "ime key enter down",
                (true, _, true, ElementState::Released) => "ime key enter up",
                (true, _, false, ElementState::Pressed) => "key enter down",
                (true, _, false, ElementState::Released) => "key enter up",
                (_, true, true, ElementState::Pressed) => "ime key space down",
                (_, true, true, ElementState::Released) => "ime key space up",
                (_, true, false, ElementState::Pressed) => "key space down",
                (_, true, false, ElementState::Released) => "key space up",
                (_, _, true, ElementState::Pressed) => "ime key other down",
                (_, _, true, ElementState::Released) => "ime key other up",
                (_, _, false, ElementState::Pressed) => "key other down",
                (_, _, false, ElementState::Released) => "key other up",
            }
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_labels_exclude_composed_text() {
        for s in ["secret", "한글", ""] {
            assert_eq!(
                kind(&WindowEvent::Ime(Ime::Commit(s.into()))),
                Some("ime commit")
            );
            assert_eq!(
                kind(&WindowEvent::Ime(Ime::Preedit(s.into(), None))),
                Some("ime preedit")
            );
        }
    }
}
