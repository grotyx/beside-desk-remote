//! Profile-local viewer preferences keyed by the verified app identity.
use crate::{Paths, atomic_write, lock_data_file};
use rc_core::{DeviceId, ViewPreferences};
use std::fs::File;
use std::io::{self, Read};

const MAX_HOSTS: usize = 128;
const MAX_BYTES: u64 = 128 * 1024;

type Entries = Vec<(DeviceId, ViewPreferences)>;

fn read(paths: &Paths) -> io::Result<Entries> {
    let file = match File::open(paths.data.join("viewer.json")) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Ok(Vec::new());
    }
    let mut entries: Entries = serde_json::from_slice(&bytes).unwrap_or_default();
    entries.truncate(MAX_HOSTS);
    Ok(entries)
}

pub fn load(paths: &Paths, host: DeviceId) -> ViewPreferences {
    read(paths)
        .unwrap_or_default()
        .into_iter()
        .find(|(id, _)| *id == host)
        .map_or_else(ViewPreferences::default, |(_, p)| p)
}

fn change(paths: &Paths, f: impl FnOnce(&mut Entries)) -> io::Result<()> {
    let _lock = lock_data_file(paths, "viewer.lock")?;
    let mut entries = read(paths)?;
    f(&mut entries);
    entries.truncate(MAX_HOSTS);
    let bytes = serde_json::to_vec(&entries).map_err(io::Error::other)?;
    atomic_write(&paths.data.join("viewer.json"), &bytes)
}

pub fn update(
    paths: &Paths,
    host: DeviceId,
    f: impl FnOnce(&mut ViewPreferences),
) -> io::Result<()> {
    change(paths, |entries| {
        let mut prefs = entries
            .iter()
            .position(|(id, _)| *id == host)
            .map_or_else(ViewPreferences::default, |index| entries.remove(index).1);
        f(&mut prefs);
        entries.insert(0, (host, prefs));
    })
}

pub fn forget(paths: &Paths, host: DeviceId) -> io::Result<()> {
    change(paths, |entries| entries.retain(|(id, _)| *id != host))
}

pub fn forget_fingerprint(paths: &Paths, fingerprint: &str) -> io::Result<()> {
    change(paths, |entries| {
        entries.retain(|(id, _)| id.fingerprint() != fingerprint)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::QualityPreset;

    #[test]
    fn old_viewer_settings_default_to_forwarding_and_translating_shortcuts() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        crate::create_private_dir(&paths.data).unwrap();
        let host = DeviceId([1; 32]);
        let other = DeviceId([2; 32]);
        let old = serde_json::json!([
            [host, {"actual_size": true, "sound": {"volume": 50}}]
        ]);
        std::fs::write(paths.data.join("viewer.json"), old.to_string()).unwrap();

        let prefs = load(&paths, host);
        assert!(prefs.forward_system_shortcuts);
        assert!(prefs.translate_shortcuts);
        assert!(prefs.actual_size);
        assert_eq!(prefs.sound.volume, 50);

        update(&paths, host, |p| {
            p.forward_system_shortcuts = false;
            p.translate_shortcuts = false;
        })
        .unwrap();
        let prefs = load(&paths, host);
        assert!(!prefs.forward_system_shortcuts);
        assert!(!prefs.translate_shortcuts);
        assert!(load(&paths, other).forward_system_shortcuts);
        assert!(load(&paths, other).translate_shortcuts);
    }

    #[test]
    fn read_error_aborts_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        std::fs::create_dir_all(paths.data.join("viewer.json")).unwrap();
        let host = DeviceId([1; 32]);
        assert_eq!(load(&paths, host), ViewPreferences::default());
        assert!(update(&paths, host, |_| panic!("mutation ran")).is_err());
    }

    #[test]
    fn concurrent_field_updates_recover_from_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        crate::create_private_dir(&paths.data).unwrap();
        std::fs::write(paths.data.join("viewer.json"), "corrupt").unwrap();
        let a = DeviceId([1; 32]);
        let b = DeviceId([2; 32]);
        assert_eq!(load(&paths, a), ViewPreferences::default());
        std::thread::scope(|s| {
            s.spawn(|| update(&paths, a, |p| p.actual_size = true).unwrap());
            s.spawn(|| update(&paths, a, |p| p.quality = QualityPreset::Sharp).unwrap());
            s.spawn(|| update(&paths, b, |p| p.quality = QualityPreset::Balanced).unwrap());
        });
        assert!(load(&paths, a).actual_size);
        assert_eq!(load(&paths, a).quality, QualityPreset::Sharp);
        assert_eq!(load(&paths, b).quality, QualityPreset::Balanced);
        forget(&paths, a).unwrap();
        assert_eq!(load(&paths, a), ViewPreferences::default());
    }
}
