//! M4 unattended access storage (decision #8, #24). Owner: M4-UNAT.
//!
//! The OPAQUE server record (host long-term secret + password file) lives only in the OS
//! keystore, one entry per profile. A marker `data/unattended.keystore` says it is on, so status
//! text never touches the keystore. Turning on refuses unless the device key is in the keystore
//! too: a profile on the 0600 file fallback cannot be reached unattended.
//! The lockout state (`data/unattended-lockout.json`) is not secret: failure times only.

use crate::keystore::{Renamed, SecretStore, os_entry_renamed};
use crate::{KeyStorage, Paths, atomic_write, create_private_dir, device_key_storage};
use rc_core::{UnattendedLock, UnattendedStore};
use std::fs;
use std::io;
use zeroize::Zeroizing;

const SERVICE: &str = "besidedesk.unattended";
/// The service name before the app became BesideDesk (moved on first read).
const OLD_SERVICE: &str = "remote-control.unattended";
pub(crate) const MARKER: &str = "unattended.keystore";
const LOCKOUT: &str = "unattended-lockout.json";
pub const KEYSTORE_REQUIRED: &str =
    "unattended access needs the OS keystore (the device key is kept in a file on this system)";

pub struct Unattended {
    paths: Paths,
}

impl Unattended {
    pub fn new(p: &Paths) -> Self {
        Self { paths: p.clone() }
    }

    /// On or off, without touching the keystore (for status text).
    pub fn is_on(p: &Paths) -> bool {
        device_key_storage(p) == KeyStorage::Keystore && p.data.join(MARKER).exists()
    }

    fn entry(&self) -> Result<Renamed<keyring_core::Entry>, String> {
        let profile = self.paths.keystore.as_deref().ok_or(KEYSTORE_REQUIRED)?;
        os_entry_renamed(SERVICE, OLD_SERVICE, profile)
    }
}

/// None = off. Marker without an entry = Err (the host treats it as off).
fn record_with(
    p: &Paths,
    ks: impl FnOnce() -> Result<Box<dyn SecretStore>, String>,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    if !Unattended::is_on(p) {
        return Ok(None);
    }
    match ks()?.get()? {
        Some(r) => Ok(Some(r)),
        None => {
            Err("the unattended record is missing from the OS keystore; turn it on again".into())
        }
    }
}

fn set_with(
    p: &Paths,
    ks: impl FnOnce() -> Result<Box<dyn SecretStore>, String>,
    record: Option<&[u8]>,
) -> Result<(), String> {
    let marker = p.data.join(MARKER);
    let e = |e: io::Error| e.to_string();
    let _lock = crate::keystore::key_lock(p).map_err(e)?;
    let Some(record) = record else {
        // off at once (the marker), then the secret goes
        match fs::remove_file(&marker) {
            Ok(()) => crate::sync_dir(&p.data),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.to_string()),
        }
        return ks().and_then(|ks| ks.delete());
    };
    if p.keystore.is_none() || device_key_storage(p) != KeyStorage::Keystore {
        return Err(KEYSTORE_REQUIRED.into());
    }
    let ks = ks()?;
    ks.set(record)?;
    if !matches!(ks.get(), Ok(Some(back)) if back.as_slice() == record) {
        return Err("the OS keystore did not keep the unattended record".into());
    }
    create_private_dir(&p.data).map_err(e)?;
    atomic_write(
        &marker,
        b"unattended access is on; the record is in the OS keystore\n",
    )
    .map_err(e)
}

fn boxed(e: Renamed<keyring_core::Entry>) -> Box<dyn SecretStore> {
    Box::new(e)
}

impl UnattendedStore for Unattended {
    fn record(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        // off (the usual case, asked on every unattended attempt): no thread, no keystore
        if !Unattended::is_on(&self.paths) {
            return Ok(None);
        }
        crate::keystore::plain_thread(|| record_with(&self.paths, || self.entry().map(boxed)))
            .map_err(crate::keystore::no_thread)?
    }

    fn set_record(&self, record: Option<&[u8]>) -> Result<(), String> {
        crate::keystore::plain_thread(|| set_with(&self.paths, || self.entry().map(boxed), record))
            .map_err(crate::keystore::no_thread)?
    }

    fn lockout(&self) -> Result<UnattendedLock, String> {
        let path = self.paths.data.join(LOCKOUT);
        match fs::read(&path) {
            Ok(b) => {
                serde_json::from_slice(&b).map_err(|e| format!("{} corrupt: {e}", path.display()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(UnattendedLock::default()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn save_lockout(&self, l: &UnattendedLock) -> Result<(), String> {
        let b = serde_json::to_vec(l).map_err(|e| e.to_string())?;
        create_private_dir(&self.paths.data).map_err(|e| e.to_string())?;
        atomic_write(&self.paths.data.join(LOCKOUT), &b).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<Option<Vec<u8>>>>);
    impl SecretStore for Fake {
        fn get(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
            Ok(self.0.lock().unwrap().clone().map(Zeroizing::new))
        }
        fn set(&self, s: &[u8]) -> Result<(), String> {
            *self.0.lock().unwrap() = Some(s.to_vec());
            Ok(())
        }
        fn delete(&self) -> Result<(), String> {
            *self.0.lock().unwrap() = None;
            Ok(())
        }
    }

    fn ks(f: &Fake) -> impl FnOnce() -> Result<Box<dyn SecretStore>, String> {
        let f = f.clone();
        move || Ok(Box::new(f) as Box<dyn SecretStore>)
    }

    #[test]
    fn file_key_storage_refuses_enabling() {
        let d = tempfile::tempdir().unwrap();
        // portable dir: no keystore at all
        let p = Paths::at(d.path());
        let u = Unattended::new(&p);
        assert_eq!(u.set_record(Some(b"rec")), Err(KEYSTORE_REQUIRED.into()));
        assert!(!Unattended::is_on(&p));
        assert_eq!(u.record(), Ok(None));
        // keystore profile, but the device key fell back to the file
        let mut p = Paths::at(d.path());
        p.keystore = Some("test".into());
        crate::keystore::load_with(&p, Err("no Secret Service".into())).unwrap();
        assert_eq!(device_key_storage(&p), KeyStorage::File);
        let f = Fake::default();
        assert_eq!(
            set_with(&p, ks(&f), Some(b"rec")),
            Err(KEYSTORE_REQUIRED.into())
        );
        assert!(f.0.lock().unwrap().is_none(), "nothing stored");
        assert!(!Unattended::is_on(&p));
    }

    #[test]
    fn on_off_round_trip_in_the_keystore() {
        let d = tempfile::tempdir().unwrap();
        let mut p = Paths::at(d.path());
        p.keystore = Some("test".into());
        let f = Fake::default();
        crate::keystore::load_with(&p, Ok(&f)).unwrap(); // device key into the (fake) keystore
        assert_eq!(device_key_storage(&p), KeyStorage::Keystore);
        let f = Fake::default();
        set_with(&p, ks(&f), Some(b"S3CR3T")).unwrap();
        assert!(Unattended::is_on(&p));
        assert_eq!(
            record_with(&p, ks(&f)).unwrap().as_deref().map(|v| &v[..]),
            Some(&b"S3CR3T"[..])
        );
        // nothing secret on disk
        for e in fs::read_dir(&p.data).unwrap() {
            let b = fs::read(e.unwrap().path()).unwrap();
            assert!(!b.windows(6).any(|w| w == b"S3CR3T"));
        }
        set_with(&p, ks(&f), None).unwrap();
        assert!(!Unattended::is_on(&p));
        assert!(f.0.lock().unwrap().is_none());
        assert_eq!(record_with(&p, ks(&f)), Ok(None));
        // marker without entry: an error, never "on"
        set_with(&p, ks(&f), Some(b"S3CR3T")).unwrap();
        f.delete().unwrap();
        assert!(record_with(&p, ks(&f)).is_err());
    }

    #[test]
    fn record_under_the_old_name_stays_on_and_moves() {
        let d = tempfile::tempdir().unwrap();
        let mut p = Paths::at(d.path());
        p.keystore = Some("test".into());
        crate::keystore::load_with(&p, Ok(&Fake::default())).unwrap();
        let (new, old) = (Fake::default(), Fake::default());
        let renamed = || {
            let (new, old) = (new.clone(), old.clone());
            move || Ok(Box::new(Renamed { new, old }) as Box<dyn SecretStore>)
        };
        // an install from before the rename: marker + record under the old service name
        set_with(&p, ks(&old), Some(b"REC")).unwrap();
        assert_eq!(
            record_with(&p, renamed())
                .unwrap()
                .as_deref()
                .map(|v| &v[..]),
            Some(&b"REC"[..])
        );
        assert_eq!(new.0.lock().unwrap().as_deref(), Some(&b"REC"[..]));
        assert!(
            old.0.lock().unwrap().is_none(),
            "old entry gone after the copy"
        );
        // off removes the record under both names
        *old.0.lock().unwrap() = Some(b"REC".to_vec());
        set_with(&p, renamed(), None).unwrap();
        assert!(new.0.lock().unwrap().is_none() && old.0.lock().unwrap().is_none());
    }

    #[test]
    fn lockout_persists_and_corrupt_fails_closed() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        let u = Unattended::new(&p);
        assert_eq!(u.lockout().unwrap(), UnattendedLock::default());
        let l = UnattendedLock {
            failures_ms: vec![1, 2],
            locked_until_ms: 99,
        };
        u.save_lockout(&l).unwrap();
        assert_eq!(Unattended::new(&p).lockout().unwrap(), l);
        fs::write(p.data.join(LOCKOUT), b"{").unwrap();
        assert!(u.lockout().is_err());
    }
}
