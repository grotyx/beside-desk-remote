//! M2-KEY: the device key in the OS keystore (decision #24). Owner: M2-KEY.
//!
//! Windows Credential Manager (DPAPI, persist = local machine: never roams), macOS login
//! keychain, Linux Secret Service over D-Bus. One entry per profile. Only `Paths::default_for`
//! paths use the keystore (unless `RC_KEYSTORE=off`); `Paths::at` (tests, portable dirs) stays
//! on the 0600 file.
//!
//! A marker file `data/device.keystore` records that the key moved into the keystore. With the
//! marker, the keystore is the only source: any read failure is an error, never a new key (a new
//! identity would break every pin). Without it, an unusable keystore falls back to the file.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use zeroize::Zeroizing;

use crate::{Paths, StoreError, atomic_write, create_private_dir, file_key, read_key, sync_dir};

const SERVICE: &str = "besidedesk.device-key";
/// The service name before the app became BesideDesk; read once, then moved to `SERVICE`.
const OLD_SERVICE: &str = "remote-control.device-key";
const FILE_ONLY: &str = "device.key.file-only";
const MARKER: &str = "device.keystore";

/// Where this profile's device key lives. Unattended access (M4) requires `Keystore`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStorage {
    Keystore,
    /// `data/device.key`, 0600: no usable OS keystore (e.g. headless Linux without Secret Service).
    File,
}

/// One keystore entry. `Ok(None)` = no entry; `Err` = the keystore could not answer.
pub(crate) trait SecretStore {
    fn get(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String>;
    fn set(&self, secret: &[u8]) -> Result<(), String>;
    /// No entry is not an error.
    fn delete(&self) -> Result<(), String>;
}

impl SecretStore for keyring_core::Entry {
    fn get(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        match self.get_secret() {
            Ok(s) => Ok(Some(Zeroizing::new(s))),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(e) => Err(describe(e)),
        }
    }
    fn set(&self, secret: &[u8]) -> Result<(), String> {
        self.set_secret(secret).map_err(describe)
    }
    fn delete(&self) -> Result<(), String> {
        match self.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(e) => Err(describe(e)),
        }
    }
}

/// Linux's Secret Service store talks D-Bus through zbus, which `block_on`s (also when an entry
/// is dropped) and panics on a tokio runtime thread; the host and viewer call us from async
/// code. So everything that makes, uses and drops an OS entry runs on a short-lived plain thread.
/// Elsewhere the call runs in place. Err = the thread could not start (no panic: the caller
/// reports it as a keystore failure).
#[cfg(target_os = "linux")]
pub(crate) fn plain_thread<R: Send>(f: impl FnOnce() -> R + Send) -> io::Result<R> {
    std::thread::scope(|s| {
        let t = std::thread::Builder::new()
            .name("rc-keystore".into())
            .spawn_scoped(s, f)?;
        Ok(t.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn plain_thread<R: Send>(f: impl FnOnce() -> R + Send) -> io::Result<R> {
    Ok(f())
}

/// [`plain_thread`]'s start failure as keystore error text.
pub(crate) fn no_thread(e: io::Error) -> String {
    format!("the OS keystore could not be reached (no thread: {e})")
}

/// Error text without any secret bytes (two variants carry the raw blob).
fn describe(e: keyring_core::Error) -> String {
    match e {
        keyring_core::Error::BadEncoding(_) | keyring_core::Error::BadDataFormat(..) => {
            "entry has an unexpected format".into()
        }
        e => e.to_string(),
    }
}

/// An entry renamed with the app: reads fall back to the old service name and copy the secret
/// to the new one; the old entry is deleted only after the new one reads back equal, so a
/// failed copy never loses the secret (a lost device key = a new identity for every peer).
pub(crate) struct Renamed<S> {
    pub new: S,
    pub old: S,
}

impl<S: SecretStore> Renamed<S> {
    fn drop_old_once_new_holds(&self, secret: &[u8]) {
        if matches!(self.new.get(), Ok(Some(back)) if back.as_slice() == secret) {
            let _ = self.old.delete(); // a failed delete only leaves a stale copy behind
        }
    }
}

impl<S: SecretStore> SecretStore for Renamed<S> {
    fn get(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        if let Some(s) = self.new.get()? {
            return Ok(Some(s));
        }
        let Some(s) = self.old.get()? else {
            return Ok(None);
        };
        if self.new.set(&s).is_ok() {
            self.drop_old_once_new_holds(&s);
        }
        Ok(Some(s))
    }
    fn set(&self, secret: &[u8]) -> Result<(), String> {
        self.new.set(secret)?;
        self.drop_old_once_new_holds(secret);
        Ok(())
    }
    fn delete(&self) -> Result<(), String> {
        self.new.delete()?;
        self.old.delete()
    }
}

/// `service` (falling back to `old_service`) for this profile.
pub(crate) fn os_entry_renamed(
    service: &str,
    old_service: &str,
    profile: &str,
) -> Result<Renamed<keyring_core::Entry>, String> {
    Ok(Renamed {
        new: os_entry_for(service, profile)?,
        old: os_entry_for(old_service, profile)?,
    })
}

/// This profile's device-key entry in the platform keystore; `Err` = no keystore on this system.
fn os_entry(profile: &str) -> Result<Renamed<keyring_core::Entry>, String> {
    os_entry_renamed(SERVICE, OLD_SERVICE, profile)
}

/// This profile's entry for `service` (M4: also the unattended record).
pub(crate) fn os_entry_for(service: &str, profile: &str) -> Result<keyring_core::Entry, String> {
    #[allow(unused_imports)]
    use keyring_core::api::CredentialStoreApi;
    #[cfg(windows)]
    let entry = windows_native_keyring_store::Store::new().and_then(|s| {
        let local = std::collections::HashMap::from([("persistence", "Local")]);
        s.build(service, profile, Some(&local))
    });
    #[cfg(target_os = "macos")]
    let entry = apple_native_keyring_store::keychain::Store::new()
        .and_then(|s| s.build(service, profile, None));
    #[cfg(all(unix, not(target_os = "macos")))]
    let entry = zbus_secret_service_keyring_store::Store::new()
        .and_then(|s| s.build(service, profile, None));
    #[cfg(not(any(windows, unix)))]
    let entry: keyring_core::Result<keyring_core::Entry> =
        Err(keyring_core::Error::NotSupportedByStore(profile.into()));
    entry.map_err(describe)
}

/// The device key, created on first use, and where it is kept. Prefers the OS keystore and
/// migrates an existing `data/device.key` into it once.
pub fn load_device_key(p: &Paths) -> Result<(Zeroizing<[u8; 32]>, KeyStorage), StoreError> {
    plain_thread(|| {
        load_using(p, |profile| {
            let entry = os_entry(profile);
            load_locked(
                p,
                entry
                    .as_ref()
                    .map(|e| e as &dyn SecretStore)
                    .map_err(String::clone),
            )
        })
    })
    .map_err(|e| StoreError::Keystore(no_thread(e)))?
}

type LoadedKey = (Zeroizing<[u8; 32]>, KeyStorage);

fn load_using(
    p: &Paths,
    load: impl FnOnce(&str) -> Result<LoadedKey, StoreError>,
) -> Result<LoadedKey, StoreError> {
    let _lock = key_lock(p)?;
    let path = p.data.join("device.key");
    if p.data.join(FILE_ONLY).try_exists()? {
        let key = read_key(&path).map_err(|e| match e {
            StoreError::Io(err) if err.kind() == io::ErrorKind::NotFound => {
                StoreError::Keystore(format!("file-only device key missing: {}", path.display()))
            }
            other => other,
        })?;
        return Ok((key, KeyStorage::File));
    }
    match p.keystore.as_deref() {
        Some(profile) => load(profile),
        None if p.data.join(MARKER).try_exists()? && !path.try_exists()? =>
            Err(StoreError::Keystore("device key is in the OS keystore; run `besidedesk key to-file` in a logged-in session".into())),
        None => Ok((file_key(p)?, KeyStorage::File)),
    }
}

/// Where the key is kept, without touching the keystore (for status text).
pub fn device_key_storage(p: &Paths) -> KeyStorage {
    if p.keystore.is_some()
        && !p.data.join(FILE_ONLY).try_exists().unwrap_or(true)
        && p.data.join(MARKER).exists()
    {
        KeyStorage::Keystore
    } else {
        KeyStorage::File
    }
}

pub(crate) fn key_lock(p: &Paths) -> io::Result<fs::File> {
    create_private_dir(&p.data)?;
    // Host GUI, viewer children and CLI conversions share this lock.
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(p.data.join("device.key.lock"))?;
    lock.lock()?;
    Ok(lock)
}

#[cfg(test)]
pub(crate) fn load_with(
    p: &Paths,
    ks: Result<&dyn SecretStore, String>,
) -> Result<(Zeroizing<[u8; 32]>, KeyStorage), StoreError> {
    load_using(p, |_| load_locked(p, ks))
}

fn load_locked(
    p: &Paths,
    ks: Result<&dyn SecretStore, String>,
) -> Result<(Zeroizing<[u8; 32]>, KeyStorage), StoreError> {
    let path = p.data.join("device.key");
    let marker = p.data.join(MARKER);
    let file = match read_key(&path) {
        Ok(k) => Some(k),
        Err(StoreError::Io(e)) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    if marker.exists() {
        let ks = ks.map_err(|e| unreadable(&e))?;
        let key = existing_key(ks, &marker)?;
        if file.as_ref() == Some(&key) {
            wipe(&path)?; // a crash between marker and wipe left the migrated file behind
        }
        return Ok((key, KeyStorage::Keystore));
    }

    // No marker: the file (if any) is the identity in use; an unusable keystore keeps it there.
    let existing = match ks.as_ref().map(|ks| ks.get()) {
        Ok(Ok(e)) => e,
        _ => return Ok((file.map_or_else(|| file_key(p), Ok)?, KeyStorage::File)),
    };
    let key = match (&existing, file) {
        (Some(e), None) => to_key(e)?, // data dir reset; the keystore still has the identity
        (Some(e), Some(f)) if *to_key(e)? == *f => f,
        (Some(_), Some(_)) => {
            return Err(StoreError::Keystore(format!(
                "{} differs from this profile's OS keystore entry ({SERVICE}); refusing to pick \
                 one. Move the file away to keep the keystore identity",
                path.display()
            )));
        }
        // the file is written first (race-safe create), so a failed copy leaves it in place
        (None, f) => f.map_or_else(|| file_key(p), Ok)?,
    };
    if existing.is_none() {
        let ks = ks.as_ref().map_err(|e| unreadable(e))?;
        let copied = ks.set(key.as_ref()).is_ok()
            && matches!(ks.get(), Ok(Some(back)) if back.as_slice() == key.as_ref());
        if !copied {
            return Ok((key, KeyStorage::File));
        }
    }
    atomic_write(&marker, b"device key is in the OS keystore\n")?;
    if path.exists() {
        wipe(&path)?;
    }
    Ok((key, KeyStorage::Keystore))
}

#[cfg(unix)]
pub struct FileKeyChange {
    pub before: Zeroizing<[u8; 32]>,
    pub after: Zeroizing<[u8; 32]>,
    pub already_in_file: bool,
}

#[cfg(unix)]
pub fn device_key_to_file(p: &Paths) -> Result<FileKeyChange, StoreError> {
    plain_thread(|| {
        to_file_with(p, || {
            let Some(profile) = p.keystore.as_deref() else {
                return Ok(None);
            };
            let entry = os_entry(profile).map_err(|e| unreadable(&e))?;
            optional_key(&entry)
        })
    })
    .map_err(|e| StoreError::Keystore(no_thread(e)))?
}

fn optional_key(ks: &dyn SecretStore) -> Result<Option<Zeroizing<[u8; 32]>>, StoreError> {
    ks.get()
        .map_err(|e| unreadable(&e))?
        .map(|s| to_key(&s))
        .transpose()
}

fn existing_key(ks: &dyn SecretStore, marker: &Path) -> Result<Zeroizing<[u8; 32]>, StoreError> {
    match optional_key(ks)? {
        Some(key) => Ok(key),
        None => Err(StoreError::Keystore(format!(
            "the device key is missing from the OS keystore ({SERVICE}). No new identity \
                     is created silently; to start over with a new device ID, delete {}",
            marker.display()
        ))),
    }
}

#[cfg(unix)]
fn to_file_with(
    p: &Paths,
    get: impl FnOnce() -> Result<Option<Zeroizing<[u8; 32]>>, StoreError>,
) -> Result<FileKeyChange, StoreError> {
    let _lock = key_lock(p)?;
    let path = p.data.join("device.key");
    if p.data.join(crate::unattended::MARKER).try_exists()? {
        return Err(StoreError::Keystore(
            "turn unattended access off first: besidedesk unattended off".into(),
        ));
    }
    let marker = p.data.join(FILE_ONLY);
    let already_in_file = marker.try_exists()?;
    let before = if already_in_file {
        read_key(&path)?
    } else if !p.data.join(MARKER).try_exists()? && path.try_exists()? {
        let file = read_key(&path)?;
        if get()?.is_some_and(|key| key != file) {
            return Err(StoreError::BadKey("file differs from the keystore entry"));
        }
        file
    } else {
        let key = get()?.ok_or_else(|| unreadable("entry missing or keystore disabled"))?;
        if path.try_exists()? && read_key(&path)? != key {
            return Err(StoreError::BadKey("file differs from the keystore entry"));
        }
        let mut tmp = tempfile::NamedTempFile::new_in(&p.data)?;
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        tmp.write_all(key.as_ref())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&path).map_err(|e| e.error)?;
        sync_dir(&p.data);
        key
    };
    let after = read_key(&path)?;
    if before != after {
        return Err(StoreError::BadKey("file key verification failed"));
    }
    if !already_in_file {
        atomic_write(&marker, b"keep device key in file\n")?;
    }
    match fs::remove_file(p.data.join(MARKER)) {
        Ok(()) => sync_dir(&p.data),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok(FileKeyChange {
        before,
        after,
        already_in_file,
    })
}

fn unreadable(e: &str) -> StoreError {
    StoreError::Keystore(format!(
        "the device key is in the OS keystore, which cannot be read now ({e}). Not creating a \
         new key (that would break every pin): unlock the keystore or log in to the desktop \
         session, then retry"
    ))
}

fn to_key(s: &[u8]) -> Result<Zeroizing<[u8; 32]>, StoreError> {
    let mut key = Zeroizing::new([0u8; 32]);
    if s.len() != 32 {
        return Err(StoreError::BadKey("keystore entry has the wrong length"));
    }
    key.copy_from_slice(s);
    Ok(key)
}

/// Overwrite with zeros, fsync, delete.
/// shortcut: on SSDs / copy-on-write file systems old blocks may survive; full-disk encryption covers that.
fn wipe(path: &Path) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).open(path)?;
    f.write_all(&[0u8; 32])?;
    f.sync_all()?;
    drop(f);
    fs::remove_file(path)?;
    if let Some(d) = path.parent() {
        sync_dir(d);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    struct Fake {
        secret: RefCell<Option<Vec<u8>>>,
        fail_get: Cell<bool>,
        fail_set: Cell<bool>,
    }
    impl SecretStore for Fake {
        fn get(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
            if self.fail_get.get() {
                return Err("locked".into());
            }
            Ok(self.secret.borrow().clone().map(Zeroizing::new))
        }
        fn set(&self, s: &[u8]) -> Result<(), String> {
            if self.fail_set.get() {
                return Err("denied".into());
            }
            *self.secret.borrow_mut() = Some(s.to_vec());
            Ok(())
        }
        fn delete(&self) -> Result<(), String> {
            *self.secret.borrow_mut() = None;
            Ok(())
        }
    }

    fn rig() -> (tempfile::TempDir, Paths) {
        let d = tempfile::tempdir().unwrap();
        let mut p = Paths::at(d.path());
        p.keystore = Some("test".into());
        (d, p)
    }
    fn load(p: &Paths, f: &Fake) -> Result<(Zeroizing<[u8; 32]>, KeyStorage), StoreError> {
        load_with(p, Ok(f))
    }

    #[test]
    fn file_paths_never_touch_the_keystore() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        let (a, s) = load_device_key(&p).unwrap();
        assert_eq!(s, KeyStorage::File);
        assert_eq!(*a, *crate::load_or_create_device_key(&p).unwrap());
        assert_eq!(device_key_storage(&p), KeyStorage::File);
    }

    #[test]
    fn file_only_overrides_both_keystore_and_stale_marker() {
        let (_d, p) = rig();
        let key = file_key(&p).unwrap();
        let ks = Fake::default();
        atomic_write(&p.data.join(FILE_ONLY), b"").unwrap();
        atomic_write(&p.data.join(MARKER), b"").unwrap();
        atomic_write(&p.data.join("unattended.keystore"), b"").unwrap();
        assert_eq!(load(&p, &ks).unwrap(), (key.clone(), KeyStorage::File));
        assert_eq!(device_key_storage(&p), KeyStorage::File);
        assert!(!crate::Unattended::is_on(&p));
        assert!(ks.secret.borrow().is_none());
        assert_eq!(read_key(&p.data.join("device.key")).unwrap(), key);
    }

    #[cfg(unix)]
    #[test]
    fn conversion_refuses_an_existing_unattended_record() {
        let (_d, p) = rig();
        let ks = Fake::default();
        let (key, _) = load(&p, &ks).unwrap();
        atomic_write(&p.data.join(crate::unattended::MARKER), b"on").unwrap();
        let err = to_file_with(&p, || panic!("keystore accessed"))
            .err()
            .unwrap();
        assert!(
            err.to_string()
                .contains("turn unattended access off first: besidedesk unattended off")
        );
        assert!(crate::Unattended::is_on(&p));
        assert_eq!(load(&p, &ks).unwrap(), (key, KeyStorage::Keystore));
        assert!(!p.data.join("device.key").exists());
    }

    #[cfg(unix)]
    #[test]
    fn fallback_conversion_marks_existing_file_in_place() {
        use std::os::unix::fs::MetadataExt;
        for entry in ["missing", "equal", "conflict", "disabled"] {
            let (_d, p) = rig();
            let key = file_key(&p).unwrap();
            let path = p.data.join("device.key");
            let inode = fs::metadata(&path).unwrap().ino();
            let ks = Fake::default();
            let change = match entry {
                "disabled" => device_key_to_file(&Paths {
                    keystore: None,
                    ..p.clone()
                }),
                _ => {
                    if entry == "equal" {
                        ks.set(key.as_ref()).unwrap();
                    }
                    if entry == "conflict" {
                        ks.set(&[0; 32]).unwrap();
                    }
                    to_file_with(&p, || optional_key(&ks))
                }
            };
            if entry == "conflict" {
                assert!(change.is_err());
                assert!(!p.data.join(FILE_ONLY).exists());
            } else {
                let change = change.unwrap();
                assert_eq!(change.before, key);
                assert_eq!(change.after, key);
                assert!(p.data.join(FILE_ONLY).exists());
            }
            assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
            assert_eq!(read_key(&path).unwrap(), key);
        }
    }

    #[cfg(unix)]
    #[test]
    fn conversion_sets_mode_under_restrictive_umask() {
        use std::os::unix::fs::PermissionsExt;
        const ROOT: &str = "RC_TEST_UMASK_ROOT";
        if let Some(root) = std::env::var_os(ROOT) {
            let p = Paths::at(Path::new(&root));
            to_file_with(&p, || Ok(Some(Zeroizing::new([1; 32])))).unwrap();
            assert_eq!(
                fs::metadata(p.data.join("device.key"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            return;
        }
        let (dir, p) = rig();
        create_private_dir(&p.data).unwrap();
        // Set the process-wide mask only in a child running this single test.
        let status = std::process::Command::new("sh")
            .args(["-c", "umask 0277 && exec \"$@\"", "sh"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "keystore::tests::conversion_sets_mode_under_restrictive_umask",
            ])
            .env(ROOT, dir.path())
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[cfg(unix)]
    #[test]
    fn to_file_preserves_identity_and_can_be_undone() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, p) = rig();
        let ks = Fake::default();
        let (key, _) = load(&p, &ks).unwrap();
        let path = p.data.join("device.key");
        ks.fail_get.set(true);
        assert!(to_file_with(&p, || optional_key(&ks)).is_err());
        assert!(p.data.join(MARKER).exists());
        assert!(!p.data.join(FILE_ONLY).exists());
        assert!(!path.exists());
        ks.fail_get.set(false);
        let change = to_file_with(&p, || optional_key(&ks)).unwrap();
        assert!(!change.already_in_file);
        assert_eq!(change.before, key);
        assert_eq!(change.after, key);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!p.data.join(MARKER).exists());
        assert!(p.data.join(FILE_ONLY).exists());
        assert_eq!(ks.secret.borrow().as_deref(), Some(&key[..]));
        assert!(
            to_file_with(&p, || panic!("keystore accessed"))
                .unwrap()
                .already_in_file
        );
        assert_eq!(load(&p, &ks).unwrap(), (key.clone(), KeyStorage::File));
        assert_eq!(read_key(&path).unwrap(), key);
        fs::remove_file(p.data.join(FILE_ONLY)).unwrap();
        assert_eq!(load(&p, &ks).unwrap(), (key, KeyStorage::Keystore));
        assert!(p.data.join(MARKER).exists());
        assert!(!path.exists());
    }

    #[test]
    fn missing_marked_key_never_regenerates() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        create_private_dir(&p.data).unwrap();
        let path = p.data.join("device.key");
        for (marker, expected) in [
            (MARKER, "besidedesk key to-file"),
            (FILE_ONLY, path.to_str().unwrap()),
        ] {
            atomic_write(&p.data.join(marker), b"").unwrap();
            assert!(
                load_device_key(&p)
                    .unwrap_err()
                    .to_string()
                    .contains(expected)
            );
            assert!(!path.exists());
        }
    }

    #[test]
    fn fresh_key_goes_to_keystore_and_stays() {
        let (_d, p) = rig();
        let ks = Fake::default();
        let (a, s) = load(&p, &ks).unwrap();
        assert_eq!(s, KeyStorage::Keystore);
        assert_eq!(ks.secret.borrow().as_deref(), Some(&a[..]));
        assert!(!p.data.join("device.key").exists());
        assert_eq!(device_key_storage(&p), KeyStorage::Keystore);
        assert_eq!(*load(&p, &ks).unwrap().0, *a);
    }

    #[test]
    fn migrates_existing_file_once() {
        let (_d, p) = rig();
        let old = file_key(&p).unwrap();
        let ks = Fake::default();
        let (k, s) = load(&p, &ks).unwrap();
        assert_eq!((*k, s), (*old, KeyStorage::Keystore));
        assert!(
            !p.data.join("device.key").exists(),
            "file wiped after read-back"
        );
        assert_eq!(*load(&p, &ks).unwrap().0, *old);
    }

    #[test]
    fn no_keystore_falls_back_to_file() {
        let (_d, p) = rig();
        let (a, s) = load_with(&p, Err("no Secret Service".into())).unwrap();
        assert_eq!(s, KeyStorage::File);
        assert!(p.data.join("device.key").exists());
        assert_eq!(*load_with(&p, Err("x".into())).unwrap().0, *a);
        // a keystore that refuses the copy also leaves the file as the identity
        let ks = Fake::default();
        ks.fail_set.set(true);
        assert_eq!(load(&p, &ks).unwrap(), (a.clone(), KeyStorage::File));
        // once it works, the same key moves in
        ks.fail_set.set(false);
        assert_eq!(load(&p, &ks).unwrap(), (a, KeyStorage::Keystore));
    }

    #[test]
    fn transient_failure_never_regenerates() {
        let (_d, p) = rig();
        let ks = Fake::default();
        let (a, _) = load(&p, &ks).unwrap();
        ks.fail_get.set(true);
        assert!(matches!(load(&p, &ks), Err(StoreError::Keystore(_))));
        assert!(matches!(
            load_with(&p, Err("bus down".into())),
            Err(StoreError::Keystore(_))
        ));
        assert!(!p.data.join("device.key").exists(), "no new file key");
        ks.fail_get.set(false);
        assert_eq!(*load(&p, &ks).unwrap().0, *a);
        // entry deleted behind our back: error, not a new identity
        *ks.secret.borrow_mut() = None;
        assert!(matches!(load(&p, &ks), Err(StoreError::Keystore(_))));
        assert!(ks.secret.borrow().is_none());
    }

    #[test]
    fn conflict_and_bad_entry_fail_closed() {
        let (_d, p) = rig();
        file_key(&p).unwrap();
        let ks = Fake::default();
        *ks.secret.borrow_mut() = Some(vec![9; 32]);
        assert!(matches!(load(&p, &ks), Err(StoreError::Keystore(_))));
        assert_eq!(ks.secret.borrow().as_deref(), Some(&[9u8; 32][..]));
        fs::remove_file(p.data.join("device.key")).unwrap();
        // data dir reset: the keystore identity comes back
        assert_eq!(*load(&p, &ks).unwrap().0, [9; 32]);
        *ks.secret.borrow_mut() = Some(vec![1; 5]);
        assert!(matches!(load(&p, &ks), Err(StoreError::BadKey(_))));
    }

    #[test]
    fn renamed_entry_moves_the_key_and_never_loses_it() {
        let (_d, p) = rig();
        let (new, old) = (Fake::default(), Fake::default());
        *old.secret.borrow_mut() = Some(vec![7; 32]);
        create_private_dir(&p.data).unwrap();
        crate::atomic_write(&p.data.join(MARKER), b"m").unwrap();
        // the new entry refuses the copy: the old key is used and kept
        new.fail_set.set(true);
        let r = Renamed { new, old };
        assert_eq!(*load_with(&p, Ok(&r)).unwrap().0, [7; 32]);
        assert_eq!(r.old.secret.borrow().as_deref(), Some(&[7u8; 32][..]));
        // the copy works: moved to the new name, old entry gone, same identity
        r.new.fail_set.set(false);
        assert_eq!(*load_with(&p, Ok(&r)).unwrap().0, [7; 32]);
        assert_eq!(r.new.secret.borrow().as_deref(), Some(&[7u8; 32][..]));
        assert!(r.old.secret.borrow().is_none());
        assert_eq!(*load_with(&p, Ok(&r)).unwrap().0, [7; 32]);
        // the old entry cannot be read: an error, never a new identity
        let r = Renamed {
            new: Fake::default(),
            old: Fake::default(),
        };
        r.old.fail_get.set(true);
        assert!(matches!(
            load_with(&p, Ok(&r)),
            Err(StoreError::Keystore(_))
        ));
        assert!(r.new.secret.borrow().is_none());
        // both names hold a key: the new one wins and the old one is left alone
        let r = Renamed {
            new: Fake::default(),
            old: Fake::default(),
        };
        *r.new.secret.borrow_mut() = Some(vec![1; 32]);
        *r.old.secret.borrow_mut() = Some(vec![2; 32]);
        assert_eq!(*load_with(&p, Ok(&r)).unwrap().0, [1; 32]);
        assert_eq!(r.old.secret.borrow().as_deref(), Some(&[2u8; 32][..]));
        // a new write replaces the stale old copy; delete clears both
        r.set(&[3; 32]).unwrap();
        assert!(r.old.secret.borrow().is_none());
        *r.old.secret.borrow_mut() = Some(vec![2; 32]);
        r.delete().unwrap();
        assert!(r.new.secret.borrow().is_none() && r.old.secret.borrow().is_none());
    }

    #[test]
    fn leftover_file_after_crash_is_wiped() {
        let (_d, p) = rig();
        let ks = Fake::default();
        let (a, _) = load(&p, &ks).unwrap();
        crate::atomic_write(&p.data.join("device.key"), a.as_ref()).unwrap();
        assert_eq!(*load(&p, &ks).unwrap().0, *a);
        assert!(!p.data.join("device.key").exists());
    }
}
