//! M2 TOFU pins (plan §6 키 변경, §8 M2): host-side viewer pins (`data/pins.json`) and viewer-side
//! known hosts (`data/known_hosts.json`). JSON, atomic write, read-modify-write under a sidecar
//! `.lock` file (several `rc` processes may share a profile). Missing file = empty; a corrupt file
//! is an error, never silently reset.

use crate::{Paths, StoreError, atomic_write, create_private_dir, private_open};
use rc_core::{Clock, DeviceAccess, DeviceId, Permissions, PinLookup, PinStore, PinUndo};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A viewer the host user chose to remember.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Pin {
    pub device_id: DeviceId,
    /// The viewer's self-claimed label (sanitized by rc-proto) when it was pinned. Kept: a
    /// later claim never renames a trusted device (SEC-AUTHZ-6).
    pub label: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    /// B6-PERMS: what this device gets without asking. Missing (older file) = view and control.
    pub access: DeviceAccess,
    #[serde(skip)]
    pub previously_full: bool,
    /// §12 #11: Tailscale login the host's own whois last reported for a granted tailnet session
    /// of this device (what "Require Tailscale" binds to). Never sent by the remote.
    pub last_tailnet_login: Option<String>,
}

impl<'de> serde::Deserialize<'de> for Pin {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct StoredPin {
            device_id: DeviceId,
            label: String,
            first_seen_ms: u64,
            last_seen_ms: u64,
            #[serde(default, deserialize_with = "present")]
            access: Option<serde_json::Value>,
            last_tailnet_login: Option<String>,
        }

        fn present<'de, D: serde::Deserializer<'de>>(
            d: D,
        ) -> Result<Option<serde_json::Value>, D::Error> {
            serde::Deserialize::deserialize(d).map(Some)
        }

        let pin = StoredPin::deserialize(d)?;
        let (access, previously_full) = if let Some(raw) = pin.access {
            let old_full = raw
                .get("permissions")
                .and_then(|p| serde_json::from_value::<Permissions>(p.clone()).ok())
                == Some(Permissions::ALL_EXCEPT_SOUND);
            let access: DeviceAccess =
                serde_json::from_value(raw).map_err(serde::de::Error::custom)?;
            let offer = old_full && !access.sound_allowed;
            (access.normalize(), offer)
        } else {
            (DeviceAccess::default(), false)
        };
        Ok(Self {
            device_id: pin.device_id,
            label: pin.label,
            first_seen_ms: pin.first_seen_ms,
            last_seen_ms: pin.last_seen_ms,
            last_tailnet_login: pin.last_tailnet_login,
            access,
            previously_full,
        })
    }
}

/// The host DeviceId a viewer saw at a dial target after a granted session.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KnownHost {
    /// What the user dialed (address as typed; ShortId once M2 directory lands).
    pub target: String,
    pub device_id: DeviceId,
}

fn load<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, StoreError> {
    match fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} corrupt: {e}", path.display()),
            )
            .into()
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Load, apply `f`, save (only if `f` returns true) while holding `<file>.lock`.
fn update<T: Serialize + DeserializeOwned>(
    path: &Path,
    f: impl FnOnce(&mut Vec<T>) -> bool,
) -> Result<bool, StoreError> {
    try_update(path, |v| Ok(f(v)))
}

fn try_update<T: Serialize + DeserializeOwned>(
    path: &Path,
    f: impl FnOnce(&mut Vec<T>) -> Result<bool, StoreError>,
) -> Result<bool, StoreError> {
    if let Some(d) = path.parent() {
        create_private_dir(d)?;
    }
    let lock = private_open(OpenOptions::new().create(true).truncate(false).write(true))
        .open(path.with_extension("lock"))?;
    lock.lock()?; // released when `lock` drops
    let mut v = load(path)?;
    if !f(&mut v)? {
        return Ok(false);
    }
    let bytes = serde_json::to_vec_pretty(&v).map_err(io::Error::other)?;
    atomic_write(path, &bytes)?;
    Ok(true)
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct StoredHostPin {
    #[serde(flatten)]
    pin: Pin,
    // A delete and reinsert can otherwise produce the same pin within one clock tick.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    insertion: Option<String>,
}

/// Host side. Reads the file on every lookup, so a removal by `rc unpin` is seen at once.
pub struct HostPins {
    path: PathBuf,
    clock: Arc<dyn Clock>,
}

impl HostPins {
    pub fn new(p: &Paths, clock: Arc<dyn Clock>) -> Self {
        Self {
            path: p.data.join("pins.json"),
            clock,
        }
    }

    pub fn list(&self) -> Result<Vec<Pin>, StoreError> {
        Ok(load::<StoredHostPin>(&self.path)?
            .into_iter()
            .map(|entry| entry.pin)
            .collect())
    }

    pub fn get(&self, id: &DeviceId) -> Result<Option<Pin>, StoreError> {
        Ok(self.list()?.into_iter().find(|p| p.device_id == *id))
    }

    /// Add a pin, or refresh last seen of an existing one (its label stays). -> true if newly added.
    pub fn remember(&self, id: &DeviceId, label: &str) -> Result<bool, StoreError> {
        self.remember_as(id, label, DeviceAccess::default())
    }

    /// `remember`, with `access` (normalized) for a new pin; an existing pin keeps its own.
    pub fn remember_as(
        &self,
        id: &DeviceId,
        label: &str,
        access: DeviceAccess,
    ) -> Result<bool, StoreError> {
        let pin = self.new_pin(id, label, access, None);
        let mut added = false;
        update(&self.path, |v: &mut Vec<StoredHostPin>| {
            match v.iter_mut().find(|p| p.pin.device_id == *id) {
                Some(entry) => {
                    entry.pin.last_seen_ms = pin.last_seen_ms;
                    entry.insertion = None;
                }
                None => {
                    v.push(StoredHostPin {
                        pin,
                        insertion: None,
                    });
                    added = true;
                }
            }
            true
        })?;
        Ok(added)
    }

    fn new_pin(
        &self,
        id: &DeviceId,
        label: &str,
        access: DeviceAccess,
        login: Option<&str>,
    ) -> Pin {
        let now = self.clock.unix_ms();
        Pin {
            device_id: *id,
            label: label.into(),
            first_seen_ms: now,
            last_seen_ms: now,
            access: access.normalize(),
            previously_full: false,
            last_tailnet_login: login.map(str::to_owned),
        }
    }

    /// Last seen of an existing pin; a missing pin stays missing. -> true if found.
    pub fn refresh(&self, id: &DeviceId) -> Result<bool, StoreError> {
        let now = self.clock.unix_ms();
        update(&self.path, |v: &mut Vec<StoredHostPin>| {
            let Some(p) = v.iter_mut().find(|p| p.pin.device_id == *id) else {
                return false;
            };
            p.pin.last_seen_ms = now;
            p.insertion = None;
            true
        })
    }

    /// Revoke. -> true if a pin was removed.
    pub fn remove(&self, id: &DeviceId) -> Result<bool, StoreError> {
        update(&self.path, |v: &mut Vec<StoredHostPin>| {
            let n = v.len();
            v.retain(|p| p.pin.device_id != *id);
            v.len() != n
        })
    }

    /// B6-PERMS: replace a pin's access profile (normalized). -> false if `id` is not pinned.
    /// A Tailscale login must be one the host saw itself (the pin's current or last seen one).
    pub fn set_access(&self, id: &DeviceId, access: DeviceAccess) -> Result<bool, StoreError> {
        let access = access.normalize();
        let mut unseen = false;
        let found = update(&self.path, |v: &mut Vec<StoredHostPin>| {
            let Some(p) = v.iter_mut().find(|p| p.pin.device_id == *id) else {
                return false;
            };
            let l = access.tailnet_login.as_ref();
            unseen = l.is_some_and(|l| {
                p.pin.access.tailnet_login.as_ref() != Some(l)
                    && p.pin.last_tailnet_login.as_ref() != Some(l)
            });
            if !unseen {
                p.pin.access = access;
                p.insertion = None;
            }
            !unseen
        })?;
        if unseen {
            let e = "this Tailscale login was never seen for this device";
            return Err(io::Error::new(io::ErrorKind::InvalidInput, e).into());
        }
        Ok(found)
    }

    /// §12 #11: record the whois login of a granted tailnet session. Existing pins only.
    pub fn seen_tailnet(&self, id: &DeviceId, login: &str) -> Result<(), StoreError> {
        update(&self.path, |v: &mut Vec<StoredHostPin>| {
            match v.iter_mut().find(|p| p.pin.device_id == *id) {
                Some(p) if p.pin.last_tailnet_login.as_deref() != Some(login) => {
                    p.pin.last_tailnet_login = Some(login.to_owned());
                    p.insertion = None;
                    true
                }
                _ => false,
            }
        })
        .map(drop)
    }
}

impl PinLookup for HostPins {
    /// An unreadable or corrupt file counts as "not pinned" (scam warning + no INPUT pre-check).
    fn is_pinned(&self, peer: &DeviceId) -> bool {
        matches!(self.get(peer), Ok(Some(_)))
    }

    /// Normalized on read too: a hand-edited file cannot grant more than the UI could set.
    fn access(&self, peer: &DeviceId) -> Option<DeviceAccess> {
        self.get(peer).ok().flatten().map(|p| p.access.normalize())
    }
}

fn granted_access(granted: Permissions) -> DeviceAccess {
    DeviceAccess {
        permissions: granted,
        sound_allowed: granted.contains(Permissions::AUDIO),
        ..Default::default()
    }
}

impl PinStore for HostPins {
    fn remember(&self, peer: &DeviceId, label: &str) -> Result<(), String> {
        HostPins::remember(self, peer, label)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// The pin is written with the granted access in one step: no moment with more.
    fn remember_granted(
        &self,
        peer: &DeviceId,
        label: &str,
        granted: rc_core::Permissions,
    ) -> Result<(), String> {
        self.remember_as(peer, label, granted_access(granted))
            .map(drop)
            .map_err(|e| e.to_string())
    }

    fn insert_granted(
        self: Arc<Self>,
        peer: &DeviceId,
        label: &str,
        granted: Permissions,
        login: Option<&str>,
    ) -> Result<Option<PinUndo>, String> {
        let entry = StoredHostPin {
            pin: self.new_pin(peer, label, granted_access(granted), login),
            insertion: Some(format!(
                "{:032x}",
                crate::file_nonce().map_err(|e| e.to_string())?
            )),
        };
        let inserted = update(&self.path, |pins: &mut Vec<StoredHostPin>| {
            if pins.iter().any(|other| other.pin.device_id == *peer) {
                return false;
            }
            pins.push(entry.clone());
            true
        })
        .map_err(|e| e.to_string())?;
        Ok(inserted.then(|| {
            Box::new(move || {
                update(&self.path, |pins: &mut Vec<StoredHostPin>| {
                    let Some(index) = pins.iter().position(|other| {
                        other.pin.device_id == entry.pin.device_id
                            && other.insertion == entry.insertion
                    }) else {
                        return false;
                    };
                    pins.remove(index);
                    true
                })
                .map_err(|e| e.to_string())
            }) as PinUndo
        }))
    }

    fn set_access(&self, peer: &DeviceId, access: DeviceAccess) -> Result<bool, String> {
        HostPins::set_access(self, peer, access).map_err(|e| e.to_string())
    }

    fn seen_tailnet(&self, peer: &DeviceId, login: &str) -> Result<(), String> {
        HostPins::seen_tailnet(self, peer, login).map_err(|e| e.to_string())
    }

    /// The claimed label is not stored: the pin keeps the one it was pinned with.
    fn refresh(&self, peer: &DeviceId, _label: &str) -> Result<(), String> {
        HostPins::refresh(self, peer)
            .map(drop)
            .map_err(|e| e.to_string())
    }
}

/// Viewer side.
pub struct KnownHosts {
    path: PathBuf,
}

fn same_host_target(a: &str, b: &str) -> bool {
    let socket = |s: &str| {
        s.parse::<std::net::SocketAddr>().ok().map(|a| match a {
            std::net::SocketAddr::V6(v6) => v6
                .ip()
                .to_ipv4_mapped()
                .map_or(a, |ip| (ip, a.port()).into()),
            std::net::SocketAddr::V4(_) => a,
        })
    };
    a == b || socket(a).is_some_and(|addr| Some(addr) == socket(b))
}

impl KnownHosts {
    pub fn new(p: &Paths) -> Self {
        Self {
            path: p.data.join("known_hosts.json"),
        }
    }

    pub fn list(&self) -> Result<Vec<KnownHost>, StoreError> {
        load(&self.path)
    }

    pub fn matching_ids(&self, target: &str) -> Result<Vec<DeviceId>, StoreError> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|k| same_host_target(&k.target, target))
            .map(|k| k.device_id)
            .collect())
    }

    pub fn get(&self, target: &str) -> Result<Option<DeviceId>, StoreError> {
        self.get_with_alias(target, target)
    }

    pub fn get_with_alias(
        &self,
        target: &str,
        alias: &str,
    ) -> Result<Option<DeviceId>, StoreError> {
        let hosts = self.list()?;
        let mut ids = hosts
            .iter()
            .filter(|k| same_host_target(&k.target, target) || same_host_target(&k.target, alias))
            .map(|k| k.device_id);
        let id = ids.next();
        if ids.any(|k| Some(k) != id) {
            return Err(StoreError::HostKeyConflict);
        }
        Ok(id)
    }

    /// Record `id` for a target that has no entry yet. Never overwrites a different id
    /// (plan §6: a changed key is blocked, not replaced). -> true if newly added.
    pub fn record(&self, target: &str, id: &DeviceId) -> Result<bool, StoreError> {
        update(&self.path, |v: &mut Vec<KnownHost>| {
            if v.iter().any(|k| same_host_target(&k.target, target)) {
                return false;
            }
            v.push(KnownHost {
                target: target.into(),
                device_id: *id,
            });
            true
        })
    }

    /// Forget a target (the user verified a legitimately changed host key). -> removed id.
    pub fn remove(&self, target: &str) -> Result<Option<DeviceId>, StoreError> {
        Ok(self
            .remove_with_audit(target, target, |_| Ok(()))?
            .first()
            .copied())
    }

    /// Audit the affected pins while the store is locked, then remove both spellings together.
    pub fn remove_with_audit(
        &self,
        target: &str,
        alias: &str,
        mut audit: impl FnMut(DeviceId) -> Result<(), StoreError>,
    ) -> Result<Vec<DeviceId>, StoreError> {
        let mut gone = Vec::new();
        try_update(&self.path, |hosts: &mut Vec<KnownHost>| {
            for name in [target, alias] {
                for k in hosts.iter().filter(|k| same_host_target(&k.target, name)) {
                    if !gone.contains(&k.device_id) {
                        audit(k.device_id)?;
                        gone.push(k.device_id);
                    }
                }
            }
            hosts.retain(|k| {
                !same_host_target(&k.target, target) && !same_host_target(&k.target, alias)
            });
            Ok(!gone.is_empty())
        })?;
        Ok(gone)
    }
}

/// B11-TAILACL: the host's Tailscale access rules (`data/tailnet_rules.json`, beside pins.json),
/// written only by the host loop for its local UI. Missing = defaults (OTP for everyone); a
/// corrupt file is an error (the host then applies no rule), never silently reset.
pub struct HostTailnetRules {
    path: PathBuf,
}

impl HostTailnetRules {
    pub fn new(p: &Paths) -> Self {
        Self {
            path: p.data.join("tailnet_rules.json"),
        }
    }

    pub fn load(&self) -> Result<rc_core::TailnetRules, StoreError> {
        match fs::read(&self.path) {
            Ok(b) => serde_json::from_slice::<rc_core::TailnetRules>(&b)
                .map(|rules| rules.normalize_sound())
                .map_err(|e| {
                    let m = format!("{} corrupt: {e}", self.path.display());
                    io::Error::new(io::ErrorKind::InvalidData, m).into()
                }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Default::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Replaces the file under `<file>.lock` (atomic write).
    pub fn save(&self, rules: &rc_core::TailnetRules) -> Result<(), StoreError> {
        if let Some(d) = self.path.parent() {
            create_private_dir(d)?;
        }
        let lock = private_open(OpenOptions::new().create(true).truncate(false).write(true))
            .open(self.path.with_extension("lock"))?;
        lock.lock()?;
        let bytes = serde_json::to_vec_pretty(&rules.clone().normalize_sound())
            .map_err(io::Error::other)?;
        Ok(atomic_write(&self.path, &bytes)?)
    }
}

impl rc_core::TailnetRuleStore for HostTailnetRules {
    fn rules(&self) -> Result<rc_core::TailnetRules, String> {
        self.load().map_err(|e| e.to_string())
    }
    fn set_rules(&self, rules: &rc_core::TailnetRules) -> Result<(), String> {
        self.save(rules).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Ms(AtomicU64);
    impl Clock for Ms {
        fn now(&self) -> std::time::Instant {
            std::time::Instant::now()
        }
        fn unix_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn id(b: u8) -> DeviceId {
        DeviceId([b; 32])
    }

    #[test]
    fn admission_undo_preserves_existing_and_changed_pins() {
        let dir = tempfile::tempdir().unwrap();
        let pins = Arc::new(HostPins::new(
            &Paths::at(dir.path()),
            Arc::new(Ms(AtomicU64::new(1))),
        ));
        pins.remember(&id(1), "older").unwrap();
        let insert = |id| {
            pins.clone()
                .insert_granted(&id, "new", Permissions::ALL_EXCEPT_SOUND, None)
                .unwrap()
        };
        assert!(insert(id(1)).is_none());
        assert_eq!(pins.get(&id(1)).unwrap().unwrap().label, "older");
        let undo = insert(id(2)).unwrap();
        pins.seen_tailnet(&id(2), "different@example.com").unwrap();
        assert!(!undo().unwrap());
        assert!(pins.is_pinned(&id(2)));
        let undo = insert(id(3)).unwrap();
        let access = pins.get(&id(3)).unwrap().unwrap().access;
        assert!(!access.sound_allowed);
        assert_eq!(access.granted_permissions(), Permissions::ALL_EXCEPT_SOUND);
        assert!(undo().unwrap());
        assert!(!pins.is_pinned(&id(3)));
        let undo = insert(id(4)).unwrap();
        assert!(
            load::<Pin>(&pins.path)
                .unwrap()
                .iter()
                .any(|pin| pin.device_id == id(4))
        );
        pins.remove(&id(4)).unwrap();
        let _replacement = insert(id(4)).unwrap();
        assert!(!undo().unwrap());
        assert!(pins.is_pinned(&id(4)));
    }

    #[test]
    fn pins_persist_refresh_reload_revoke() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        let clock = Arc::new(Ms(AtomicU64::new(100)));
        let pins = HostPins::new(&p, clock.clone());
        assert!(!pins.is_pinned(&id(1)));
        assert!(pins.remember(&id(1), "laptop").unwrap());
        clock.0.store(200, Ordering::SeqCst);
        assert!(
            !pins.remember(&id(1), "laptop 2").unwrap(),
            "refresh, not new"
        );
        assert!(pins.remember(&id(2), "desk").unwrap());

        let reloaded = HostPins::new(&p, clock.clone());
        assert!(reloaded.is_pinned(&id(1)) && reloaded.is_pinned(&id(2)));
        let p1 = reloaded.get(&id(1)).unwrap().unwrap();
        assert_eq!(
            (p1.label.as_str(), p1.first_seen_ms, p1.last_seen_ms),
            ("laptop", 100, 200),
            "a later claim does not rename the pin"
        );

        assert!(reloaded.remove(&id(1)).unwrap());
        assert!(!reloaded.remove(&id(1)).unwrap());
        assert!(!pins.is_pinned(&id(1)), "revoke is seen by every handle");
        assert!(pins.is_pinned(&id(2)));
        // refresh never re-creates a revoked pin
        assert!(!pins.refresh(&id(1)).unwrap());
        assert!(!pins.is_pinned(&id(1)));
        clock.0.store(300, Ordering::SeqCst);
        assert!(pins.refresh(&id(2)).unwrap());
        let p2 = pins.get(&id(2)).unwrap().unwrap();
        assert_eq!((p2.label.as_str(), p2.last_seen_ms), ("desk", 300));
        assert!(!p.data.join("pins.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(p.data.join("pins.json"))
                .unwrap()
                .permissions();
            assert_eq!(m.mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn access_profile_round_trip_and_old_file() {
        use rc_core::Permissions as P;
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        create_private_dir(&p.data).unwrap();
        // a pins.json written before B6-PERMS: no "access" field
        let old = format!(
            r#"[{{"device_id":{},"label":"old","first_seen_ms":1,"last_seen_ms":2}}]"#,
            serde_json::to_string(&id(1)).unwrap()
        );
        fs::write(p.data.join("pins.json"), old).unwrap();
        let pins = HostPins::new(&p, Arc::new(Ms(AtomicU64::new(5))));
        assert_eq!(pins.access(&id(1)), Some(DeviceAccess::default()));
        assert_eq!(pins.access(&id(2)), None, "not pinned");

        let pin = pins.get(&id(1)).unwrap().unwrap();
        assert_eq!(pin.last_tailnet_login, None);
        assert!(!pin.access.tailnet_no_password && pin.access.tailnet_login.is_none());

        let full = DeviceAccess {
            permissions: P::all(),
            secure_desktop: true,
            ..Default::default()
        };
        assert!(pins.set_access(&id(1), full.clone()).unwrap());
        assert!(
            !pins.set_access(&id(2), full.clone()).unwrap(),
            "never adds a pin"
        );
        let a = HostPins::new(&p, Arc::new(Ms(AtomicU64::new(5))))
            .access(&id(1))
            .unwrap();
        assert_eq!(a.permissions, P::all() - P::AUDIO, "stored normalized");
        assert!(a.secure_desktop);
        // a refresh keeps the profile
        pins.remember(&id(1), "old 2").unwrap();
        assert_eq!(pins.access(&id(1)), Some(a.clone()));

        // Tailscale: only a login the host itself saw for this device can be bound
        let bound = DeviceAccess {
            tailnet_login: Some("me@example.com".into()),
            tailnet_no_password: true,
            ..a.clone()
        };
        assert!(
            pins.set_access(&id(1), bound.clone()).is_err(),
            "never seen"
        );
        pins.seen_tailnet(&id(1), "me@example.com").unwrap();
        pins.seen_tailnet(&id(2), "x@example.com").unwrap(); // not pinned: nothing added
        assert!(pins.get(&id(2)).unwrap().is_none());
        assert!(pins.set_access(&id(1), bound.clone()).unwrap());
        assert_eq!(pins.access(&id(1)), Some(bound.clone()));
        // a later login seen does not change the bound one
        pins.seen_tailnet(&id(1), "other@example.com").unwrap();
        assert_eq!(pins.access(&id(1)), Some(bound.clone()));
        // the bound login stays settable (e.g. switching rule B off)
        let no_b = DeviceAccess {
            tailnet_no_password: false,
            ..bound
        };
        assert!(pins.set_access(&id(1), no_b).unwrap());

        // a new pin after unpinning starts from the default
        pins.remove(&id(1)).unwrap();
        pins.remember(&id(1), "again").unwrap();
        assert_eq!(pins.access(&id(1)), Some(DeviceAccess::default()));
        assert_eq!(pins.get(&id(1)).unwrap().unwrap().last_tailnet_login, None);
        // secure desktop never without control
        let view = DeviceAccess {
            permissions: P::VIEW,
            secure_desktop: true,
            ..Default::default()
        };
        pins.set_access(&id(1), view).unwrap();
        assert!(!pins.access(&id(1)).unwrap().secure_desktop);
    }

    #[test]
    fn sound_is_separate_from_the_old_permissions_mask() {
        use Permissions as P;
        use serde_json::{from_value, json, to_value};

        #[derive(serde::Deserialize, serde::Serialize)]
        struct OldAccess {
            permissions: P,
            secure_desktop: bool,
            tailnet_login: Option<String>,
            tailnet_no_password: bool,
        }

        let pin = |raw: P| {
            json!({
                "device_id": id(1), "label": "old", "first_seen_ms": 1, "last_seen_ms": 2,
                "access": {
                    "permissions": raw, "secure_desktop": true,
                    "tailnet_login": null, "tailnet_no_password": false
                }
            })
        };
        let mut old_full: Pin = from_value(pin(P::ALL_EXCEPT_SOUND)).unwrap();
        assert!(old_full.previously_full);
        for bits in [
            P::VIEW,
            P::ALL_EXCEPT_SOUND | P::AUDIO,
            P::ALL_EXCEPT_SOUND | P::from_bits_retain(128),
        ] {
            let prior: Pin = from_value(pin(bits)).unwrap();
            assert!(!prior.previously_full);
            assert!(!prior.access.granted_permissions().contains(P::AUDIO));
        }

        old_full.access.sound_allowed = true;
        let mut stored = to_value(&old_full).unwrap();
        let old: OldAccess = from_value(stored["access"].clone()).unwrap();
        assert_eq!(old.permissions, P::ALL_EXCEPT_SOUND);
        let now: Pin = from_value(stored.clone()).unwrap();
        assert!(now.access.granted_permissions().contains(P::AUDIO));
        stored["access"] = to_value(old).unwrap();
        let old_rewrite: Pin = from_value(stored).unwrap();
        assert!(old_rewrite.previously_full);
        assert!(!old_rewrite.access.granted_permissions().contains(P::AUDIO));
    }

    #[test]
    fn flattened_rule_sound_survives_new_saves_and_is_lost_on_old_saves() {
        use rc_core::{TailnetDeviceRule, TailnetMode, TailnetRule, TailnetRules};

        #[derive(serde::Deserialize, serde::Serialize)]
        struct OldRule {
            mode: TailnetMode,
            permissions: Permissions,
        }

        #[derive(serde::Deserialize, serde::Serialize)]
        struct OldDevice {
            node_id: String,
            login: String,
            name: String,
            #[serde(flatten)]
            rule: OldRule,
        }

        let paths = tempfile::tempdir().unwrap();
        let store = HostTailnetRules::new(&Paths::at(paths.path()));
        let mut rules = TailnetRules {
            devices: vec![TailnetDeviceRule {
                node_id: "node".into(),
                login: "someone@example.com".into(),
                name: "Laptop".into(),
                rule: TailnetRule {
                    mode: TailnetMode::Allow,
                    permissions: Permissions::ALL_EXCEPT_SOUND | Permissions::AUDIO,
                    sound_allowed: true,
                },
            }],
            ..Default::default()
        };
        store.save(&rules).unwrap();
        let mut loaded = store.load().unwrap();
        assert!(loaded.devices[0].rule.sound_allowed);
        assert_eq!(
            loaded.devices[0].rule.permissions,
            Permissions::ALL_EXCEPT_SOUND
        );
        let text = serde_json::to_value(&loaded.devices[0]).unwrap();
        assert_eq!(text["sound_allowed"], true);
        let old: OldDevice = serde_json::from_value(text).unwrap();
        loaded.devices[0] = serde_json::from_value(serde_json::to_value(old).unwrap()).unwrap();
        store.save(&loaded).unwrap();
        assert!(!store.load().unwrap().devices[0].rule.sound_allowed);

        rules.devices[0].rule.mode = TailnetMode::Ask;
        store.save(&rules).unwrap();
        assert!(!store.load().unwrap().devices[0].rule.sound_allowed);
    }

    #[test]
    fn corrupt_pin_file_is_an_error_not_a_reset() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        let pins = HostPins::new(&p, Arc::new(Ms(AtomicU64::new(1))));
        pins.remember(&id(1), "a").unwrap();
        let f = p.data.join("pins.json");
        fs::write(&f, b"{not json").unwrap();
        assert!(pins.list().is_err());
        assert!(pins.remember(&id(2), "b").is_err());
        assert!(pins.remove(&id(1)).is_err());
        assert!(!pins.is_pinned(&id(1)), "unreadable = not pinned");
        assert_eq!(fs::read(&f).unwrap(), b"{not json", "file left as is");

        let kh = KnownHosts::new(&p);
        fs::write(p.data.join("known_hosts.json"), b"[1]").unwrap();
        assert!(kh.get("x").is_err());
        assert!(kh.record("x", &id(1)).is_err());
    }

    #[test]
    fn tailnet_rules_round_trip_default_and_corrupt() {
        use rc_core::{
            TailnetDeviceRule, TailnetMode, TailnetRule, TailnetRuleStore, TailnetRules,
        };
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        let s = HostTailnetRules::new(&p);
        assert_eq!(s.rules().unwrap(), TailnetRules::default(), "missing = OTP");
        let r = TailnetRules {
            account: TailnetRule {
                sound_allowed: false,
                mode: TailnetMode::Ask,
                permissions: rc_core::Permissions::VIEW,
            },
            devices: vec![TailnetDeviceRule {
                node_id: "nAB1CNTRL".into(),
                login: "me@example.com".into(),
                name: "laptop".into(),
                rule: TailnetRule {
                    sound_allowed: false,
                    mode: TailnetMode::Allow,
                    permissions: rc_core::Permissions::VIEW | rc_core::Permissions::INPUT,
                },
            }],
            keys: vec![rc_core::TailnetKey {
                node_id: "nAB1CNTRL".into(),
                name: "laptop".into(),
                key: rc_core::DeviceId([7; 32]),
            }],
        };
        s.set_rules(&r).unwrap();
        assert_eq!(s.rules().unwrap(), r);
        let f = p.data.join("tailnet_rules.json");
        // a file from before key binding loads with no keys
        let mut old = serde_json::to_value(&r).unwrap();
        old.as_object_mut().unwrap().remove("keys");
        fs::write(&f, serde_json::to_vec(&old).unwrap()).unwrap();
        let loaded = s.rules().unwrap();
        assert!(loaded.keys.is_empty() && loaded.devices == r.devices);
        fs::write(&f, b"{\"account\": 3").unwrap();
        assert!(
            s.rules().is_err(),
            "corrupt = error (the host applies no rule)"
        );
    }

    /// F-UI: "remember" after a View-only grant must not let the device control it unattended.
    #[test]
    fn a_new_pin_keeps_only_what_was_granted() {
        use rc_core::Permissions as P;
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        let pins = HostPins::new(&p, Arc::new(Ms(AtomicU64::new(1))));
        PinStore::remember_granted(&pins, &id(1), "a", P::VIEW).unwrap();
        assert_eq!(
            PinLookup::access(&pins, &id(1)).unwrap().permissions,
            P::VIEW
        );
        // an existing pin keeps the access set in the local UI
        PinStore::remember_granted(&pins, &id(1), "a", P::VIEW | P::INPUT).unwrap();
        assert_eq!(
            PinLookup::access(&pins, &id(1)).unwrap().permissions,
            P::VIEW
        );
        let all = P::VIEW | P::INPUT | P::CLIP_HOST_TO_VIEWER | P::FILE_VIEWER_TO_HOST;
        PinStore::remember_granted(&pins, &id(2), "b", all).unwrap();
        let a = pins.get(&id(2)).unwrap().unwrap().access;
        assert_eq!((a.permissions, a.secure_desktop), (all, false));
    }

    #[test]
    fn mapped_legacy_pin_is_used_and_forgotten_via_ipv4() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        let known = KnownHosts::new(&p);
        let mapped = "[::ffff:c000:201]:47809";
        let v4 = "192.0.2.1:47809";
        let trusted = DeviceId([1; 32]);
        assert!(known.record(mapped, &trusted).unwrap());
        assert_eq!(known.get(v4).unwrap(), Some(trusted));
        assert!(!known.record(v4, &DeviceId([2; 32])).unwrap());
        assert_eq!(known.remove(v4).unwrap(), Some(trusted));
        assert_eq!(known.get(mapped).unwrap(), None);
    }

    #[test]
    fn known_link_local_hosts_keep_separate_interface_pins() {
        let d = tempfile::tempdir().unwrap();
        let known = KnownHosts::new(&Paths::at(d.path()));
        assert!(known.record("[fe80::7%3]:47809", &id(1)).unwrap());
        assert_eq!(known.get("[fe80::7%4]:47809").unwrap(), None);
        assert_eq!(known.get("[fe80::7]:47809").unwrap(), None);
        assert!(known.record("[fe80::7%4]:47809", &id(2)).unwrap());
        assert_eq!(known.get("[fe80::7%3]:47809").unwrap(), Some(id(1)));
    }

    #[test]
    fn known_hosts_never_overwrite() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        let kh = KnownHosts::new(&p);
        assert_eq!(kh.get("10.0.0.1").unwrap(), None);
        assert!(kh.record("10.0.0.1", &id(1)).unwrap());
        assert!(!kh.record("10.0.0.1", &id(9)).unwrap());
        assert!(kh.record("10.0.0.2", &id(2)).unwrap());
        let kh = KnownHosts::new(&p);
        assert_eq!(kh.get("10.0.0.1").unwrap(), Some(id(1)));
        assert_eq!(kh.remove("10.0.0.1").unwrap(), Some(id(1)));
        assert_eq!(kh.remove("10.0.0.1").unwrap(), None);
        assert_eq!(kh.list().unwrap().len(), 1);
    }
}
