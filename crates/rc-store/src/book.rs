//! Recent targets + local address book (plan-ui §6.4 D1), `data/book.json`. Owner: M2-UI.
//!
//! Convenience data only: not a pin store and not the audit log. Removing a recent entry
//! revokes nothing.

use super::{Paths, StoreError, atomic_write};
use std::fs;
use std::io;

/// Recent targets kept on disk (Home shows the first few).
pub const MAX_RECENT: usize = 20;

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Book {
    /// Newest first.
    #[serde(default)]
    pub recent: Vec<Recent>,
    #[serde(default)]
    pub entries: Vec<Entry>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub signin_checks: std::collections::BTreeMap<String, SignInCheck>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignInCheck {
    pub at_ms: u64,
    pub outcome: SignInOutcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SignInOutcome {
    Reachable,
    Refused,
    RateLimited,
    KeyMismatch,
    NoResponse,
    OlderHost,
    NoKey,
    NeedsLogin,
    NeedsTailnet,
    Unchecked,
}

impl SignInCheck {
    pub fn is_old(self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.at_ms) > 7 * 24 * 60 * 60 * 1000
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Recent {
    pub target: String,
    pub last_used_ms: u64,
    /// `DeviceId::fingerprint()` of the last host that granted a session; None = 미확인.
    #[serde(default)]
    pub fingerprint: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Entry {
    /// The user's own name for the device (never the peer's claimed label).
    pub label: String,
    pub target: String,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

impl Book {
    /// A connection attempt to `target` (fingerprint unknown until a session is granted).
    pub fn touch_recent(&mut self, target: &str, now_ms: u64) {
        let fingerprint = self
            .recent
            .iter()
            .position(|r| r.target == target)
            .and_then(|i| self.recent.remove(i).fingerprint);
        self.recent.insert(
            0,
            Recent {
                target: target.to_owned(),
                last_used_ms: now_ms,
                fingerprint,
            },
        );
        self.recent.truncate(MAX_RECENT);
    }

    /// A session to `target` was granted by the host with this fingerprint.
    pub fn note_fingerprint(&mut self, target: &str, fingerprint: &str) {
        let recent = self
            .recent
            .iter_mut()
            .map(|r| (&r.target, &mut r.fingerprint));
        let entries = self
            .entries
            .iter_mut()
            .map(|e| (&e.target, &mut e.fingerprint));
        for (_, f) in recent.chain(entries).filter(|(t, _)| *t == target) {
            *f = Some(fingerprint.to_owned());
        }
    }

    /// The user's label for a target or fingerprint, if the address book has one.
    pub fn label_for(&self, target: Option<&str>, fingerprint: Option<&str>) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| {
                target.is_some_and(|t| e.target == t)
                    || fingerprint.is_some_and(|f| e.fingerprint.as_deref() == Some(f))
            })
            .map(|e| e.label.as_str())
    }
}

fn book_path(p: &Paths) -> std::path::PathBuf {
    p.data.join("book.json")
}

/// Missing file = empty book; a corrupt one is an error (never silently reset).
pub fn load_book(p: &Paths) -> Result<Book, StoreError> {
    match fs::read_to_string(book_path(p)) {
        Ok(s) => serde_json::from_str(&s).map_err(|e| StoreError::Config(format!("book: {e}"))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Book::default()),
        Err(e) => Err(e.into()),
    }
}

/// atomic rename
pub fn save_book(p: &Paths, b: &Book) -> Result<(), StoreError> {
    let s = serde_json::to_string_pretty(b).map_err(|e| StoreError::Config(e.to_string()))?;
    super::create_private_dir(&p.data)?;
    Ok(atomic_write(&book_path(p), s.as_bytes())?)
}

/// Load, change, save. The GUI and `rc view` both write, so every change re-reads first.
pub fn update_book(p: &Paths, f: impl FnOnce(&mut Book)) -> Result<Book, StoreError> {
    let _lock = super::lock_data_file(p, "book.lock")?;
    let mut b = load_book(p)?;
    f(&mut b);
    b.signin_checks
        .retain(|target, _| b.entries.iter().any(|e| &e.target == target));
    save_book(p, &b)?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signin_check_roundtrips_and_expires_for_a_saved_target() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        let target = "work-pc";
        let check = SignInCheck {
            at_ms: 1_000,
            outcome: SignInOutcome::Reachable,
        };
        update_book(&p, |b| {
            b.entries.push(Entry {
                label: "Work PC".into(),
                target: target.into(),
                fingerprint: None,
            });
            b.signin_checks.insert(target.into(), check);
        })
        .unwrap();
        assert_eq!(load_book(&p).unwrap().signin_checks[target], check);
        assert!(!check.is_old(check.at_ms + 7 * 86_400_000));
        assert!(check.is_old(check.at_ms + 7 * 86_400_000 + 1));
        update_book(&p, |b| b.entries.clear()).unwrap();
        assert!(load_book(&p).unwrap().signin_checks.is_empty());
    }

    #[test]
    fn roundtrip_recent_and_corrupt() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::at(d.path());
        assert_eq!(load_book(&p).unwrap(), Book::default());
        update_book(&p, |b| {
            b.touch_recent("192.168.0.2", 1);
            b.touch_recent("123 456 789", 2);
            b.note_fingerprint("192.168.0.2", "AAAA BBBB CCCC DDDD");
            b.touch_recent("192.168.0.2", 3); // moves to front, keeps the fingerprint
            b.entries.push(Entry {
                label: "작업 PC".into(),
                target: "192.168.0.2".into(),
                fingerprint: None,
            });
            b.note_fingerprint("192.168.0.2", "AAAA BBBB CCCC DDDD");
        })
        .unwrap();
        let b = load_book(&p).unwrap();
        assert_eq!(b.recent.len(), 2);
        assert_eq!(b.recent[0].target, "192.168.0.2");
        assert_eq!(b.recent[0].last_used_ms, 3);
        assert_eq!(
            b.recent[0].fingerprint.as_deref(),
            Some("AAAA BBBB CCCC DDDD")
        );
        assert_eq!(
            b.label_for(None, Some("AAAA BBBB CCCC DDDD")),
            Some("작업 PC")
        );
        for i in 0..30 {
            update_book(&p, |b| b.touch_recent(&i.to_string(), i)).unwrap();
        }
        assert_eq!(load_book(&p).unwrap().recent.len(), MAX_RECENT);

        fs::write(book_path(&p), "{ not json").unwrap();
        assert!(load_book(&p).is_err());
        assert!(update_book(&p, |b| b.touch_recent("x", 9)).is_err());
        assert_eq!(fs::read_to_string(book_path(&p)).unwrap(), "{ not json");
    }
}
