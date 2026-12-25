//! M4 unattended access (decision #8, plan §6 무인): what rc-host needs from the store. rc-store
//! implements it (OS keystore + lockout file); rc-auth makes and checks the OPAQUE record.

use zeroize::Zeroizing;

/// Failures inside `WINDOW` that start a lock (plan §6: 5 failures / 15 min → 15 min lock).
pub const LOCK_FAILURES: usize = 5;
pub const LOCK_WINDOW_MS: u64 = 15 * 60 * 1000;
pub const LOCK_MS: u64 = 15 * 60 * 1000;

/// Persistent unattended lockout (wall clock, survives restarts). Not secret.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UnattendedLock {
    /// Attempts counted as failed (unix ms), newest last.
    pub failures_ms: Vec<u64>,
    /// No attempt before this (unix ms). 0 = not locked.
    pub locked_until_ms: u64,
}

impl UnattendedLock {
    /// Err = locked, retry after this many ms.
    pub fn check(&self, now_ms: u64) -> Result<(), u64> {
        if now_ms < self.locked_until_ms {
            Err(self.locked_until_ms - now_ms)
        } else {
            Ok(())
        }
    }

    /// Count an attempt as failed before it runs (a crash or dropped connection mid-attempt is a
    /// failure too); `succeed(now_ms)` takes back only this one. -> true if this attempt started the lock.
    pub fn begin(&mut self, now_ms: u64) -> bool {
        self.failures_ms
            .retain(|&t| t <= now_ms && now_ms - t < LOCK_WINDOW_MS);
        self.failures_ms.push(now_ms);
        if self.failures_ms.len() >= LOCK_FAILURES {
            self.failures_ms.clear();
            self.locked_until_ms = now_ms + LOCK_MS;
            return true;
        }
        false
    }

    /// Takes back the failure `begin(started_ms)` counted. Other failures and a running lock stay:
    /// a pinned device guessing the password gets no fresh guesses from the owner's logins.
    pub fn succeed(&mut self, started_ms: u64) {
        if let Some(i) = self.failures_ms.iter().rposition(|&t| t == started_ms) {
            self.failures_ms.remove(i);
        }
    }
}

/// Host-side unattended state. Every call may block (keystore over D-Bus, fsync): call it on a
/// blocking thread.
pub trait UnattendedStore: Send + Sync + 'static {
    /// The OPAQUE server record (rc-auth). None = unattended access is off.
    fn record(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String>;
    /// Some = turn on with this record. Must fail unless the device key is in the OS keystore
    /// (decision #24). None = turn off.
    fn set_record(&self, record: Option<&[u8]>) -> Result<(), String>;
    /// Err (unreadable / corrupt) = the host refuses unattended attempts.
    fn lockout(&self) -> Result<UnattendedLock, String>;
    fn save_lockout(&self, l: &UnattendedLock) -> Result<(), String>;
}

/// Unattended access unavailable (portable, tests).
pub struct NoUnattended;

impl UnattendedStore for NoUnattended {
    fn record(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        Ok(None)
    }
    fn set_record(&self, _record: Option<&[u8]>) -> Result<(), String> {
        Err("unattended access is not available here".into())
    }
    fn lockout(&self) -> Result<UnattendedLock, String> {
        Ok(UnattendedLock::default())
    }
    fn save_lockout(&self, _l: &UnattendedLock) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_failures_lock_for_fifteen_minutes() {
        let mut l = UnattendedLock::default();
        for i in 0..4 {
            assert!(!l.begin(1000 + i));
            assert_eq!(l.check(1000 + i), Ok(()));
        }
        assert!(l.begin(2000));
        assert_eq!(l.check(2000), Err(LOCK_MS));
        assert_eq!(l.check(2000 + LOCK_MS - 1), Err(1));
        assert_eq!(l.check(2000 + LOCK_MS), Ok(()));
        // the lock cleared the count: a fresh window
        assert!(!l.begin(2000 + LOCK_MS));
    }

    #[test]
    fn old_failures_and_success_reset() {
        let mut l = UnattendedLock::default();
        for i in 0..4 {
            l.begin(i);
        }
        assert!(!l.begin(LOCK_WINDOW_MS + 3), "outside the window");
        l.begin(LOCK_WINDOW_MS + 4);
        l.begin(LOCK_WINDOW_MS + 5);
        // success takes back only its own attempt
        l.begin(LOCK_WINDOW_MS + 10);
        l.succeed(LOCK_WINDOW_MS + 10);
        assert_eq!(l.failures_ms.len(), 3);
        assert!(!l.begin(LOCK_WINDOW_MS + 11));
        assert!(
            l.begin(LOCK_WINDOW_MS + 12),
            "the other failures still count"
        );
        l.succeed(LOCK_WINDOW_MS + 12);
        assert!(
            l.check(LOCK_WINDOW_MS + 13).is_err(),
            "a success does not lift a lock"
        );
    }
}
