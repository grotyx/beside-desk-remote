//! Per-source pre-auth limit for the accept loop (security review M1: pre-auth slot exhaustion).
//! The plan fixes only the global numbers (decision #22); these per-source numbers are ours.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Concurrent TLS handshakes per source. rc-host applies source and device quotas after TLS.
pub(crate) const MAX_CONNS_PER_SOURCE: u32 = 2;
/// Token bucket per source: `BURST` handshakes, then one more per `REFILL` (12/min).
pub(crate) const BURST: u32 = 4;
pub(crate) const REFILL: Duration = Duration::from_secs(5);
/// Sources tracked at once. A new source evicts the idle one with the oldest refill time.
pub(crate) const MAX_SOURCES: usize = 1024;

struct Entry {
    live: u32,
    tokens: u32,
    at: Instant, // last refill
}

#[derive(Clone, Default)]
pub(crate) struct IpLimiter(Arc<Mutex<HashMap<IpAddr, Entry>>>);

/// Holds one in-flight handshake slot of its source until dropped.
pub(crate) struct IpPermit {
    lim: IpLimiter,
    key: IpAddr,
}

/// IPv6 counts per /64: one host usually owns a whole /64.
pub(crate) fn source(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & (u128::MAX << 64)).into()),
        v4 => v4,
    }
}

impl IpLimiter {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Entry>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// None = refuse: too many in-flight or recent handshakes from this source, or the
    /// table is full of sources that all have a handshake in flight.
    pub(crate) fn try_acquire(&self, ip: IpAddr, now: Instant) -> Option<IpPermit> {
        let key = source(ip);
        let mut m = self.map();
        if m.len() >= MAX_SOURCES && !m.contains_key(&key) {
            let old = m
                .iter()
                .filter(|(_, e)| e.live == 0)
                .min_by_key(|(_, e)| e.at)
                .map(|(k, _)| *k)?;
            m.remove(&old);
        }
        let e = m.entry(key).or_insert(Entry {
            live: 0,
            tokens: BURST,
            at: now,
        });
        let n = now.saturating_duration_since(e.at).as_nanos() / REFILL.as_nanos();
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        if n >= BURST {
            (e.tokens, e.at) = (BURST, now);
        } else if n > 0 {
            e.tokens = (e.tokens + n).min(BURST);
            e.at += REFILL * n;
        }
        if e.live >= MAX_CONNS_PER_SOURCE || e.tokens == 0 {
            return None;
        }
        e.live += 1;
        e.tokens -= 1;
        drop(m);
        Some(IpPermit {
            lim: self.clone(),
            key,
        })
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map().len()
    }
}

impl Drop for IpPermit {
    fn drop(&mut self) {
        // entries with a live connection are never evicted, so this one is still there
        if let Some(e) = self.lim.map().get_mut(&self.key) {
            e.live = e.live.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_cap_bucket_and_v6_prefix() {
        let l = IpLimiter::default();
        let t = Instant::now();
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let p1 = l.try_acquire(a, t).unwrap();
        let p2 = l.try_acquire(a, t).unwrap();
        assert!(l.try_acquire(a, t).is_none(), "3rd live connection");
        assert!(l.try_acquire("10.0.0.2".parse().unwrap(), t).is_some());
        drop((p1, p2));
        // 2 of 4 tokens left
        drop(l.try_acquire(a, t).unwrap());
        drop(l.try_acquire(a, t).unwrap());
        assert!(l.try_acquire(a, t).is_none(), "bucket empty");
        assert!(l.try_acquire(a, t + REFILL).is_some(), "refilled one");
        // one /64 is one source
        let v6 = |s: &str| s.parse::<IpAddr>().unwrap();
        let _q1 = l.try_acquire(v6("2001:db8::1"), t).unwrap();
        let _q2 = l.try_acquire(v6("2001:db8::ffff:2"), t).unwrap();
        assert!(l.try_acquire(v6("2001:db8::3"), t).is_none());
        assert!(l.try_acquire(v6("2001:db8:0:1::1"), t).is_some());
    }

    #[test]
    fn table_stays_bounded_and_keeps_live_sources() {
        let l = IpLimiter::default();
        let t = Instant::now();
        let live = l.try_acquire("192.0.2.1".parse().unwrap(), t).unwrap();
        for i in 0..5_000u32 {
            let ip = IpAddr::V4((0x0a00_0000 + i).into());
            drop(l.try_acquire(ip, t + Duration::from_millis(u64::from(i))));
        }
        assert!(l.len() <= MAX_SOURCES);
        // the live entry was never evicted: its slot count is intact
        let _second = l.try_acquire("192.0.2.1".parse().unwrap(), t).unwrap();
        assert!(l.try_acquire("192.0.2.1".parse().unwrap(), t).is_none());
        drop(live);
    }
}
