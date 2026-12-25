//! Process diagnostics emitted by host and codec workers.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

type Sink = Box<dyn Fn(&str) + Send + Sync>;
static SINK: OnceLock<Sink> = OnceLock::new();

static MF_TRANSFORM_OPENS: AtomicU64 = AtomicU64::new(0);

pub fn mf_transform_opened() {
    MF_TRANSFORM_OPENS.fetch_add(1, Ordering::Relaxed);
}

pub fn mf_transform_opens() -> u64 {
    MF_TRANSFORM_OPENS.load(Ordering::Relaxed)
}

pub fn set_sink(sink: impl Fn(&str) + Send + Sync + 'static) {
    let _ = SINK.set(Box::new(sink));
}

pub fn log(line: &str) {
    if let Some(sink) = SINK.get() {
        sink(line);
    }
}

#[derive(Default)]
struct CreationLog {
    last: HashMap<(&'static str, &'static str), (Instant, u32)>,
}

impl CreationLog {
    fn record(&mut self, codec: &'static str, reason: &'static str, now: Instant) -> Option<u32> {
        match self.last.entry((codec, reason)) {
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert((now, 0));
                Some(0)
            }
            std::collections::hash_map::Entry::Occupied(mut e) => {
                let (last, suppressed) = e.get_mut();
                if now.duration_since(*last) < Duration::from_secs(5) {
                    *suppressed = suppressed.saturating_add(1);
                    return None;
                }
                *last = now;
                Some(std::mem::take(suppressed))
            }
        }
    }
}

pub fn encoder_created(codec: &'static str, reason: &'static str, size: (u32, u32), detail: &str) {
    static RECENT: Mutex<Option<CreationLog>> = Mutex::new(None);
    let skipped = RECENT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(CreationLog::default)
        .record(codec, reason, Instant::now());
    if let Some(skipped) = skipped {
        let (width, height) = size;
        let line = format!(
            "encoder={codec} reason={reason} size={width}x{height} suppressed={skipped} {detail}"
        );
        if SINK.get().is_some() {
            log(&line);
        } else {
            eprintln!("besidedesk: {line}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creation_log_limits_repeats_per_reason_and_counts_them() {
        let now = Instant::now();
        let mut log = CreationLog::default();
        assert_eq!(log.record("VP9", "initial", now), Some(0));
        assert_eq!(log.record("VP9", "initial", now), None);
        assert_eq!(log.record("VP9", "size changed", now), Some(0));
        assert_eq!(
            log.record("VP9", "initial", now + Duration::from_secs(5)),
            Some(1)
        );
    }
}
