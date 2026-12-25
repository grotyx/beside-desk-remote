//! Video reorder buffer (plan §2.3): hold at most `VIDEO_IN_FLIGHT` frames or `REORDER_WINDOW`, then skip the gap
//! and drop non-key frames until the next keyframe.
use rc_core::EncodedPacket;
use rc_proto::limits::{REORDER_WINDOW, VIDEO_IN_FLIGHT};
use std::collections::BTreeMap;
use tokio::time::Instant;

/// A packet and when it arrived (queue time for VideoFeedback, reorder window).
pub(crate) type Arrived = (EncodedPacket, Instant);

pub(crate) struct Reorder {
    next: u64,
    buf: BTreeMap<u64, Arrived>,
    need_key: bool,
    epoch: Option<u32>,
    pub dropped: u32,
}

#[derive(Default)]
pub(crate) struct Out {
    /// in seq order, decodable (starts at a keyframe, same epoch)
    pub ready: Vec<Arrived>,
    /// a frame was lost or undecodable: ask the host for a keyframe
    pub want_key: bool,
}

impl Reorder {
    /// Host seq starts at 1 and the first frame is a keyframe (plan §4.2 video header).
    pub fn new() -> Self {
        Self {
            next: 1,
            buf: BTreeMap::new(),
            need_key: true,
            epoch: None,
            dropped: 0,
        }
    }

    pub fn push(&mut self, p: EncodedPacket, arrived: Instant, now: Instant, out: &mut Out) {
        // late (already skipped) or duplicate
        if p.seq < self.next || self.buf.contains_key(&p.seq) {
            return;
        }
        self.buf.insert(p.seq, (p, arrived));
        self.drain(now, out);
    }

    pub fn tick(&mut self, now: Instant, out: &mut Out) {
        self.drain(now, out);
    }

    /// When the oldest held frame stops waiting for the missing one.
    pub fn deadline(&self) -> Option<Instant> {
        self.buf
            .values()
            .map(|v| v.1)
            .min()
            .map(|t| t + REORDER_WINDOW)
    }

    fn drain(&mut self, now: Instant, out: &mut Out) {
        while let Some((&seq, _)) = self.buf.first_key_value() {
            if seq != self.next {
                let waited = self.deadline().is_some_and(|d| now >= d);
                if self.buf.len() <= VIDEO_IN_FLIGHT && !waited {
                    break;
                }
                // gap: give up on next..seq
                let lost = u32::try_from(seq - self.next).unwrap_or(u32::MAX);
                self.dropped = self.dropped.saturating_add(lost);
                self.need_key = true;
                out.want_key = true;
            }
            let (p, t) = self.buf.pop_first().expect("first exists").1;
            self.next = seq.saturating_add(1);
            if p.keyframe {
                self.need_key = false;
                self.epoch = Some(p.config_epoch);
            } else if self.need_key || self.epoch != Some(p.config_epoch) {
                self.need_key = true;
                self.dropped = self.dropped.saturating_add(1);
                out.want_key = true;
                continue;
            }
            out.ready.push((p, t));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::Codec;
    use std::time::Duration;

    fn pkt(seq: u64, key: bool) -> EncodedPacket {
        EncodedPacket {
            display: 0,
            codec: Codec::H264,
            seq,
            config_epoch: 1,
            capture_ts_us: 0,
            keyframe: key,
            width: 1280,
            height: 720,
            data: bytes::Bytes::from_static(b"x"),
        }
    }

    fn seqs(out: &Out) -> Vec<u64> {
        out.ready.iter().map(|p| p.0.seq).collect()
    }

    #[test]
    fn out_of_order_is_reordered() {
        let (mut r, t, mut o) = (Reorder::new(), Instant::now(), Out::default());
        r.push(pkt(2, false), t, t, &mut o);
        r.push(pkt(1, true), t, t, &mut o);
        r.push(pkt(4, false), t, t, &mut o);
        r.push(pkt(3, false), t, t, &mut o);
        assert_eq!(seqs(&o), [1, 2, 3, 4]);
        assert!(!o.want_key);
        assert_eq!(r.dropped, 0);
    }

    #[test]
    fn duplicate_and_late_are_dropped() {
        let (mut r, t, mut o) = (Reorder::new(), Instant::now(), Out::default());
        r.push(pkt(1, true), t, t, &mut o);
        r.push(pkt(1, true), t, t, &mut o);
        r.push(pkt(2, false), t, t, &mut o);
        r.push(pkt(1, false), t, t, &mut o);
        assert_eq!(seqs(&o), [1, 2]);
    }

    #[test]
    fn gap_over_capacity_skips_and_wants_key() {
        let (mut r, t, mut o) = (Reorder::new(), Instant::now(), Out::default());
        r.push(pkt(1, true), t, t, &mut o);
        r.push(pkt(3, false), t, t, &mut o);
        r.push(pkt(4, false), t, t, &mut o);
        assert_eq!(seqs(&o), [1]);
        assert!(!o.want_key);
        r.push(pkt(5, false), t, t, &mut o); // 3 held > VIDEO_IN_FLIGHT
        assert_eq!(seqs(&o), [1]);
        assert!(o.want_key);
        assert_eq!(r.dropped, 4); // seq 2 lost + 3, 4, 5 undecodable
        r.push(pkt(6, true), t, t, &mut o);
        r.push(pkt(7, false), t, t, &mut o);
        assert_eq!(seqs(&o), [1, 6, 7]);
    }

    #[test]
    fn gap_after_window_timeout() {
        let (mut r, t, mut o) = (Reorder::new(), Instant::now(), Out::default());
        r.push(pkt(1, true), t, t, &mut o);
        r.push(pkt(3, true), t, t, &mut o);
        assert_eq!(r.deadline(), Some(t + REORDER_WINDOW));
        r.tick(t + Duration::from_millis(99), &mut o);
        assert_eq!(seqs(&o), [1]);
        r.tick(t + REORDER_WINDOW, &mut o);
        assert_eq!(seqs(&o), [1, 3]);
        assert!(o.want_key);
        assert_eq!(r.deadline(), None);
    }

    #[test]
    fn waits_for_first_keyframe_and_epoch() {
        let (mut r, t, mut o) = (Reorder::new(), Instant::now(), Out::default());
        r.push(pkt(1, false), t, t, &mut o);
        assert!(o.want_key && o.ready.is_empty());
        r.push(pkt(2, true), t, t, &mut o);
        let mut p = pkt(3, false);
        p.config_epoch = 2; // new epoch must start with a keyframe
        r.push(p, t, t, &mut o);
        assert_eq!(seqs(&o), [2]);
    }
}
