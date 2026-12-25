//! AIMD rate control (plan §4.5: 0.3–20 Mbps, 5–60 fps). Owner: H2.

use rc_core::VideoStart;
use std::time::{Duration, Instant};

const MIN_BPS: u32 = 300_000;
const MAX_BPS: u32 = 20_000_000;
const MIN_FPS: u32 = 5;
const MAX_FPS: u32 = 60;
const STEP_BPS: u32 = 100_000; // additive increase per feedback (250 ms) = 400 kbps/s
const DECREASE: f64 = 0.75;
const HOLD: u8 = 2; // feedbacks to ignore after a decrease (its losses are already counted)
const RTT_SLACK: Duration = Duration::from_millis(100);
/// Each retune is an encoder reconfiguration (an IDR before the first frame), so small increases are batched.
const APPLY_RATIO: f64 = 1.15;

pub(crate) struct Aimd {
    start_bps: u32,
    start_fps: u32,
    target: u32,
    applied: u32,
    audio_bps: u32,
    min_rtt: Option<Duration>,
    hold: u8,
}

impl Aimd {
    pub(crate) fn new(bitrate_bps: u32, fps: u32) -> Self {
        let start_bps = bitrate_bps.clamp(MIN_BPS, MAX_BPS);
        Self {
            start_bps,
            start_fps: fps.clamp(MIN_FPS, MAX_FPS),
            target: start_bps,
            applied: start_bps,
            audio_bps: 0,
            min_rtt: None,
            hold: 0,
        }
    }

    pub(crate) fn target(&self) -> u32 {
        self.target
    }

    pub(crate) fn reserve_audio(&mut self, flowing: bool) -> Option<(u32, u32)> {
        let audio_bps = if flowing { 72_000 } else { 0 };
        if self.audio_bps == audio_bps {
            return None;
        }
        self.audio_bps = audio_bps;
        Some(self.apply())
    }

    fn video_target(&self) -> u32 {
        self.target.saturating_sub(self.audio_bps).max(MIN_BPS)
    }

    fn apply(&mut self) -> (u32, u32) {
        self.applied = self.video_target();
        (self.applied, self.fps_for(self.applied))
    }

    /// fps follows bitrate (fewer, sharper frames when the link is poor), never above the start fps.
    pub(crate) fn fps_for(&self, bps: u32) -> u32 {
        let f = u64::from(self.start_fps) * u64::from(bps) / u64::from(self.start_bps);
        (f as u32).clamp(MIN_FPS, self.start_fps)
    }

    /// One feedback interval: `losses` = video streams that failed (deadline/reset) since the last call.
    /// Returns the new `(bitrate, fps)` when the encoder must be retuned.
    pub(crate) fn on_feedback(&mut self, losses: u32, rtt: Duration) -> Option<(u32, u32)> {
        let min_rtt = self.min_rtt.map_or(rtt, |m| m.min(rtt));
        self.min_rtt = Some(min_rtt);
        let congested = losses > 0 || rtt > min_rtt + RTT_SLACK;
        if self.hold > 0 {
            self.hold -= 1;
        } else if congested {
            self.target = ((f64::from(self.target) * DECREASE) as u32).max(MIN_BPS);
            self.hold = HOLD;
        } else {
            self.target = self.target.saturating_add(STEP_BPS).min(MAX_BPS);
        }
        let video = self.video_target();
        let change = video < self.applied
            || f64::from(video) >= f64::from(self.applied) * APPLY_RATIO
            || (self.target == MAX_BPS && self.applied != video);
        if !change {
            return None;
        }
        Some(self.apply())
    }
}

#[derive(Default)]
pub(crate) struct AudioBudget {
    congested: bool,
    above_threshold_since: Option<Instant>,
}

impl AudioBudget {
    pub(crate) fn permits(&mut self, bps: u32, now: Instant) -> bool {
        self.congested |= bps < 400_000;
        if !self.congested {
            return true;
        }
        if bps <= 500_000 {
            self.above_threshold_since = None;
            return false;
        }
        let since = self.above_threshold_since.get_or_insert(now);
        if now.duration_since(*since) < Duration::from_secs(5) {
            return false;
        }
        self.congested = false;
        self.above_threshold_since = None;
        true
    }
}

const SLOW_FRAME: Duration = Duration::from_nanos(1_000_000_000 / 12);
const OVERLOAD: Duration = Duration::from_secs(5);
const RECOVERY: Duration = Duration::from_secs(60);
const MAX_STEPS: u32 = 4;

pub(crate) struct EncodeRate {
    step: u32,
    slow: Option<(Instant, u32, Duration)>,
    fast: Option<(Instant, Duration)>,
    last: Option<Instant>,
    recovery_budget: [Duration; MAX_STEPS as usize + 1],
    promoted_at: Option<Duration>,
}

impl Default for EncodeRate {
    fn default() -> Self {
        Self {
            step: 0,
            slow: None,
            fast: None,
            last: None,
            recovery_budget: [Duration::MAX; MAX_STEPS as usize + 1],
            promoted_at: None,
        }
    }
}

impl EncodeRate {
    pub(crate) fn caps(&self, native: (u32, u32), chosen: (u32, u32)) -> (u32, u32) {
        if self.step == 0 {
            return chosen;
        }
        let cap = |source: u32, chosen: u32, floor: u32| {
            let base = source.min(chosen);
            (base * 2u32.pow(self.step) / 3u32.pow(self.step)).max(floor.min(base))
        };
        (cap(native.0, chosen.0, 640), cap(native.1, chosen.1, 360))
    }

    pub(crate) fn reset_samples(&mut self) {
        self.slow = None;
        self.fast = None;
        self.last = None;
    }

    pub(crate) fn observe(
        &mut self,
        now: Instant,
        work: Duration,
        period: Duration,
        pending: bool,
        delivered: bool,
    ) {
        if self
            .last
            .is_some_and(|last| now - last > work + Duration::from_millis(250))
        {
            self.reset_samples();
        }
        self.last = Some(now);

        if pending && period < SLOW_FRAME && self.step < MAX_STEPS {
            let (start, frames, busy) = self.slow.get_or_insert((now, 0, Duration::ZERO));
            let elapsed = now - *start;
            if !elapsed.is_zero() {
                *frames += u32::from(delivered);
                *busy += work;
            }
            if elapsed >= OVERLOAD {
                if SLOW_FRAME * *frames < elapsed && *busy >= elapsed / 2 {
                    self.step += 1;
                    // A failed promotion requires more headroom before trying this step again.
                    if let Some(work) = self.promoted_at.take() {
                        self.recovery_budget[self.step as usize] = work / 2;
                    }
                    self.reset_samples();
                    return;
                }
                self.slow = None;
            }
        } else {
            self.slow = None;
        }

        let budget = (period.min(SLOW_FRAME) / 3).min(self.recovery_budget[self.step as usize]);
        if self.step > 0 && delivered && work <= budget {
            let (start, peak) = self.fast.get_or_insert((now, work));
            *peak = (*peak).max(work);
            if now - *start >= RECOVERY {
                self.step -= 1;
                self.promoted_at = Some(*peak);
                self.reset_samples();
            }
        } else {
            self.fast = None;
        }
    }
}

/// Viewer's Quality menu (QualityPreset number in VideoPrefs) applied to the host policy, which
/// is "Auto". Responsive = ≤1280×720 up to 60 fps; Sharp = native up to the protocol (and
/// OpenH264) limit 3840×2160 at 3× the bitrate, the frame rate falling with encode time on busy
/// screens. The viewer's max_* only lower it (0 = no limit); unknown presets = Auto.
// shortcut: Balanced = Auto until Auto adapts by itself (plan §4.5 M5 rate control).
pub fn quality_preset(policy: &VideoStart, p: &rc_proto::VideoPrefs) -> VideoStart {
    let mut v = *policy;
    match p.quality {
        1 => {
            (v.max_width, v.max_height) = (v.max_width.min(1280), v.max_height.min(720));
            v.fps = MAX_FPS;
        }
        3 => {
            (v.max_width, v.max_height) =
                (rc_proto::limits::MAX_WIDTH, rc_proto::limits::MAX_HEIGHT);
            v.bitrate_bps = v.bitrate_bps.saturating_mul(3);
        }
        _ => {}
    }
    let cap = |x: u32, viewer: u32| if viewer == 0 { x } else { x.min(viewer) };
    v.max_width = cap(v.max_width, p.max_width).max(2);
    v.max_height = cap(v.max_height, p.max_height).max(2);
    v.fps = cap(v.fps, p.max_fps).clamp(MIN_FPS, MAX_FPS);
    v.bitrate_bps = v.bitrate_bps.clamp(MIN_BPS, MAX_BPS);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_follow_policy_and_viewer_caps() {
        let policy = VideoStart {
            codec: rc_core::Codec::Vp9,
            display: 1,
            max_width: 1920,
            max_height: 1080,
            fps: 30,
            bitrate_bps: 4_000_000,
        };
        let prefs = |quality, max_fps| rc_proto::VideoPrefs {
            max_width: 3840,
            max_height: 2160,
            max_fps,
            quality,
        };
        let dims = |v: VideoStart| (v.display, v.max_width, v.max_height, v.fps, v.bitrate_bps);
        let auto = (1, 1920, 1080, 30, 4_000_000);
        assert_eq!(dims(quality_preset(&policy, &prefs(0, 60))), auto);
        assert_eq!(dims(quality_preset(&policy, &prefs(2, 60))), auto);
        assert_eq!(dims(quality_preset(&policy, &prefs(99, 60))), auto);
        assert_eq!(
            dims(quality_preset(&policy, &prefs(1, 60))),
            (1, 1280, 720, 60, 4_000_000)
        );
        assert_eq!(
            dims(quality_preset(&policy, &prefs(3, 60))),
            (1, 3840, 2160, 30, 12_000_000)
        );
        assert_eq!(dims(quality_preset(&policy, &prefs(1, 1))).3, MIN_FPS);
        let tiny = rc_proto::VideoPrefs {
            max_width: 640,
            max_height: 0,
            max_fps: 0,
            quality: 3,
        };
        assert_eq!(
            dims(quality_preset(&policy, &tiny)),
            (1, 640, 2160, 30, 12_000_000)
        );
        let rich = VideoStart {
            bitrate_bps: 10_000_000,
            ..policy
        };
        assert_eq!(quality_preset(&rich, &prefs(3, 60)).bitrate_bps, MAX_BPS);
    }

    fn samples(
        rate: &mut EncodeRate,
        clock: &mut Instant,
        count: usize,
        period: Duration,
        work: impl Fn(usize) -> Duration,
        pending: bool,
    ) {
        for i in 0..count {
            let work = work(i);
            *clock += period.max(work);
            rate.observe(*clock, work, period, pending, true);
        }
    }

    #[test]
    fn slow_encode_steps_down_after_five_seconds_of_backlog() {
        let mut rate = EncodeRate::default();
        let mut clock = Instant::now();
        let work = |_| Duration::from_millis(100);
        let period = Duration::from_secs(1) / 30;
        samples(&mut rate, &mut clock, 50, period, work, true);
        assert_eq!(rate.step, 0);
        samples(&mut rate, &mut clock, 1, period, work, true);
        assert_eq!(rate.caps((3840, 2160), (3840, 2160)), (2560, 1440));
    }

    #[test]
    fn fast_4k_encode_keeps_its_cap_even_with_pending_frames() {
        let mut rate = EncodeRate::default();
        let mut clock = Instant::now();
        let work = |i| Duration::from_micros(if i % 10 == 0 { 17_000 } else { 12_556 });
        samples(
            &mut rate,
            &mut clock,
            1500,
            Duration::from_secs(1) / 60,
            work,
            true,
        );
        assert_eq!(rate.step, 0);
    }

    #[test]
    fn static_or_intentionally_slow_capture_is_not_overload() {
        let mut rate = EncodeRate::default();
        let mut clock = Instant::now();
        let work = |_| Duration::from_millis(110);
        samples(
            &mut rate,
            &mut clock,
            100,
            Duration::from_secs(1),
            work,
            false,
        );
        samples(
            &mut rate,
            &mut clock,
            100,
            Duration::from_millis(125),
            work,
            true,
        );
        assert_eq!(rate.step, 0);
    }

    #[test]
    fn recovery_raises_one_step_with_continuous_headroom() {
        let mut rate = EncodeRate {
            step: 2,
            ..Default::default()
        };
        let mut clock = Instant::now();
        let period = Duration::from_millis(40);
        let work = |_| Duration::from_millis(10);
        samples(&mut rate, &mut clock, 1499, period, work, false);
        assert_eq!(rate.step, 2);
        clock += Duration::from_secs(5);
        samples(&mut rate, &mut clock, 1500, period, work, false);
        assert_eq!(rate.step, 2);
        samples(&mut rate, &mut clock, 1, period, work, false);
        assert_eq!(rate.step, 1);
        samples(
            &mut rate,
            &mut clock,
            60,
            period,
            |_| Duration::from_millis(100),
            true,
        );
        assert_eq!(rate.step, 2);
        samples(&mut rate, &mut clock, 1600, period, work, false);
        assert_eq!(rate.step, 2);
        samples(
            &mut rate,
            &mut clock,
            1600,
            period,
            |_| Duration::from_millis(4),
            false,
        );
        assert_eq!(rate.step, 1);
    }

    const RTT: Duration = Duration::from_millis(20);

    #[test]
    fn sound_budget_pauses_and_waits_for_sustained_recovery() {
        let mut budget = AudioBudget::default();
        let now = Instant::now();
        assert!(budget.permits(400_000, now));
        assert!(!budget.permits(399_999, now));
        assert!(!budget.permits(500_000, now + Duration::from_secs(4)));
        assert!(!budget.permits(510_000, now + Duration::from_secs(5)));
        assert!(!budget.permits(510_000, now + Duration::from_secs(9)));
        assert!(budget.permits(510_000, now + Duration::from_secs(10)));

        let mut rate = Aimd::new(600_000, 30);
        assert_eq!(rate.reserve_audio(true).map(|r| r.0), Some(528_000));
        assert_eq!(rate.target(), 600_000);
        assert_eq!(rate.reserve_audio(true), None);
        assert_eq!(rate.reserve_audio(false), Some((600_000, 30)));
    }

    #[test]
    fn decrease_on_loss_then_hold_then_grow() {
        let mut a = Aimd::new(4_000_000, 30);
        assert_eq!(a.on_feedback(1, RTT), Some((3_000_000, 22)));
        assert_eq!(a.on_feedback(5, RTT), None); // hold
        assert_eq!(a.on_feedback(5, RTT), None); // hold
        assert_eq!(a.on_feedback(1, RTT), Some((2_250_000, 16)));
        let mut last = None;
        for _ in 0..400 {
            last = a.on_feedback(0, RTT).or(last);
        }
        assert_eq!(last, Some((MAX_BPS, 30)));
    }

    #[test]
    fn clamps_and_rtt_signal() {
        let mut a = Aimd::new(100, 1);
        assert_eq!(a.fps_for(MIN_BPS), MIN_FPS);
        for _ in 0..50 {
            a.on_feedback(1, RTT);
        }
        assert_eq!(a.applied, MIN_BPS);
        let mut b = Aimd::new(4_000_000, 30);
        b.on_feedback(0, RTT);
        assert!(
            b.on_feedback(0, RTT + RTT_SLACK * 2)
                .is_some_and(|(r, _)| r < 4_000_000)
        );
    }
}
