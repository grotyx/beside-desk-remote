use std::time::{Duration, Instant};

use crate::{AudioError, Decoder, FRAME_SAMPLES, MAX_PACKET_BYTES, codec::valid_duration};

const CAPACITY: usize = 8;
const START_DELAY: Duration = Duration::from_millis(60);
const STALL: Duration = Duration::from_millis(160);
const REPEAT_INTERVAL: usize = 50;

struct Packet {
    seq: u32,
    len: usize,
    bytes: [u8; MAX_PACKET_BYTES],
}

pub struct Player {
    decoder: Decoder,
    slots: [Option<Packet>; CAPACITY],
    queued: usize,
    epoch: u32,
    next: u32,
    started: bool,
    start: Option<Instant>,
    last_packet: Option<Instant>,
    last_render: Option<Instant>,
    lost: u8,
    repeat_wait: usize,
    current: [f32; FRAME_SAMPLES],
    offset: usize,
    muted: bool,
    volume: f32,
    gain: f32,
}

impl Player {
    pub fn new() -> Result<Self, AudioError> {
        Ok(Self {
            decoder: Decoder::new()?,
            slots: [const { None }; CAPACITY],
            queued: 0,
            epoch: 0,
            next: 0,
            started: false,
            start: None,
            last_packet: None,
            last_render: None,
            lost: 2,
            repeat_wait: REPEAT_INTERVAL,
            current: [0.0; FRAME_SAMPLES],
            offset: FRAME_SAMPLES,
            muted: false,
            volume: 0.75,
            gain: 0.0,
        })
    }

    /// Selects the epoch announced by the host. Zero clears the epoch.
    pub fn set_epoch(&mut self, epoch: u32) {
        if epoch != self.epoch {
            self.clear();
            self.epoch = epoch;
            self.gain = 0.0;
        }
    }

    pub fn push(&mut self, epoch: u32, seq: u32, bytes: &[u8]) -> bool {
        self.push_at(Instant::now(), epoch, seq, bytes)
    }

    pub fn push_at(&mut self, now: Instant, epoch: u32, seq: u32, bytes: &[u8]) -> bool {
        if self.muted || epoch == 0 || epoch != self.epoch || !valid_duration(bytes) {
            return false;
        }

        if self
            .last_packet
            .is_some_and(|last| now.saturating_duration_since(last) >= STALL)
        {
            self.clear();
        }
        if self.start.is_none() {
            self.next = seq;
            self.start = Some(now);
        }
        let relative = seq.wrapping_sub(self.next) as i32;
        if !self.started
            && relative < 0
            && relative > -(CAPACITY as i32)
            && self
                .slots
                .iter()
                .flatten()
                .all(|p| p.seq.wrapping_sub(seq) < CAPACITY as u32)
        {
            self.next = seq;
        }
        if seq.wrapping_sub(self.next) >= CAPACITY as u32 {
            return false;
        }

        let slot = &mut self.slots[seq as usize % CAPACITY];
        if slot.is_some() {
            return false;
        }
        let mut packet = Packet {
            seq,
            len: bytes.len(),
            bytes: [0; MAX_PACKET_BYTES],
        };
        packet.bytes[..bytes.len()].copy_from_slice(bytes);
        *slot = Some(packet);
        self.queued += 1;
        self.last_packet = Some(now);
        true
    }

    pub fn render(&mut self, pcm: &mut [f32]) {
        self.render_at(Instant::now(), pcm)
    }

    pub fn render_at(&mut self, now: Instant, pcm: &mut [f32]) {
        if self
            .last_render
            .is_some_and(|last| now.saturating_duration_since(last) >= STALL)
        {
            // Keep a fresh buffer if ingress already rebased during the stall.
            if self
                .start
                .is_some_and(|start| self.last_render.is_some_and(|last| start <= last))
            {
                self.clear();
            }
        }
        self.last_render = Some(now);
        if self.muted
            || !self
                .start
                .is_some_and(|start| now.saturating_duration_since(start) >= START_DELAY)
        {
            pcm.fill(0.0);
            return;
        }
        self.started = true;

        let mut written = 0;
        while written < pcm.len() {
            if self.offset == FRAME_SAMPLES {
                self.advance();
            }
            let count = (FRAME_SAMPLES - self.offset).min(pcm.len() - written);
            for (index, sample) in pcm[written..written + count].iter_mut().enumerate() {
                let offset = self.offset + index;
                // Use the same gain for both channels. A full-scale step takes 20 ms.
                if offset.is_multiple_of(2) {
                    self.gain += (self.volume - self.gain).clamp(-1.0 / 960.0, 1.0 / 960.0);
                }
                *sample = self.current[offset] * self.gain;
            }
            self.offset += count;
            written += count;
        }
    }

    /// Sets the playback gain in the range 0..=1.
    pub fn set_volume(&mut self, volume: f32) {
        if volume.is_finite() {
            self.volume = volume.clamp(0.0, 1.0);
        }
    }

    pub fn set_muted(&mut self, muted: bool) {
        if muted != self.muted {
            self.clear();
            self.muted = muted;
            self.gain = 0.0;
        }
    }

    fn advance(&mut self) {
        self.offset = 0;
        self.repeat_wait = self.repeat_wait.saturating_sub(1);
        if self.queued == 1
            && self.lost == 0
            && self.repeat_wait == 0
            && self.slots[self.next as usize % CAPACITY].is_some()
        {
            self.repeat_wait = REPEAT_INTERVAL;
            return;
        }
        if self.queued > 5 {
            // Decode the skipped frame to keep Opus history aligned with the stream.
            self.decode_next();
        }
        self.decode_next();
    }

    fn decode_next(&mut self) {
        let packet = self.slots[self.next as usize % CAPACITY].take();
        self.next = self.next.wrapping_add(1);
        if let Some(packet) = packet {
            self.queued -= 1;
            if self
                .decoder
                .decode(&packet.bytes[..packet.len], &mut self.current)
                .is_ok()
            {
                self.lost = 0;
                return;
            }
        }
        if self.lost < 2 {
            self.lost += 1;
            if self.decoder.conceal(&mut self.current).is_ok() {
                if self.lost == 2 {
                    for (i, pair) in self.current.as_chunks_mut::<2>().0.iter_mut().enumerate() {
                        let gain = (959 - i) as f32 / 960.0;
                        pair[0] *= gain;
                        pair[1] *= gain;
                    }
                    self.decoder.reset();
                }
                return;
            }
        }
        self.current.fill(0.0);
    }

    fn clear(&mut self) {
        self.decoder.reset();
        self.slots.fill_with(|| None);
        self.queued = 0;
        self.started = false;
        self.start = None;
        self.last_packet = None;
        self.last_render = None;
        self.lost = 2;
        self.repeat_wait = REPEAT_INTERVAL;
        self.current.fill(0.0);
        self.offset = FRAME_SAMPLES;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Encoder;

    struct Test {
        clock: Instant,
        player: Player,
        packets: Vec<Vec<u8>>,
    }

    impl Test {
        fn new() -> Self {
            let mut encoder = Encoder::new().unwrap();
            let tone: [f32; FRAME_SAMPLES] = std::array::from_fn(|i| {
                ((i / 2) as f32 * std::f32::consts::TAU / 32.0).sin() * 0.2
            });
            let packets = (0..16)
                .map(|_| {
                    let mut bytes = [0; MAX_PACKET_BYTES];
                    let len = encoder.encode(&tone, &mut bytes).unwrap();
                    bytes[..len].to_vec()
                })
                .collect();
            let mut player = Player::new().unwrap();
            player.set_epoch(1);
            Self {
                clock: Instant::now(),
                player,
                packets,
            }
        }

        fn push(&mut self, ms: u64, seq: u32) -> bool {
            self.player.push_at(
                self.clock + Duration::from_millis(ms),
                1,
                seq,
                &self.packets[seq as usize % self.packets.len()],
            )
        }

        fn render(&mut self, ms: u64) -> [f32; FRAME_SAMPLES] {
            let mut pcm = [f32::NAN; FRAME_SAMPLES];
            self.player
                .render_at(self.clock + Duration::from_millis(ms), &mut pcm);
            assert!(pcm.iter().all(|sample| sample.is_finite()));
            pcm
        }
    }

    fn audible(pcm: &[f32]) -> bool {
        pcm.iter().any(|sample| sample.abs() > 0.01)
    }

    #[test]
    fn reorders_and_conceals_only_two_losses() {
        let mut test = Test::new();
        assert!(test.push(0, 1));
        assert!(test.push(20, 0));
        assert!(!test.push(21, 1));
        assert!(test.push(40, 2));
        assert_eq!(test.render(59), [0.0; FRAME_SAMPLES]);
        for (ms, next) in [(60, 1), (80, 2), (100, 3)] {
            assert!(audible(&test.render(ms)));
            assert_eq!(test.player.next, next);
        }
        assert!(!test.push(101, 0));
        assert!(audible(&test.render(120)));
        assert!(audible(&test.render(140)));
        assert_eq!(test.render(160), [0.0; FRAME_SAMPLES]);
        assert_eq!(test.player.lost, 2);

        // A malformed two-frame packet can advertise 20 ms and still fail native parsing.
        assert!(
            test.player
                .push_at(test.clock + Duration::from_millis(161), 1, 6, &[0xf2, 0xff],)
        );
        assert_eq!(test.render(180), [0.0; FRAME_SAMPLES]);
    }

    #[test]
    fn stall_and_digital_silence_rebuffer_without_replaying() {
        let mut test = Test::new();
        assert!(test.push(0, 0));
        assert!(test.push(20, 1));
        assert!(audible(&test.render(60)));
        assert_eq!(test.render(360), [0.0; FRAME_SAMPLES]);
        assert!(test.push(500, 1000));
        assert_eq!(test.render(559), [0.0; FRAME_SAMPLES]);
        assert!(audible(&test.render(560)));
        for ms in (580..1000).step_by(20) {
            test.render(ms);
        }
        assert!(test.push(1010, 2000));
        assert_eq!(test.render(1050), [0.0; FRAME_SAMPLES]);
        assert!(audible(&test.render(1070)));
    }

    #[test]
    fn bounds_queue_and_corrects_drift_by_one_frame() {
        let mut test = Test::new();
        for seq in 0..CAPACITY as u32 {
            assert!(test.push(u64::from(seq), seq));
        }
        for seq in 8..4096 {
            assert!(!test.push(20, seq));
        }
        assert!(!test.push(20, u32::MAX));
        assert_eq!(test.player.queued, CAPACITY);
        test.render(60);
        assert_eq!(test.player.next, 2);
        assert_eq!(test.player.queued, CAPACITY - 2);
        test.render(80);
        assert_eq!(test.player.next, 4);

        // Let the device consume just as fast as ingress until one queued frame remains.
        for ms in (100..=1040).step_by(20) {
            if test.player.queued <= 1 {
                assert!(test.push(ms - 1, test.player.next + 1));
            }
            test.render(ms);
        }
        let next = test.player.next;
        assert_eq!(test.player.queued, 1);
        let previous = test.player.current;
        test.render(1060);
        assert_eq!(test.player.next, next);
        assert_eq!(test.player.current, previous);
        test.render(1080);
        assert_eq!(test.player.next, next + 1);
    }

    #[test]
    fn simulates_both_drift_directions_with_local_sample_clock() {
        for interval_ns in [19_995_000, 20_005_000] {
            let mut test = Test::new();
            let mut sent = 0;
            let mut ingress = Duration::ZERO;
            let mut lost = 0;
            for tick in 0..15_000 {
                let playout = START_DELAY + Duration::from_nanos(tick * interval_ns);
                while ingress <= playout {
                    assert!(test.push(ingress.as_millis() as u64, sent));
                    sent += 1;
                    ingress += Duration::from_millis(20);
                }
                test.render(playout.as_millis() as u64);
                lost += usize::from(test.player.lost != 0);
                assert!(test.player.queued <= 5);
            }
            assert_eq!(lost, 0);
        }
    }

    #[test]
    fn volume_ramps_and_mute_or_epoch_flush_partial_frames() {
        let mut test = Test::new();
        assert!(test.push(0, 0));
        assert!(test.push(20, 1));
        let mut pcm = [0.0; FRAME_SAMPLES / 2];
        test.player.render_at(test.clock + START_DELAY, &mut pcm);
        assert!(test.player.gain > 0.4 && test.player.gain < 0.6);
        test.player.set_volume(0.0);
        test.player.render_at(test.clock + START_DELAY, &mut pcm);
        assert!(test.player.gain < 0.001);
        test.player.set_volume(1.0);
        test.player.render_at(test.clock + START_DELAY, &mut pcm);
        assert!(audible(&pcm));
        test.player.set_muted(true);
        assert!(!test.push(80, 2));
        assert_eq!(test.render(80), [0.0; FRAME_SAMPLES]);
        test.player.set_muted(false);
        assert!(test.push(81, 3));
        test.player.set_epoch(2);
        assert!(!test.push(82, 4));
        assert_eq!(test.render(160), [0.0; FRAME_SAMPLES]);
    }
}
