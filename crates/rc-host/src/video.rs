//! VideoSender: frame stream, deadline reset, keyframe (plan §2.3, §4.2). Owner: H2, called by H1 (their only contact point).

use crate::rate::Aimd;
use rc_core::{
    Connection, DisplayId, EncodedPacket, MediaBackend, PathKind, SendStream, VideoCtl, VideoStart,
};
use rc_proto::{
    StreamKind, VIDEO_HEADER_LEN, VideoHeader, limits, preface, reset_code, video_flags,
};
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

#[derive(Default)]
pub(crate) struct VideoCounters(Mutex<(u64, u32)>);

pub struct VideoSender {
    ctl: watch::Sender<Controls>,
    losses: Arc<AtomicU32>,
    aimd: Mutex<Aimd>,
    /// Display to capture (latest request wins) / display of the last frame sent.
    select: watch::Sender<(u64, DisplayId)>,
    selected: watch::Receiver<(u64, bool)>,
    view_live: watch::Receiver<bool>,
    shown: Arc<AtomicU8>,
    task: JoinHandle<()>,
    service_media: Option<Arc<dyn MediaBackend>>,
}

#[derive(Clone, Copy, Default)]
struct Controls {
    rate: Option<(u32, u32)>,
    keyframe: u64,
    stop: bool,
}

const SERVICE_VIDEO_STOP: Duration = Duration::from_secs(20);
const SERVICE_STOP_FALLBACK: Duration = Duration::from_secs(5);

impl VideoSender {
    /// Must be called inside a tokio runtime. Ends by itself when the connection or the media stream ends.
    /// Sends nothing while the host shows its secure desktop (see `spawn_for`).
    pub fn spawn(
        conn: Arc<dyn Connection>,
        media: Arc<dyn MediaBackend>,
        start: VideoStart,
    ) -> Self {
        Self::spawn_for(conn, media, start, false)
    }

    /// B7-SECFIX: `secure` = this session may see the secure desktop. Any other session gets no
    /// frame while `platform_status()` reports it, even if the media follows it for someone else.
    pub fn spawn_for(
        conn: Arc<dyn Connection>,
        media: Arc<dyn MediaBackend>,
        start: VideoStart,
        secure: bool,
    ) -> Self {
        Self::spawn_with_fallback(
            conn,
            media,
            start,
            secure,
            start.display,
            Default::default(),
        )
    }

    pub(crate) fn spawn_with_fallback(
        conn: Arc<dyn Connection>,
        media: Arc<dyn MediaBackend>,
        start: VideoStart,
        secure: bool,
        fallback: DisplayId,
        counters: Arc<VideoCounters>,
    ) -> Self {
        let (ctl, rx) = watch::channel(Controls::default());
        let losses = Arc::new(AtomicU32::new(0));
        let (select, sel_rx) = watch::channel((0, start.display));
        let (result, selected) = watch::channel((u64::MAX, false));
        let (live, view_live) = watch::channel(false);
        let shown = Arc::new(AtomicU8::new(fallback));
        let io = (rx, sel_rx, result, losses.clone(), shown.clone(), counters);
        let service_media = media.secure_sessions_only().then(|| media.clone());
        let task = tokio::spawn(pump(conn, media, start, io, secure, live));
        Self {
            ctl,
            losses,
            aimd: Mutex::new(Aimd::new(start.bitrate_bps, start.fps)),
            select,
            selected,
            view_live,
            shown,
            task,
            service_media,
        }
    }
    /// Restarts capture on `d`; frames from it get a new config epoch and start with a keyframe.
    pub fn select_display(&self, d: DisplayId) {
        self.select.send_modify(|(request, display)| {
            *request = request.wrapping_add(1);
            *display = d;
        });
    }

    pub(crate) async fn selection_result(&mut self) -> Option<bool> {
        let (request, _) = *self.select.borrow();
        self.selected
            .wait_for(|(id, _)| *id == request)
            .await
            .ok()
            .map(|result| result.1)
    }
    pub(crate) fn audio_view(&self) -> watch::Receiver<bool> {
        self.view_live.clone()
    }

    pub(crate) fn total_bitrate(&self) -> u32 {
        crate::lock(&self.aimd).target()
    }

    pub(crate) fn reserve_audio(&self, flowing: bool) {
        if let Some(rate) = crate::lock(&self.aimd).reserve_audio(flowing) {
            self.ctl.send_modify(|c| c.rate = Some(rate));
        }
    }

    pub(crate) fn initial_start_failed(&self) -> bool {
        self.finished() && *self.selected.borrow() == (u64::MAX, false)
    }

    /// The display the viewer is looking at (that of the last frame sent).
    pub fn display(&self) -> DisplayId {
        self.shown.load(Ordering::Relaxed)
    }
    /// AIMD: 0.3–20 Mbps, 5–60 fps
    /// Congestion = failed streams since the last call, frames the viewer dropped in its last
    /// feedback interval (`fb.dropped` is per interval, reset each report), or RTT growth.
    // shortcut: fb.queue_ms is not used, add it when viewer-side queueing shows up in field tests.
    pub fn on_feedback(&self, fb: &rc_proto::VideoFeedback, rtt: Duration) {
        let losses = self
            .losses
            .swap(0, Ordering::Relaxed)
            .saturating_add(fb.dropped);
        let rate = self
            .aimd
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .on_feedback(losses, rtt);
        if let Some(rate) = rate {
            self.ctl.send_modify(|c| c.rate = Some(rate));
        }
    }
    /// The stream ended by itself (capture / encoder failure, connection gone).
    pub fn finished(&self) -> bool {
        self.task.is_finished()
    }
    pub fn force_keyframe(&self) {
        self.ctl
            .send_modify(|c| c.keyframe = c.keyframe.wrapping_add(1));
    }

    pub async fn stop(mut self) {
        self.ctl.send_modify(|c| c.stop = true);
        if let Some(media) = self.service_media {
            if tokio::time::timeout(SERVICE_VIDEO_STOP, &mut self.task)
                .await
                .is_err()
            {
                self.task.abort();
                let _ =
                    tokio::time::timeout(SERVICE_STOP_FALLBACK, media.video_ctl(VideoCtl::Stop))
                        .await;
            }
        } else {
            let _ = self.task.await;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sent {
    Ok,
    Failed,
    Cancelled,
    Closed,
}

enum Ev {
    Ctl(Option<Controls>),
    Select(bool),
    Done(Sent, Option<u64>),
    Pkt(Option<EncodedPacket>),
}

type PumpIo = (
    watch::Receiver<Controls>,
    watch::Receiver<(u64, DisplayId)>,
    watch::Sender<(u64, bool)>,
    Arc<AtomicU32>,
    Arc<AtomicU8>,
    Arc<VideoCounters>,
);

const ACK_TRACKING_MIN_RTT: Duration = Duration::from_millis(30);
const LONG_PATH_RTT: Duration = Duration::from_millis(225);
/// Longer than the viewer reads a frame (2 s) plus the trip; healthy frames on lossy links need up to 2.6 s.
const ACK_TIMEOUT: Duration = Duration::from_secs(4);

fn credit_rtt(rtt: Duration, long_path: bool) -> Duration {
    rtt.min(Duration::from_millis(if long_path { 450 } else { 250 }))
}

fn unacked_limit(rtt: Duration, fps: u32, long_path: bool) -> usize {
    // Pipeline a round trip of frames plus room for ACK and pacing variation.
    let rtt = credit_rtt(rtt, long_path);
    let ack_slack = if long_path {
        Duration::from_millis(25)
    } else {
        Duration::ZERO
    };
    let frames = ((rtt + ack_slack).as_micros() * u128::from(fps)).div_ceil(1_000_000) as usize;
    (frames + 1).max(limits::VIDEO_IN_FLIGHT)
}

async fn pump(
    conn: Arc<dyn Connection>,
    media: Arc<dyn MediaBackend>,
    mut start: VideoStart,
    (mut ctl, mut select, selected, losses, shown, counters): PumpIo,
    secure: bool,
    live: watch::Sender<bool>,
) {
    let platform = rc_core::platform_status().subscribe();
    let Ok(mut rx) = media.start_video(start).await else {
        return;
    };
    let mut first = Some(0);
    let mut ended = false;
    // M3: pointer on its own stream when the capturer reports it (else it is in the video)
    let mut cursor = JoinSet::new();
    start_cursor(&mut cursor, &conn, &*media, secure).await;
    // Bumped on a gap: in-flight frames depend on the lost one, so they are reset too.
    let (cancel, _) = watch::channel(0u64);
    let mut inflight = JoinSet::new();
    let mut awaiting_ack = JoinSet::new();
    let mut config = None; // (display, width, height) of the current epoch
    let mut need_key = true;
    let mut keyframe = 0;
    let mut recovery_pending = false;
    let mut recovery_in_flight = false;
    let mut min_rtt = Duration::MAX;
    let initial_stats = conn.stats();
    let mut route = None;
    let mut quic_losses = initial_stats.lost_packets;
    let mut expiry_group = 0;
    let mut first_delivery = None;
    let mut last_quic_loss = None;
    loop {
        // Read before the stats, so a new path's RTT is never kept with the old route.
        let address = conn.selected_direct_path();
        let stats = conn.stats();
        // The memory transport has no transport acknowledgments.
        let track_delivery = stats.path != PathKind::Memory && stats.rtt > ACK_TRACKING_MIN_RTT;
        let now = tokio::time::Instant::now();
        if route != Some((stats.path, address)) {
            route = Some((stats.path, address));
            min_rtt = Duration::MAX;
        }
        if track_delivery {
            min_rtt = min_rtt.min(stats.rtt);
        }
        if stats.lost_packets != quic_losses {
            quic_losses = stats.lost_packets;
            last_quic_loss = Some(now);
        }
        // Keep a standing network queue from inflating the video credit budget.
        let long_path = min_rtt >= LONG_PATH_RTT;
        let at_credit_limit = track_delivery
            && inflight.len() + awaiting_ack.len()
                >= unacked_limit(stats.rtt, start.fps, long_path);
        let loss_window = credit_rtt(stats.rtt, long_path) * 2;
        // Credit saturation is expected at startup and on long paths. Report
        // delivery pressure only when capture backs up during QUIC loss recovery.
        if at_credit_limit
            && first_delivery.is_some_and(|t| now - t >= loss_window)
            && !rx.is_empty()
            && last_quic_loss.is_some_and(|t| now - t <= loss_window)
        {
            losses.fetch_max(1, Ordering::Relaxed);
        }
        let use_recovery_slot = at_credit_limit && recovery_pending && !recovery_in_flight;
        let can_send =
            inflight.len() < limits::VIDEO_IN_FLIGHT && (!at_credit_limit || use_recovery_slot);
        let ev = tokio::select! {
            r = ctl.changed() => Ev::Ctl(r.ok().map(|()| *ctl.borrow_and_update())),
            r = select.changed() => Ev::Select(r.is_ok()),
            Some(r) = inflight.join_next() => {
                let (sent, request, stream, used_recovery) =
                    r.unwrap_or((Sent::Failed, None, None::<(SendStream, u64)>, false));
                if let Some((mut stream, seq)) = stream {
                    awaiting_ack.spawn(async move {
                        let (delivered, expired) = match tokio::time::timeout(ACK_TIMEOUT, stream.wait_delivery()).await {
                            Ok(result) => (result.is_ok(), 0),
                            Err(_) => {
                                stream.reset(reset_code::VIDEO_DEADLINE);
                                (false, seq)
                            }
                        };
                        (delivered, used_recovery, expired)
                    });
                } else if used_recovery {
                    recovery_in_flight = false;
                }
                Ev::Done(sent, request)
            }
            Some(result) = awaiting_ack.join_next() => {
                let (delivered, used_recovery, expired) = result.unwrap_or((false, false, 0));
                if used_recovery {
                    recovery_in_flight = false;
                }
                if delivered {
                    first_delivery.get_or_insert(now);
                } else {
                    losses.fetch_add(1, Ordering::Relaxed);
                    if expired > expiry_group {
                        // One key covers all frames already sent, even if they expire later.
                        expiry_group = crate::lock(&counters.0).0;
                        if !need_key && (secure || !platform.borrow().secure_desktop) {
                            need_key = true;
                            if media.video_ctl(VideoCtl::ForceKeyframe).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                continue;
            }
            p = rx.recv(), if !ended && can_send => Ev::Pkt(p),
            // A closed capture with queued packets cannot wake recv while the
            // credit gate is closed. Check for EOF without discarding ACK debt.
            () = std::future::ready(()), if !ended && at_credit_limit && !use_recovery_slot && rx.is_closed() => Ev::Pkt(None),
            () = tokio::time::sleep(limits::VIDEO_DEADLINE), if !ended && at_credit_limit => continue,
            () = std::future::ready(()), if ended && inflight.is_empty() => Ev::Pkt(None),
        };
        match ev {
            Ev::Ctl(None | Some(Controls { stop: true, .. }))
            | Ev::Select(false)
            | Ev::Done(Sent::Closed, _) => break,
            Ev::Ctl(Some(c)) => {
                if let Some((bitrate_bps, fps)) = c.rate
                    && (bitrate_bps, fps) != (start.bitrate_bps, start.fps)
                {
                    (start.bitrate_bps, start.fps) = (bitrate_bps, fps); // kept across a display switch
                    if media
                        .video_ctl(VideoCtl::SetRate { bitrate_bps, fps })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                if c.keyframe != keyframe {
                    keyframe = c.keyframe;
                    if track_delivery {
                        // Let a requested keyframe use one extra slot to recover
                        // while older frames drain. Drop queued dependent frames.
                        recovery_pending = true;
                        need_key = true;
                    }
                    if media.video_ctl(VideoCtl::ForceKeyframe).await.is_err() {
                        break;
                    }
                }
            }
            Ev::Pkt(None) if !ended => {
                ended = true;
                live.send_replace(false);
            }
            Ev::Pkt(None) if first.is_none_or(|request| request == 0) => break,
            ev @ (Ev::Select(true) | Ev::Pkt(None)) => {
                live.send_replace(false);
                // An ended capture can fail only its own request.
                let (request, next) = if matches!(ev, Ev::Select(true)) {
                    let (request, display) = *select.borrow_and_update();
                    (request, Some(display))
                } else {
                    (first.expect("uncommitted switch"), None)
                };
                cancel.send_modify(|g| *g += 1);
                awaiting_ack.shutdown().await;
                recovery_in_flight = false;
                while let Some(result) = inflight.join_next().await {
                    if let Ok((Sent::Ok, Some(id), _, _)) = result
                        && first == Some(id)
                    {
                        shown.store(start.display, Ordering::Relaxed);
                    }
                }
                let r = if let Some(display) = next {
                    start.display = display;
                    media.start_video(start).await.ok()
                } else {
                    None
                };
                rx = match r {
                    Some(r) => {
                        first = Some(request);
                        r
                    }
                    None => {
                        selected.send_replace((request, false));
                        first = None;
                        start.display = shown.load(Ordering::Relaxed);
                        let Ok(r) = media.start_video(start).await else {
                            break;
                        };
                        r
                    }
                };
                ended = false;
                recovery_pending = track_delivery;
                // each capture run has its own cursor channel: follow the new one
                cursor.shutdown().await;
                start_cursor(&mut cursor, &conn, &*media, secure).await;
                need_key = true;
                if media.video_ctl(VideoCtl::ForceKeyframe).await.is_err() {
                    break;
                }
            }
            Ev::Done(Sent::Failed, _) => {
                losses.fetch_add(1, Ordering::Relaxed);
                if !need_key {
                    need_key = true;
                    cancel.send_modify(|g| *g += 1);
                    if media.video_ctl(VideoCtl::ForceKeyframe).await.is_err() {
                        break;
                    }
                }
            }
            Ev::Done(Sent::Ok, Some(request)) if first == Some(request) => {
                first = None;
                shown.store(start.display, Ordering::Relaxed);
                selected.send_replace((request, true));
                if !ended {
                    live.send_replace(true);
                }
            }
            Ev::Done(Sent::Ok, _) if !ended => {
                live.send_if_modified(|on| !std::mem::replace(on, true));
            }
            Ev::Done(_, _) => {}
            Ev::Pkt(Some(p)) => {
                if !secure && platform.borrow().secure_desktop {
                    // the router forces a keyframe when the user's desktop is back
                    need_key = true;
                    continue;
                }
                if p.display != start.display {
                    continue;
                }
                let ok_size = (1..=limits::MAX_WIDTH).contains(&u32::from(p.width))
                    && (1..=limits::MAX_HEIGHT).contains(&u32::from(p.height));
                let ok_len = (1..=limits::VIDEO_PAYLOAD).contains(&p.data.len());
                // A packet dropped for its size leaves a gap like a lost frame: keyframe next.
                if !ok_size || !ok_len {
                    losses.fetch_add(1, Ordering::Relaxed); // a smaller bitrate makes smaller packets
                    if !need_key || p.keyframe {
                        // (a dropped keyframe was the one asked for: ask again)
                        need_key = true;
                        if media.video_ctl(VideoCtl::ForceKeyframe).await.is_err() {
                            break;
                        }
                    }
                    continue;
                }
                // After a gap the viewer can only use a keyframe; P-frames encoded before it are dropped unnumbered.
                if need_key && !p.keyframe {
                    continue;
                }
                // new display or size = new epoch, which must start with a keyframe
                let c = Some((p.display, p.width, p.height));
                let new_config = c != config;
                if new_config {
                    if !p.keyframe {
                        need_key = true;
                        if media.video_ctl(VideoCtl::ForceKeyframe).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    config = c;
                }
                need_key = false;
                recovery_pending = false;
                let request = first.filter(|_| p.keyframe);
                let (head, seq) = {
                    let mut counters = crate::lock(&counters.0);
                    counters.0 += 1;
                    counters.1 += u32::from(new_config);
                    (header(&p, counters.0, counters.1), counters.0)
                };
                recovery_in_flight |= use_recovery_slot;
                let (conn, cancel) = (conn.clone(), cancel.subscribe());
                inflight.spawn(async move {
                    let (sent, stream) = send_frame(conn, head, p, cancel, track_delivery).await;
                    (sent, request, stream.map(|s| (s, seq)), use_recovery_slot)
                });
            }
        }
    }
    live.send_replace(false);
    cursor.abort_all();
    cancel.send_modify(|g| *g += 1);
    while inflight.join_next().await.is_some() {}
    let _ = media.video_ctl(VideoCtl::Stop).await;
}

async fn start_cursor(
    tasks: &mut JoinSet<()>,
    conn: &Arc<dyn Connection>,
    media: &dyn MediaBackend,
    secure: bool,
) {
    if let Some(c) = media.cursor().await {
        tasks.spawn(crate::cursor::send(conn.clone(), c, secure));
    }
}

fn header(p: &EncodedPacket, seq: u64, config_epoch: u32) -> [u8; 4 + VIDEO_HEADER_LEN] {
    let mut out = [0u8; 4 + VIDEO_HEADER_LEN];
    out[..4].copy_from_slice(&preface(StreamKind::Video));
    let h = VideoHeader {
        codec: p.codec as u8,
        flags: if p.keyframe { video_flags::KEY } else { 0 },
        display: p.display,
        config_epoch,
        seq,
        capture_ts_us: p.capture_ts_us,
        width: p.width,
        height: p.height,
        payload_len: p.data.len() as u32, // checked ≤ VIDEO_PAYLOAD by the caller
    };
    h.write((&mut out[4..]).try_into().expect("32 bytes"));
    out
}

/// One frame = one uni stream; open + write + FIN must finish within VIDEO_DEADLINE or the stream is reset.
async fn send_frame(
    conn: Arc<dyn Connection>,
    head: [u8; 4 + VIDEO_HEADER_LEN],
    p: EncodedPacket,
    mut cancel: watch::Receiver<u64>,
    track_delivery: bool,
) -> (Sent, Option<SendStream>) {
    let deadline = tokio::time::sleep(limits::VIDEO_DEADLINE);
    tokio::pin!(deadline);
    let mut s = tokio::select! {
        s = conn.open_uni() => match s { Ok(s) => s, Err(_) => return (Sent::Closed, None) },
        _ = &mut deadline => return (Sent::Failed, None),
        _ = cancel.changed() => return (Sent::Cancelled, None),
    };
    // Let a recovery frame finish ahead of queued dependent frames.
    s.set_priority(i32::from(track_delivery && p.keyframe));
    let done = {
        let write = async {
            s.write_all(&head).await?;
            s.write_all(&p.data).await?;
            s.shutdown().await
        };
        tokio::select! {
            r = write => Some(r.is_ok()),
            _ = &mut deadline => Some(false),
            _ = cancel.changed() => None,
        }
    };
    match done {
        Some(true) => (Sent::Ok, track_delivery.then_some(s)),
        Some(false) => {
            s.reset(reset_code::VIDEO_DEADLINE);
            (Sent::Failed, None)
        }
        None => {
            s.reset(reset_code::VIDEO_DEADLINE);
            (Sent::Cancelled, None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unacknowledged_video_budget_covers_rtt_and_caps_streams() {
        assert_eq!(
            unacked_limit(Duration::ZERO, 30, false),
            limits::VIDEO_IN_FLIGHT
        );
        assert_eq!(unacked_limit(Duration::from_millis(110), 30, false), 5);
        assert_eq!(unacked_limit(Duration::from_millis(200), 30, false), 7);
        assert_eq!(unacked_limit(Duration::from_millis(250), 60, true), 18);
        assert_eq!(unacked_limit(Duration::from_millis(350), 30, true), 13);
        assert_eq!(unacked_limit(Duration::from_millis(450), 30, true), 16);
        assert_eq!(unacked_limit(Duration::MAX, 60, true), 30);
        assert_eq!(unacked_limit(Duration::MAX, 30, false), 9);
    }
}
