//! Active session: control messages, stream kind ↔ Permissions, input, Ping, host commands. Owner: H1.

use crate::session::{consent_request, recv, send};
use crate::{Shared, VideoSender};
use rc_core::{
    AuditEvent, CloseReason, Connection, ConsentDecision, DataDirection, DisplayId, DisplayInfo,
    HostCommand, InputEvent, MediaError, Permissions, PlatformStatus, RecvStream, SendStream,
    SessionId, TransferInfo, TransferState,
};
use rc_proto::control::Body;
use rc_proto::{ProtoError, StreamKind, limits, notice_code, reset_code};
use rc_transfer::{Action, Clip, ClipSync, Files};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};

type DisplayProbe =
    Pin<Box<dyn Future<Output = Result<Option<Vec<DisplayInfo>>, MediaError>> + Send>>;

type Ask = Pin<Box<dyn Future<Output = Option<ConsentDecision>> + Send>>;

#[derive(Clone, Copy)]
struct DropIntent {
    clipboard: Option<rc_transfer::ClipGuard>,
    guarded: Option<(u64, rc_core::PointerActivity)>,
    manifest_deadline: Option<std::time::Instant>,
    seq: u64,
    at: rc_core::DropPoint,
    blocked: u64,
}

struct PendingPaste {
    intent: DropIntent,
    guard: rc_transfer::ClipGuard,
    deadline: Instant,
}

enum In {
    Ev(InputEvent),
    End,
    Bad,
}

/// After a denied or timed-out expansion prompt (plan §6 has no number; prompt-fatigue guard).
const ASK_COOLDOWN: Duration = Duration::from_secs(10);
/// Control silence after which held keys/buttons are released (session stays until PEER_TIMEOUT).
const HOLD_SILENCE: Duration = Duration::from_secs(3);
/// rc_proto::Notice codes (msg.rs)
const CAPTURE_PAUSED: u32 = 2;
const HOST_PERMISSION_MISSING: u32 = 4;
const SECURE_DESKTOP_TEXT: &str =
    "Paused: the remote PC shows a secure screen (UAC prompt, lock screen or Ctrl+Alt+Del)";
const UIPI_TEXT: &str = "This window runs as administrator; input to it is blocked";
const CAPTURE_FAILED_TEXT: &str = "Screen capture stopped on the remote computer; retrying";
const SHARING_STOPPED_TEXT: &str = "Screen sharing was stopped on the remote computer";
/// A video that ran this long before failing restarts without the backoff of earlier failures.
const VIDEO_STABLE: Duration = Duration::from_secs(60);
/// The viewer shows its own (localized) text for this code; this one is for older viewers.
const NO_DISPLAY_TEXT: &str = "No display is connected to the remote computer";
const CLIP_FILES_OVER_LIMIT_TEXT: &str =
    "Copied files on the remote computer are too many or too large: use the Files panel or banner";
/// Host clipboard change check while CLIP_HOST_TO_VIEWER is granted (plan has no number).
const CLIP_POLL: Duration = Duration::from_millis(500);
/// Clipboard streams read at once (each may hold 1 MiB); more are stopped.
const CLIP_READERS: usize = 2;
/// SEC-AUTHZ-4: viewer text is applied (and audited, fsync-ed) at most this often; text that
/// arrives sooner waits, and newer text replaces it (plan has no number).
const CLIP_IN_MIN_INTERVAL: Duration = Duration::from_millis(500);
/// Accepted viewer ClipboardFiles batches per window (caps fsync-ed audit records and mkdirs).
/// Host display layout check (added / removed / resized monitors reach the viewer as DisplayList).
const DISPLAY_POLL: Duration = Duration::from_secs(2);
/// SelectDisplay restarts capture; a flood must not (plan has no number).
const SELECT_MIN_INTERVAL: Duration = Duration::from_millis(250);
/// B6-SECDESK: Ctrl+Alt+Del at most this often (each one is an fsync-ed audit line).
const SAS_MIN_INTERVAL: Duration = Duration::from_secs(1);

/// true (and remember `now`) if at least `min` passed since the last accepted call.
fn throttle(last: &mut Option<std::time::Instant>, now: std::time::Instant, min: Duration) -> bool {
    if last.is_some_and(|t| now < t + min) {
        return false;
    }
    *last = Some(now);
    true
}

struct StoppingAudio {
    task: tokio::task::JoinHandle<Result<rc_proto::AudioStatus, rc_audio::AudioError>>,
    regrant: bool,
    started: Instant,
    reported: bool,
}

impl StoppingAudio {
    async fn finish(self) -> (bool, bool) {
        if matches!(self.task.await, Ok(Err(rc_audio::AudioError::Denied))) {
            return (true, false);
        }
        (false, self.regrant)
    }

    fn stall_notice(&mut self, now: Instant) -> Option<Body> {
        if self.regrant && !self.reported && now - self.started >= Duration::from_secs(10) {
            self.reported = true;
            return Some(Body::AudioState(rc_proto::AudioState {
                generation: 0,
                status: rc_proto::AudioStatus::NoDevice as i32,
                ..Default::default()
            }));
        }
        None
    }
}

fn defer_audio_grant(
    stopping: Option<&mut StoppingAudio>,
    current: Permissions,
    new: &mut Permissions,
) {
    if let Some(stopping) = stopping
        && new.difference(current).contains(Permissions::AUDIO)
    {
        stopping.regrant = true;
        new.remove(Permissions::AUDIO);
    }
}

pub(crate) struct Router<'a> {
    sh: &'a Shared,
    view: &'a mut crate::view::View,
    conn: &'a Arc<dyn Connection>,
    id: SessionId,
    perms: Permissions,
    label: String,
    host_paused: bool,
    /// Last seen host OS condition (secure desktop pauses input; see rc_core::platform_status)
    platform: PlatformStatus,
    video: Option<VideoSender>,
    video_counters: Arc<crate::video::VideoCounters>,
    /// Confirmed capture display, or the initial choice before capture starts.
    display: DisplayId,
    pub(crate) preferred_display: Option<rc_core::DisplayGeometry>,
    selected_geometry: Option<rc_core::DisplayGeometry>,
    pending_display: Option<DisplayInfo>,
    display_retry: Option<(DisplayId, std::time::Instant, Duration)>,
    /// Layout last sent to the viewer.
    displays: Vec<DisplayInfo>,
    /// Capture found no monitor: the viewer is told every ping, the layout poll retries.
    no_display: bool,
    /// Video that ended by itself (capture / encoder failure): failures in a row, next restart,
    /// start of the running video.
    video_fails: u32,
    video_retry: Option<std::time::Instant>,
    video_since: Option<std::time::Instant>,
    last_select: Option<std::time::Instant>,
    queued_select: Option<(Instant, rc_core::DisplayGeometry)>,
    /// Video settings for the viewer's Quality preset (policy = Auto); `quality_dirty` = the
    /// running video does not use them yet (restart throttled like SelectDisplay).
    quality: rc_core::VideoStart,
    quality_dirty: bool,
    last_quality: Option<std::time::Instant>,
    /// (generation, revoke) of the one live Input stream
    input: Option<(u32, oneshot::Sender<()>)>,
    input_gen: u32,
    /// Expansion prompt in flight: (requested, permissions held when asked, answer)
    asking: Option<(Permissions, Permissions, Ask)>,
    /// No new expansion prompt before this (after a deny / timeout: no prompt fatigue)
    ask_cooldown_until: Option<std::time::Instant>,
    /// Taken away by the host user this session: never given back without consent (B6-PERMS).
    pub host_reduced: Permissions,
    pub(crate) opus_v1: bool,
    audio_generation: u64,
    audio_epoch: u32,
    pub(crate) audio_cutoff: crate::audio::Cutoff,
    audio_revision: u64,
    audio_listen: bool,
    audio_status: (rc_proto::AudioStatus, bool),
    audio: Option<crate::audio::CaptureRun>,
    audio_stopping: Option<StoppingAudio>,
    audio_desktop: Option<Arc<crate::audio::Desktop>>,
    audio_budget: crate::rate::AudioBudget,
    audio_retry: crate::audio::Retry,
    /// §12 #11: unattended under "Require Tailscale": leaving the tailnet path ends the session.
    pub tailnet_bound: bool,
    /// Peer-driven encoder work is rate limited on the host side too
    last_keyframe_req: Option<std::time::Instant>,
    last_feedback: Option<std::time::Instant>,
    /// Stream readers; dropping the set aborts them.
    tasks: JoinSet<()>,
    /// Every permission held at some point this session: a stream of a kind revoked a moment
    /// ago is a race (stopped), one never granted is a violation.
    ever: Permissions,
    pub(crate) files: Files,
    pub(crate) clip: Option<ClipSync>,
    /// Baseline taken for the current CLIP_HOST_TO_VIEWER grant.
    clip_live: bool,
    /// Clipboard images negotiated (ClientHello.clip_image; set by session.rs): a kind 7 stream
    /// without it is a violation.
    pub(crate) clip_image: bool,
    /// Clipboard file lists negotiated (ClientHello.clip_files; set by session.rs).
    pub(crate) clip_files: bool,
    pub(crate) screen_drop: bool,
    drop_intent: Option<DropIntent>,
    paste: Option<PendingPaste>,
    drop_watch: Option<(u64, rc_core::PointerActivity)>,
    /// The one host → viewer clipboard send in flight; aborted when the grant goes.
    clip_sending: Option<tokio::task::AbortHandle>,
    clip_readers: Arc<Semaphore>,
    /// Newest viewer text not applied yet, the earliest time it may be, and the last text
    /// applied (the same text again changes nothing and is dropped).
    clip_in: Option<Clip>,
    clip_in_next: Instant,
    clip_in_last: Option<Clip>,
    /// `(seq, guard)` of the host clipboard when the active incoming ClipboardFiles batch started.
    clip_in_guard: Option<(u64, rc_transfer::ClipGuard)>,
    /// B6-SECDESK: this session follows the host's secure desktop (set by session.rs from the
    /// grant): no pause there, desktop switches are audited, Ctrl+Alt+Del is honoured.
    pub(crate) secure: bool,
    /// B10-VP9: negotiated at ClientHello (set by session.rs).
    pub(crate) codec: rc_core::Codec,
    last_sas: Option<std::time::Instant>,
}

impl<'a> Router<'a> {
    pub fn new(
        sh: &'a Shared,
        view: &'a mut crate::view::View,
        conn: &'a Arc<dyn Connection>,
        id: SessionId,
        perms: Permissions,
        label: String,
    ) -> Self {
        Router {
            sh,
            view,
            conn,
            id,
            perms,
            label,
            host_paused: false,
            platform: PlatformStatus::default(),
            video: None,
            video_counters: Default::default(),
            display: 0,
            preferred_display: None,
            selected_geometry: None,
            pending_display: None,
            display_retry: None,
            displays: Vec::new(),
            no_display: false,
            video_fails: 0,
            video_retry: None,
            video_since: None,
            last_select: None,
            queued_select: None,
            quality: sh.video,
            quality_dirty: false,
            last_quality: None,
            input: None,
            input_gen: 0,
            asking: None,
            ask_cooldown_until: None,
            host_reduced: Permissions::empty(),
            opus_v1: false,
            audio_generation: 0,
            audio_epoch: 0,
            audio_cutoff: Default::default(),
            audio_revision: 0,
            audio_listen: false,
            audio_status: (rc_proto::AudioStatus::Unknown, false),
            audio: None,
            audio_stopping: None,
            audio_desktop: None,
            audio_budget: Default::default(),
            audio_retry: Default::default(),
            tailnet_bound: false,
            last_keyframe_req: None,
            last_feedback: None,
            tasks: JoinSet::new(),
            ever: perms,
            files: Files::new(conn.clone(), true, sh.transfer.receive_dir.clone())
                .with_clip_dir(sh.transfer.clip_dir.clone()),
            clip: sh.transfer.clipboard.clone().map(ClipSync::new),
            clip_live: false,
            clip_image: false,
            clip_files: false,
            screen_drop: false,
            drop_intent: None,
            paste: None,
            drop_watch: None,
            clip_sending: None,
            clip_readers: Arc::new(Semaphore::new(CLIP_READERS)),
            clip_in: None,
            clip_in_next: Instant::now(),
            clip_in_last: None,
            clip_in_guard: None,
            secure: false,
            last_sas: None,
            codec: sh.video.codec,
        }
    }

    pub async fn run(
        mut self,
        tx: &mut SendStream,
        mut ctl_rx: mpsc::Receiver<Result<Body, CloseReason>>,
        mut cmds: mpsc::Receiver<HostCommand>,
        mut stop: watch::Receiver<bool>,
    ) -> CloseReason {
        let why = self.serve(tx, &mut ctl_rx, &mut cmds, &mut stop).await;
        self.stop_audio();
        self.view.pending = None;
        if let Some((_, revoke)) = self.input.take() {
            let _ = revoke.send(());
        }
        if let Some(v) = self.video.take() {
            v.stop().await;
        }
        why
    }

    async fn serve(
        &mut self,
        tx: &mut SendStream,
        ctl_rx: &mut mpsc::Receiver<Result<Body, CloseReason>>,
        cmds: &mut mpsc::Receiver<HostCommand>,
        stop: &mut watch::Receiver<bool>,
    ) -> CloseReason {
        let (in_tx, mut in_rx) = mpsc::channel(64);
        let (uni_tx, mut uni_rx) = mpsc::channel(4);
        let (clip_tx, mut clip_rx) = mpsc::channel(2);
        let mut file_rx = self.files.updates();
        let mut clip_tick = interval(CLIP_POLL);
        clip_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut audio_tick = interval(Duration::from_millis(50));
        audio_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut ping = interval(limits::PING_INTERVAL);
        ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // M1 exit: held keys released < 5 s after the viewer goes silent; the session itself ends at
        // PEER_TIMEOUT. The viewer sends VideoFeedback every 250 ms, so 3 s of silence is a stall.
        let mut silence = interval(Duration::from_millis(500));
        let mut layout = tokio::time::interval_at(Instant::now() + DISPLAY_POLL, DISPLAY_POLL);
        layout.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut probe: Option<DisplayProbe> = None;
        self.displays = self.view.displays.clone();
        let selected = rc_core::choose_display(&self.displays, self.preferred_display).cloned();
        self.choose_initial(selected.as_ref());
        if self.perms.contains(Permissions::VIEW)
            && self.displays.is_empty()
            && let Err(why) = self.set_no_display(tx, true).await
        {
            return why;
        }
        let mut released_on_silence = false;
        let (t0, mut last_rx, mut ping_id) = (Instant::now(), Instant::now(), 0u64);
        let conn = self.conn;
        self.start_video();
        let mut plat = rc_core::platform_status().subscribe();
        let now = *plat.borrow_and_update();
        self.platform.input_blocked = now.input_blocked; // windows before this session: not ours
        // `self.platform` starts on the user's desktop: a session that starts on the lock screen
        // gets its pause notice, or (secure session) its DesktopSwitch{secure: true} audit, here
        if let Err(why) = self.on_platform(tx, now, true).await {
            return why;
        }
        loop {
            if !self.perms.contains(Permissions::VIEW) || self.view.pending.is_some() {
                probe = None;
            }
            let clip_deadline = self.files.clip_in_deadline();
            if let Some(intent) = self.drop_intent {
                let expired = match intent.manifest_deadline {
                    Some(until) => self.sh.clock.now() >= until,
                    None => !self.files.has_clip_in(),
                };
                if expired {
                    self.drop_intent = None;
                    if let Err(reason) = notice(
                        tx,
                        notice_code::DROP_UNAVAILABLE,
                        "Screen drop did not complete.",
                    )
                    .await
                    {
                        return reason;
                    }
                } else if intent.guarded.is_some() && !self.drop_allowed(intent) {
                    self.drop_intent.as_mut().expect("pending drop").guarded = None;
                }
            }
            if self
                .paste
                .as_ref()
                .is_some_and(|p| !self.drop_allowed(p.intent))
            {
                self.paste = None;
                if let Err(reason) = Self::clipboard_only(tx).await {
                    return reason;
                }
            }
            if self.drop_intent.and_then(|d| d.guarded).is_none()
                && self.paste.is_none()
                && let Some((target, activity)) = self.drop_watch.take()
            {
                self.view.backend.cancel_drop(target, activity).await;
            }
            let paste_deadline = self.paste.as_ref().map(|p| p.deadline);
            let select_deadline = self.queued_select.map(|(at, _)| at);
            let r = tokio::select! {
                ready = async { self.view.pending.as_mut().expect("guarded").as_mut().await }, if self.view.pending.is_some() => {
                    match ready {
                        Some(ready) => self.on_view_ready(tx, ready).await,
                        None => {
                            let _ = notice(tx, HOST_PERMISSION_MISSING, SHARING_STOPPED_TEXT).await;
                            Err(CloseReason::Kicked)
                        }
                    }
                },
                m = ctl_rx.recv() => match m {
                    Some(Ok(body)) => {
                        last_rx = Instant::now();
                        released_on_silence = false;
                        self.on_control(tx, body).await
                    }
                    Some(Err(why)) => Err(why),
                    None => Err(CloseReason::Network),
                },
                s = conn.accept_uni() => match s {
                    Ok(s) => {
                        while self.tasks.try_join_next().is_some() {}
                        self.tasks.spawn(read_preface(s, uni_tx.clone()));
                        Ok(())
                    }
                    Err(_) => Err(CloseReason::Network),
                },
                Some((kind, s)) = uni_rx.recv() => self.on_uni(kind, s, &in_tx, &clip_tx).await,
                Some(t) = clip_rx.recv() => self.on_clip_in(tx, t).await,
                _ = tokio::time::sleep_until(self.clip_in_next), if self.clip_in.is_some() => {
                    self.apply_clip_in().await
                }
                () = tokio::time::sleep_until(clip_deadline.unwrap_or(t0)), if clip_deadline.is_some() => {
                    let a = self.files.on_clip_in_timeout();
                    self.flush(tx, a).await
                }
                () = tokio::time::sleep_until(paste_deadline.unwrap_or(t0)), if paste_deadline.is_some() => {
                    // A cancel or revocation may already be buffered when the timer becomes
                    // ready. Give the ordered control stream precedence at this one boundary.
                    match ctl_rx.try_recv() {
                        Ok(Ok(body)) => {
                            last_rx = Instant::now();
                            released_on_silence = false;
                            self.on_control(tx, body).await
                        }
                        Ok(Err(reason)) => Err(reason),
                        Err(mpsc::error::TryRecvError::Disconnected) => Err(CloseReason::Network),
                        Err(mpsc::error::TryRecvError::Empty) => match cmds.try_recv() {
                            Ok(command) => self.on_command(tx, Some(command)).await,
                            Err(mpsc::error::TryRecvError::Disconnected) => self.on_command(tx, None).await,
                            Err(mpsc::error::TryRecvError::Empty) => self.paste_drop(tx).await,
                        },
                    }
                }
                () = tokio::time::sleep_until(select_deadline.unwrap_or(t0)), if select_deadline.is_some() => {
                    let (_, picked) = self.queued_select.take().expect("display pick queued");
                    self.apply_select(tx, Some(picked)).await
                }
                Some(u) = file_rx.recv() => {
                    let a = self.files.on_update(u);
                    self.flush(tx, a).await
                }
                _ = clip_tick.tick(), if self.clip_out() || self.files.has_clip_in() => {
                    self.poll_clip(tx).await
                }
                Some((gen_, m)) = in_rx.recv() => self.on_input(gen_, m).await,
                d = async { self.asking.as_mut().expect("guarded").2.as_mut().await },
                    if self.asking.is_some() => self.on_answer(tx, d).await,
                c = cmds.recv() => self.on_command(tx, c).await,
                Ok(()) = plat.changed() => {
                    let now = *plat.borrow_and_update();
                    self.on_platform(tx, now, false).await
                }
                _ = conn.closed() => Err(CloseReason::Network),
                _ = audio_tick.tick(), if self.audio_listen || self.audio_stopping.is_some() => self.poll_audio(tx).await,
                _ = ping.tick() => {
                    self.publish_path();
                    if last_rx.elapsed() > limits::PEER_TIMEOUT {
                        Err(CloseReason::Timeout)
                    } else if self.tailnet_bound && conn.stats().path != rc_core::PathKind::Tailnet {
                        Err(CloseReason::Policy) // §12 #11: moved off the tailnet (fail closed)
                    } else if self.secure_paused()
                        && let Err(why) = notice(tx, CAPTURE_PAUSED, SECURE_DESKTOP_TEXT).await
                    {
                        Err(why) // repeated: the viewer shows a notice for 5 s
                    } else if self.no_display
                        && let Err(why) = notice(tx, notice_code::NO_DISPLAY, NO_DISPLAY_TEXT).await
                    {
                        Err(why)
                    } else {
                        ping_id += 1;
                        let p = rc_proto::Ping { id: ping_id, t_us: t0.elapsed().as_micros() as u64 };
                        send(tx, Body::Ping(p)).await.map_err(|_| CloseReason::Network)
                    }
                }
                result = async { self.video.as_mut().expect("video running").selection_result().await },
                    if self.pending_display.is_some() && self.video.is_some() => {
                    let picked = self.pending_display.take().expect("display requested");
                    if result == Some(true) {
                        self.choose_initial(Some(&picked));
                        if self.display_retry.is_some_and(|(id, ..)| id == picked.id) {
                            self.display_retry = None;
                        }
                    } else {
                        self.back_off_display(picked.id);
                        let shown = self.video.as_ref().expect("video running").display();
                        if shown != self.display {
                            let display = self.displays.iter().find(|d| d.id == shown).cloned();
                            self.choose_initial(display.as_ref());
                        }
                    }
                    self.send_displays(tx, self.displays.clone()).await
                }
                _ = layout.tick(), if self.perms.contains(Permissions::VIEW) && self.view.pending.is_none() => {
                    self.apply_quality().await; // one throttled a moment ago
                    if let Err(why) = self.check_input_suspension(tx).await {
                        return why;
                    }
                    if probe.is_none() {
                        let media = self.view.backend.clone();
                        probe = Some(Box::pin(async move { probe_displays(&*media).await }));
                    }
                    Ok(())
                }
                result = async { probe.as_mut().expect("probe started").await }, if probe.is_some() => {
                    probe = None;
                    if self.perms.contains(Permissions::VIEW) {
                        match self.on_display_probe(tx, result).await {
                            Ok(()) => self.revive_video(tx).await,
                            e => e,
                        }
                    } else {
                        Ok(())
                    }
                }
                _ = silence.tick(), if !released_on_silence => {
                    if last_rx.elapsed() > HOLD_SILENCE {
                        released_on_silence = true;
                        let _ = self.view.backend.release_all().await;
                    }
                    Ok(())
                }
                _ = crate::stopped(stop) => Err(CloseReason::Shutdown),
            };
            if let Err(why) = r {
                return why;
            }
        }
    }

    /// Secure desktop on the host: input pauses (capture pauses in the backend) and the viewer is
    /// told why; on return, keys held across it are released and a keyframe restarts the picture.
    /// A newly blocked (elevated) foreground window is reported to a session that may send input.
    async fn on_platform(
        &mut self,
        tx: &mut SendStream,
        now: PlatformStatus,
        initial: bool,
    ) -> Result<(), CloseReason> {
        let was = std::mem::replace(&mut self.platform, now);
        if now.secure_desktop && self.audio_listen {
            self.pause_audio(tx).await;
        }

        if now.secure_desktop != was.secure_desktop {
            if self.secure {
                let ev = AuditEvent::DesktopSwitch {
                    session: self.id,
                    secure: now.secure_desktop,
                };
                // fail closed: no unrecorded view of the sign-in screen
                self.sh.audit(ev).await.map_err(|_| CloseReason::Policy)?;
            }
            let _ = self.view.backend.release_all().await;
            if !now.secure_desktop
                && let Some(v) = &self.video
            {
                v.force_keyframe();
            }
            self.publish();
        }
        if self.drop_only() && (initial || now.secure_desktop != was.secure_desktop) {
            send(
                tx,
                Body::ServiceDesktop(rc_proto::ServiceDesktop {
                    normal: !now.secure_desktop,
                }),
            )
            .await
            .map_err(|_| CloseReason::Network)?;
        }
        if now.secure_desktop && !was.secure_desktop && !self.secure {
            notice(tx, CAPTURE_PAUSED, SECURE_DESKTOP_TEXT).await?;
        }
        if now.input_blocked > was.input_blocked && self.perms.contains(Permissions::INPUT) {
            notice(tx, HOST_PERMISSION_MISSING, UIPI_TEXT).await?;
        }
        Ok(())
    }

    /// Secure desktop up and this session may not follow it: input (and capture) pause.
    fn secure_paused(&self) -> bool {
        self.platform.secure_desktop && !self.secure
    }

    /// B6-SECDESK Ctrl+Alt+Del: audited first, then SendSAS. Never granted = violation; control
    /// revoked or paused a moment ago = ignored.
    async fn on_sas(&mut self) -> Result<(), CloseReason> {
        if !self.secure {
            let why = CloseReason::PermissionViolation;
            return Err(self.violation("secure attention not granted", why).await);
        }
        let now = self.sh.clock.now();
        if !self.perms.contains(Permissions::INPUT)
            || self.host_paused
            || self.asking.is_some()
            || !throttle(&mut self.last_sas, now, SAS_MIN_INTERVAL)
        {
            return Ok(());
        }
        let ev = AuditEvent::SecureAttention { session: self.id };
        self.sh.audit(ev).await.map_err(|_| CloseReason::Policy)?;
        let _ = self.view.backend.send_sas().await;
        Ok(())
    }

    /// Hole punching can move the session off the relay after the grant: keep the banner true.
    fn publish_path(&self) {
        let path = self.conn.stats().path;
        self.sh.status.send_if_modified(|s| {
            let i = s.sessions.iter_mut().find(|i| i.id == self.id);
            i.is_some_and(|i| std::mem::replace(&mut i.path, path) != path)
        });
    }

    async fn on_control(&mut self, tx: &mut SendStream, body: Body) -> Result<(), CloseReason> {
        let chunked = matches!(body, Body::ClipboardDirs(_));
        let body = if let Body::ClipboardDirs(chunk) = body {
            let need = Permissions::CLIP_VIEWER_TO_HOST | Permissions::FILE_VIEWER_TO_HOST;
            if !self.clip_files || !self.ever.contains(need) {
                return Err(self
                    .violation(
                        "clipboard directory chunk not granted",
                        CloseReason::PermissionViolation,
                    )
                    .await);
            }
            let blocked = (self.drop_only() && self.drop_intent.is_none())
                || self.paste.is_some()
                || self
                    .drop_intent
                    .is_some_and(|d| d.seq != chunk.seq || d.manifest_deadline.is_none());
            let reserved = self.drop_intent.is_some_and(|d| d.seq == chunk.seq);
            let may = !blocked
                && self.perms.contains(need)
                && self.clip.as_mut().is_some_and(|c| {
                    reserved || chunk.offset != 0 || c.admit_batch(chunk.seq, self.sh.clock.now())
                });
            if may && reserved {
                self.drop_intent
                    .as_mut()
                    .expect("reserved")
                    .manifest_deadline =
                    Some(self.sh.clock.now() + limits::CLIP_FILES_IDLE_TIMEOUT);
            }
            match self
                .files
                .clip_dirs(chunk, may)
                .map_err(|_| CloseReason::ProtocolError)?
            {
                Some(manifest) => Body::ClipboardFiles(manifest),
                None => return Ok(()),
            }
        } else {
            body
        };
        match body {
            Body::Ping(p) => {
                let pong = rc_proto::Pong {
                    id: p.id,
                    t_us: p.t_us,
                };
                send(tx, Body::Pong(pong))
                    .await
                    .map_err(|_| CloseReason::Network)?;
            }
            Body::SelectDisplay(d) => return self.on_select(tx, d.display).await,
            Body::Pong(_) => {}
            Body::VideoPrefs(p) => {
                let q = crate::quality_preset(&self.sh.video, &p);
                if q != self.quality {
                    self.quality = q;
                    self.quality_dirty = true;
                    self.apply_quality().await;
                }
            }
            Body::VideoFeedback(fb) => {
                // ~250 ms cadence; a flood must not drive encoder rebuilds
                if let Some(v) = &self.video
                    && throttle(
                        &mut self.last_feedback,
                        self.sh.clock.now(),
                        limits::FEEDBACK_INTERVAL / 2,
                    )
                {
                    v.on_feedback(&fb, self.conn.stats().rtt);
                }
            }
            Body::RequestKeyframe(_) => {
                if let Some(v) = &self.video
                    && throttle(
                        &mut self.last_keyframe_req,
                        self.sh.clock.now(),
                        limits::KEYFRAME_REQ_MIN_INTERVAL,
                    )
                {
                    v.force_keyframe();
                }
            }
            Body::PermissionRequest(r) => {
                let mut want = rc_proto::perms_from_wire(r.permissions);
                want.set(
                    Permissions::AUDIO,
                    r.permissions & Permissions::AUDIO.bits() != 0,
                );
                return self.on_request(tx, want).await;
            }
            Body::AudioListen(listen) if self.opus_v1 => {
                return self.on_audio_listen(tx, listen).await;
            }
            Body::AudioListen(_) | Body::AudioState(_) => return Err(CloseReason::ProtocolError),
            Body::Bye(_) => return Err(CloseReason::LocalClose),
            Body::SecureAttention(_) => return self.on_sas().await,
            Body::DropBegin(begin) => {
                if !self.screen_drop {
                    return Err(CloseReason::ProtocolError);
                }
                let need = Permissions::VIEW
                    | Permissions::INPUT
                    | Permissions::CLIP_VIEWER_TO_HOST
                    | Permissions::FILE_VIEWER_TO_HOST;
                if !self.ever.contains(need) {
                    return Err(self
                        .violation("screen drop not granted", CloseReason::PermissionViolation)
                        .await);
                }
                let at = begin
                    .at
                    .and_then(|p| p.try_into().ok())
                    .filter(|_| begin.seq != 0)
                    .ok_or(CloseReason::ProtocolError)?;
                if self.paste.is_some() || self.drop_intent.is_some() {
                    return notice(
                        tx,
                        notice_code::DROP_UNAVAILABLE,
                        "Another screen drop is pending.",
                    )
                    .await;
                }
                if !self.perms.contains(need)
                    || !self
                        .clip
                        .as_mut()
                        .is_some_and(|c| c.admit_batch(begin.seq, self.sh.clock.now()))
                {
                    return notice(
                        tx,
                        notice_code::DROP_UNAVAILABLE,
                        "Screen drop unavailable.",
                    )
                    .await;
                }
                let service_guard = if self.drop_only() {
                    if rc_core::platform_status().borrow().secure_desktop {
                        return notice(
                            tx,
                            notice_code::DROP_UNAVAILABLE,
                            "Screen drop unavailable.",
                        )
                        .await;
                    }
                    let Some(g) = self.clip.as_ref().expect("checked").capture_guard().await else {
                        return notice(
                            tx,
                            notice_code::DROP_UNAVAILABLE,
                            "Console clipboard unavailable.",
                        )
                        .await;
                    };
                    Some(g)
                } else {
                    None
                };
                let mut intent = DropIntent {
                    clipboard: service_guard,
                    guarded: None,
                    manifest_deadline: Some(self.sh.clock.now() + limits::CLIP_FILES_IDLE_TIMEOUT),
                    seq: begin.seq,
                    at,
                    blocked: rc_core::platform_status().borrow().input_blocked,
                };
                if self.drop_allowed(intent) && self.view.backend.release_all().await.is_ok() {
                    intent.guarded = self.view.backend.begin_drop(at).await;
                    self.drop_watch = intent.guarded;
                }
                if self.drop_only() && intent.guarded.is_none() {
                    return notice(
                        tx,
                        notice_code::DROP_UNAVAILABLE,
                        "Screen drop unavailable.",
                    )
                    .await;
                }
                self.drop_intent = Some(intent);
                return Ok(());
            }
            Body::ClipboardFiles(cf) => {
                if cf.drop_at.is_some() && !self.screen_drop {
                    return Err(CloseReason::ProtocolError);
                }
                if cf.drop_at.is_some()
                    && !self.ever.contains(Permissions::INPUT | Permissions::VIEW)
                {
                    return Err(self
                        .violation("screen drop not granted", CloseReason::PermissionViolation)
                        .await);
                }
                if !self.clip_files {
                    let why = CloseReason::ProtocolError;
                    return Err(self.violation("clipboard files not negotiated", why).await);
                }
                let need = Permissions::CLIP_VIEWER_TO_HOST | Permissions::FILE_VIEWER_TO_HOST;
                if !self.ever.contains(need) {
                    let why = CloseReason::PermissionViolation;
                    return Err(self.violation("clipboard files not granted", why).await);
                }
                let reserved = self
                    .drop_intent
                    .is_some_and(|d| d.seq == cf.seq && d.manifest_deadline.is_some());
                if self.paste.is_some() || (self.drop_intent.is_some() && !reserved) {
                    return Ok(());
                }
                if self.drop_only() && !reserved {
                    return Ok(());
                }
                if cf.drop_at.is_some() != reserved {
                    if reserved {
                        self.drop_intent = None;
                    }
                    return Ok(());
                }
                if !self.perms.contains(need) || self.clip.is_none() {
                    if reserved {
                        self.drop_intent = None;
                    }
                    return Ok(());
                }
                if !reserved
                    && !chunked
                    && !self
                        .clip
                        .as_mut()
                        .expect("checked")
                        .admit_batch(cf.seq, self.sh.clock.now())
                {
                    return Ok(());
                }
                if let Some(d) = self.drop_intent.as_mut() {
                    d.manifest_deadline = None;
                }
                self.clip_in = None;
                let guard = match self.drop_intent.and_then(|i| i.clipboard) {
                    Some(g) => Some(g),
                    None => self.clip.as_ref().expect("checked").capture_guard().await,
                };
                let a = if let Some(g) = guard {
                    self.clip_in_guard = Some((cf.seq, g));
                    self.files.validate_manifest(cf)
                } else {
                    self.files.abandon_clip_in()
                };
                return self.flush(tx, a).await;
            }
            Body::ClipboardFilesCancel(c) => {
                if !self.clip_files {
                    let why = CloseReason::ProtocolError;
                    return Err(self.violation("clipboard files not negotiated", why).await);
                }
                let need = Permissions::CLIP_VIEWER_TO_HOST | Permissions::FILE_VIEWER_TO_HOST;
                if !self.ever.contains(need) {
                    let why = CloseReason::PermissionViolation;
                    return Err(self.violation("clipboard files not granted", why).await);
                }
                if self.drop_intent.is_some_and(|d| d.seq == c.seq) {
                    self.drop_intent = None;
                }
                if self.paste.as_ref().is_some_and(|p| p.intent.seq == c.seq) {
                    self.paste = None;
                }
                let a = self.files.on_control(&Body::ClipboardFilesCancel(c), false);
                return self.flush(tx, a).await;
            }
            Body::FileOffer(ref o) if o.clip_seq != 0 => {
                if !self.clip_files {
                    let why = CloseReason::ProtocolError;
                    return Err(self.violation("clipboard files not negotiated", why).await);
                }
                let need = Permissions::CLIP_VIEWER_TO_HOST | Permissions::FILE_VIEWER_TO_HOST;
                if !self.ever.contains(need) {
                    let why = CloseReason::PermissionViolation;
                    return Err(self.violation("clipboard files not granted", why).await);
                }
                let may = self.perms.contains(need) && self.clip.is_some();
                let a = self.files.on_control(&body, may);
                return self.flush(tx, a).await;
            }
            Body::FileOffer(_) => {
                if !self.ever.contains(Permissions::FILE_VIEWER_TO_HOST) {
                    let why = CloseReason::PermissionViolation;
                    return Err(self.violation("file offer not granted", why).await);
                }
                let may = self.perms.contains(Permissions::FILE_VIEWER_TO_HOST);
                let a = self.files.on_control(&body, may);
                return self.flush(tx, a).await;
            }
            Body::FileAccept(_) | Body::FileCancel(_) | Body::FileDone(_) => {
                let a = self.files.on_control(&body, false);
                return self.flush(tx, a).await;
            }
            _ => {
                return Err(self
                    .violation("unexpected control message", CloseReason::ProtocolError)
                    .await);
            }
        }
        Ok(())
    }

    async fn on_audio_listen(
        &mut self,
        tx: &mut SendStream,
        listen: rc_proto::AudioListen,
    ) -> Result<(), CloseReason> {
        use rc_proto::AudioStatus;
        if listen.generation <= self.audio_generation {
            return Ok(());
        }
        if listen.enabled && !self.ever.contains(Permissions::AUDIO) {
            return Err(self
                .violation("audio never granted", CloseReason::PermissionViolation)
                .await);
        }
        self.audio_generation = listen.generation;
        self.audio_status = (AudioStatus::Unknown, false);
        self.audio_retry = Default::default();
        self.stop_audio();
        self.audio_listen =
            listen.enabled && self.perms.contains(Permissions::VIEW | Permissions::AUDIO);
        if !self.audio_listen {
            self.audio_desktop = None;
            let status = if listen.enabled {
                AudioStatus::Denied
            } else {
                AudioStatus::Stopped
            };
            self.send_audio_state(tx, status, 0).await;
        }
        Ok(())
    }

    fn stop_audio(&mut self) {
        if let Some(audio) = self.audio.take() {
            self.audio_stopping = Some(StoppingAudio {
                task: audio.stop(),
                regrant: false,
                started: Instant::now(),
                reported: false,
            });
            if let Some(v) = &self.video {
                v.reserve_audio(false);
            }
            self.publish();
        }
    }

    async fn pause_audio(&mut self, tx: &mut SendStream) {
        if self.audio.is_some() {
            self.audio_retry.pause(self.sh.clock.now());
            self.stop_audio();
        }
        self.send_audio_state(tx, rc_proto::AudioStatus::Paused, 0)
            .await;
    }

    async fn send_audio_state(
        &mut self,
        tx: &mut SendStream,
        status: rc_proto::AudioStatus,
        epoch: u32,
    ) -> bool {
        #[cfg(target_os = "linux")]
        let lock_state_unknown = status == rc_proto::AudioStatus::Paused
            && self
                .audio_desktop
                .as_ref()
                .is_some_and(|desktop| desktop.lock_state_unknown());
        #[cfg(not(target_os = "linux"))]
        let lock_state_unknown = false;
        if self.audio_status != (status, lock_state_unknown) || epoch != 0 {
            self.audio_status = (status, lock_state_unknown);
            let state = rc_proto::AudioState {
                generation: self.audio_generation,
                epoch: epoch.into(),
                status: status as i32,
                lock_state_unknown,
            };
            return send(tx, Body::AudioState(state)).await.is_ok();
        }
        true
    }

    async fn revoke_denied_audio(&mut self, tx: &mut SendStream) -> Result<(), CloseReason> {
        self.host_reduced.insert(Permissions::AUDIO);
        if let Some((offered, _, _)) = &mut self.asking {
            offered.remove(Permissions::AUDIO);
        }
        self.set_perms_with_audio_status(
            tx,
            self.perms - Permissions::AUDIO,
            rc_proto::AudioStatus::Denied,
        )
        .await
    }

    async fn poll_audio(&mut self, tx: &mut SendStream) -> Result<(), CloseReason> {
        use rc_proto::AudioStatus;
        if self
            .audio_stopping
            .as_ref()
            .is_some_and(|stopping| stopping.task.is_finished())
        {
            let stopping = self.audio_stopping.take().expect("finished capture task");
            let (denied, regrant) = stopping.finish().await;
            if denied {
                self.revoke_denied_audio(tx).await?;
            }
            if regrant && self.perms.contains(Permissions::VIEW) {
                self.set_perms(tx, self.perms | Permissions::AUDIO).await?;
            }
        }
        if let Some(notice) = self
            .audio_stopping
            .as_mut()
            .and_then(|stop| stop.stall_notice(Instant::now()))
        {
            send(tx, notice).await.map_err(|_| CloseReason::Network)?;
        }
        if !self.audio_listen {
            return Ok(());
        }
        if self.audio_cutoff.revision() != self.audio_revision {
            self.host_reduced.insert(Permissions::AUDIO);
            self.asking = None;
            return self.set_perms(tx, self.perms - Permissions::AUDIO).await;
        }
        if self.tailnet_bound && self.conn.stats().path != rc_core::PathKind::Tailnet {
            self.stop_audio();
            return Err(CloseReason::Policy);
        }
        if rc_core::platform_status().borrow().secure_desktop {
            self.pause_audio(tx).await;
            return Ok(());
        }
        let Some(video) = self
            .video
            .as_ref()
            .filter(|v| !self.no_display && !v.finished())
        else {
            self.pause_audio(tx).await;
            return Ok(());
        };
        let view = video.audio_view();
        if !*view.borrow() {
            self.pause_audio(tx).await;
            return Ok(());
        }
        let now = self.sh.clock.now();
        if !self.audio_budget.permits(video.total_bitrate(), now) {
            self.stop_audio();
            self.send_audio_state(tx, AudioStatus::Congested, 0).await;
            return Ok(());
        }
        if let Some(audio) = &self.audio {
            match audio.status() {
                Ok(AudioStatus::Playing) if audio.announced.is_none() => {
                    let epoch = audio.epoch;
                    if let Some(v) = &self.video {
                        v.reserve_audio(true);
                    }
                    if self.send_audio_state(tx, AudioStatus::Playing, epoch).await {
                        let now = self.sh.clock.now();
                        self.audio.as_mut().expect("capture run").enable(now);
                        self.publish();
                    } else {
                        self.audio_listen = false;
                        self.audio_desktop = None;
                        self.stop_audio();
                    }
                }
                Ok(AudioStatus::Playing) => {
                    if let Some(since) = audio.announced {
                        self.audio_retry.played_since(since, now);
                    }
                }
                Ok(AudioStatus::Unknown) => {}
                Err(rc_audio::AudioError::Denied) => {
                    // Consume terminal denial only from the completed task.
                    self.stop_audio();
                }
                status => {
                    self.stop_audio();
                    let status = match status {
                        Err(
                            rc_audio::AudioError::DeviceChanged | rc_audio::AudioError::NoDevice,
                        ) => {
                            self.audio_retry.defer(now);
                            AudioStatus::Paused
                        }
                        Err(rc_audio::AudioError::Busy) => AudioStatus::Busy,
                        Ok(AudioStatus::Paused) | Err(rc_audio::AudioError::RolePending) => {
                            self.audio_retry.pause(now);
                            AudioStatus::Paused
                        }
                        Err(_) => AudioStatus::NoDevice,
                        Ok(s) => s,
                    };
                    if status != AudioStatus::Paused {
                        self.audio_listen = false;
                        self.audio_desktop = None;
                    }
                    self.send_audio_state(tx, status, 0).await;
                }
            }
        } else if self.audio_stopping.is_none() && self.audio_retry.ready(now) {
            if self.audio_desktop.is_none() {
                self.audio_desktop = crate::audio::Desktop::open().map(Arc::new);
            }
            let Some(desktop) = self.audio_desktop.as_ref() else {
                self.audio_listen = false;
                self.send_audio_state(tx, AudioStatus::NoDevice, 0).await;
                return Ok(());
            };
            if !desktop.unlocked() {
                // Unix monitors pace their own probes. Windows queries its desktop directly.
                if cfg!(windows) {
                    self.audio_retry.pause(now);
                }
                self.send_audio_state(tx, AudioStatus::Paused, 0).await;
                return Ok(());
            }
            self.audio_epoch = self.audio_epoch.wrapping_add(1).max(1);
            self.audio = Some(crate::audio::CaptureRun::start(
                self.conn.clone(),
                self.audio_epoch,
                view,
                self.tailnet_bound,
                (self.audio_cutoff.clone(), self.audio_revision),
                desktop.clone(),
                self.sh.status.clone(),
            ));
        }
        Ok(())
    }

    /// Expansion = new consent (plan §6); input pauses while the prompt is up.
    async fn on_request(
        &mut self,
        tx: &mut SendStream,
        want: Permissions,
    ) -> Result<(), CloseReason> {
        if self.asking.is_some() {
            return Ok(()); // one prompt at a time; the answer to the first one follows
        }
        let mut requested = crate::handshake::sound_permissions(want | self.perms, self.opus_v1);
        if self
            .audio_stopping
            .as_ref()
            .is_some_and(|stopping| stopping.regrant)
        {
            requested.remove(Permissions::AUDIO);
        }
        if requested == self.perms {
            return self.send_perms(tx).await;
        }
        if let Some(p) = self.auto_grant(requested) {
            let p = self.check_expansion(p).await;
            return self.set_perms(tx, p).await;
        }
        if self
            .ask_cooldown_until
            .is_some_and(|t| self.sh.clock.now() < t)
        {
            return self.send_perms(tx).await; // recently denied: answer with the current set
        }
        let mut req = consent_request(self.sh, &**self.conn, &self.label, requested, self.perms);
        req.suggested = (req.suggested - (self.host_reduced - self.perms)).normalize();
        let c = self.sh.consent.clone();
        let ask: Ask =
            Box::pin(async move { timeout(limits::CONSENT_TIMEOUT, c.ask(req)).await.ok() });
        self.asking = Some((requested, self.perms, ask));
        let _ = self.view.backend.release_all().await;
        self.publish();
        Ok(())
    }

    async fn on_view_ready(
        &mut self,
        tx: &mut SendStream,
        ready: crate::view::Prepared,
    ) -> Result<(), CloseReason> {
        let supported = self.view.install(ready);
        let ds = self.view.displays.clone();
        let selected = rc_core::choose_display(&ds, self.preferred_display);
        self.choose_initial(selected);
        let empty = ds.is_empty();
        self.send_displays(tx, ds).await?;
        self.set_no_display(tx, empty).await?;
        if self.perms.contains(Permissions::INPUT) && !supported.contains(Permissions::INPUT) {
            self.set_perms(tx, self.perms.difference(Permissions::INPUT))
                .await?;
        }
        self.start_video();
        Ok(())
    }

    async fn check_expansion(&mut self, p: Permissions) -> Permissions {
        if self.view.pending.is_some() || !self.perms.contains(Permissions::VIEW) {
            // The selected backend checks control as part of provisioning.
            p
        } else if self.perms.contains(Permissions::INPUT) {
            // An unrelated expansion must not confirm a changed input layout.
            if self.view.backend.input_suspended() {
                self.host_reduced.insert(Permissions::INPUT);
                p - Permissions::INPUT
            } else {
                p
            }
        } else {
            crate::session::input_check(&*self.view.backend, p).await
        }
    }

    /// §12 #10: an unattended session gets a request without a prompt when every added bit is in
    /// its device's profile (read now: a revoke or a profile change counts at once) and none was
    /// taken away by the host user this session. Anything else asks as before.
    fn auto_grant(&self, requested: Permissions) -> Option<Permissions> {
        if !crate::lock(&self.sh.unattended_sessions).contains_key(&self.id) {
            return None;
        }
        let access = self.sh.pins.access(&self.conn.peer().device_id)?;
        let added = requested.difference(self.perms);
        (access.granted_permissions().contains(added) && !self.host_reduced.intersects(added))
            .then_some(requested)
    }

    async fn on_answer(
        &mut self,
        tx: &mut SendStream,
        d: Option<ConsentDecision>,
    ) -> Result<(), CloseReason> {
        let (requested, held, _) = self.asking.take().expect("guarded");
        let offered = self.perms | requested.difference(held);
        let new = match d {
            // only what was asked for on top of what is still held: a reduction made while the
            // prompt was up is not undone by clicking Allow. Keep any rights independently
            // granted after this prompt opened.
            Some(ConsentDecision::Grant { permissions, .. }) => {
                let p = crate::handshake::sound_permissions(
                    (permissions & offered) | self.perms.difference(held),
                    self.opus_v1 && self.audio_cutoff.revision() == self.audio_revision,
                );
                // SEC-AUTHZ-1: what the user left unchecked in the sheet was taken away by them
                self.host_reduced |= offered.difference(p);
                self.check_expansion(p).await
            }
            Some(ConsentDecision::Deny) => {
                self.host_reduced |= offered.difference(self.perms);
                self.ask_cooldown_until = Some(self.sh.clock.now() + ASK_COOLDOWN);
                self.perms
            }
            None => {
                self.ask_cooldown_until = Some(self.sh.clock.now() + ASK_COOLDOWN);
                self.perms
            }
        };
        let ev = AuditEvent::Consent {
            peer: self.conn.peer().device_id,
            requested,
            granted: matches!(d, Some(ConsentDecision::Grant { .. })).then_some(new),
        };
        let _ = self.sh.audit(ev).await; // the PermissionChange record below gates the expansion
        self.set_perms(tx, new).await
    }

    async fn on_command(
        &mut self,
        tx: &mut SendStream,
        c: Option<HostCommand>,
    ) -> Result<(), CloseReason> {
        match c {
            Some(HostCommand::ReducePermissions { keep, .. }) => {
                self.host_reduced |= self.perms.difference(keep);
                if !keep.contains(Permissions::VIEW | Permissions::AUDIO) && self.opus_v1 {
                    self.host_reduced.insert(Permissions::AUDIO);
                    self.audio_revision = self.audio_cutoff.revision();
                    if let Some(stopping) = &mut self.audio_stopping {
                        stopping.regrant = false;
                    }
                    if let Some((offered, _, _)) = self.asking.as_mut() {
                        offered.remove(Permissions::AUDIO);
                    }
                }
                self.set_perms(tx, self.perms & keep).await
            }
            Some(HostCommand::PauseInput { paused, .. }) => {
                self.host_paused = paused;
                if paused {
                    let _ = self.view.backend.release_all().await;
                    let n = rc_proto::Notice {
                        code: 1, // INPUT_PAUSED
                        text: String::new(),
                    };
                    send(tx, Body::Notice(n))
                        .await
                        .map_err(|_| CloseReason::Network)?;
                }
                self.publish();
                Ok(())
            }
            Some(HostCommand::EndSession(_)) => Err(CloseReason::Kicked),
            Some(HostCommand::MediaTimeout(_)) => Err(CloseReason::Timeout),
            // unattended.rs: the unattended access that let this session in was withdrawn
            Some(HostCommand::RevokeDevice(_)) => Err(CloseReason::Policy),
            Some(HostCommand::SendFile { path, .. }) => {
                if !self.perms.contains(Permissions::FILE_HOST_TO_VIEWER) {
                    return Ok(()); // the banner offers this only while granted
                }
                let a = self.files.offer(path);
                self.flush(tx, a).await
            }
            Some(HostCommand::CancelTransfer { id, .. }) => {
                let a = self.files.cancel(id);
                self.flush(tx, a).await
            }
            None | Some(HostCommand::Shutdown) => Err(CloseReason::Shutdown),
            Some(_) => Ok(()),
        }
    }

    /// Applies a new grant. Reductions act at once (before any I/O); an expansion needs its audit record.
    async fn set_perms(
        &mut self,
        tx: &mut SendStream,
        new: Permissions,
    ) -> Result<(), CloseReason> {
        self.set_perms_with_audio_status(tx, new, rc_proto::AudioStatus::Stopped)
            .await
    }

    async fn set_perms_with_audio_status(
        &mut self,
        tx: &mut SendStream,
        new: Permissions,
        audio_status: rc_proto::AudioStatus,
    ) -> Result<(), CloseReason> {
        let mut new = crate::handshake::sound_permissions(
            new,
            self.opus_v1 && self.audio_cutoff.revision() == self.audio_revision,
        );
        defer_audio_grant(self.audio_stopping.as_mut(), self.perms, &mut new);
        let stop_audio =
            self.perms.contains(Permissions::AUDIO) && !new.contains(Permissions::AUDIO);
        if stop_audio {
            self.audio_listen = false;
            self.audio_desktop = None;
            self.stop_audio();
        }
        let added = !new.difference(self.perms).is_empty();
        let id = self.id;
        let ev = move |p| AuditEvent::PermissionChange {
            session: id,
            permissions: p,
        };
        if added && self.sh.audit(ev(new)).await.is_err() {
            new = (new & self.perms).normalize();
        }
        let changed = new != self.perms;
        let lost = self.perms.difference(new);
        let gained = new.difference(self.perms);
        self.perms = new;
        self.ever |= new;
        if lost.contains(Permissions::INPUT) {
            self.stop_input().await;
        }
        let mut cancelled = vec![];
        if lost.contains(Permissions::CLIP_VIEWER_TO_HOST) {
            self.clip_in = None;
            self.clip_in_guard = None;
            cancelled.extend(self.files.abandon_clip_in());
        }
        if lost.contains(Permissions::FILE_VIEWER_TO_HOST) {
            self.clip_in_guard = None;
            cancelled.extend(self.files.cancel_all(false));
        }
        if lost.contains(Permissions::FILE_HOST_TO_VIEWER) {
            cancelled.extend(self.files.cancel_all(true));
        }
        if lost.contains(Permissions::CLIP_HOST_TO_VIEWER) {
            self.clip_live = false;
            if let Some(t) = self.clip_sending.take() {
                t.abort();
            }
            cancelled.extend(self.files.cancel_clip_out());
        }
        if lost.contains(Permissions::VIEW) {
            self.queued_select = None;
            self.view.pending = None;
            self.pending_display = None;
            if let Some(v) = self.video.take() {
                v.stop().await;
            }
            self.view.end(&self.sh.media).await;
            self.no_display = false;
            self.displays.clear();
        } else if gained.contains(Permissions::VIEW)
            || (self.view.pending.is_some() && (lost | gained).contains(Permissions::INPUT))
        {
            self.view.provision(self.sh.media.clone(), new, false);
        }
        self.start_video();
        self.publish();
        if stop_audio && !added {
            let _ = self.sh.audit(ev(new)).await;
        }
        let r = self.send_perms(tx).await;
        if stop_audio && self.audio_generation != 0 {
            self.send_audio_state(tx, audio_status, 0).await;
        }
        if changed && !added && !stop_audio {
            let _ = self.sh.audit(ev(new)).await;
        }
        r?;
        self.flush(tx, cancelled).await
    }

    async fn send_perms(&mut self, tx: &mut SendStream) -> Result<(), CloseReason> {
        let m = rc_proto::PermissionChange {
            permissions: self.perms.bits(),
        };
        send(tx, Body::PermissionChange(m))
            .await
            .map_err(|_| CloseReason::Network)
    }

    async fn on_uni(
        &mut self,
        kind: Result<StreamKind, ProtoError>,
        mut s: RecvStream,
        in_tx: &mpsc::Sender<(u32, In)>,
        clip_tx: &mpsc::Sender<Option<(u64, Clip)>>,
    ) -> Result<(), CloseReason> {
        let need = match kind {
            Ok(StreamKind::ClipboardImage) if !self.clip_image => {
                let why = CloseReason::ProtocolError;
                return Err(self.violation("clipboard image not negotiated", why).await);
            }
            Ok(StreamKind::Input) => Permissions::INPUT,
            Ok(StreamKind::Clipboard | StreamKind::ClipboardImage) => {
                Permissions::CLIP_VIEWER_TO_HOST
            }
            Ok(StreamKind::File) => Permissions::FILE_VIEWER_TO_HOST,
            Err(ProtoError::UnknownKind(_)) => {
                s.stop(reset_code::UNKNOWN_KIND);
                return Ok(());
            }
            Err(ProtoError::Io(_)) => return Ok(()), // died or stalled before its preface
            _ => {
                let why = CloseReason::ProtocolError;
                return Err(self.violation("bad stream preface or direction", why).await);
            }
        };
        if !self.perms.contains(need) {
            if self.ever.contains(need) {
                s.stop(reset_code::REVOKED); // sent before the viewer saw the reduction
                return Ok(());
            }
            let why = CloseReason::PermissionViolation;
            return Err(self.violation("stream kind not granted", why).await);
        }
        if need == Permissions::FILE_VIEWER_TO_HOST {
            self.files.on_stream(s);
            return Ok(());
        }
        if need == Permissions::CLIP_VIEWER_TO_HOST && self.drop_only() {
            s.stop(reset_code::REVOKED);
            return Ok(());
        }
        if need == Permissions::CLIP_VIEWER_TO_HOST {
            let Ok(slot) = self.clip_readers.clone().try_acquire_owned() else {
                s.stop(reset_code::UNKNOWN_KIND);
                return Ok(());
            };
            let kind = kind.unwrap_or(StreamKind::Clipboard); // Ok: matched above
            let tx = clip_tx.clone();
            self.tasks.spawn(async move {
                let t = rc_transfer::read_clip(kind, s).await;
                drop(slot);
                let _ = tx.send(t).await;
            });
            return Ok(());
        }
        self.stop_input().await; // a new Input stream replaces the old one
        self.input_gen += 1;
        let (revoke, revoked) = oneshot::channel();
        self.input = Some((self.input_gen, revoke));
        let in_tx = in_tx.clone();
        self.tasks
            .spawn(read_input(s, self.input_gen, in_tx, revoked));
        Ok(())
    }

    fn input_allowed(&self) -> bool {
        self.view.pending.is_none()
            && self.perms.contains(Permissions::INPUT)
            && !self.host_paused
            && !self.secure_paused()
            && self.asking.is_none()
            && !self.view.backend.input_suspended()
    }

    fn drop_allowed(&self, intent: DropIntent) -> bool {
        let platform = *rc_core::platform_status().borrow();
        self.input_allowed()
            && !platform.secure_desktop
            && platform.input_blocked == intent.blocked
            && rc_core::DropPoint::supported(self.screen_drop, self.perms, true)
            && self.video.as_ref().map(VideoSender::display) == Some(intent.at.display)
    }

    async fn clipboard_only(tx: &mut SendStream) -> Result<(), CloseReason> {
        notice(
            tx,
            notice_code::DROP_CLIPBOARD_ONLY,
            "Could not paste at the drop location. Files are on the remote clipboard.",
        )
        .await
    }

    async fn focus_drop(
        &mut self,
        tx: &mut SendStream,
        batch: &rc_transfer::ClipBatchInfo,
        at: rc_core::DropPoint,
        guard: Option<rc_transfer::ClipGuard>,
    ) -> Result<(), CloseReason> {
        let Some(intent) = self
            .drop_intent
            .take()
            .filter(|i| i.seq == batch.seq && i.at == at)
        else {
            return Self::clipboard_only(tx).await;
        };
        let Some(guard) = guard else {
            return Self::clipboard_only(tx).await;
        };
        let Some((target, activity)) = intent.guarded else {
            return Self::clipboard_only(tx).await;
        };
        if !self.drop_allowed(intent) {
            return Self::clipboard_only(tx).await;
        }
        let intact = self
            .clip
            .as_ref()
            .expect("published clipboard")
            .guard_intact(&guard, true)
            .await;
        if !intact
            || !self.drop_allowed(intent)
            || !self.view.backend.click_drop(at, target, activity).await
        {
            return Self::clipboard_only(tx).await;
        };
        self.paste = Some(PendingPaste {
            intent,
            guard,
            deadline: Instant::now() + Duration::from_millis(150),
        });
        Ok(())
    }

    async fn paste_drop(&mut self, tx: &mut SendStream) -> Result<(), CloseReason> {
        let Some(paste) = self.paste.take() else {
            return Ok(());
        };
        let intent = paste.intent;
        let intact = if let Some(c) = &self.clip {
            c.guard_intact(&paste.guard, true).await
        } else {
            false
        };
        let (target, activity) = intent.guarded.expect("guarded click");
        if !intact
            || !self.drop_allowed(intent)
            || !self.view.backend.paste_drop(target, activity).await
        {
            return Self::clipboard_only(tx).await;
        }
        Ok(())
    }

    async fn on_input(&mut self, gen_: u32, m: In) -> Result<(), CloseReason> {
        if self.input.as_ref().map(|i| i.0) != Some(gen_) {
            return Ok(()); // from a revoked or replaced stream
        }
        match m {
            In::Ev(ev) => {
                // pointer positions count only on the display the viewer sees (mid-switch ones are dropped)
                let on_screen = match ev {
                    InputEvent::PointerAbs { display, .. } => {
                        self.video.as_ref().map(VideoSender::display) == Some(display)
                    }
                    _ => true,
                };
                let allowed = on_screen && self.input_allowed();
                if allowed && self.paste.is_none() {
                    let _ = self.view.backend.inject(ev).await;
                }
                Ok(())
            }
            In::End => {
                self.input = None;
                let _ = self.view.backend.release_all().await;
                Ok(())
            }
            In::Bad => Err(self
                .violation("bad input message", CloseReason::ProtocolError)
                .await),
        }
    }

    async fn stop_input(&mut self) {
        if let Some((_, revoke)) = self.input.take() {
            let _ = revoke.send(());
            let _ = self.view.backend.release_all().await;
        }
    }

    pub(crate) fn set_initial_quality(&mut self, quality: u32) {
        if quality == 0 {
            return;
        }
        self.quality = crate::quality_preset(
            &self.sh.video,
            &rc_proto::VideoPrefs {
                quality,
                ..Default::default()
            },
        );
    }

    fn choose_initial(&mut self, selected: Option<&DisplayInfo>) {
        if let Some(d) = selected {
            self.display = d.id;
            self.selected_geometry = Some(d.geometry());
            self.preferred_display.get_or_insert(d.geometry());
        }
    }

    fn back_off_display(&mut self, id: DisplayId) {
        let delay = self
            .display_retry
            .filter(|(failed, ..)| *failed == id)
            .map_or(Duration::from_secs(5), |(_, _, delay)| {
                (delay * 2).min(Duration::from_secs(60))
            });
        self.display_retry = Some((id, self.sh.clock.now() + delay, delay));
    }

    async fn follow_display(&mut self, ds: &[DisplayInfo]) {
        let Some(d) = rc_core::choose_display(ds, self.preferred_display) else {
            return;
        };
        let Some(v) = &self.video else {
            self.choose_initial(Some(d));
            return;
        };
        if v.finished()
            || self.pending_display.as_ref().map_or_else(
                || d.id == self.display && Some(d.geometry()) == self.selected_geometry,
                |pending| pending.id == d.id && pending.geometry() == d.geometry(),
            )
            || self
                .display_retry
                .is_some_and(|(id, until, _)| id == d.id && self.sh.clock.now() < until)
        {
            return;
        }
        let _ = self.view.backend.release_all().await;
        v.select_display(d.id);
        self.pending_display = Some(d.clone());
    }

    fn start_video(&mut self) {
        self.start_video_on(self.display);
    }

    fn start_video_on(&mut self, display: DisplayId) {
        if self.video.is_some()
            || self.view.pending.is_some()
            || !self.perms.contains(Permissions::VIEW)
        {
            return;
        }
        self.quality_dirty = false;
        let start = rc_core::VideoStart {
            codec: self.codec,
            display,
            ..self.quality
        };
        let (conn, media) = (self.conn.clone(), self.view.backend.clone());
        self.video = Some(VideoSender::spawn_with_fallback(
            conn,
            media,
            start,
            self.secure,
            self.display,
            self.video_counters.clone(),
        ));
        self.pending_display = None;
        (self.video_retry, self.video_since) = (None, Some(self.sh.clock.now()));
    }

    /// New Quality preset: video restarts with it (new size = new epoch, keyframe first).
    async fn apply_quality(&mut self) {
        if !self.quality_dirty
            || self.pending_display.is_some()
            || self.video.as_ref().is_some_and(VideoSender::finished)
            || !throttle(
                &mut self.last_quality,
                self.sh.clock.now(),
                SELECT_MIN_INTERVAL,
            )
        {
            return;
        }
        self.quality_dirty = false;
        self.stop_audio();
        if let Some(v) = self.video.take() {
            v.stop().await;
            self.start_video();
        }
    }

    /// Viewer picked a display: held input is released on the old one, capture restarts on the
    /// new one (new epoch, keyframe first). Unknown ids change nothing; the reply is the layout.
    async fn on_select(&mut self, tx: &mut SendStream, want: u32) -> Result<(), CloseReason> {
        if !self.perms.contains(Permissions::VIEW) {
            return Ok(());
        }
        // Resolve the pick against the layout the viewer saw, before it can change.
        let picked = self
            .displays
            .iter()
            .find(|d| u32::from(d.id) == want)
            .map(DisplayInfo::geometry);
        let now = self.sh.clock.now();
        if self.video.is_some()
            && let Some(last) = self.last_select
            && now < last + SELECT_MIN_INTERVAL
        {
            if let Some(picked) = picked {
                let deadline = self.queued_select.map_or_else(
                    || Instant::now() + (last + SELECT_MIN_INTERVAL - now),
                    |(deadline, _)| deadline,
                );
                self.queued_select = Some((deadline, picked));
            }
            return Ok(());
        }
        if picked.is_none() && self.queued_select.is_some() {
            return Ok(());
        }
        self.queued_select = None;
        self.apply_select(tx, picked).await
    }

    async fn apply_select(
        &mut self,
        tx: &mut SendStream,
        picked: Option<rc_core::DisplayGeometry>,
    ) -> Result<(), CloseReason> {
        let now = self.sh.clock.now();
        if let Some(picked) = picked {
            self.preferred_display = Some(picked);
            if let Some((_, until, _)) = &mut self.display_retry {
                *until = now;
            }
        }
        if self.video.is_none() {
            return Ok(());
        }
        self.last_select = Some(now);
        if picked.is_some_and(|geometry| Some(geometry) != self.selected_geometry)
            && self.pending_display.is_none()
            && self.video.as_ref().is_some_and(VideoSender::finished)
        {
            self.video_retry = Some(now);
            return self.revive_video(tx).await;
        }
        let ds = self.displays.clone();
        self.follow_display(&ds).await;
        if self.pending_display.is_some() {
            self.displays = ds;
            return Ok(());
        }
        self.send_displays(tx, ds).await
    }

    async fn check_input_suspension(&mut self, tx: &mut SendStream) -> Result<(), CloseReason> {
        if self.perms.contains(Permissions::INPUT) && self.view.backend.input_suspended() {
            self.host_reduced.insert(Permissions::INPUT);
            self.set_perms(tx, self.perms.difference(Permissions::INPUT))
                .await?;
            notice(
                tx,
                0, // free-text host notice, displayed with attribution
                "Remote control stopped because the shared output changed",
            )
            .await?;
        }
        Ok(())
    }

    async fn on_display_probe(
        &mut self,
        tx: &mut SendStream,
        result: Result<Option<Vec<DisplayInfo>>, MediaError>,
    ) -> Result<(), CloseReason> {
        let ds = match result {
            Ok(Some(ds)) => ds,
            Ok(None) => return self.set_no_display(tx, true).await,
            // the host user stopped sharing (Wayland indicator): only a new session shares again
            Err(MediaError::PermissionDenied(_)) => {
                self.stop_audio();
                let _ = notice(tx, HOST_PERMISSION_MISSING, SHARING_STOPPED_TEXT).await;
                return Err(CloseReason::Kicked);
            }
            Err(_) => return Ok(()),
        };
        let prev = (self.display, self.selected_geometry);
        if self.no_display {
            self.choose_initial(rc_core::choose_display(&ds, self.preferred_display));
        } else if self.pending_display.is_none()
            && self.view.backend.stable_display() == Some(self.display)
            && let Some(display) = ds.iter().find(|d| d.id == self.display)
        {
            // The owned output can move when a physical display comes online.
            // Its stable ID keeps video on it until the viewer picks another.
            self.selected_geometry = Some(display.geometry());
            self.preferred_display = self.selected_geometry;
        } else {
            self.follow_display(&ds).await;
        }
        self.set_no_display(tx, false).await?;
        if self.pending_display.is_some() {
            self.displays = ds;
            return Ok(());
        }
        if ds == self.displays && prev == (self.display, self.selected_geometry) {
            return Ok(());
        }
        self.send_displays(tx, ds).await
    }

    /// Video that ended by itself (capture or encoder failure; "no monitor" is `set_no_display`'s)
    /// restarts at the layout poll: at once, then after 2, 6, 14, 30 s. The viewer is told each time.
    async fn revive_video(&mut self, tx: &mut SendStream) -> Result<(), CloseReason> {
        if self.no_display
            || self.pending_display.is_some()
            || !self.video.as_ref().is_some_and(VideoSender::finished)
        {
            return Ok(());
        }
        let now = self.sh.clock.now();
        let display_removed = !self.displays.iter().any(|d| d.id == self.display);
        let retry = match self.video_retry {
            _ if display_removed => now,
            Some(t) => t,
            None => {
                if self.video_since.is_some_and(|t| now >= t + VIDEO_STABLE) {
                    self.video_fails = 0;
                }
                let wait = DISPLAY_POLL * ((1u32 << self.video_fails.min(4)) - 1);
                self.video_fails += 1;
                notice(tx, CAPTURE_PAUSED, CAPTURE_FAILED_TEXT).await?;
                *self.video_retry.insert(now + wait)
            }
        };
        if now < retry {
            return Ok(());
        }
        let v = self.video.take().expect("finished video");
        let wanted = rc_core::choose_display(&self.displays, self.preferred_display);
        let selected = if display_removed {
            wanted.cloned()
        } else if let Some(d) = wanted.filter(|d| {
            d.id != self.display
                && self
                    .display_retry
                    .is_none_or(|(id, until, _)| id != d.id || now >= until)
        }) {
            Some(d.clone())
        } else if v.initial_start_failed() {
            let alternatives: Vec<_> = self
                .displays
                .iter()
                .filter(|d| {
                    d.id != self.display
                        && self
                            .display_retry
                            .is_none_or(|(id, until, _)| id != d.id || now >= until)
                })
                .cloned()
                .collect();
            rc_core::choose_display(&alternatives, None).cloned()
        } else {
            None
        };
        v.stop().await;
        if let Some(d) = selected {
            self.back_off_display(self.display);
            self.start_video_on(d.id);
            self.pending_display = Some(d);
        } else {
            self.start_video();
        }
        Ok(())
    }

    /// No monitor: the viewer and the Home screen are told. One appeared: capture, which gave up
    /// meanwhile, starts again (a new encoder = keyframe first). Retried at the layout poll
    /// (DISPLAY_POLL); shorter gaps are bridged inside the capturer (DXGI re-create backoff).
    async fn set_no_display(&mut self, tx: &mut SendStream, on: bool) -> Result<(), CloseReason> {
        if on == self.no_display {
            return Ok(());
        }
        self.no_display = on;
        if on {
            self.stop_audio();
        }
        self.publish();
        if on {
            return notice(tx, notice_code::NO_DISPLAY, NO_DISPLAY_TEXT).await;
        }
        if let Some(v) = self.video.take() {
            v.stop().await;
        }
        self.start_video();
        Ok(())
    }

    async fn send_displays(
        &mut self,
        tx: &mut SendStream,
        ds: Vec<DisplayInfo>,
    ) -> Result<(), CloseReason> {
        let m = rc_proto::DisplayList {
            displays: crate::session::wire_displays(&ds, self.display),
            active: self.display.into(),
        };
        self.displays = ds;
        send(tx, Body::DisplayList(m))
            .await
            .map_err(|_| CloseReason::Network)
    }

    /// Executes transfer actions. A transfer starts (FileOffer / FileAccept out) only once its
    /// start is in the audit log; otherwise it is cancelled (fail closed).
    async fn flush(&mut self, tx: &mut SendStream, a: Vec<Action>) -> Result<(), CloseReason> {
        let mut q = std::collections::VecDeque::from(a);
        while let Some(a) = q.pop_front() {
            match a {
                Action::Send(b) => {
                    let start = match &b {
                        Body::FileOffer(o) => self.files.info(o.id).cloned(),
                        Body::FileAccept(a) => self.files.info(a.id).cloned(),
                        _ => None,
                    };
                    if let Some(i) = start
                        && self.audit_file(&i, TransferState::Active).await.is_err()
                    {
                        q.extend(self.files.cancel(i.id));
                        continue;
                    }
                    send(tx, b).await.map_err(|_| CloseReason::Network)?;
                }
                Action::Validated(b) => {
                    let preview = b.info(DataDirection::ViewerToHost, TransferState::Active);
                    if self
                        .clip_in_guard
                        .as_ref()
                        .is_some_and(|(seq, _)| *seq == preview.seq)
                        && self
                            .audit_clip_files(&preview, TransferState::Active)
                            .await
                            .is_ok()
                    {
                        let access = self
                            .clip_in_guard
                            .as_ref()
                            .and_then(|(_, g)| self.clip.as_ref()?.stage_access(g));
                        q.extend(self.files.receive_clip_with_access(*b, access));
                    } else {
                        q.extend(self.files.abandon_clip_in());
                    }
                }
                Action::CancelledQueued(rows) => self.sh.status.send_modify(|s| {
                    if let Some(session) = s.sessions.iter_mut().find(|row| row.id == self.id) {
                        for i in rows {
                            session.transfers.update(i, 32);
                        }
                    }
                }),
                Action::Changed(i) => {
                    if i.state.is_final() {
                        let _ = self.audit_file(&i, i.state).await;
                    }
                    self.sh.status.send_modify(|s| {
                        if let Some(session) = s.sessions.iter_mut().find(|row| row.id == self.id) {
                            session.transfers.update(i, 32);
                        }
                    });
                }
                Action::DropUnavailable => {
                    notice(
                        tx,
                        notice_code::DROP_UNAVAILABLE,
                        "Screen drop unavailable.",
                    )
                    .await?;
                }
                Action::SessionFileLimit => {
                    notice(
                        tx,
                        notice_code::SESSION_FILE_LIMIT,
                        "This session has reached its file transfer limit.",
                    )
                    .await?;
                }
                Action::ClipProgress(_) => {}
                Action::ClipSkipped(reason) => {
                    let reason = rc_transfer::clipboard_skip_text(reason);
                    notice(tx, 0, &format!("Clipboard file copy skipped. {reason}")).await?;
                }
                Action::ClipOverLimit => {
                    self.sh.status.send_modify(|s| s.clip_over_limit += 1);
                    notice(
                        tx,
                        notice_code::CLIP_FILES_OVER_LIMIT,
                        CLIP_FILES_OVER_LIMIT_TEXT,
                    )
                    .await?;
                }
                Action::ClipBatch(b) => match (b.direction, b.state) {
                    (DataDirection::HostToViewer, TransferState::Active) => {
                        if self
                            .audit_clip_files(&b, TransferState::Active)
                            .await
                            .is_err()
                        {
                            q.retain(|x| {
                                !matches!(x, Action::Send(Body::ClipboardFiles(m)) if m.seq == b.seq)
                                    && !matches!(x, Action::Send(Body::ClipboardDirs(d)) if d.seq == b.seq)
                                    && !matches!(x, Action::ClipBatch(c) if c.seq == b.seq)
                            });
                            self.files.abort_unstarted_clip_out();
                        }
                    }
                    (DataDirection::ViewerToHost, TransferState::Active) => {}
                    (DataDirection::ViewerToHost, TransferState::Done) => {
                        let need =
                            Permissions::CLIP_VIEWER_TO_HOST | Permissions::FILE_VIEWER_TO_HOST;
                        let perms_ok = self.perms.contains(need);
                        let guard = if self
                            .clip_in_guard
                            .as_ref()
                            .is_some_and(|(s, _)| *s == b.seq)
                        {
                            self.clip_in_guard.take().map(|(_, g)| g)
                        } else {
                            None
                        };
                        let unchanged = match (&guard, self.clip.as_ref()) {
                            (Some(g), Some(c)) => c.guard_intact(g, true).await,
                            _ => false,
                        };
                        let drop_blocked = self.drop_only()
                            && !self.drop_intent.is_some_and(|i| {
                                i.seq == b.seq && i.guarded.is_some() && self.drop_allowed(i)
                            });
                        if drop_blocked {
                            self.drop_intent = None;
                            q.push_back(Action::DropUnavailable);
                        }
                        if !perms_ok || !unchanged || drop_blocked {
                            if let Some(st) = &b.stage_dir {
                                self.files.discard_stage(st);
                            }
                            let _ = self.audit_clip_files(&b, TransferState::Cancelled).await;
                        } else if self.audit_clip_files(&b, TransferState::Done).await.is_ok() {
                            let (applied, published_guard) = self
                                .clip
                                .as_mut()
                                .expect("checked")
                                .publish_verified(b.staged_roots.clone(), guard.expect("checked"))
                                .await;
                            if applied {
                                self.clip_in_last = None;
                                if let Some(st) = &b.stage_dir {
                                    self.files.commit_stage(st).await;
                                }
                                if let Some(at) = b.drop_at {
                                    self.focus_drop(tx, &b, at, published_guard).await?;
                                }
                            } else {
                                if let Some(st) = &b.stage_dir {
                                    if self.drop_only() && b.drop_at.is_some() {
                                        self.files.retain_unconfirmed_drop(st);
                                    } else {
                                        self.files.discard_stage(st);
                                    }
                                }
                                if b.drop_at.is_some() {
                                    self.drop_intent = None;
                                    q.push_back(Action::DropUnavailable);
                                }
                                let _ = self.audit_clip_files(&b, TransferState::Failed).await;
                            }
                        } else if let Some(st) = &b.stage_dir {
                            self.files.discard_stage(st);
                        }
                    }
                    (_, s) if s.is_final() => {
                        if b.direction == DataDirection::ViewerToHost
                            && self.drop_intent.is_some_and(|i| i.seq == b.seq)
                        {
                            self.drop_intent = None;
                        }
                        if b.direction == DataDirection::ViewerToHost
                            && self
                                .clip_in_guard
                                .as_ref()
                                .is_some_and(|(seq, _)| *seq == b.seq)
                        {
                            self.clip_in_guard = None;
                        }
                        let _ = self.audit_clip_files(&b, s).await;
                    }
                    _ => {}
                },
            }
        }
        Ok(())
    }

    // (&self across an await would need Router: Sync; the audit futures borrow only `sh`)
    fn audit_file(
        &self,
        i: &TransferInfo,
        state: TransferState,
    ) -> impl Future<Output = Result<(), rc_core::AuditError>> + Send + use<'a> {
        let ev = AuditEvent::FileTransfer {
            session: self.id,
            direction: i.direction,
            name: i.name.clone(),
            size: i.size,
            state: if state == TransferState::ReceivedNotSaved {
                TransferState::Failed
            } else {
                state
            },
        };
        self.sh.audit(ev)
    }

    fn audit_clip_files(
        &self,
        b: &rc_transfer::ClipBatchInfo,
        state: TransferState,
    ) -> impl Future<Output = Result<(), rc_core::AuditError>> + Send + use<'a> {
        let ev = AuditEvent::ClipboardFiles {
            kind: b.drop_at.map(|_| "drop"),
            session: self.id,
            direction: b.direction,
            roots: b.roots,
            dirs: b.dirs,
            files: b.files,
            bytes: b.bytes,
            state,
        };
        self.sh.audit(ev)
    }

    fn drop_only(&self) -> bool {
        self.sh
            .transfer
            .clipboard
            .as_ref()
            .is_some_and(|c| c.drop_only().is_some())
    }

    fn clip_out(&self) -> bool {
        !self.drop_only()
            && self.clip.is_some()
            && self.perms.contains(Permissions::CLIP_HOST_TO_VIEWER)
    }

    /// Host clipboard changed → one Clipboard stream or ClipboardFiles batch (audited first; never
    /// the text or paths).
    async fn poll_clip(&mut self, tx: &mut SendStream) -> Result<(), CloseReason> {
        if !self.clip_out() {
            if let (Some((_, g)), Some(c)) = (&self.clip_in_guard, self.clip.as_ref())
                && !c.guard_intact(g, false).await
            {
                self.clip_in_guard = None;
                let a = self.files.abandon_clip_in();
                return self.flush(tx, a).await;
            }
            return Ok(());
        }
        let Some(c) = self.clip.as_mut() else {
            return Ok(());
        };
        if !self.clip_live {
            c.baseline().await; // what was copied before the grant stays here
            self.clip_live = true;
            return Ok(());
        }
        let guard_broken = match (self.files.has_clip_in(), &self.clip_in_guard) {
            (true, Some((_, g))) => !c.guard_intact(g, false).await,
            _ => false,
        };
        if self.clip_sending.as_ref().is_some_and(|t| !t.is_finished()) {
            if guard_broken {
                self.clip_in_guard = None;
                let a = self.files.abandon_clip_in();
                return self.flush(tx, a).await;
            }
            return Ok(()); // one send at a time: the newest change is read when it is done
        }
        let Some(t) = c.poll().await else {
            if guard_broken {
                self.clip_in_guard = None;
                let a = self.files.abandon_clip_in();
                return self.flush(tx, a).await;
            }
            return Ok(());
        };
        self.clip_in = None;
        self.clip_in_last = None; // the host's clipboard changed: viewer text is new again
        self.clip_in_guard = None;
        let mut a = self.files.abandon_clip_in();
        match t {
            Clip::Files(paths) => {
                let both = Permissions::CLIP_HOST_TO_VIEWER | Permissions::FILE_HOST_TO_VIEWER;
                if self.clip_files && self.perms.contains(both) {
                    let seq = c.next_seq();
                    a.extend(self.files.offer_clip(seq, paths));
                } else {
                    a.extend(self.files.cancel_clip_out());
                }
            }
            t @ (Clip::Text(_) | Clip::Png(_)) => {
                a.extend(self.files.cancel_clip_out());
                let seq = c.next_seq();
                if self
                    .audit_clip(DataDirection::HostToViewer, t.bytes())
                    .await
                {
                    let conn = self.conn.clone();
                    self.clip_sending = Some(self.tasks.spawn(async move {
                        let _ = rc_transfer::send_clip(&*conn, seq, t).await;
                    }));
                }
            }
        }
        self.flush(tx, a).await
    }

    /// Viewer clipboard (text or image): kept as the newest pending one (see `apply_clip_in`).
    async fn on_clip_in(
        &mut self,
        tx: &mut SendStream,
        t: Option<(u64, Clip)>,
    ) -> Result<(), CloseReason> {
        let Some((seq, t)) = t else {
            return Ok(()); // malformed, oversized or stalled: dropped
        };
        if !self.perms.contains(Permissions::CLIP_VIEWER_TO_HOST) {
            return Ok(());
        }
        if !self.clip.as_mut().is_some_and(|c| c.fresh(seq)) {
            return Ok(()); // no clipboard, or overtaken by a newer change (a late image)
        }
        self.clip_in_guard = None;
        let a = self.files.abandon_clip_in();
        let same = self.clip_in_last.as_ref() == Some(&t);
        self.clip_in = (!same).then_some(t);
        self.flush(tx, a).await
    }

    /// Pending viewer text: applied only while CLIP_VIEWER_TO_HOST is granted, after its audit
    /// record (every applied text has one), at most once per CLIP_IN_MIN_INTERVAL.
    async fn apply_clip_in(&mut self) -> Result<(), CloseReason> {
        let Some(t) = self.clip_in.take() else {
            return Ok(());
        };
        if !self.perms.contains(Permissions::CLIP_VIEWER_TO_HOST) {
            return Ok(()); // revoked while it waited
        }
        self.clip_in_next = Instant::now() + CLIP_IN_MIN_INTERVAL;
        if self
            .audit_clip(DataDirection::ViewerToHost, t.bytes())
            .await
            && let Some(c) = self.clip.as_mut()
            && c.apply(t.clone()).await
        {
            self.clip_in_last = Some(t);
        }
        Ok(())
    }

    fn audit_clip(
        &self,
        direction: DataDirection,
        bytes: usize,
    ) -> impl Future<Output = bool> + Send + use<'a> {
        let ev = AuditEvent::Clipboard {
            session: self.id,
            direction,
            bytes: bytes as u64,
        };
        let sh = self.sh;
        async move { sh.audit(ev).await.is_ok() }
    }

    fn publish(&self) {
        let (id, perms, no_display) = (self.id, self.perms, self.no_display);
        let paused = self.host_paused || self.asking.is_some() || self.secure_paused();
        self.sh.status.send_modify(|s| {
            for i in s.sessions.iter_mut().filter(|i| i.id == id) {
                i.permissions = perms;
                i.input_paused = paused;
                i.no_display = no_display;
                i.sharing_sound = self
                    .audio
                    .as_ref()
                    .is_some_and(|audio| audio.announced.is_some());
            }
        });
    }

    async fn violation(&mut self, detail: &'static str, why: CloseReason) -> CloseReason {
        let ev = AuditEvent::ProtocolViolation {
            peer: self.conn.peer().device_id,
            detail,
        };
        let _ = self.sh.audit(ev).await;
        why
    }
}

/// Ok(None) = no monitor attached (an empty layout counts too).
async fn probe_displays(
    media: &dyn rc_core::MediaBackend,
) -> Result<Option<Vec<DisplayInfo>>, MediaError> {
    match media.displays().await {
        Ok(d) if !d.is_empty() => Ok(Some(d)),
        Ok(_) | Err(MediaError::NoDisplay(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

async fn notice(tx: &mut SendStream, code: u32, text: &str) -> Result<(), CloseReason> {
    let n = rc_proto::Notice {
        code,
        text: text.into(),
    };
    send(tx, Body::Notice(n))
        .await
        .map_err(|_| CloseReason::Network)
}

pub(crate) async fn read_control(
    mut rx: RecvStream,
    tx: mpsc::Sender<Result<Body, CloseReason>>,
) -> RecvStream {
    loop {
        let r = recv(&mut rx, limits::CONTROL_MSG).await.map(|(_, b)| b);
        let end = r.is_err();
        if tx.send(r).await.is_err() || end {
            return rx;
        }
    }
}

async fn read_preface(
    mut s: RecvStream,
    tx: mpsc::Sender<(Result<StreamKind, ProtoError>, RecvStream)>,
) {
    let mut b = [0u8; 4];
    let r = match timeout(limits::HANDSHAKE_TIMEOUT, s.read_exact(&mut b)).await {
        Ok(Ok(_)) => rc_proto::parse_preface(b),
        Ok(Err(e)) => Err(ProtoError::Io(e)),
        Err(_) => Err(ProtoError::Io(std::io::ErrorKind::TimedOut.into())),
    };
    let _ = tx.send((r, s)).await;
}

async fn read_input(
    mut rx: RecvStream,
    gen_: u32,
    tx: mpsc::Sender<(u32, In)>,
    mut revoked: oneshot::Receiver<()>,
) {
    let mut last = 0u64;
    loop {
        let r = tokio::select! {
            r = rc_proto::read_frame(&mut rx, limits::INPUT_MSG) => r,
            _ = &mut revoked => {
                rx.stop(reset_code::REVOKED);
                return;
            }
        };
        let m = match r {
            Ok(Some(b)) => match rc_proto::decode::<rc_proto::InputMsg>(&b) {
                Ok(m) if m.seq <= last => continue, // replayed or reordered: drop (plan §4.2)
                Ok(m) => match rc_proto::input_to_core(&m) {
                    Ok(ev) => {
                        last = m.seq;
                        In::Ev(ev)
                    }
                    Err(_) => In::Bad,
                },
                Err(_) => In::Bad,
            },
            Ok(None) | Err(ProtoError::Io(_)) => In::End,
            Err(_) => In::Bad,
        };
        let end = !matches!(m, In::Ev(_));
        if tx.send((gen_, m)).await.is_err() || end {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn startup_errors_leave_host_status_clear_and_preserve_regrant() {
        for error in [rc_audio::AudioError::Busy, rc_audio::AudioError::NoDevice] {
            let stopping = StoppingAudio {
                task: tokio::spawn(async move { Err(error) }),
                regrant: true,
                started: Instant::now(),
                reported: false,
            };
            let status = crate::audio::tests::host_status();
            assert_eq!(stopping.finish().await, (false, true));
            assert!(status.borrow().last_error.is_none());
        }
    }

    #[tokio::test]
    async fn pending_audio_teardown_defers_only_audio() {
        let (denied, result) = oneshot::channel();
        let now = Instant::now();
        let mut stopping = StoppingAudio {
            task: tokio::spawn(async move { result.await.unwrap() }),
            regrant: false,
            started: now,
            reported: false,
        };
        let held = Permissions::VIEW;
        let requested = held | Permissions::AUDIO | Permissions::FILE_HOST_TO_VIEWER;
        let mut grant = requested;
        defer_audio_grant(Some(&mut stopping), held, &mut grant);
        assert_eq!(grant, requested - Permissions::AUDIO);
        assert!(stopping.regrant);
        assert!(!stopping.task.is_finished());
        assert!(
            stopping
                .stall_notice(now + Duration::from_secs(9))
                .is_none()
        );
        assert!(
            matches!(stopping.stall_notice(now + Duration::from_secs(10)),
            Some(Body::AudioState(s)) if s.generation == 0 && s.status == rc_proto::AudioStatus::NoDevice as i32)
        );
        assert!(
            stopping
                .stall_notice(now + Duration::from_secs(11))
                .is_none()
        );
        assert!(stopping.regrant);

        denied.send(Err(rc_audio::AudioError::Denied)).unwrap();
        assert_eq!(stopping.finish().await, (true, false));
        grant.insert(Permissions::AUDIO);
        defer_audio_grant(None, requested - Permissions::AUDIO, &mut grant);
        assert_eq!(grant, requested);
    }
}
