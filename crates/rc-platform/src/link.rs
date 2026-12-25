//! Service side: `AgentLink` is the host's `MediaBackend` (plan §4.1 "M3 = IPC proxy"). Capture,
//! encode and input run in the SYSTEM agent in the console session; this end launches it on
//! demand, relaunches it (crash, new console session) with backoff, resumes the running video on
//! the new agent, and stops it once no session has needed it for `IDLE_STOP`.

use crate::ipc::{self, FromAgent, ToAgent, from_agent, to_agent};
use rc_core::{
    CursorShape, CursorState, DisplayInfo, EncodedPacket, HostCommand, HostStatus, InputError,
    InputEvent, MediaBackend, MediaError, PlatformStatus, SessionId, VideoCtl, VideoStart,
};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::time::{Instant, timeout};

/// Agent start + pipe connect + PID check.
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(15);
const ENQUEUE_TIMEOUT: Duration = Duration::from_secs(3);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// An agent that lived this long resets the relaunch backoff.
const STABLE: Duration = Duration::from_secs(30);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// No session and no media call for this long: the agent (and its banner) goes.
const IDLE_STOP: Duration = Duration::from_secs(10);

pub trait Pipe: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Pipe for T {}

/// Starts the agent process (Windows: `win::Launcher`; tests: an in-process agent).
#[async_trait::async_trait]
pub trait Launcher: Send + Sync + 'static {
    /// Starts the agent in the active console session; returns its verified pipe.
    async fn launch(&self) -> io::Result<Box<dyn Pipe>>;
    /// The running agent is still the right one (alive, in the active console session).
    fn current(&self) -> bool;
    /// Ends the agent (it also exits when its pipe closes).
    fn stop(&self);
}

/// Wait after `failures` quick crashes or failed launches in a row: the first retry is
/// immediate, then 0.5 s doubling, at most 30 s.
pub fn backoff(failures: u32) -> Duration {
    match failures {
        0 | 1 => Duration::ZERO,
        n => (Duration::from_millis(500) * (1 << (n - 2).min(6))).min(BACKOFF_MAX),
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Video {
    start: VideoStart,
    packets: mpsc::Sender<EncodedPacket>,
    cursor: watch::Sender<Option<CursorState>>,
    has_cursor: bool,
    shape: Option<Arc<CursorShape>>,
    /// A frame was dropped (the host's queue was full): drop up to the next keyframe.
    need_key: bool,
    /// That keyframe was asked of the agent (asked once there is room again: no keyframe storm).
    key_asked: bool,
}

/// State the pipe task and the MediaBackend calls share.
struct Shared {
    video: Mutex<Option<Video>>,
    follow: AtomicBool,
    commands: OnceLock<mpsc::Sender<HostCommand>>,
    on_platform: Box<dyn Fn(PlatformStatus) + Send + Sync>,
}

/// Requests waiting for this agent's reply (per agent: an old pipe ending fails only its own).
type Pending = Arc<Mutex<HashMap<u32, oneshot::Sender<from_agent::Msg>>>>;

#[derive(Clone)]
struct Chan {
    tx: mpsc::Sender<ToAgent>,
    pending: Pending,
    guarded_drop: Arc<Mutex<Option<bool>>>,
    generation: u64,
}

struct Conn {
    ch: Chan,
    since: Instant,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct State {
    conn: Option<Conn>,
    failures: u32,
    next_try: Option<Instant>,
}

type TimeoutNotice = Box<dyn Fn(&str) + Send + Sync>;

pub struct AgentLink {
    launcher: Box<dyn Launcher>,
    st: tokio::sync::Mutex<State>,
    sh: Arc<Shared>,
    next_id: AtomicU32,
    next_token: AtomicU64,
    last_use: Mutex<Instant>,
    sas: Option<Box<dyn Fn() -> Result<(), String> + Send + Sync>>,
    on_timeout: OnceLock<TimeoutNotice>,
}

impl AgentLink {
    /// `on_platform`: the agent's secure-desktop / UIPI state (the service writes it into its own
    /// `rc_core::platform_status()`). `sas`: Ctrl+Alt+Del (SendSAS), None = not available.
    pub fn new(
        launcher: Box<dyn Launcher>,
        on_platform: Box<dyn Fn(PlatformStatus) + Send + Sync>,
        sas: Option<Box<dyn Fn() -> Result<(), String> + Send + Sync>>,
    ) -> Self {
        Self {
            launcher,
            st: tokio::sync::Mutex::default(),
            sh: Arc::new(Shared {
                video: Mutex::default(),
                follow: AtomicBool::new(false),
                commands: OnceLock::new(),
                on_platform,
            }),
            next_id: AtomicU32::new(1),
            next_token: AtomicU64::new(1),
            last_use: Mutex::new(Instant::now()),
            sas,
            on_timeout: OnceLock::new(),
        }
    }

    /// Where the banner's buttons go (the host's command channel, set once the host runs).
    pub fn set_commands(&self, tx: mpsc::Sender<HostCommand>) {
        let _ = self.sh.commands.set(tx);
    }

    pub fn queue_depths(&self) -> Option<(usize, usize)> {
        let st = self.st.try_lock().ok()?;
        let ch = &st.conn.as_ref()?.ch;
        let tx = &ch.tx;
        let pending = ch.pending.try_lock().ok()?;
        Some((tx.max_capacity() - tx.capacity(), pending.len()))
    }

    pub fn on_timeout(&self, notify: impl Fn(&str) + Send + Sync + 'static) {
        let _ = self.on_timeout.set(Box::new(notify));
    }

    async fn retire(&self, conn: Conn) {
        self.launcher.stop();
        conn.task.abort();
        lock(&conn.ch.pending).clear();
        let _ = conn.task.await;
    }

    async fn recycle(&self, ch: &Chan, why: &str) {
        let mut st = self.st.lock().await;
        if st
            .conn
            .as_ref()
            .is_some_and(|c| c.ch.generation == ch.generation)
        {
            let conn = st.conn.take().expect("matching connection");
            self.retire(conn).await;
            lock(&self.sh.video).take();
            st.failures += 1;
            st.next_try = Some(Instant::now() + backoff(st.failures));
            if let Some(notify) = self.on_timeout.get() {
                notify(why);
            }
        }
    }

    async fn enqueue(&self, ch: &Chan, msg: ToAgent) -> Result<(), MediaError> {
        match timeout(ENQUEUE_TIMEOUT, ch.tx.send(msg)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(MediaError::Os("BesideDesk agent gone".into())),
            Err(_) => {
                let why = "BesideDesk agent pipe enqueue timed out";
                self.recycle(ch, why).await;
                Err(MediaError::Os(why.into()))
            }
        }
    }

    fn token(&self) -> Option<u64> {
        self.next_token
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .ok()
    }
    /// Connected pipe, launching (or relaunching) the agent if needed.
    async fn conn(&self) -> Result<Chan, MediaError> {
        *lock(&self.last_use) = Instant::now();
        let mut st = self.st.lock().await;
        let now = Instant::now();
        if let Some(c) = &st.conn {
            if !c.ch.tx.is_closed() && self.launcher.current() {
                return Ok(c.ch.clone());
            }
            // crashed, or the console session changed: relaunch, backing off a crash loop
            st.failures = if now - c.since < STABLE {
                st.failures + 1
            } else {
                0
            };
            st.next_try = Some(now + backoff(st.failures));
            let conn = st.conn.take().expect("existing connection");
            self.retire(conn).await;
        }
        if st.next_try.is_some_and(|t| now < t) {
            return Err(MediaError::Unavailable(
                "the BesideDesk agent is restarting".into(),
            ));
        }
        let generation = self
            .token()
            .ok_or_else(|| MediaError::Os("agent generation exhausted".into()))?;
        let pipe = match timeout(LAUNCH_TIMEOUT, self.launcher.launch()).await {
            Ok(Ok(p)) => p,
            r => {
                self.launcher.stop();
                st.failures += 1;
                st.next_try = Some(Instant::now() + backoff(st.failures));
                let why = match r {
                    Ok(Err(e)) => e.to_string(),
                    _ => "no answer".into(),
                };
                return Err(MediaError::Unavailable(format!("BesideDesk agent: {why}")));
            }
        };
        let (tx, rx) = mpsc::channel(16);
        let pending = Pending::default();
        let agent_tx = tx.downgrade(); // weak: the pipe still ends when the link drops its sender
        let task = tokio::spawn(pipe_task(
            pipe,
            rx,
            agent_tx,
            self.sh.clone(),
            pending.clone(),
        ));
        // a new agent picks up where the old one stopped: follow flag, running video
        let follow = self.sh.follow.load(Ordering::SeqCst);
        let mut resume = vec![to_agent::Msg::Follow(follow)];
        if let Some(v) = lock(&self.sh.video)
            .as_ref()
            .filter(|v| !v.packets.is_closed())
        {
            resume.push(to_agent::Msg::StartVideo(start_to_wire(&v.start)));
        }
        for msg in resume {
            let _ = tx.try_send(ToAgent {
                id: 0,
                msg: Some(msg),
            });
        }
        let ch = Chan {
            generation,
            tx,
            pending,
            guarded_drop: Arc::default(),
        };
        st.conn = Some(Conn {
            ch: ch.clone(),
            since: Instant::now(),
            task,
        });
        Ok(ch)
    }

    /// The live pipe, without launching anything.
    async fn connected(&self) -> Option<Chan> {
        let st = self.st.lock().await;
        st.conn
            .as_ref()
            .map(|c| c.ch.clone())
            .filter(|c| !c.tx.is_closed())
    }

    async fn tell(&self, msg: to_agent::Msg) -> Result<(), MediaError> {
        let ch = self.conn().await?;
        self.enqueue(
            &ch,
            ToAgent {
                id: 0,
                msg: Some(msg),
            },
        )
        .await
    }

    async fn request(&self, msg: to_agent::Msg) -> Result<from_agent::Msg, MediaError> {
        let ch = self.conn().await?;
        self.request_on(ch, msg).await
    }

    async fn request_on(
        &self,
        ch: Chan,
        msg: to_agent::Msg,
    ) -> Result<from_agent::Msg, MediaError> {
        let id = loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                break id;
            }
        };
        let (rtx, rrx) = oneshot::channel();
        lock(&ch.pending).insert(id, rtx);
        struct RemovePending<'a>(&'a Pending, u32);
        impl Drop for RemovePending<'_> {
            fn drop(&mut self) {
                lock(self.0).remove(&self.1);
            }
        }
        let _pending = RemovePending(&ch.pending, id);
        self.enqueue(&ch, ToAgent { id, msg: Some(msg) }).await?;
        match timeout(REPLY_TIMEOUT, rrx).await {
            Ok(Ok(msg)) => Ok(msg),
            Ok(Err(_)) => Err(MediaError::Os("BesideDesk agent gone".into())),
            Err(_) => {
                let why = "BesideDesk agent did not answer";
                self.recycle(&ch, why).await;
                Err(MediaError::Os(why.into()))
            }
        }
    }

    async fn probe_input(&self, ch: &Chan) -> bool {
        let m = to_agent::Msg::InputSupported(ipc::InputProbe { capabilities: true });
        let (input, drop) = match self.request_on(ch.clone(), m).await {
            Ok(from_agent::Msg::InputCapabilities(caps)) => (caps.input, caps.guarded_drop),
            Ok(from_agent::Msg::Supported(input)) => (input, false),
            _ => (false, false),
        };
        *lock(&ch.guarded_drop) = Some(input && drop);
        input
    }

    /// Guarded requests are never replayed on relaunch. A newly launched agent also lacks the
    /// original token if the console changes between the liveness check and its reply.
    async fn guarded_channel(&self) -> Option<Chan> {
        let ch = {
            let st = self.st.lock().await;
            let ch = &st.conn.as_ref()?.ch;
            if ch.tx.is_closed() || !self.launcher.current() {
                return None;
            }
            ch.clone()
        };
        // The supervisor can resume a live host session on a fresh agent. Probe that agent
        // before accepting new drops; it will reject any token or clipboard stamp from the old pipe.
        if lock(&ch.guarded_drop).is_none() {
            self.probe_input(&ch).await;
        }
        let capable = *lock(&ch.guarded_drop) == Some(true);
        capable.then_some(ch)
    }

    async fn guarded_request(&self, msg: to_agent::Msg) -> bool {
        let Some(ch) = self.guarded_channel().await else {
            return false;
        };
        matches!(
            self.request_on(ch, msg).await,
            Ok(from_agent::Msg::Supported(true))
        )
    }

    /// Stops the agent (no session needs it). The next media call starts a new one.
    pub async fn stop(&self) {
        let mut st = self.st.lock().await;
        if let Some(conn) = st.conn.take() {
            self.retire(conn).await;
        } else {
            // Launch may have spawned the process before a cancelled pipe connection.
            self.launcher.stop();
        }
        st.failures = 0;
        st.next_try = None;
    }

    /// Service loop: the host's sessions go to the agent's banner (every second, so a relaunched
    /// agent shows them again), the agent is kept up while a session runs, and stopped when idle.
    /// `wake`: console session changes (WTS notifications) re-check at once.
    pub async fn supervise(
        self: Arc<Self>,
        mut status: watch::Receiver<HostStatus>,
        wake: Arc<Notify>,
    ) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            let sessions = status.borrow_and_update().sessions.clone();
            if sessions.is_empty() {
                let idle = lock(&self.last_use).elapsed() > IDLE_STOP;
                if idle && self.connected().await.is_some() {
                    self.stop().await;
                }
            } else if let Ok(ch) = self.conn().await {
                let now = std::time::Instant::now();
                let rows = sessions
                    .iter()
                    .map(|s| ipc::session_to_wire(s, now))
                    .collect();
                let msg = to_agent::Msg::Sessions(ipc::Sessions { sessions: rows });
                let _ = self
                    .enqueue(
                        &ch,
                        ToAgent {
                            id: 0,
                            msg: Some(msg),
                        },
                    )
                    .await;
            }
            tokio::select! {
                r = status.changed() => if r.is_err() { return },
                _ = tick.tick() => {}
                () = wake.notified() => {}
            }
        }
    }
}

fn start_to_wire(s: &VideoStart) -> ipc::StartVideo {
    ipc::StartVideo {
        display: s.display.into(),
        max_width: s.max_width,
        max_height: s.max_height,
        fps: s.fps,
        bitrate_bps: s.bitrate_bps,
        codec: s.codec as u32,
    }
}

/// Owns the pipe: writes queued messages, reads replies, frames, platform state, cursor, banner
/// buttons. Ends with the pipe; pending requests then fail at once.
async fn pipe_task(
    pipe: Box<dyn Pipe>,
    mut rx: mpsc::Receiver<ToAgent>,
    agent_tx: mpsc::WeakSender<ToAgent>,
    sh: Arc<Shared>,
    pending: Pending,
) {
    let (mut r, mut w) = tokio::io::split(pipe);
    {
        let writer = async {
            while let Some(m) = rx.recv().await {
                if ipc::send(&mut w, &m).await.is_err() {
                    return;
                }
            }
        };
        let reader = async {
            while let Ok(Some(m)) = ipc::recv::<_, FromAgent>(&mut r, ipc::MAX_MSG).await {
                on_msg(&sh, &pending, &agent_tx, m).await;
            }
        };
        tokio::select! {
            () = writer => {}
            () = reader => {}
        }
    }
    lock(&pending).clear();
    drop(rx); // only now does `conn()` see the pipe closed
}

async fn on_msg(
    sh: &Shared,
    pending: &Pending,
    agent_tx: &mpsc::WeakSender<ToAgent>,
    m: FromAgent,
) {
    let Some(msg) = m.msg else { return };
    if m.id != 0 {
        if let Some(tx) = lock(pending).remove(&m.id) {
            let _ = tx.send(msg);
        }
        return;
    }
    match msg {
        from_agent::Msg::Packet(p) => {
            let mut g = lock(&sh.video);
            if let (Some(v), Some(p)) = (g.as_mut(), ipc::packet_from_wire(p)) {
                video_packet(v, p, agent_tx);
            }
        }
        from_agent::Msg::VideoEnded(_) => {
            lock(&sh.video).take();
        }
        from_agent::Msg::Platform(p) => (sh.on_platform)(PlatformStatus {
            secure_desktop: p.secure_desktop,
            input_blocked: p.input_blocked,
        }),
        from_agent::Msg::Cursor(c) => {
            let mut g = lock(&sh.video);
            if let Some(v) = g.as_mut().filter(|v| v.has_cursor)
                && let Ok(state) = rc_proto::cursor_to_core(&c, v.shape.as_ref())
            {
                v.shape.clone_from(&state.shape);
                v.cursor.send_replace(Some(state));
            }
        }
        from_agent::Msg::Command(c) => {
            let (Ok(id), Some(tx)) = (
                <[u8; 16]>::try_from(c.session.as_slice()),
                sh.commands.get(),
            ) else {
                return;
            };
            let session = SessionId(id);
            // the banner may pause control or end a session; nothing else (no files, no settings)
            let cmd = match c.kind {
                1 | 2 => HostCommand::PauseInput {
                    session,
                    paused: c.kind == 1,
                },
                3 => HostCommand::EndSession(session),
                _ => return,
            };
            let _ = tx.send(cmd).await;
        }
        _ => {}
    }
}

/// A frame into the host's queue without waiting: replies, platform state and the cursor share
/// this pipe, so a full queue (slow network) must not hold them up (F-WIN). A full queue drops
/// frames up to the next keyframe, asked of the agent once the queue has room again.
fn video_packet(v: &mut Video, p: EncodedPacket, agent_tx: &mpsc::WeakSender<ToAgent>) {
    if v.need_key && !p.keyframe {
        if !v.key_asked && v.packets.capacity() > 0 {
            let ctl = ipc::VideoCtl {
                kind: 2, // ForceKeyframe
                ..Default::default()
            };
            let m = ToAgent {
                id: 0,
                msg: Some(to_agent::Msg::VideoCtl(ctl)),
            };
            v.key_asked = agent_tx.upgrade().is_some_and(|tx| tx.try_send(m).is_ok());
        }
        return;
    }
    match v.packets.try_send(p) {
        Ok(()) => v.need_key = false,
        Err(mpsc::error::TrySendError::Full(_)) => (v.need_key, v.key_asked) = (true, false),
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

fn reply_error(m: from_agent::Msg) -> MediaError {
    match m {
        from_agent::Msg::Error(e) => ipc::error_from_wire(&e),
        _ => MediaError::Os("BesideDesk agent: unexpected reply".into()),
    }
}

impl rc_core::Clipboard for AgentLink {
    fn get_text(&self) -> Option<String> {
        None
    }
    fn set_text(&self, _text: &str) -> bool {
        false
    }
    fn supports_files(&self) -> bool {
        self.supports_guarded_drop()
    }
    fn drop_only(&self) -> Option<&dyn rc_core::DropClipboard> {
        Some(self)
    }
}

#[async_trait::async_trait]
impl rc_core::DropClipboard for AgentLink {
    async fn snapshot(&self) -> Option<rc_core::DropClipboardStamp> {
        let ch = self.guarded_channel().await?;
        let connection = ch.generation;
        let msg = to_agent::Msg::DropClipboardSnapshot(ipc::Empty {});
        let from_agent::Msg::DropClipboardStamp(stamp) = self.request_on(ch, msg).await.ok()?
        else {
            return None;
        };
        Some(rc_core::DropClipboardStamp {
            connection,
            logon: stamp.logon,
            sequence: stamp.sequence,
        })
    }

    async fn publish(
        &self,
        expected: rc_core::DropClipboardStamp,
        paths: Vec<std::path::PathBuf>,
    ) -> Option<rc_core::DropClipboardStamp> {
        use prost::Message;
        let ch = self.guarded_channel().await?;
        if ch.generation != expected.connection
            || !(1..=rc_proto::limits::CLIP_FILES_MAX_ROOTS).contains(&paths.len())
        {
            return None;
        }
        let paths = paths
            .into_iter()
            .map(|p| p.into_os_string().into_string().ok())
            .collect::<Option<Vec<_>>>()?;
        let publication = ipc::PublishDropFiles {
            expected: Some(ipc::DropClipboardStamp {
                logon: expected.logon,
                sequence: expected.sequence,
            }),
            paths,
        };
        if publication.encoded_len() + 32 > ipc::MAX_MSG {
            return None;
        }
        let msg = to_agent::Msg::PublishDropFiles(publication);
        let from_agent::Msg::DropClipboardStamp(stamp) = self.request_on(ch, msg).await.ok()?
        else {
            return None;
        };
        (stamp.logon == expected.logon).then_some(rc_core::DropClipboardStamp {
            sequence: stamp.sequence,
            ..expected
        })
    }

    fn grant_stage_read(&self, path: &std::path::Path, logon: u64) -> bool {
        #[cfg(windows)]
        {
            crate::win::grant_drop_stage_read(path, logon)
        }
        #[cfg(not(windows))]
        {
            let _ = (path, logon);
            false
        }
    }
}

#[async_trait::async_trait]
impl MediaBackend for AgentLink {
    fn service_clipboard(self: Arc<Self>) -> Option<Arc<dyn rc_core::Clipboard>> {
        Some(self)
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>, MediaError> {
        match self.request(to_agent::Msg::Displays(ipc::Empty {})).await? {
            from_agent::Msg::Displays(l) => l
                .displays
                .iter()
                .take(rc_proto::limits::MAX_DISPLAYS)
                .map(|d| rc_proto::display_to_core(d).map_err(|e| MediaError::Os(e.to_string())))
                .collect(),
            m => Err(reply_error(m)),
        }
    }

    async fn start_video(
        &self,
        cfg: VideoStart,
    ) -> Result<mpsc::Receiver<EncodedPacket>, MediaError> {
        let (packets, rx) = mpsc::channel(rc_proto::limits::VIDEO_IN_FLIGHT);
        let (cursor, _) = watch::channel(None);
        // in place before the request: the first frames may beat the reply
        *lock(&self.sh.video) = Some(Video {
            start: cfg,
            packets,
            cursor,
            has_cursor: false,
            shape: None,
            need_key: false,
            key_asked: false,
        });
        match self
            .request(to_agent::Msg::StartVideo(start_to_wire(&cfg)))
            .await
        {
            Ok(from_agent::Msg::Started(has_cursor)) => {
                if let Some(v) = lock(&self.sh.video).as_mut() {
                    v.has_cursor = has_cursor;
                }
                Ok(rx)
            }
            r => {
                lock(&self.sh.video).take();
                Err(r.map_or_else(|e| e, reply_error))
            }
        }
    }

    async fn video_ctl(&self, ctl: VideoCtl) -> Result<(), MediaError> {
        let m = match ctl {
            VideoCtl::SetRate { bitrate_bps, fps } => {
                // a relaunched agent resumes at the current rate
                if let Some(v) = lock(&self.sh.video).as_mut() {
                    (v.start.bitrate_bps, v.start.fps) = (bitrate_bps, fps);
                }
                ipc::VideoCtl {
                    kind: 1,
                    bitrate_bps,
                    fps,
                }
            }
            VideoCtl::ForceKeyframe => ipc::VideoCtl {
                kind: 2,
                ..Default::default()
            },
            VideoCtl::Stop => {
                lock(&self.sh.video).take();
                ipc::VideoCtl {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        // no agent = no video to control (a relaunch resumes it with the last settings)
        if let Some(ch) = self.connected().await {
            let msg = Some(to_agent::Msg::VideoCtl(m));
            return self.enqueue(&ch, ToAgent { id: 0, msg }).await;
        }
        Ok(())
    }

    async fn inject(&self, ev: InputEvent) -> Result<(), InputError> {
        let m = to_agent::Msg::Input(rc_proto::input_from_core(&ev, 0));
        self.tell(m)
            .await
            .map_err(|e| InputError::Unavailable(e.to_string()))
    }

    async fn release_all(&self) -> Result<(), InputError> {
        // no agent = nothing is held
        if let Some(ch) = self.connected().await {
            let m = to_agent::Msg::ReleaseAll(ipc::Empty {});
            let _ = self
                .enqueue(
                    &ch,
                    ToAgent {
                        id: 0,
                        msg: Some(m),
                    },
                )
                .await;
        }
        Ok(())
    }

    async fn input_supported(&self) -> bool {
        let Ok(ch) = self.conn().await else {
            return false;
        };
        self.probe_input(&ch).await
    }

    fn supports_guarded_drop(&self) -> bool {
        self.st.try_lock().ok().is_some_and(|st| {
            st.conn.as_ref().is_some_and(|c| {
                *lock(&c.ch.guarded_drop) == Some(true)
                    && !c.ch.tx.is_closed()
                    && self.launcher.current()
            })
        })
    }

    async fn cancel_drop(&self, token: u64, _: rc_core::PointerActivity) {
        if let Some(ch) = self.connected().await {
            let msg = Some(to_agent::Msg::CancelDrop(token));
            let _ = self.enqueue(&ch, ToAgent { id: 0, msg }).await;
        }
    }
    async fn begin_drop(&self, at: rc_core::DropPoint) -> Option<(u64, rc_core::PointerActivity)> {
        let token = self.token()?;
        let req = ipc::DropRequest {
            token,
            at: Some(at.into()),
        };
        self.guarded_request(to_agent::Msg::BeginDrop(req))
            .await
            .then_some((
                token,
                rc_core::PointerActivity {
                    serial: token,
                    at: Some(at),
                },
            ))
    }

    async fn click_drop(
        &self,
        at: rc_core::DropPoint,
        token: u64,
        activity: rc_core::PointerActivity,
    ) -> bool {
        activity.serial == token
            && activity.at == Some(at)
            && self
                .guarded_request(to_agent::Msg::ClickDrop(ipc::DropRequest {
                    token,
                    at: Some(at.into()),
                }))
                .await
    }

    async fn paste_drop(&self, token: u64, activity: rc_core::PointerActivity) -> bool {
        activity.serial == token && self.guarded_request(to_agent::Msg::PasteDrop(token)).await
    }

    async fn cursor(&self) -> Option<watch::Receiver<Option<CursorState>>> {
        let g = lock(&self.sh.video);
        g.as_ref()
            .filter(|v| v.has_cursor)
            .map(|v| v.cursor.subscribe())
    }

    async fn secure_desktop(&self, follow: bool) -> bool {
        self.sh.follow.store(follow, Ordering::SeqCst);
        if let Some(ch) = self.connected().await {
            let m = to_agent::Msg::Follow(follow);
            let _ = self
                .enqueue(
                    &ch,
                    ToAgent {
                        id: 0,
                        msg: Some(m),
                    },
                )
                .await;
        }
        follow
    }

    fn secure_sessions_only(&self) -> bool {
        true // the agent injects as SYSTEM
    }

    async fn send_sas(&self) -> Result<(), InputError> {
        match &self.sas {
            Some(f) => f().map_err(InputError::Os),
            None => Err(InputError::Unavailable(
                "Ctrl+Alt+Del is not available".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct WedgedPipe(Mutex<Option<tokio::io::DuplexStream>>, AtomicUsize);

    #[async_trait::async_trait]
    impl Launcher for Arc<WedgedPipe> {
        async fn launch(&self) -> io::Result<Box<dyn Pipe>> {
            let (service, agent) = tokio::io::duplex(1);
            *lock(&self.0) = Some(agent);
            Ok(Box::new(service))
        }
        fn current(&self) -> bool {
            lock(&self.0).is_some()
        }
        fn stop(&self) {
            lock(&self.0).take();
            self.1.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn stop_also_reaps_an_agent_whose_pipe_never_connected() {
        let launcher = Arc::new(WedgedPipe::default());
        let _pipe = launcher.launch().await.unwrap();
        let link = AgentLink::new(Box::new(launcher.clone()), Box::new(|_| {}), None);
        link.stop().await;
        assert!(!launcher.current());
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_pipe_recycles_and_notifies_once() {
        let launcher = Arc::new(WedgedPipe::default());
        let link = AgentLink::new(Box::new(launcher.clone()), Box::new(|_| {}), None);
        let notified = Arc::new(AtomicUsize::new(0));
        let count = notified.clone();
        link.on_timeout(move |_| {
            count.fetch_add(1, Ordering::Relaxed);
        });
        let ch = link.conn().await.unwrap();
        let stalled = async {
            for _ in 0..20 {
                link.enqueue(
                    &ch,
                    ToAgent {
                        id: 0,
                        msg: Some(to_agent::Msg::Follow(false)),
                    },
                )
                .await?;
            }
            Ok::<(), MediaError>(())
        };
        let result = timeout(ENQUEUE_TIMEOUT * 2, stalled).await.unwrap();
        assert!(result.is_err());
        assert_eq!(launcher.1.load(Ordering::Relaxed), 1);
        assert_eq!(notified.load(Ordering::Relaxed), 1);
        assert_ne!(link.conn().await.unwrap().generation, ch.generation);
    }
}
