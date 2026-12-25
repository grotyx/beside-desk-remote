//! Agent side (`besidedesk agent`, SYSTEM in the console session): serves the service's media
//! requests from a local `MediaBackend` until the pipe closes.

use crate::ipc::{self, FromAgent, ToAgent, from_agent, to_agent};
use crate::link::Pipe;
use rc_core::{CursorShape, HostCommand, MediaBackend, PlatformStatus, SessionInfo, VideoCtl};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// More rows than any host has sessions; a broken service cannot grow the banner without bound.
const MAX_BANNER_ROWS: usize = 16;

pub struct Hooks {
    pub clipboard: Option<Arc<dyn rc_core::DropClipboard>>,
    /// Follow the input desktop onto the secure desktop (`rc_capture::set_follow_input_desktop`).
    pub follow: Box<dyn Fn(bool) + Send + Sync>,
    /// Banner rows.
    pub sessions: Box<dyn Fn(Vec<SessionInfo>) + Send + Sync>,
}

/// Runs until the pipe closes, then stops the video, releases held keys and stops following.
/// `platform`: this process's secure-desktop / UIPI state. `commands`: the banner's buttons.
pub async fn serve(
    pipe: impl Pipe,
    media: Arc<dyn MediaBackend>,
    mut platform: watch::Receiver<PlatformStatus>,
    hooks: Hooks,
    mut commands: mpsc::Receiver<HostCommand>,
) {
    let (mut r, mut w) = tokio::io::split(pipe);
    let (out, mut out_rx) = mpsc::channel::<FromAgent>(16);
    // the service learns the state at once (an agent relaunched on the lock screen)
    let first = platform_msg(*platform.borrow_and_update());
    let writer = async move {
        while let Some(m) = out_rx.recv().await {
            if ipc::send(&mut w, &m).await.is_err() {
                return;
            }
        }
    };
    let drop_platform = platform.clone();
    let side = {
        let out = out.clone();
        async move {
            loop {
                let msg = tokio::select! {
                    Ok(()) = platform.changed() => platform_msg(*platform.borrow_and_update()),
                    Some(c) = commands.recv() => {
                        let (session, kind) = match c {
                            HostCommand::PauseInput { session, paused } => (session, if paused { 1 } else { 2 }),
                            HostCommand::EndSession(session) => (session, 3),
                            _ => continue,
                        };
                        let c = ipc::Command { session: session.0.to_vec(), kind };
                        FromAgent { id: 0, msg: Some(from_agent::Msg::Command(c)) }
                    }
                };
                if out.send(msg).await.is_err() {
                    return;
                }
            }
        }
    };
    let mut video: Vec<JoinHandle<()>> = vec![];
    let mut drop = DropState {
        clipboard: hooks.clipboard.clone(),
        platform: drop_platform,
        pending: None,
    };
    let reader = async {
        let _ = out.send(first).await;
        while let Ok(Some(m)) = ipc::recv::<_, ToAgent>(&mut r, ipc::MAX_MSG).await {
            handle(m, &media, &hooks, &out, &mut video, &mut drop).await;
        }
    };
    tokio::select! {
        () = writer => {}
        () = side => {}
        () = reader => {}
    }
    for t in video {
        t.abort();
    }
    let _ = media.video_ctl(VideoCtl::Stop).await;
    let _ = media.release_all().await;
    (hooks.follow)(false);
}

fn platform_msg(p: PlatformStatus) -> FromAgent {
    FromAgent {
        id: 0,
        msg: Some(from_agent::Msg::Platform(ipc::Platform {
            secure_desktop: p.secure_desktop,
            input_blocked: p.input_blocked,
        })),
    }
}

async fn reply(out: &mpsc::Sender<FromAgent>, id: u32, msg: from_agent::Msg) {
    if id != 0 {
        let _ = out.send(FromAgent { id, msg: Some(msg) }).await;
    }
}

async fn handle(
    m: ToAgent,
    media: &Arc<dyn MediaBackend>,
    hooks: &Hooks,
    out: &mpsc::Sender<FromAgent>,
    video: &mut Vec<JoinHandle<()>>,
    drop: &mut DropState,
) {
    let Some(msg) = m.msg else { return };
    match msg {
        to_agent::Msg::Displays(_) => {
            let r = match media.displays().await {
                Ok(d) => from_agent::Msg::Displays(rc_proto::DisplayList {
                    displays: d.iter().map(rc_proto::display_from_core).collect(),
                    ..Default::default()
                }),
                Err(e) => from_agent::Msg::Error(ipc::error_to_wire(&e)),
            };
            reply(out, m.id, r).await;
        }
        to_agent::Msg::StartVideo(s) => {
            for t in video.drain(..) {
                t.abort();
            }
            let Ok(display) = s.display.try_into() else {
                let e = rc_core::MediaError::NoSuchDisplay(rc_core::DisplayId::MAX);
                reply(out, m.id, from_agent::Msg::Error(ipc::error_to_wire(&e))).await;
                return;
            };
            let codec = i32::try_from(s.codec)
                .ok()
                .and_then(rc_proto::codec_from_wire);
            let Some(codec) = codec else {
                let e = rc_core::MediaError::Unavailable("codec not supported".into());
                reply(out, m.id, from_agent::Msg::Error(ipc::error_to_wire(&e))).await;
                return;
            };
            let cfg = rc_core::VideoStart {
                codec,
                display,
                max_width: s.max_width,
                max_height: s.max_height,
                fps: s.fps,
                bitrate_bps: s.bitrate_bps,
            };
            match media.start_video(cfg).await {
                Ok(rx) => {
                    let cursor = media.cursor().await;
                    let has_cursor = cursor.is_some();
                    video.push(tokio::spawn(forward_video(rx, out.clone())));
                    if let Some(c) = cursor {
                        video.push(tokio::spawn(forward_cursor(c, out.clone())));
                    }
                    reply(out, m.id, from_agent::Msg::Started(has_cursor)).await;
                }
                Err(e) if m.id != 0 => {
                    reply(out, m.id, from_agent::Msg::Error(ipc::error_to_wire(&e))).await;
                }
                // a resumed video that cannot start: the service ends the stream
                Err(_) => {
                    let _ = out.send(ended()).await;
                }
            }
        }
        to_agent::Msg::VideoCtl(c) => {
            let ctl = match c.kind {
                1 => VideoCtl::SetRate {
                    bitrate_bps: c.bitrate_bps,
                    fps: c.fps,
                },
                2 => VideoCtl::ForceKeyframe,
                3 => {
                    for t in video.drain(..) {
                        t.abort();
                    }
                    VideoCtl::Stop
                }
                _ => return,
            };
            let _ = media.video_ctl(ctl).await;
        }
        to_agent::Msg::Input(i) => {
            // the host already checked permission, pause and rate; this re-validates the fields
            if let Ok(ev) = rc_proto::input_to_core(&i) {
                if ev == rc_core::InputEvent::ReleaseAll {
                    drop.pending = None;
                }
                let _ = media.inject(ev).await;
            }
        }
        to_agent::Msg::ReleaseAll(_) => {
            drop.pending = None;
            let _ = media.release_all().await;
        }
        to_agent::Msg::Follow(on) => (hooks.follow)(on),
        to_agent::Msg::Sessions(s) => {
            let now = Instant::now();
            let rows = s
                .sessions
                .iter()
                .take(MAX_BANNER_ROWS)
                .filter_map(|s| ipc::session_from_wire(s, now))
                .collect();
            (hooks.sessions)(rows);
        }
        to_agent::Msg::DropClipboardSnapshot(_) => {
            let stamp = if let Some(cb) = hooks
                .clipboard
                .as_ref()
                .filter(|_| m.id != 0 && !drop.platform.borrow().secure_desktop)
            {
                cb.snapshot().await
            } else {
                None
            };
            reply(out, m.id, clipboard_reply(stamp)).await;
        }
        to_agent::Msg::PublishDropFiles(publication) => {
            let stamp = if let (Some(cb), Some(stamp)) = (&hooks.clipboard, publication.expected)
                && m.id != 0
                && !drop.platform.borrow().secure_desktop
                && (1..=rc_proto::limits::CLIP_FILES_MAX_ROOTS).contains(&publication.paths.len())
                && publication
                    .paths
                    .iter()
                    .all(|p| std::path::Path::new(p).is_absolute() && !p.contains('\0'))
            {
                cb.publish(
                    rc_core::DropClipboardStamp {
                        connection: 0,
                        logon: stamp.logon,
                        sequence: stamp.sequence,
                    },
                    publication.paths.into_iter().map(Into::into).collect(),
                )
                .await
            } else {
                None
            };
            reply(out, m.id, clipboard_reply(stamp)).await;
        }
        to_agent::Msg::InputSupported(probe) => {
            let input = media.input_supported().await;
            let r = if probe.capabilities {
                from_agent::Msg::InputCapabilities(ipc::InputCapabilities {
                    input,
                    guarded_drop: input
                        && media.supports_guarded_drop()
                        && hooks.clipboard.is_some(),
                })
            } else {
                from_agent::Msg::Supported(input)
            };
            reply(out, m.id, r).await;
        }
        to_agent::Msg::BeginDrop(req) => {
            let ok = m.id != 0 && drop.begin(&**media, req).await;
            reply(out, m.id, from_agent::Msg::Supported(ok)).await;
        }
        to_agent::Msg::ClickDrop(req) => {
            let ok = m.id != 0 && drop.click(&**media, req).await;
            reply(out, m.id, from_agent::Msg::Supported(ok)).await;
        }
        to_agent::Msg::CancelDrop(token) => {
            if let Some(d) = drop.pending.take_if(|d| d.token == token) {
                media.cancel_drop(d.target, d.activity).await;
            }
        }
        to_agent::Msg::PasteDrop(token) => {
            let ok = m.id != 0 && drop.paste(&**media, token).await;
            reply(out, m.id, from_agent::Msg::Supported(ok)).await;
        }
    }
}

fn clipboard_reply(stamp: Option<rc_core::DropClipboardStamp>) -> from_agent::Msg {
    match stamp {
        Some(s) => from_agent::Msg::DropClipboardStamp(ipc::DropClipboardStamp {
            logon: s.logon,
            sequence: s.sequence,
        }),
        None => from_agent::Msg::Supported(false),
    }
}

/// Only this agent/pipe can consume its pinned window and owner-input snapshot. A new begin
/// supersedes an old one. A late click or paste for a different token leaves the live one alone.
struct PendingDrop {
    token: u64,
    logon: u64,
    at: rc_core::DropPoint,
    target: u64,
    activity: rc_core::PointerActivity,
    clicked: bool,
}

struct DropState {
    clipboard: Option<Arc<dyn rc_core::DropClipboard>>,
    platform: watch::Receiver<PlatformStatus>,
    pending: Option<PendingDrop>,
}

impl DropState {
    async fn begin(&mut self, media: &dyn MediaBackend, req: ipc::DropRequest) -> bool {
        if let Some(d) = self.pending.take() {
            media.cancel_drop(d.target, d.activity).await;
        }
        let Some(at) = req.at.and_then(|p| p.try_into().ok()) else {
            return false;
        };
        if req.token == 0
            || self.platform.borrow_and_update().secure_desktop
            || media.input_suspended()
            || !media.supports_guarded_drop()
        {
            return false;
        }
        let Some(logon) = self.logon().await else {
            return false;
        };
        let Some((target, activity)) = media.begin_drop(at).await else {
            return false;
        };
        self.pending = Some(PendingDrop {
            token: req.token,
            logon,
            at,
            target,
            activity,
            clicked: false,
        });
        true
    }

    async fn logon(&self) -> Option<u64> {
        Some(self.clipboard.as_ref()?.snapshot().await?.logon)
    }

    async fn unchanged(&self, media: &dyn MediaBackend, logon: u64) -> bool {
        // has_changed catches even a transition to the secure desktop and back during staging.
        self.logon().await == Some(logon)
            && !self.platform.has_changed().unwrap_or(true)
            && !media.input_suspended()
    }

    async fn click(&mut self, media: &dyn MediaBackend, req: ipc::DropRequest) -> bool {
        let Some(mut drop) = self.pending.take_if(|d| d.token == req.token) else {
            return false;
        };
        if drop.clicked
            || req.at.and_then(|p| p.try_into().ok()) != Some(drop.at)
            || !self.unchanged(media, drop.logon).await
            || !media.click_drop(drop.at, drop.target, drop.activity).await
        {
            media.cancel_drop(drop.target, drop.activity).await;
            return false;
        }
        drop.clicked = true;
        self.pending = Some(drop);
        true
    }

    async fn paste(&mut self, media: &dyn MediaBackend, token: u64) -> bool {
        let Some(drop) = self.pending.take_if(|d| d.token == token) else {
            return false;
        };
        let ok = drop.clicked
            && self.unchanged(media, drop.logon).await
            && media.paste_drop(drop.target, drop.activity).await;
        if !ok {
            media.cancel_drop(drop.target, drop.activity).await;
        }
        ok
    }
}

fn ended() -> FromAgent {
    FromAgent {
        id: 0,
        msg: Some(from_agent::Msg::VideoEnded(ipc::Empty {})),
    }
}

async fn forward_video(
    mut rx: mpsc::Receiver<rc_core::EncodedPacket>,
    out: mpsc::Sender<FromAgent>,
) {
    while let Some(p) = rx.recv().await {
        let msg = Some(from_agent::Msg::Packet(ipc::packet_to_wire(&p)));
        // awaited: a slow service holds the encoder (drop-before-encode upstream)
        if out.send(FromAgent { id: 0, msg }).await.is_err() {
            return;
        }
    }
    let _ = out.send(ended()).await;
}

async fn forward_cursor(
    mut rx: watch::Receiver<Option<rc_core::CursorState>>,
    out: mpsc::Sender<FromAgent>,
) {
    let mut sent: Option<Arc<CursorShape>> = None;
    loop {
        let cur = rx.borrow_and_update().clone();
        if let Some(c) = cur {
            let new = match (&c.shape, &sent) {
                (Some(a), Some(b)) => !Arc::ptr_eq(a, b) && a != b,
                (Some(_), None) => true,
                (None, _) => false,
            };
            if new {
                sent.clone_from(&c.shape);
            }
            let msg = Some(from_agent::Msg::Cursor(rc_proto::cursor_from_core(&c, new)));
            if out.send(FromAgent { id: 0, msg }).await.is_err() {
                return;
            }
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}
