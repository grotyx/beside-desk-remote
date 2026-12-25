//! B6-SECDESK: service ⇄ agent proxy over an in-memory pipe (the Windows pipe is the only part
//! not covered here).

use rc_core::{
    Codec, DisplayInfo, EncodedPacket, HostCommand, InputError, InputEvent, MediaBackend,
    MediaError, PlatformStatus, SessionId, VideoCtl, VideoStart,
};
use rc_platform::agent::{self, Hooks};
use rc_platform::link::backoff;
use rc_platform::{AgentLink, Launcher, Pipe};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

#[derive(Default)]
struct Fake {
    guarded: AtomicBool,
    activity: AtomicU32,
    foreground: AtomicU32,
    clicks: AtomicU32,
    pastes: AtomicU32,
    clipboard: AtomicU32,
    logon_offset: AtomicU32,
    published: Mutex<Vec<std::path::PathBuf>>,
    starts: AtomicU32,
    released: AtomicU32,
    /// ForceKeyframe requests
    keys: AtomicU32,
    injected: Mutex<Vec<InputEvent>>,
    video: Mutex<Option<mpsc::Sender<EncodedPacket>>>,
}

#[async_trait::async_trait]
impl rc_core::DropClipboard for Fake {
    async fn snapshot(&self) -> Option<rc_core::DropClipboardStamp> {
        Some(rc_core::DropClipboardStamp {
            connection: 0,
            logon: 5000 + u64::from(self.logon_offset.load(Ordering::SeqCst)),
            sequence: self.clipboard.load(Ordering::SeqCst),
        })
    }
    async fn publish(
        &self,
        stamp: rc_core::DropClipboardStamp,
        paths: Vec<std::path::PathBuf>,
    ) -> Option<rc_core::DropClipboardStamp> {
        if stamp != self.snapshot().await? {
            return None;
        }
        *self.published.lock().unwrap() = paths;
        self.clipboard.fetch_add(1, Ordering::SeqCst);
        self.snapshot().await
    }
    fn grant_stage_read(&self, _: &std::path::Path, _: u64) -> bool {
        false
    }
}
#[async_trait::async_trait]
impl MediaBackend for Fake {
    fn supports_guarded_drop(&self) -> bool {
        self.guarded.load(Ordering::SeqCst)
    }
    async fn begin_drop(&self, at: rc_core::DropPoint) -> Option<(u64, rc_core::PointerActivity)> {
        Some((
            123,
            rc_core::PointerActivity {
                serial: self.activity.load(Ordering::SeqCst).into(),
                at: Some(at),
            },
        ))
    }
    async fn click_drop(
        &self,
        at: rc_core::DropPoint,
        target: u64,
        activity: rc_core::PointerActivity,
    ) -> bool {
        if activity.at != Some(at)
            || activity.serial != u64::from(self.activity.load(Ordering::SeqCst))
            || target != 123
        {
            return false;
        }
        self.clicks.fetch_add(1, Ordering::SeqCst);
        true
    }
    async fn paste_drop(&self, target: u64, activity: rc_core::PointerActivity) -> bool {
        if activity.serial != u64::from(self.activity.load(Ordering::SeqCst))
            || target != u64::from(self.foreground.load(Ordering::SeqCst))
        {
            return false;
        }
        self.pastes.fetch_add(1, Ordering::SeqCst);
        true
    }
    async fn displays(&self) -> Result<Vec<DisplayInfo>, MediaError> {
        Ok(vec![DisplayInfo {
            id: 0,
            width: 1920,
            height: 1080,
            x: 0,
            y: 0,
            scale_milli: 1000,
            primary: true,
        }])
    }
    async fn start_video(
        &self,
        cfg: VideoStart,
    ) -> Result<mpsc::Receiver<EncodedPacket>, MediaError> {
        if cfg.display != 0 {
            return Err(MediaError::NoSuchDisplay(cfg.display));
        }
        self.starts.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(4);
        *self.video.lock().unwrap() = Some(tx);
        Ok(rx)
    }
    async fn video_ctl(&self, ctl: VideoCtl) -> Result<(), MediaError> {
        match ctl {
            VideoCtl::Stop => drop(self.video.lock().unwrap().take()),
            VideoCtl::ForceKeyframe => drop(self.keys.fetch_add(1, Ordering::SeqCst)),
            VideoCtl::SetRate { .. } => {}
        }
        Ok(())
    }
    async fn inject(&self, ev: InputEvent) -> Result<(), InputError> {
        self.injected.lock().unwrap().push(ev);
        Ok(())
    }
    async fn release_all(&self) -> Result<(), InputError> {
        self.released.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Starts `agent::serve` in-process; `kill` simulates a crash.
#[derive(Default)]
struct Agents {
    media: Arc<Fake>,
    launches: AtomicU32,
    fail: AtomicBool,
    alive: AtomicBool,
    task: Mutex<Option<JoinHandle<()>>>,
    follow: Arc<Mutex<Vec<bool>>>,
    rows: Arc<Mutex<usize>>,
    platform: Mutex<Option<watch::Sender<PlatformStatus>>>,
    banner: Mutex<Option<mpsc::Sender<HostCommand>>>,
}

impl Agents {
    fn kill(&self) {
        self.alive.store(false, Ordering::SeqCst);
        if let Some(t) = self.task.lock().unwrap().take() {
            t.abort();
        }
    }
}

struct L(Arc<Agents>);

#[async_trait::async_trait]
impl Launcher for L {
    async fn launch(&self) -> io::Result<Box<dyn Pipe>> {
        let a = &self.0;
        a.launches.fetch_add(1, Ordering::SeqCst);
        if a.fail.load(Ordering::SeqCst) {
            return Err(io::Error::other("no console session"));
        }
        let (svc, agt) = tokio::io::duplex(1 << 16);
        let (ptx, prx) = watch::channel(PlatformStatus::default());
        let (btx, brx) = mpsc::channel(4);
        *a.platform.lock().unwrap() = Some(ptx);
        *a.banner.lock().unwrap() = Some(btx);
        let (f, r) = (a.follow.clone(), a.rows.clone());
        let hooks = Hooks {
            clipboard: Some(a.media.clone()),
            follow: Box::new(move |on| f.lock().unwrap().push(on)),
            sessions: Box::new(move |v| *r.lock().unwrap() = v.len()),
        };
        let media: Arc<dyn MediaBackend> = a.media.clone();
        *a.task.lock().unwrap() = Some(tokio::spawn(agent::serve(agt, media, prx, hooks, brx)));
        a.alive.store(true, Ordering::SeqCst);
        Ok(Box::new(svc))
    }
    fn current(&self) -> bool {
        self.0.alive.load(Ordering::SeqCst)
    }
    fn stop(&self) {
        self.0.kill();
    }
}

async fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..1000 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("timed out waiting for {what}");
}

fn start(display: u8) -> VideoStart {
    VideoStart {
        codec: rc_core::Codec::Vp9,
        display,
        max_width: 1920,
        max_height: 1080,
        fps: 30,
        bitrate_bps: 4_000_000,
    }
}

fn packet(seq: u64) -> EncodedPacket {
    EncodedPacket {
        display: 0,
        codec: Codec::H264,
        seq,
        config_epoch: 0,
        capture_ts_us: seq * 1000,
        keyframe: seq == 0,
        width: 1920,
        height: 1080,
        data: bytes::Bytes::from(vec![seq as u8; 8]),
    }
}

async fn push(a: &Agents, seq: u64) {
    push_packet(a, packet(seq)).await;
}

async fn push_packet(a: &Agents, p: EncodedPacket) {
    let tx = a
        .media
        .video
        .lock()
        .unwrap()
        .clone()
        .expect("video running");
    tx.send(p).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn proxy_relaunch_resume_and_banner_commands() {
    let a = Arc::new(Agents::default());
    let plat = Arc::new(Mutex::new(Vec::<PlatformStatus>::new()));
    let sas = Arc::new(AtomicU32::new(0));
    let (p2, s2) = (plat.clone(), sas.clone());
    let link = Arc::new(AgentLink::new(
        Box::new(L(a.clone())),
        Box::new(move |p| p2.lock().unwrap().push(p)),
        Some(Box::new(move || {
            s2.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })),
    ));
    let (cmd_tx, mut cmds) = mpsc::channel(4);
    link.set_commands(cmd_tx);

    // nothing runs until a session needs media
    assert_eq!(a.launches.load(Ordering::SeqCst), 0);
    assert_eq!(link.displays().await.unwrap().len(), 1);
    assert_eq!(a.launches.load(Ordering::SeqCst), 1);
    assert!(link.input_supported().await);

    // follow is the service's decision, carried to the agent
    assert!(link.secure_desktop(true).await);
    until("follow on", || {
        a.follow.lock().unwrap().last() == Some(&true)
    })
    .await;

    // video: frames reach the host's receiver; errors keep their kind
    assert!(matches!(
        link.start_video(start(3)).await,
        Err(MediaError::NoSuchDisplay(3))
    ));
    let mut rx = link.start_video(start(0)).await.unwrap();
    assert!(
        link.cursor().await.is_none(),
        "this fake draws no separate cursor"
    );
    push(&a, 0).await;
    let p = rx.recv().await.unwrap();
    assert_eq!((p.seq, p.width, p.keyframe), (0, 1920, true));

    // input and platform state
    link.inject(InputEvent::Key {
        usage: 4,
        down: true,
    })
    .await
    .unwrap();
    until("input", || a.media.injected.lock().unwrap().len() == 1).await;
    let ptx = a.platform.lock().unwrap().clone().unwrap();
    ptx.send_replace(PlatformStatus {
        secure_desktop: true,
        input_blocked: 0,
    });
    until("platform", || {
        plat.lock().unwrap().iter().any(|p| p.secure_desktop)
    })
    .await;

    // banner: pause and end pass, anything else is dropped (agent and service both filter)
    let banner = a.banner.lock().unwrap().clone().unwrap();
    let id = SessionId([7; 16]);
    banner
        .send(HostCommand::ReducePermissions {
            session: id,
            keep: rc_core::Permissions::VIEW,
        })
        .await
        .unwrap();
    banner
        .send(HostCommand::PauseInput {
            session: id,
            paused: true,
        })
        .await
        .unwrap();
    banner.send(HostCommand::EndSession(id)).await.unwrap();
    assert!(matches!(
        cmds.recv().await,
        Some(HostCommand::PauseInput { session, paused: true }) if session == id
    ));
    assert!(matches!(cmds.recv().await, Some(HostCommand::EndSession(s)) if s == id));

    // crash: the next call relaunches at once and resumes video + follow on the new agent
    a.kill();
    assert_eq!(link.displays().await.unwrap().len(), 1);
    assert_eq!(a.launches.load(Ordering::SeqCst), 2);
    until("video resumed", || {
        a.media.starts.load(Ordering::SeqCst) == 2
    })
    .await;
    until("follow resumed", || {
        a.follow.lock().unwrap().iter().filter(|f| **f).count() == 2
    })
    .await;
    push(&a, 1).await;
    assert_eq!(
        rx.recv().await.unwrap().seq,
        1,
        "same host stream after the relaunch"
    );

    // a crash loop backs off instead of spinning
    a.kill();
    a.fail.store(true, Ordering::SeqCst);
    assert!(link.displays().await.is_err()); // immediate retry fails
    assert!(matches!(
        link.displays().await,
        Err(MediaError::Unavailable(_))
    ));
    let tries = a.launches.load(Ordering::SeqCst);
    assert!(link.displays().await.is_err());
    assert_eq!(
        a.launches.load(Ordering::SeqCst),
        tries,
        "waits out the backoff"
    );
    a.fail.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(link.displays().await.unwrap().len(), 1);

    // Ctrl+Alt+Del goes to the service's own SendSAS, never through the agent
    link.send_sas().await.unwrap();
    assert_eq!(sas.load(Ordering::SeqCst), 1);

    // stop ends the agent; the next call starts a fresh one
    let before = a.launches.load(Ordering::SeqCst);
    link.stop().await;
    assert!(!a.alive.load(Ordering::SeqCst));
    link.release_all().await.unwrap(); // no agent: nothing held, nothing launched
    assert_eq!(a.launches.load(Ordering::SeqCst), before);
}

#[tokio::test(start_paused = true)]
async fn agent_cleans_up_when_the_pipe_closes() {
    let media = Arc::new(Fake::default());
    let follow = Arc::new(Mutex::new(vec![]));
    let f = follow.clone();
    let hooks = Hooks {
        clipboard: None,
        follow: Box::new(move |on| f.lock().unwrap().push(on)),
        sessions: Box::new(|_| {}),
    };
    let (svc, agt) = tokio::io::duplex(1 << 16);
    let (_ptx, prx) = watch::channel(PlatformStatus::default());
    let (_btx, brx) = mpsc::channel(1);
    let m: Arc<dyn MediaBackend> = media.clone();
    let t = tokio::spawn(agent::serve(agt, m, prx, hooks, brx));
    drop(svc);
    t.await.unwrap();
    assert_eq!(
        media.released.load(Ordering::SeqCst),
        1,
        "held keys released"
    );
    assert_eq!(
        follow.lock().unwrap().as_slice(),
        &[false],
        "secure desktop left"
    );
}

#[test]
fn relaunch_backoff() {
    assert_eq!(backoff(0), Duration::ZERO);
    assert_eq!(backoff(1), Duration::ZERO);
    assert_eq!(backoff(2), Duration::from_millis(500));
    assert_eq!(backoff(3), Duration::from_secs(1));
    assert_eq!(backoff(8), Duration::from_secs(30));
    assert_eq!(backoff(u32::MAX), Duration::from_secs(30));
}

/// F-WIN: frames never hold up replies on the shared pipe. A full host queue drops frames up to
/// the next keyframe, asked of the agent once the queue has room again.
#[tokio::test(start_paused = true)]
async fn a_full_video_queue_drops_to_a_keyframe_and_replies_keep_flowing() {
    let a = Arc::new(Agents::default());
    let link = AgentLink::new(Box::new(L(a.clone())), Box::new(|_| {}), None);
    let mut rx = link.start_video(start(0)).await.unwrap();
    // nobody reads `rx` (slow network): the host's queue fills, later frames are dropped
    for seq in 0..10 {
        push(&a, seq).await;
    }
    // a request on the same pipe still answers (it waited behind the frames: 10 s timeout)
    assert_eq!(link.displays().await.unwrap().len(), 1);
    assert_eq!(
        a.media.keys.load(Ordering::SeqCst),
        0,
        "no keyframe while full"
    );
    let got: Vec<u64> = std::iter::from_fn(|| rx.try_recv().ok().map(|p| p.seq)).collect();
    assert_eq!(got, [0, 1], "the queue held VIDEO_IN_FLIGHT frames");

    // room again: deltas are still dropped, and one keyframe is asked for
    push(&a, 10).await;
    push(&a, 11).await;
    until("keyframe asked", || {
        a.media.keys.load(Ordering::SeqCst) == 1
    })
    .await;
    push_packet(
        &a,
        EncodedPacket {
            keyframe: true,
            ..packet(12)
        },
    )
    .await;
    push(&a, 13).await;
    assert_eq!(rx.recv().await.unwrap().seq, 12);
    assert_eq!(rx.recv().await.unwrap().seq, 13);
    assert_eq!(a.media.keys.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn guarded_drop_requires_the_same_console_agent_target_and_desktop() {
    let a = Arc::new(Agents::default());
    let link = AgentLink::new(Box::new(L(a.clone())), Box::new(|_| {}), None);
    let at = rc_core::DropPoint {
        display: 0,
        x: 32001,
        y: 19200,
    };
    assert!(!link.supports_guarded_drop());
    assert!(link.input_supported().await);
    assert!(!link.supports_guarded_drop());
    a.media.guarded.store(true, Ordering::SeqCst);
    a.media.foreground.store(123, Ordering::SeqCst);
    assert!(link.input_supported().await);
    assert!(link.supports_guarded_drop());

    use rc_core::DropClipboard;
    let original = link.snapshot().await.unwrap();
    let root = std::env::temp_dir().join("private-stage");
    let copied = link.publish(original, vec![root.clone()]).await.unwrap();
    assert_eq!(
        a.media.published.lock().unwrap().as_slice(),
        std::slice::from_ref(&root)
    );
    assert!(
        link.publish(original, vec![root.clone()]).await.is_none(),
        "stale owner selection"
    );
    assert!(
        link.publish(
            rc_core::DropClipboardStamp {
                logon: 9999,
                ..copied
            },
            vec![root.clone()]
        )
        .await
        .is_none()
    );
    let (released, stamp) = link.begin_drop(at).await.unwrap();
    link.release_all().await.unwrap();
    assert!(!link.click_drop(at, released, stamp).await);
    let (cancelled, stamp) = link.begin_drop(at).await.unwrap();
    assert!(link.click_drop(at, cancelled, stamp).await);
    link.cancel_drop(cancelled, stamp).await;
    assert!(!link.paste_drop(cancelled, stamp).await);
    let (token, snapshot) = link.begin_drop(at).await.unwrap();
    link.cancel_drop(cancelled, stamp).await;
    assert!(link.click_drop(at, token, snapshot).await);
    assert!(link.paste_drop(token, snapshot).await);
    assert!(!link.paste_drop(token, snapshot).await);

    let (t, s) = link.begin_drop(at).await.unwrap();
    a.media.activity.fetch_add(1, Ordering::SeqCst);
    assert!(!link.click_drop(at, t, s).await);
    assert!(!link.paste_drop(t, s).await);

    let (t, s) = link.begin_drop(at).await.unwrap();
    assert!(link.click_drop(at, t, s).await);
    a.media.foreground.store(888, Ordering::SeqCst);
    assert!(!link.paste_drop(t, s).await);
    a.media.foreground.store(123, Ordering::SeqCst);

    let (t, s) = link.begin_drop(at).await.unwrap();
    assert!(link.click_drop(at, t, s).await);
    let platform = a.platform.lock().unwrap().clone().unwrap();
    platform.send_replace(PlatformStatus {
        secure_desktop: true,
        input_blocked: 0,
    });
    assert!(link.snapshot().await.is_none());
    assert!(
        link.publish(copied, vec![root.clone()]).await.is_none(),
        "secure desktop"
    );
    platform.send_replace(PlatformStatus::default());
    assert!(!link.paste_drop(t, s).await);

    let (t, s) = link.begin_drop(at).await.unwrap();
    assert!(link.click_drop(at, t, s).await);
    a.media.logon_offset.store(1, Ordering::SeqCst);
    assert!(
        !link.paste_drop(t, s).await,
        "logon changed on the same agent pipe"
    );
    a.media.logon_offset.store(0, Ordering::SeqCst);
    let (old, old_snap) = link.begin_drop(at).await.unwrap();
    assert!(link.click_drop(at, old, old_snap).await);
    a.kill();
    assert!(!link.paste_drop(old, old_snap).await);
    assert_eq!(a.launches.load(Ordering::SeqCst), 1);
    link.displays()
        .await
        .expect("supervisor relaunched the agent");
    assert!(
        link.publish(copied, vec![root]).await.is_none(),
        "the replacement console must not inherit a clipboard publication"
    );
    let (new, new_snap) = link.begin_drop(at).await.unwrap();
    assert!(!link.paste_drop(old, old_snap).await);
    assert!(link.click_drop(at, new, new_snap).await);
    assert!(link.paste_drop(new, new_snap).await);
    assert_eq!(a.media.clicks.load(Ordering::SeqCst), 7);
    assert_eq!(a.media.pastes.load(Ordering::SeqCst), 2);
    link.stop().await;
}
