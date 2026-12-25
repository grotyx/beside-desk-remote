//! M4 data: clipboard text and file transfer between the real host loop and the real rc-viewer
//! (mem_pair), plus a scripted viewer for what a well-behaved viewer never sends.

#[path = "session_common.rs"]
mod common;

use common::*;
use rc_core::{
    AuditEvent, ClipImage, Clipboard, DataDirection, HostCommand, NoPins, Permissions, SessionId,
    TransferInfo, TransferState, ViewerCommand, ViewerEvent, ViewerHandle, viewer_channels,
};
use rc_proto::control::Body;
use rc_proto::{ByeReason, StreamKind};
use rc_testkit::{NetProfile, device, mem_pair};
use rc_transfer::TransferConfig;
use rc_viewer::{ViewerConfig, run_viewer};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CLIP: Permissions = Permissions::CLIP_HOST_TO_VIEWER.union(Permissions::CLIP_VIEWER_TO_HOST);
const FILES: Permissions = Permissions::FILE_HOST_TO_VIEWER.union(Permissions::FILE_VIEWER_TO_HOST);
const WAIT: Duration = Duration::from_secs(20);
/// Two clipboard polls (500 ms): the baseline is taken, then a change would have crossed.
const SETTLE: Duration = Duration::from_millis(1300);

type ClipboardReadGate = (
    tokio::sync::oneshot::Sender<()>,
    std::sync::mpsc::Receiver<()>,
);

#[derive(Default)]
struct MemClip {
    text: Mutex<Option<String>>,
    image: Mutex<Option<ClipImage>>,
    files: Mutex<Option<Vec<PathBuf>>>,
    fail_set_files: std::sync::atomic::AtomicBool,
    get_files_calls: std::sync::atomic::AtomicUsize,
    read_gate: Mutex<Option<ClipboardReadGate>>,
}

impl Clipboard for MemClip {
    fn get_text(&self) -> Option<String> {
        let gate = self.read_gate.lock().unwrap().take();
        if let Some((started, release)) = gate {
            let _ = started.send(());
            release.recv_timeout(WAIT).unwrap();
        }
        self.text.lock().unwrap().clone()
    }
    fn set_text(&self, t: &str) -> bool {
        *self.text.lock().unwrap() = Some(t.into());
        *self.image.lock().unwrap() = None;
        *self.files.lock().unwrap() = None;
        true
    }
    fn get_image(&self) -> Option<Option<ClipImage>> {
        Some(self.image.lock().unwrap().clone())
    }
    fn set_image(&self, i: &ClipImage) -> bool {
        *self.text.lock().unwrap() = Some(String::new()); // an image is "no text", like arboard
        *self.image.lock().unwrap() = Some(i.clone());
        *self.files.lock().unwrap() = None;
        true
    }
    fn get_files(&self) -> Option<Option<Vec<PathBuf>>> {
        self.get_files_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Some(self.files.lock().unwrap().clone())
    }
    fn set_files(&self, f: &[PathBuf]) -> bool {
        if self
            .fail_set_files
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return false;
        }
        let joined = f
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        *self.text.lock().unwrap() = Some(joined); // Finder / Nautilus accompany files with path text
        *self.image.lock().unwrap() = None;
        *self.files.lock().unwrap() = Some(f.to_vec());
        true
    }
    fn supports_files(&self) -> bool {
        true
    }
}

fn clip(s: &str) -> Arc<MemClip> {
    let c = Arc::new(MemClip::default());
    c.set_text(s);
    c
}

fn text(c: &MemClip) -> String {
    c.get_text().unwrap_or_default()
}

struct Pair {
    r: Rig,
    h: ViewerHandle,
    session: SessionId,
    host_clip: Arc<MemClip>,
    view_clip: Arc<MemClip>,
    host_in: PathBuf,
    view_in: PathBuf,
    _dir: tempfile::TempDir,
}

/// Host grants `granted`; the real viewer asks for VIEW + every data permission.
async fn pair(granted: Permissions, net: NetProfile) -> Pair {
    let dir = tempfile::tempdir().unwrap();
    let (host_in, view_in) = (dir.path().join("host-in"), dir.path().join("view-in"));
    let (host_clip_dir, view_clip_dir) =
        (dir.path().join("host-clip"), dir.path().join("view-clip"));
    let (host_clip, view_clip) = (clip("host before"), clip("viewer before"));
    let transfer = TransferConfig {
        clipboard: Some(host_clip.clone()),
        receive_dir: Some(host_in.clone()),
        clip_dir: Some(host_clip_dir),
        ..Default::default()
    };
    let mut r = rig_full(grant(granted), Arc::new(NoPins), transfer);
    let otp = r.otp().await;
    let (v, hc) = mem_pair(device(1), device(2), net);
    r.conns.send(hc).await.unwrap();
    let (mut h, side) = viewer_channels();
    let cfg = ViewerConfig {
        preferences: Default::default(),
        preferences_key: None,
        want: Permissions::VIEW | CLIP | FILES | (granted & Permissions::INPUT),
        label: "data viewer".into(),
        expected_host: None,
        unattended: false,
        transfer: TransferConfig {
            clipboard: Some(view_clip.clone()),
            receive_dir: Some(view_in.clone()),
            clip_dir: Some(view_clip_dir),
            ..Default::default()
        },
        tailnet_checked: false,
    };
    let otp = zeroize::Zeroizing::new(otp);
    tokio::spawn(run_viewer(
        v,
        otp,
        cfg,
        Box::new(rc_codec::make_decoder),
        side,
    ));
    let session = tokio::time::timeout(WAIT, async {
        loop {
            match h.events.recv().await.expect("events") {
                ViewerEvent::Granted {
                    session,
                    permissions,
                    ..
                } => {
                    assert_eq!(permissions, granted);
                    return session;
                }
                ViewerEvent::Closed(c) => panic!("closed: {c:?}"),
                _ => {}
            }
        }
    })
    .await
    .expect("grant");
    Pair {
        r,
        h,
        session,
        host_clip,
        view_clip,
        host_in,
        view_in,
        _dir: dir,
    }
}

async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !f() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out: {what}"));
}

/// Next viewer Transfer event matching `f` (other events skipped; Closed panics).
async fn transfer(h: &mut ViewerHandle, f: impl Fn(&TransferInfo) -> bool) -> TransferInfo {
    tokio::time::timeout(WAIT, async {
        loop {
            match h.events.recv().await.expect("events") {
                ViewerEvent::Transfer(i) if f(&i) => return i,
                ViewerEvent::Closed(c) => panic!("closed: {c:?}"),
                _ => {}
            }
        }
    })
    .await
    .expect("transfer event")
}

/// No Transfer and no Closed for `d`.
async fn quiet(h: &mut ViewerHandle, d: Duration) {
    let r = tokio::time::timeout(d, async {
        loop {
            match h.events.recv().await {
                Some(ViewerEvent::Transfer(i)) => return format!("transfer {i:?}"),
                Some(ViewerEvent::Closed(c)) => return format!("closed {c:?}"),
                None => return "events ended".into(),
                Some(_) => {}
            }
        }
    })
    .await;
    if let Ok(what) = r {
        panic!("unexpected: {what}");
    }
}

fn content(n: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1du64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Files in the receive folder, plus `.partial/<name>` for partial files (the folder itself is not listed).
fn names(dir: &Path) -> Vec<String> {
    let ls = |d: &Path| -> Vec<String> {
        std::fs::read_dir(d).map_or(vec![], |rd| {
            rd.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
    };
    let mut v: Vec<String> = ls(dir).into_iter().filter(|n| n != ".partial").collect();
    v.extend(
        ls(&dir.join(".partial"))
            .into_iter()
            .map(|n| format!(".partial/{n}")),
    );
    v.sort();
    v
}

fn host_transfers(r: &Rig) -> Vec<TransferInfo> {
    let st = r.host.status.borrow();
    st.sessions
        .first()
        .map(|s| s.transfers.iter().cloned().collect())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clipboard_both_directions_only_changes_no_echo() {
    let p = pair(Permissions::VIEW | CLIP, NetProfile::default()).await;
    tokio::time::sleep(SETTLE).await;
    // what was on either clipboard before the session never crosses
    assert_eq!(text(&p.host_clip), "host before");
    assert_eq!(text(&p.view_clip), "viewer before");

    p.host_clip.set_text("from host");
    wait_until("host → viewer", || text(&p.view_clip) == "from host").await;
    p.view_clip.set_text("from the viewer");
    wait_until("viewer → host", || {
        text(&p.host_clip) == "from the viewer"
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(text(&p.host_clip), "from the viewer", "no ping-pong");
    assert_eq!(text(&p.view_clip), "from the viewer");

    let ev = p.r.events();
    let clips: Vec<_> = ev
        .iter()
        .filter_map(|e| match e {
            AuditEvent::Clipboard {
                session,
                direction,
                bytes,
            } => Some((*session, *direction, *bytes)),
            _ => None,
        })
        .collect();
    assert_eq!(
        clips,
        [
            (p.session, DataDirection::HostToViewer, 9),
            (p.session, DataDirection::ViewerToHost, 15)
        ]
    );
    let log = serde_json::to_string(&ev).unwrap();
    assert!(!log.contains("from host") && !log.contains("from the viewer"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn latest_clipboard_switch_wins_during_a_stalled_read() {
    let p = pair(Permissions::VIEW | CLIP, NetProfile::default()).await;
    tokio::time::sleep(SETTLE).await;
    let (started, reading) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    *p.view_clip.read_gate.lock().unwrap() = Some((started, blocked));
    tokio::time::timeout(WAIT, reading).await.unwrap().unwrap();
    p.h.clipboard_sync.send_replace(Some((true, false)));
    p.h.clipboard_sync.send_replace(Some((false, true)));
    p.view_clip.set_text("copied after switching off");
    release.send(()).unwrap();
    tokio::time::sleep(SETTLE).await;
    assert_eq!(text(&p.host_clip), "host before");

    p.host_clip.set_text("still receiving");
    wait_until("receive remains enabled", || {
        text(&p.view_clip) == "still receiving"
    })
    .await;
    p.h.clipboard_sync.send_replace(Some((true, true)));
    tokio::time::sleep(SETTLE).await;
    p.view_clip.set_text("copied after switching on");
    wait_until("send enabled again", || {
        text(&p.host_clip) == "copied after switching on"
    })
    .await;
}

/// Images cross as PNG both ways when both sides announce `clip_image`; no echo, and the
/// image on either side before the session stays there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clipboard_images_both_directions_no_echo() {
    let img = |seed: u8| ClipImage {
        width: 4,
        height: 3,
        rgba: (0..48)
            .map(|i| seed.wrapping_mul(31).wrapping_add(i))
            .collect(),
    };
    let p = pair(Permissions::VIEW | CLIP, NetProfile::default()).await;
    p.host_clip.set_image(&img(0));
    tokio::time::sleep(SETTLE).await;
    assert_eq!(text(&p.view_clip), "viewer before", "baseline image stays");

    p.host_clip.set_image(&img(1));
    wait_until("host → viewer", || {
        p.view_clip.get_image() == Some(Some(img(1)))
    })
    .await;
    p.view_clip.set_image(&img(2));
    wait_until("viewer → host", || {
        p.host_clip.get_image() == Some(Some(img(2)))
    })
    .await;
    p.host_clip.set_text("text after the image");
    wait_until("text wins after", || {
        text(&p.view_clip) == "text after the image"
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(text(&p.host_clip), "text after the image", "no ping-pong");
    assert_eq!(p.view_clip.get_image(), Some(None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clipboard_denied_direction_never_applies() {
    let p = pair(
        Permissions::VIEW | Permissions::CLIP_HOST_TO_VIEWER,
        NetProfile::default(),
    )
    .await;
    tokio::time::sleep(SETTLE).await;
    p.view_clip.set_text("viewer secret");
    p.host_clip.set_text("allowed");
    wait_until("host → viewer", || text(&p.view_clip) == "allowed").await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(text(&p.host_clip), "allowed", "viewer → host not granted");

    // the viewer's own receive switch
    p.h.clipboard_sync.send_replace(Some((true, false)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    p.host_clip.set_text("while off");
    tokio::time::sleep(SETTLE).await;
    assert_eq!(text(&p.view_clip), "allowed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_viewer_to_host_saved_verified_never_overwritten() {
    let mut p = pair(Permissions::VIEW | FILES, NetProfile::default()).await;
    let data = content(3 * 1024 * 1024 + 17);
    let src = p._dir.path().join("report v1.bin");
    std::fs::write(&src, &data).unwrap();

    p.h.commands
        .send(ViewerCommand::SendFile(src.clone()))
        .await
        .unwrap();
    let done = transfer(&mut p.h, |i| i.state.is_final()).await;
    assert_eq!(done.state, TransferState::Done);
    assert_eq!(done.direction, DataDirection::ViewerToHost);
    assert_eq!(
        (done.size, done.done),
        (data.len() as u64, data.len() as u64)
    );
    assert_eq!(
        std::fs::read(p.host_in.join("report v1.bin")).unwrap(),
        data
    );

    p.h.commands
        .send(ViewerCommand::SendFile(src))
        .await
        .unwrap();
    let again = transfer(&mut p.h, |i| i.state.is_final()).await;
    assert_eq!(again.state, TransferState::Done);
    wait_until("host status", || {
        host_transfers(&p.r)
            .iter()
            .filter(|t| t.state == TransferState::Done)
            .count()
            == 2
    })
    .await;
    assert_eq!(names(&p.host_in), ["report v1 (2).bin", "report v1.bin"]);
    let saved = host_transfers(&p.r);
    assert!(saved.iter().any(|t| t.name == "report v1 (2).bin"));

    let files: Vec<_> =
        p.r.events()
            .into_iter()
            .filter_map(|e| match e {
                AuditEvent::FileTransfer {
                    direction,
                    name,
                    size,
                    state,
                    ..
                } => Some((direction, name, size, state)),
                _ => None,
            })
            .collect();
    let n = data.len() as u64;
    let vh = DataDirection::ViewerToHost;
    assert_eq!(
        files[0],
        (vh, "report v1.bin".into(), n, TransferState::Active)
    );
    assert_eq!(
        files[1],
        (vh, "report v1.bin".into(), n, TransferState::Done)
    );
    assert_eq!(files[3].3, TransferState::Done);
    assert_eq!(files[3].1, "report v1 (2).bin");
}

/// A folder goes as one transfer: its tree arrives below a new root folder (a free name, an
/// existing one is never written into), links and empty folders are left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_viewer_to_host_round_trip() {
    let mut p = pair(Permissions::VIEW | FILES, NetProfile::default()).await;
    let src = p._dir.path().join("사진");
    let files = [
        ("a.txt", content(10)),
        ("sub/b.bin", content(700_000)),
        ("sub/deeper/c d.txt", content(3)),
        ("sub/deeper/e.txt", vec![]),
        ("x/1.txt", content(5)),
        ("x/2.txt", content(6)),
        ("x/3.txt", content(7)),
    ];
    for (rel, data) in &files {
        let f = src.join(rel);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, data).unwrap();
    }
    std::fs::create_dir_all(src.join("empty")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/passwd", src.join("link")).unwrap();
    std::fs::create_dir_all(p.host_in.join("사진")).unwrap();
    std::fs::write(p.host_in.join("사진/mine.txt"), b"keep").unwrap();

    p.h.commands
        .send(ViewerCommand::SendFile(src.clone()))
        .await
        .unwrap();
    let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
    let done = transfer(&mut p.h, |i| {
        seen.borrow_mut().insert(i.id);
        i.state.is_final()
    })
    .await;
    let total: u64 = files.iter().map(|f| f.1.len() as u64).sum();
    assert_eq!(seen.borrow().len(), 1, "one row for the folder");
    assert_eq!(
        (done.state, done.name.as_str(), done.size, done.done),
        (TransferState::Done, "사진/", total, total)
    );
    let root = p.host_in.join("사진 (2)");
    for (rel, data) in &files {
        assert_eq!(&std::fs::read(root.join(rel)).unwrap(), data, "{rel}");
    }
    assert!(!root.join("link").exists() && !root.join("empty").exists());
    assert_eq!(
        std::fs::read(p.host_in.join("사진/mine.txt")).unwrap(),
        b"keep"
    );
    wait_until("host status", || {
        host_transfers(&p.r)
            .iter()
            .any(|t| t.name == "사진 (2)/sub/deeper/c d.txt" && t.state == TransferState::Done)
    })
    .await;
}

/// Cancelling a folder midway stops the rest: some files never arrive, no partial file stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_cancel_stops_the_rest() {
    let net = NetProfile {
        bandwidth_bps: Some(16_000_000),
        ..Default::default()
    };
    let mut p = pair(Permissions::VIEW | FILES, net).await;
    let big = p._dir.path().join("big");
    for i in 0..12 {
        let f = big.join(format!("d{i}/f.bin"));
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, content(2_000_000)).unwrap();
    }
    p.h.commands
        .send(ViewerCommand::SendFile(big))
        .await
        .unwrap();
    let live = transfer(&mut p.h, |i| i.state == TransferState::Active && i.done > 0).await;
    assert_eq!((live.name.as_str(), live.size), ("big/", 24_000_000));
    p.h.commands
        .send(ViewerCommand::CancelTransfer(live.id))
        .await
        .unwrap();
    let end = transfer(&mut p.h, |i| i.id == live.id && i.state.is_final()).await;
    assert_eq!(end.state, TransferState::Cancelled);
    // the host removes the open files' partials once the cancels reach it
    let parts = || std::fs::read_dir(p.host_in.join(".partial")).map_or(0, |d| d.count());
    wait_until("no partial file", || parts() == 0).await;
    let got = (0..12)
        .filter(|i| p.host_in.join(format!("big/d{i}/f.bin")).exists())
        .count();
    assert!(got < 12, "{got}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_host_to_viewer() {
    let mut p = pair(
        Permissions::VIEW | Permissions::FILE_HOST_TO_VIEWER,
        NetProfile::default(),
    )
    .await;
    let data = content(200_000);
    let src = p._dir.path().join("from-host.txt");
    std::fs::write(&src, &data).unwrap();
    let cmd = HostCommand::SendFile {
        session: p.session,
        path: src,
    };
    p.r.host.commands.send(cmd).await.unwrap();
    let i = transfer(&mut p.h, |i| i.state.is_final()).await;
    assert_eq!(
        (i.state, i.direction),
        (TransferState::Done, DataDirection::HostToViewer)
    );
    assert_eq!(
        std::fs::read(p.view_in.join("from-host.txt")).unwrap(),
        data
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_file_permission_nothing_moves() {
    let mut p = pair(Permissions::VIEW, NetProfile::default()).await;
    let src = p._dir.path().join("x.txt");
    std::fs::write(&src, b"x").unwrap();
    p.h.commands
        .send(ViewerCommand::SendFile(src.clone()))
        .await
        .unwrap();
    let cmd = HostCommand::SendFile {
        session: p.session,
        path: src,
    };
    p.r.host.commands.send(cmd).await.unwrap();
    quiet(&mut p.h, Duration::from_secs(1)).await;
    assert!(names(&p.host_in).is_empty() && names(&p.view_in).is_empty());
    assert!(host_transfers(&p.r).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_from_either_side_removes_the_partial_file() {
    let net = NetProfile {
        bandwidth_bps: Some(16_000_000),
        ..Default::default()
    };
    let mut p = pair(Permissions::VIEW | FILES, net).await;
    let src = p._dir.path().join("big.bin");
    std::fs::write(&src, content(32 * 1024 * 1024)).unwrap();

    // viewer cancels its own upload
    p.h.commands
        .send(ViewerCommand::SendFile(src.clone()))
        .await
        .unwrap();
    let a = transfer(&mut p.h, |i| i.state == TransferState::Active && i.done > 0).await;
    p.h.commands
        .send(ViewerCommand::CancelTransfer(a.id))
        .await
        .unwrap();
    transfer(&mut p.h, |i| {
        i.id == a.id && i.state == TransferState::Cancelled
    })
    .await;
    wait_until("host sees the cancel", || {
        host_transfers(&p.r)
            .iter()
            .any(|t| t.id == a.id && t.state == TransferState::Cancelled)
    })
    .await;
    wait_until("partial removed", || names(&p.host_in).is_empty()).await;

    // host cancels the next one
    p.h.commands
        .send(ViewerCommand::SendFile(src))
        .await
        .unwrap();
    let b = transfer(&mut p.h, |i| i.state == TransferState::Active && i.done > 0).await;
    assert_ne!(a.id, b.id);
    let cmd = HostCommand::CancelTransfer {
        session: p.session,
        id: b.id,
    };
    p.r.host.commands.send(cmd).await.unwrap();
    transfer(&mut p.h, |i| {
        i.id == b.id && i.state == TransferState::Cancelled
    })
    .await;
    wait_until("partial removed", || names(&p.host_in).is_empty()).await;
}

// ── scripted viewer: what rc-viewer never sends

async fn scripted(granted: Permissions) -> (Rig, Viewer, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let transfer = TransferConfig {
        clipboard: Some(clip("host")),
        receive_dir: Some(dir.path().to_owned()),
        ..Default::default()
    };
    let mut r = rig_full(grant(granted), Arc::new(NoPins), transfer);
    let otp = r.otp().await;
    let want = Permissions::VIEW | CLIP | FILES;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, want).await;
    res.expect("auth");
    v.until_grant().await.expect("grant");
    (r, v, dir)
}

/// Next control message other than Ping / PermissionChange.
async fn next(v: &mut Viewer) -> Option<Body> {
    loop {
        match v.recv().await? {
            Body::PermissionChange(_) => {}
            b => return Some(b),
        }
    }
}

#[tokio::test]
async fn data_without_permission_is_a_violation() {
    // clipboard stream
    let (_r, mut v, _d) = scripted(Permissions::VIEW).await;
    let mut s = v.open_uni(StreamKind::Clipboard).await;
    let b = rc_proto::encode(&rc_proto::ClipboardText {
        text: "x".into(),
        seq: 0,
    });
    let _ = rc_proto::write_frame(&mut s, &b).await;
    assert_eq!(
        bye(&next(&mut v).await),
        Some(ByeReason::PermissionViolation as i32)
    );
    // clipboard image from a viewer that announced text only (granted the direction)
    let (_r, mut v, _d) = scripted(Permissions::VIEW | CLIP).await;
    let mut s = v.open_uni(StreamKind::ClipboardImage).await;
    let b = rc_proto::encode(&rc_proto::ClipboardImage {
        png: vec![1],
        seq: 0,
    });
    let _ = rc_proto::write_frame(&mut s, &b).await;
    assert_eq!(
        bye(&next(&mut v).await),
        Some(ByeReason::ProtocolError as i32)
    );
    // file stream
    let (_r, mut v, _d) = scripted(Permissions::VIEW).await;
    let _s = v.open_uni(StreamKind::File).await;
    assert_eq!(
        bye(&next(&mut v).await),
        Some(ByeReason::PermissionViolation as i32)
    );
    // file offer on Control
    let (r, mut v, d) = scripted(Permissions::VIEW | Permissions::FILE_HOST_TO_VIEWER).await;
    v.send(Body::FileOffer(offer(1, "a.txt", b"hello"))).await;
    assert_eq!(
        bye(&next(&mut v).await),
        Some(ByeReason::PermissionViolation as i32)
    );
    assert!(names(d.path()).is_empty());
    assert!(
        r.events()
            .iter()
            .any(|e| matches!(e, AuditEvent::ProtocolViolation { .. }))
    );
}

fn offer(id: u32, name: &str, data: &[u8]) -> rc_proto::FileOffer {
    rc_proto::FileOffer {
        id,
        name: name.into(),
        size: data.len() as u64,
        blake3: blake3::hash(data).as_bytes().to_vec(),
        ..Default::default()
    }
}

async fn stream(v: &Viewer, id: u32, offset: u64, bytes: &[u8]) {
    let mut s = v.open_uni(StreamKind::File).await;
    let h = rc_proto::encode(&rc_proto::FileData { id, offset });
    rc_proto::write_frame(&mut s, &h).await.unwrap();
    s.write_all(bytes).await.unwrap();
    s.shutdown().await.unwrap();
}

#[tokio::test]
async fn bad_offers_and_corrupt_data_are_rejected() {
    let (_r, mut v, d) = scripted(Permissions::VIEW | Permissions::FILE_VIEWER_TO_HOST).await;
    // reserved name, host's id space, bad hash length: refused with FileCancel
    for o in [
        offer(1, "CON.txt", b"x"),
        offer(2, "ok.txt", b"x"),
        rc_proto::FileOffer {
            blake3: vec![1; 31],
            ..offer(3, "ok.txt", b"x")
        },
    ] {
        let id = o.id;
        v.send(Body::FileOffer(o)).await;
        assert!(matches!(next(&mut v).await, Some(Body::FileCancel(c)) if c.id == id));
    }
    // path stripped, then a hash mismatch: FileDone{ok: false}, nothing kept
    let mut o = offer(5, "../../evil.txt", b"hello");
    o.blake3[0] ^= 1;
    v.send(Body::FileOffer(o)).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileAccept(a)) if a.id == 5 && a.offset == 0));
    stream(&v, 5, 0, b"hello").await;
    assert!(matches!(next(&mut v).await, Some(Body::FileDone(f)) if f.id == 5 && !f.ok));
    assert!(names(d.path()).is_empty(), "{:?}", names(d.path()));
    // more bytes than offered
    v.send(Body::FileOffer(offer(7, "b.txt", b"abc"))).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileAccept(_))));
    stream(&v, 7, 0, b"abcdef").await;
    assert!(matches!(next(&mut v).await, Some(Body::FileDone(f)) if f.id == 7 && !f.ok));
    assert!(names(d.path()).is_empty());
    // the session survives all of it
    v.send(Body::FileOffer(offer(9, "c.txt", b"fine"))).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileAccept(_))));
    stream(&v, 9, 0, b"fine").await;
    assert!(matches!(next(&mut v).await, Some(Body::FileDone(f)) if f.id == 9 && f.ok));
    assert_eq!(std::fs::read(d.path().join("c.txt")).unwrap(), b"fine");
}

/// A folder file's path is the trust boundary: every bad path is refused, nothing is created
/// outside the receive folder, and one folder id keeps one root.
#[tokio::test]
async fn folder_paths_from_the_peer_are_checked() {
    let (_r, mut v, d) = scripted(Permissions::VIEW | Permissions::FILE_VIEWER_TO_HOST).await;
    let file = |id: u32, path: &str, folder: u32| rc_proto::FileOffer {
        path: path.into(),
        folder,
        ..offer(id, "ok.txt", b"x")
    };
    let mut id = 1;
    for (path, folder) in [
        ("../evil/ok.txt", 1),
        ("/etc/ok.txt", 1),
        ("C:/Windows/ok.txt", 1),
        ("C:\\Windows\\ok.txt", 1),
        ("\\\\server\\share\\ok.txt", 1),
        ("//server/share/ok.txt", 1),
        ("a/../../ok.txt", 1),
        ("a/./ok.txt", 1),
        ("a\\..\\..\\ok.txt", 1),
        ("a/b\0/ok.txt", 1),
        ("a/CON/ok.txt", 1),
        ("a/LPT1.txt", 1),
        ("ok.txt", 1),
        (".partial/ok.txt", 1),
        (".PARTIAL/x/ok.txt", 1),
        ("a/ok.txt", 0),
    ] {
        v.send(Body::FileOffer(file(id, path, folder))).await;
        assert!(
            matches!(next(&mut v).await, Some(Body::FileCancel(c)) if c.id == id),
            "{path:?}"
        );
        id += 2;
    }
    let long = format!("a/{}/ok.txt", vec!["b".repeat(200); 6].join("/"));
    v.send(Body::FileOffer(file(id, &long, 1))).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileCancel(_))));
    assert!(names(d.path()).is_empty(), "{:?}", names(d.path()));

    // a good one; then folder 3 may not switch to another root
    v.send(Body::FileOffer(file(41, "a/sub/ok.txt", 3))).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileAccept(a)) if a.id == 41));
    stream(&v, 41, 0, b"x").await;
    assert!(matches!(next(&mut v).await, Some(Body::FileDone(f)) if f.id == 41 && f.ok));
    assert_eq!(std::fs::read(d.path().join("a/sub/ok.txt")).unwrap(), b"x");
    v.send(Body::FileOffer(file(43, "other/ok.txt", 3))).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileCancel(c)) if c.id == 43));
    // the same path again in that folder: a free name, never an overwrite
    v.send(Body::FileOffer(file(45, "a/sub/ok.txt", 3))).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileAccept(_))));
    stream(&v, 45, 0, b"x").await;
    assert!(matches!(next(&mut v).await, Some(Body::FileDone(f)) if f.ok));
    assert!(d.path().join("a/sub/ok (2).txt").exists());
    // another folder of the same name gets its own root
    v.send(Body::FileOffer(file(47, "a/ok.txt", 5))).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileAccept(_))));
    stream(&v, 47, 0, b"x").await;
    assert!(matches!(next(&mut v).await, Some(Body::FileDone(f)) if f.ok));
    assert!(d.path().join("a (2)/ok.txt").exists());
    let mut top = names(d.path());
    top.sort();
    assert_eq!(top, ["a", "a (2)"]);
}

#[tokio::test]
async fn resume_from_a_matching_partial_file() {
    let (_r, mut v, d) = scripted(Permissions::VIEW | Permissions::FILE_VIEWER_TO_HOST).await;
    let data = content(300_000);
    // a stream that ends early leaves the partial file for a resume
    v.send(Body::FileOffer(offer(5, "big.bin", &data))).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileAccept(a)) if a.offset == 0));
    stream(&v, 5, 0, &data[..123_456]).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileDone(f)) if f.id == 5 && !f.ok));
    v.send(Body::FileOffer(offer(1, "big.bin", &data))).await;
    match next(&mut v).await {
        Some(Body::FileAccept(a)) => assert_eq!((a.id, a.offset), (1, 123_456)),
        other => panic!("{other:?}"),
    }
    stream(&v, 1, 123_456, &data[123_456..]).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileDone(f)) if f.ok));
    assert_eq!(std::fs::read(d.path().join("big.bin")).unwrap(), data);
    assert_eq!(names(d.path()), ["big.bin"]);

    // another file with the same name: no partial matches its hash, starts at 0
    let other = content(1000);
    v.send(Body::FileOffer(offer(3, "big.bin", &other[..999])))
        .await;
    assert!(matches!(next(&mut v).await, Some(Body::FileAccept(a)) if a.offset == 0));
}

#[tokio::test]
async fn verified_download_can_retry_final_save_without_resending_bytes() {
    let (r, mut v, d) = scripted(Permissions::VIEW | Permissions::FILE_VIEWER_TO_HOST).await;
    let data = b"verified contents";
    v.send(Body::FileOffer(offer(1, "report.txt", data))).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileAccept(a)) if a.offset == 0));
    for n in 1..=999 {
        let name = if n == 1 {
            "report.txt".into()
        } else {
            format!("report ({n}).txt")
        };
        std::fs::write(d.path().join(name), b"existing").unwrap();
    }
    stream(&v, 1, 0, data).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileDone(f)) if f.id == 1 && !f.ok));
    eventually(|| {
        host_transfers(&r)
            .iter()
            .any(|i| i.id == 1 && i.state == TransferState::ReceivedNotSaved)
    })
    .await;
    assert_eq!(
        std::fs::read(d.path().join("report.txt")).unwrap(),
        b"existing"
    );

    std::fs::remove_file(d.path().join("report.txt")).unwrap();
    v.send(Body::FileOffer(offer(3, "report.txt", data))).await;
    assert!(
        matches!(next(&mut v).await, Some(Body::FileAccept(a)) if a.id == 3 && a.offset == data.len() as u64)
    );
    stream(&v, 3, data.len() as u64, &[]).await;
    assert!(matches!(next(&mut v).await, Some(Body::FileDone(f)) if f.id == 3 && f.ok));
    assert_eq!(std::fs::read(d.path().join("report.txt")).unwrap(), data);
}

/// A 0.1.12 viewer (ClientHello without clip_image): text crosses both ways, the grant says
/// text only, and the host never opens a ClipboardImage stream, even with an image copied.
/// (Kept under PEER_TIMEOUT: this viewer answers no Ping.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn text_only_viewer_gets_text_and_never_an_image_stream() {
    let host_clip = clip("host before");
    let transfer = TransferConfig {
        clipboard: Some(host_clip.clone()),
        ..Default::default()
    };
    let mut r = rig_full(grant(Permissions::VIEW | CLIP), Arc::new(NoPins), transfer);
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW | CLIP).await;
    res.expect("auth");
    let g = v.until_grant().await.expect("grant");
    assert!(!g.clip_image, "text only for an older viewer");
    assert_eq!(g.service_host, [7; 32], "the sign-in service's key");

    // viewer → host text, as 0.1.12 sends it
    let mut s = v.open_uni(StreamKind::Clipboard).await;
    let b = rc_proto::encode(&rc_proto::ClipboardText {
        text: "old viewer".into(),
        seq: 0,
    });
    rc_proto::write_frame(&mut s, &b).await.unwrap();
    s.shutdown().await.unwrap();
    wait_until("viewer → host", || text(&host_clip) == "old viewer").await;

    // host → viewer: an image is copied (two polls), then text; only the text comes
    host_clip.set_image(&ClipImage {
        width: 1,
        height: 1,
        rgba: vec![1, 2, 3, 4],
    });
    tokio::time::sleep(SETTLE).await;
    host_clip.set_text("from host");
    let got = tokio::time::timeout(WAIT, async {
        loop {
            let mut s = v.conn.accept_uni().await.unwrap();
            let mut pre = [0u8; 4];
            s.read_exact(&mut pre).await.unwrap();
            match rc_proto::parse_preface(pre).unwrap() {
                StreamKind::ClipboardImage => panic!("image stream to a text-only viewer"),
                StreamKind::Clipboard => {
                    let b = rc_proto::read_frame(&mut s, rc_proto::limits::CLIPBOARD_MSG);
                    let b = b.await.unwrap().unwrap();
                    break rc_proto::decode::<rc_proto::ClipboardText>(&b).unwrap();
                }
                _ => {} // video / cursor
            }
        }
    })
    .await
    .expect("host text");
    assert_eq!((got.text.as_str(), got.seq), ("from host", 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clipboard_files_both_directions_preserve_empty_dirs_no_echo_no_path_audit() {
    let mut p = pair(Permissions::VIEW | CLIP | FILES, NetProfile::default()).await;
    tokio::time::sleep(SETTLE).await;

    let src = p._dir.path().join("src");
    let h_file = src.join("secret-host-note.txt");
    let h_dir = src.join("secret-host-dir");
    std::fs::create_dir_all(h_dir.join("empty-leaf")).unwrap();
    std::fs::create_dir_all(h_dir.join("sub")).unwrap();
    std::fs::write(&h_file, b"from host file").unwrap();
    std::fs::write(h_dir.join("sub/inner.bin"), b"nested bytes").unwrap();

    p.host_clip.set_files(&[h_file.clone(), h_dir.clone()]);
    wait_until("host → viewer files", || {
        p.view_clip.get_files().flatten().is_some()
    })
    .await;
    let v_roots = p.view_clip.get_files().unwrap().unwrap();
    assert_eq!(v_roots.len(), 2);
    assert_eq!(std::fs::read(&v_roots[0]).unwrap(), b"from host file");
    assert!(v_roots[1].join("empty-leaf").is_dir());
    assert_eq!(
        std::fs::read(v_roots[1].join("sub/inner.bin")).unwrap(),
        b"nested bytes"
    );
    assert!(names(&p.view_in).is_empty(), "normal receive_dir untouched");

    // Viewer → Host: file + pure empty folder
    let v_file = src.join("secret-viewer-doc.txt");
    let v_empty = src.join("secret-empty-only");
    std::fs::create_dir_all(v_empty.join("inside")).unwrap();
    std::fs::write(&v_file, b"viewer payload").unwrap();

    p.view_clip.set_files(&[v_file.clone(), v_empty.clone()]);
    wait_until("viewer → host files", || {
        p.host_clip
            .get_files()
            .flatten()
            .is_some_and(|f| f.first().is_some_and(|x| x != &h_file))
    })
    .await;
    let h_roots = p.host_clip.get_files().unwrap().unwrap();
    assert_eq!(h_roots.len(), 2);
    assert_eq!(std::fs::read(&h_roots[0]).unwrap(), b"viewer payload");
    assert!(h_roots[1].join("inside").is_dir());
    assert!(names(&p.host_in).is_empty(), "normal host_in untouched");
    assert!(
        host_transfers(&p.r).is_empty(),
        "not listed as panel transfers"
    );

    // Settle: no echo back and no Transfer UI events
    quiet(&mut p.h, SETTLE).await;
    assert_eq!(p.host_clip.get_files().unwrap().unwrap(), h_roots);

    let ev = p.r.events();
    let batches: Vec<_> = ev
        .iter()
        .filter_map(|e| match e {
            AuditEvent::ClipboardFiles {
                session,
                direction,
                roots,
                dirs,
                files,
                bytes,
                state,
                ..
            } => Some((*session, *direction, *roots, *dirs, *files, *bytes, *state)),
            _ => None,
        })
        .collect();
    assert_eq!(
        batches,
        [
            (
                p.session,
                DataDirection::HostToViewer,
                2,
                3,
                2,
                26,
                TransferState::Active
            ),
            (
                p.session,
                DataDirection::HostToViewer,
                2,
                3,
                2,
                26,
                TransferState::Done
            ),
            (
                p.session,
                DataDirection::ViewerToHost,
                2,
                2,
                1,
                14,
                TransferState::Active
            ),
            (
                p.session,
                DataDirection::ViewerToHost,
                2,
                2,
                1,
                14,
                TransferState::Done
            ),
        ]
    );
    let log = serde_json::to_string(&ev).unwrap();
    for secret in [
        "secret-host-note",
        "secret-host-dir",
        "empty-leaf",
        "inner.bin",
        "secret-viewer-doc",
        "secret-empty-only",
    ] {
        assert!(!log.contains(secret), "leaked path in audit log: {secret}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chunked_clipboard_manifest_stages_before_its_file() {
    let p = pair(Permissions::VIEW | CLIP | FILES, NetProfile::default()).await;
    tokio::time::sleep(SETTLE).await;
    let root = p._dir.path().join("wide");
    let prefix = "p".repeat(180);
    let parent = root.join(&prefix);
    std::fs::create_dir_all(&parent).unwrap();
    for i in 0..6000 {
        std::fs::create_dir(parent.join(i.to_string())).unwrap();
    }
    std::fs::write(parent.join("payload"), b"complete").unwrap();
    // The directory paths alone exceed CONTROL_MSG, before protobuf overhead.
    assert!(6000 * prefix.len() > rc_proto::limits::CONTROL_MSG);
    p.view_clip.set_files(&[root]);
    wait_until("chunked clipboard batch", || {
        p.host_clip.get_files().flatten().is_some()
    })
    .await;
    let roots = p.host_clip.get_files().flatten().unwrap();
    let staged = roots[0].join(prefix);
    assert_eq!(std::fs::read(staged.join("payload")).unwrap(), b"complete");
    assert_eq!(std::fs::read_dir(staged).unwrap().count(), 6001);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn screen_drop_publishes_before_click_and_paste_and_skips_owner_activity() {
    use rc_core::{DropPoint, InputEvent, MouseButton};
    use std::sync::atomic::Ordering;
    let mut p = pair(
        Permissions::VIEW | Permissions::INPUT | CLIP | FILES,
        NetProfile {
            delay: Duration::from_millis(18),
            ..Default::default()
        },
    )
    .await;
    tokio::time::sleep(SETTLE).await;
    let at = DropPoint {
        display: 0,
        x: 1234,
        y: 4567,
    };
    let src = p._dir.path().join("drop.txt");
    std::fs::write(&src, b"verified file").unwrap();
    let clipboard = p.host_clip.clone();
    *p.r.media.before_inject.lock().unwrap() = Some(Box::new(move || {
        let roots = clipboard
            .get_files()
            .flatten()
            .expect("published before input");
        assert_eq!(std::fs::read(&roots[0]).unwrap(), b"verified file");
    }));
    p.h.commands
        .send(ViewerCommand::DropFiles {
            paths: vec![src.clone()],
            at,
        })
        .await
        .unwrap();
    wait_until("paste edges", || {
        p.r.media.injected.lock().unwrap().len() >= 7
    })
    .await;
    let modifier = if cfg!(target_os = "macos") {
        0xe3
    } else {
        0xe0
    };
    assert_eq!(
        *p.r.media.injected.lock().unwrap(),
        [
            InputEvent::PointerAbs {
                display: 0,
                x: at.x,
                y: at.y
            },
            InputEvent::Button {
                button: MouseButton::Left,
                down: true
            },
            InputEvent::Button {
                button: MouseButton::Left,
                down: false
            },
            InputEvent::Key {
                usage: modifier,
                down: true
            },
            InputEvent::Key {
                usage: 0x19,
                down: true
            },
            InputEvent::Key {
                usage: 0x19,
                down: false
            },
            InputEvent::Key {
                usage: modifier,
                down: false
            },
        ]
    );
    assert!(p.r.events().iter().any(|e| matches!(
        e,
        AuditEvent::ClipboardFiles {
            kind: Some("drop"),
            files: 1,
            state: TransferState::Done,
            ..
        }
    )));
    let first = p.host_clip.get_files().flatten().unwrap();
    let reads = p.r.media.activity_reads.load(Ordering::SeqCst);
    p.h.commands
        .send(ViewerCommand::DropFiles {
            paths: vec![src],
            at,
        })
        .await
        .unwrap();
    wait_until("drop intent received", || {
        p.r.media.activity_reads.load(Ordering::SeqCst) > reads
    })
    .await;
    p.r.media.activity.fetch_add(1, Ordering::SeqCst);
    tokio::time::timeout(WAIT, async {
        while let Some(ev) = p.h.events.recv().await {
            if matches!(
                ev,
                ViewerEvent::HostNotice {
                    code: rc_proto::notice_code::DROP_CLIPBOARD_ONLY,
                    ..
                }
            ) {
                return;
            }
        }
        panic!("session closed before notice");
    })
    .await
    .unwrap();
    assert_ne!(p.host_clip.get_files().flatten().unwrap(), first);
    assert_eq!(p.r.media.injected.lock().unwrap().len(), 7);
    assert!(names(&p.host_in).is_empty());
}

/// A service may inspect the console/logon/clipboard generation and publish staged roots.
/// Ordinary clipboard reads and writes must never go through its privileged host process.
#[derive(Default)]
struct ServiceClip {
    ordinary_access: std::sync::atomic::AtomicUsize,
    snapshots: std::sync::atomic::AtomicUsize,
    stage_grants: std::sync::atomic::AtomicUsize,
    switch_at_grant: std::sync::atomic::AtomicBool,
    logon: std::sync::atomic::AtomicU64,
    sequence: std::sync::atomic::AtomicU32,
    published: Mutex<Vec<PathBuf>>,
}

impl Clipboard for ServiceClip {
    fn get_text(&self) -> Option<String> {
        self.ordinary_access
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        None
    }
    fn set_text(&self, _: &str) -> bool {
        self.ordinary_access
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        false
    }
    fn get_files(&self) -> Option<Option<Vec<PathBuf>>> {
        self.ordinary_access
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        None
    }
    fn supports_files(&self) -> bool {
        true
    }
    fn drop_only(&self) -> Option<&dyn rc_core::DropClipboard> {
        Some(self)
    }
}

#[async_trait::async_trait]
impl rc_core::DropClipboard for ServiceClip {
    async fn snapshot(&self) -> Option<rc_core::DropClipboardStamp> {
        use std::sync::atomic::Ordering::SeqCst;
        self.snapshots.fetch_add(1, SeqCst);
        Some(rc_core::DropClipboardStamp {
            connection: 92,
            logon: self.logon.load(SeqCst),
            sequence: self.sequence.load(SeqCst),
        })
    }
    async fn publish(
        &self,
        expected: rc_core::DropClipboardStamp,
        roots: Vec<PathBuf>,
    ) -> Option<rc_core::DropClipboardStamp> {
        if expected != self.snapshot().await? {
            return None;
        }
        *self.published.lock().unwrap() = roots;
        self.sequence
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.snapshot().await
    }
    fn grant_stage_read(&self, stage: &Path, logon: u64) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        assert_eq!(logon, self.logon.load(SeqCst));
        assert!(stage.is_dir());
        assert_eq!(
            std::fs::read_dir(stage).unwrap().count(),
            0,
            "before any content is created"
        );
        self.stage_grants.fetch_add(1, SeqCst);
        if self.switch_at_grant.swap(false, SeqCst) {
            self.logon.fetch_add(1, SeqCst);
        }
        true
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_drop_only_pins_logon_and_publishes_verified_roots() {
    use std::sync::atomic::Ordering::SeqCst;
    let clip = Arc::new(ServiceClip::default());
    clip.logon.store(5000, SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let want = Permissions::VIEW | Permissions::INPUT | CLIP | FILES;
    let mut rig = rig_full(
        grant(want),
        Arc::new(NoPins),
        TransferConfig {
            clipboard: Some(clip.clone()),
            receive_dir: Some(dir.path().join("received")),
            clip_dir: Some(dir.path().join("private")),
            ..Default::default()
        },
    );
    let (mut v, grant) = connect_clip_files_viewer(&mut rig, want, false).await;
    assert!(grant.screen_drop && grant.clip_files && grant.screen_drop_only);
    assert!(matches!(
        next(&mut v).await,
        Some(Body::ServiceDesktop(state)) if state.normal
    ));
    wait_until("video", || !rig.media.video.lock().unwrap().is_empty()).await;
    let at = rc_core::DropPoint {
        display: 0,
        x: 234,
        y: 567,
    };
    let begin = |seq| {
        Body::DropBegin(rc_proto::DropBegin {
            seq,
            at: Some(at.into()),
        })
    };
    let data = b"verified bytes";
    let manifest = |seq, is_drop: bool| {
        Body::ClipboardFiles(rc_proto::ClipboardFiles {
            seq,
            roots: vec!["report.txt".into()],
            files: 1,
            bytes: data.len() as u64,
            drop_at: is_drop.then_some(at.into()),
            dirs: vec![],
        })
    };
    let file = |id, seq| {
        Body::FileOffer(rc_proto::FileOffer {
            clip_seq: seq,
            ..offer(id, "report.txt", data)
        })
    };

    // An ordinary batch with the same permissions must not stage, read or change the clipboard.
    v.send(manifest(1, false)).await;
    v.send(file(1, 1)).await;
    assert!(matches!(next(&mut v).await,Some(Body::FileCancel(c)) if c.id==1));
    assert_eq!(clip.snapshots.load(SeqCst), 0);
    assert_eq!(clip.stage_grants.load(SeqCst), 0);

    let session = session_id(&grant);
    rig.host
        .commands
        .send(HostCommand::PauseInput {
            session,
            paused: true,
        })
        .await
        .unwrap();
    assert!(matches!(next(&mut v).await, Some(Body::Notice(n)) if n.code == 1));
    v.send(begin(2)).await;
    v.send(manifest(2, true)).await;
    v.send(file(5, 2)).await;
    assert!(
        matches!(next(&mut v).await, Some(Body::Notice(n)) if n.code == rc_proto::notice_code::DROP_UNAVAILABLE)
    );
    assert!(matches!(next(&mut v).await, Some(Body::FileCancel(c)) if c.id == 5));
    assert!(clip.published.lock().unwrap().is_empty());
    assert_eq!(clip.stage_grants.load(SeqCst), 0);
    rig.host
        .commands
        .send(HostCommand::PauseInput {
            session,
            paused: false,
        })
        .await
        .unwrap();
    wait_until("input resumed", || {
        !rig.host.status.borrow().sessions[0].input_paused
    })
    .await;

    v.send(begin(3)).await;
    v.send(manifest(3, true)).await;
    v.send(file(3, 3)).await;
    assert!(matches!(next(&mut v).await,Some(Body::FileAccept(a)) if a.id==3));
    stream(&v, 3, 0, data).await;
    wait_until("service paste", || {
        rig.media.injected.lock().unwrap().len() == 7
    })
    .await;
    let files = clip.published.lock().unwrap().clone();
    assert_eq!(files.len(), 1);
    assert_eq!(std::fs::read(&files[0]).unwrap(), data);
    assert_eq!(clip.stage_grants.load(SeqCst), 1);

    let previous = next(&mut v).await;
    assert!(
        matches!(previous, Some(Body::FileDone(ref d)) if d.id == 3),
        "{previous:?}"
    );
    v.send(begin(5)).await;
    v.send(manifest(5, true)).await;
    v.send(file(7, 5)).await;
    assert!(matches!(next(&mut v).await,Some(Body::FileAccept(a)) if a.id==7));
    rig.host
        .commands
        .send(HostCommand::PauseInput {
            session,
            paused: true,
        })
        .await
        .unwrap();
    assert!(matches!(next(&mut v).await, Some(Body::Notice(n)) if n.code == 1));
    stream(&v, 7, 0, data).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match next(&mut v).await {
                Some(Body::Notice(n)) if n.code == rc_proto::notice_code::DROP_UNAVAILABLE => break,
                Some(Body::FileDone(_)) => (),
                other => panic!("unexpected {other:?}"),
            }
        }
    })
    .await
    .expect("paused drop cancelled");
    assert_eq!(*clip.published.lock().unwrap(), files);
    rig.host
        .commands
        .send(HostCommand::PauseInput {
            session,
            paused: false,
        })
        .await
        .unwrap();
    wait_until("resumed", || {
        !rig.host.status.borrow().sessions[0].input_paused
    })
    .await;

    // The generation changes between startup of the staging worker and clipboard publication.
    // Even though the fake native input backend would still accept the pinned target, no
    // further click/paste may run and the old selection stays published.
    clip.switch_at_grant.store(true, SeqCst);
    v.send(begin(6)).await;
    v.send(Body::ClipboardFiles(rc_proto::ClipboardFiles {
        seq: 6,
        roots: vec!["folder".into()],
        dirs: vec!["folder".into()],
        drop_at: Some(at.into()),
        ..Default::default()
    }))
    .await;
    wait_until("superseded logon", || {
        rig.events()
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    AuditEvent::ClipboardFiles {
                        kind: Some("drop"),
                        state: TransferState::Cancelled,
                        ..
                    }
                )
            })
            .count()
            >= 2
    })
    .await;
    assert_eq!(clip.stage_grants.load(SeqCst), 3);
    assert_eq!(*clip.published.lock().unwrap(), files);
    assert_eq!(rig.media.injected.lock().unwrap().len(), 7);
    assert_eq!(clip.ordinary_access.load(SeqCst), 0);
}

#[tokio::test]
async fn unguarded_backend_negotiates_regular_transfers_even_with_full_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let want = Permissions::VIEW | Permissions::INPUT | CLIP | FILES;
    let mut rig = rig_full(
        grant(want),
        Arc::new(NoPins),
        TransferConfig {
            clipboard: Some(clip("initial")),
            receive_dir: Some(dir.path().join("received")),
            clip_dir: Some(dir.path().join("clip")),
            ..Default::default()
        },
    );
    rig.media
        .unguarded_input
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (_viewer, grant) = connect_clip_files_viewer(&mut rig, want, false).await;
    assert!(grant.clip_files);
    assert!(!grant.screen_drop);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn screen_drop_intents_expire_and_cancel_without_retargeting() {
    use std::sync::atomic::Ordering;

    let dir = tempfile::tempdir().unwrap();
    let want = Permissions::VIEW | Permissions::INPUT | CLIP | FILES;
    let mut rig = rig_full(
        grant(want),
        Arc::new(NoPins),
        TransferConfig {
            clipboard: Some(clip("initial")),
            receive_dir: Some(dir.path().join("received")),
            clip_dir: Some(dir.path().join("clip")),
            ..Default::default()
        },
    );
    let (mut viewer, grant) = connect_clip_files_viewer(&mut rig, want, true).await;
    assert!(grant.screen_drop);
    wait_until("video started", || {
        !rig.media.video.lock().unwrap().is_empty()
    })
    .await;
    let at = rc_core::DropPoint {
        display: 0,
        x: 128,
        y: 512,
    };
    let begin = |seq| {
        Body::DropBegin(rc_proto::DropBegin {
            seq,
            at: Some(at.into()),
        })
    };
    let manifest = |seq, name: &str| {
        Body::ClipboardFiles(rc_proto::ClipboardFiles {
            seq,
            roots: vec![name.into()],
            dirs: vec![name.into()],
            drop_at: Some(at.into()),
            ..Default::default()
        })
    };
    let cancel = |seq| Body::ClipboardFilesCancel(rc_proto::ClipboardFilesCancel { seq });
    async fn expect_notice(viewer: &mut Viewer, code: u32) {
        tokio::time::timeout(WAIT, async {
            while let Some(body) = viewer.recv().await {
                if let Body::Notice(n) = body {
                    assert_eq!(n.code, code);
                    return;
                }
            }
            panic!("connection closed before notice");
        })
        .await
        .unwrap();
    }

    // A lost walker, failed validation and stale replay each release the reservation.
    viewer.send(begin(1)).await;
    wait_until("guarded begin", || {
        rig.media.activity_reads.load(Ordering::Acquire) == 1
    })
    .await;
    rig.clock
        .advance(rc_proto::limits::CLIP_FILES_IDLE_TIMEOUT + Duration::from_secs(1));
    expect_notice(&mut viewer, rc_proto::notice_code::DROP_UNAVAILABLE).await;
    viewer.send(begin(2)).await;
    viewer.send(manifest(2, "../invalid")).await;
    expect_notice(&mut viewer, rc_proto::notice_code::DROP_UNAVAILABLE).await;
    viewer.send(begin(2)).await;
    expect_notice(&mut viewer, rc_proto::notice_code::DROP_UNAVAILABLE).await;

    // A second sequence cannot replace the first, during its walk or its focus delay.
    viewer.send(begin(3)).await;
    viewer.send(begin(4)).await;
    expect_notice(&mut viewer, rc_proto::notice_code::DROP_UNAVAILABLE).await;
    viewer.send(manifest(4, "rejected")).await;
    viewer.send(cancel(4)).await;
    viewer.send(manifest(3, "accepted")).await;
    wait_until("first click", || {
        rig.media.injected.lock().unwrap().len() == 3
    })
    .await;
    viewer.send(begin(5)).await;
    let rejected_chunk = |offset| {
        Body::ClipboardDirs(rc_proto::ClipboardDirs {
            seq: 50,
            offset,
            dirs: vec!["ignored".into()],
            ..Default::default()
        })
    };
    viewer.send(rejected_chunk(0)).await;
    viewer.send(cancel(3)).await;
    // The rejection must survive the end of the paste delay. Later chunks of the
    // rejected sequence carry a nonzero offset, and the next valid drop must still work.
    viewer.send(rejected_chunk(1)).await;
    expect_notice(&mut viewer, rc_proto::notice_code::DROP_UNAVAILABLE).await;
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert_eq!(rig.media.injected.lock().unwrap().len(), 3);

    // Queued viewer input and a focus change with stationary pointer cannot redirect paste.
    viewer.send(begin(6)).await;
    viewer.send(manifest(6, "changed")).await;
    wait_until("second click", || {
        rig.media.injected.lock().unwrap().len() == 6
    })
    .await;
    viewer
        .input(rc_core::InputEvent::Key {
            usage: 0xe2,
            down: true,
        })
        .await
        .unwrap();
    rig.media.focus.fetch_add(1, Ordering::SeqCst);
    expect_notice(&mut viewer, rc_proto::notice_code::DROP_CLIPBOARD_ONLY).await;
    assert_eq!(rig.media.injected.lock().unwrap().len(), 6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clipboard_files_require_both_permissions_and_switch_and_never_leak_text() {
    // Only CLIP granted (no FILES): copying native files sends neither files nor accompanying text
    let mut p = pair(Permissions::VIEW | CLIP, NetProfile::default()).await;
    tokio::time::sleep(SETTLE).await;
    let f = p._dir.path().join("only-clip.txt");
    std::fs::write(&f, b"secret").unwrap();

    // Viewer → Host with only CLIP (no FILES): viewer copies native files, host stays untouched
    p.view_clip.set_files(std::slice::from_ref(&f));
    quiet(&mut p.h, SETTLE).await;
    assert_eq!(text(&p.host_clip), "host before");
    assert_eq!(p.host_clip.get_files(), Some(None));

    // Host → Viewer with only CLIP (no FILES): host copies native files, viewer stays untouched
    let mut p2 = pair(Permissions::VIEW | CLIP, NetProfile::default()).await;
    tokio::time::sleep(SETTLE).await;
    p2.host_clip.set_files(std::slice::from_ref(&f));
    quiet(&mut p2.h, SETTLE).await;
    assert_eq!(text(&p2.view_clip), "viewer before");
    assert_eq!(p2.view_clip.get_files(), Some(None));

    // Both CLIP and FILES granted, viewer turns clipboard switches off
    let mut p3 = pair(Permissions::VIEW | CLIP | FILES, NetProfile::default()).await;
    tokio::time::sleep(SETTLE).await;
    p3.h.clipboard_sync.send_replace(Some((false, false)));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let f2 = p3._dir.path().join("while-off.txt");
    std::fs::write(&f2, b"off").unwrap();
    p3.host_clip.set_files(std::slice::from_ref(&f2));
    p3.view_clip.set_files(std::slice::from_ref(&f));
    quiet(&mut p3.h, SETTLE).await;
    assert_eq!(p3.host_clip.get_files(), Some(Some(vec![f2])));
    assert_eq!(p3.view_clip.get_files(), Some(Some(vec![f])));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clipboard_files_over_limit_surfaces_notice_and_sends_nothing() {
    let mut p = pair(Permissions::VIEW | CLIP | FILES, NetProfile::default()).await;
    tokio::time::sleep(SETTLE).await;
    let bulk = p._dir.path().join("bulk");
    std::fs::create_dir(&bulk).unwrap();
    let mut roots = Vec::new();
    for i in 0..=rc_proto::limits::CLIP_FILES_MAX_ROOTS {
        let fp = bulk.join(format!("r{i}.txt"));
        std::fs::write(&fp, b"x").unwrap();
        roots.push(fp);
    }

    // Viewer over limit → ViewerEvent::ClipFilesOverLimit, nothing on host
    p.view_clip.set_files(&roots);
    tokio::time::timeout(WAIT, async {
        loop {
            match p.h.events.recv().await.expect("events") {
                ViewerEvent::ClipFilesOverLimit => break,
                ViewerEvent::Closed(c) => panic!("closed: {c:?}"),
                _ => {}
            }
        }
    })
    .await
    .expect("viewer over-limit event");
    assert_eq!(p.host_clip.get_files(), Some(None));

    // Host over limit → HostStatus.clip_over_limit incremented + Notice to viewer, nothing on viewer
    let before = p.view_clip.get_files();
    p.host_clip.set_files(&roots);
    tokio::time::timeout(WAIT, async {
        loop {
            match p.h.events.recv().await.expect("events") {
                ViewerEvent::HostNotice { code, .. }
                    if code == rc_proto::notice_code::CLIP_FILES_OVER_LIMIT =>
                {
                    break;
                }
                ViewerEvent::Closed(c) => panic!("closed: {c:?}"),
                _ => {}
            }
        }
    })
    .await
    .expect("host over-limit notice");
    assert_eq!(p.r.host.status.borrow().clip_over_limit, 1);
    assert_eq!(p.view_clip.get_files(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_viewer_without_clip_files_gets_no_new_messages_and_cannot_send_them() {
    let dir = tempfile::tempdir().unwrap();
    let host_clip = clip("host before");
    let transfer = TransferConfig {
        clipboard: Some(host_clip.clone()),
        receive_dir: Some(dir.path().join("host-in")),
        clip_dir: Some(dir.path().join("host-clip")),
        ..Default::default()
    };
    let mut r = rig_full(
        grant(Permissions::VIEW | CLIP | FILES),
        Arc::new(NoPins),
        transfer,
    );
    let otp = r.otp().await;
    // Viewer::connect sends clip_files: false (0.1.15 viewer)
    let (mut v, res) =
        Viewer::connect(r.dial().await, &otp, Permissions::VIEW | CLIP | FILES).await;
    res.expect("auth");
    let g = v.until_grant().await.expect("grant");
    assert!(
        !g.clip_files,
        "not granted when viewer did not advertise clip_files"
    );

    tokio::time::sleep(SETTLE).await;
    let f = dir.path().join("legacy.txt");
    std::fs::write(&f, b"hi").unwrap();
    host_clip.set_files(std::slice::from_ref(&f));

    // Host falls back to 0.1.15 text behavior and never sends ClipboardFiles on Control
    let got = tokio::time::timeout(WAIT, async {
        loop {
            let mut s = v.conn.accept_uni().await.unwrap();
            let mut pre = [0u8; 4];
            s.read_exact(&mut pre).await.unwrap();
            if rc_proto::parse_preface(pre).unwrap() == StreamKind::Clipboard {
                let b = rc_proto::read_frame(&mut s, rc_proto::limits::CLIPBOARD_MSG)
                    .await
                    .unwrap()
                    .unwrap();
                break rc_proto::decode::<rc_proto::ClipboardText>(&b).unwrap();
            }
        }
    })
    .await
    .expect("legacy text stream");
    assert_eq!(got.text, f.to_string_lossy());

    // Unnegotiated ClipboardFiles from that 0.1.15 viewer is a ProtocolError violation
    v.send(Body::ClipboardFiles(rc_proto::ClipboardFiles {
        drop_at: None,
        seq: 1,
        roots: vec!["a.txt".into()],
        dirs: vec![],
        files: 1,
        bytes: 1,
    }))
    .await;
    assert_eq!(
        bye(&next(&mut v).await),
        Some(ByeReason::ProtocolError as i32)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clipboard_files_abandoned_when_overtaken_by_newer_text() {
    let dir = tempfile::tempdir().unwrap();
    let clip_base = dir.path().join("clip");
    let host_clip = clip("host before");
    let transfer = TransferConfig {
        clipboard: Some(host_clip.clone()),
        receive_dir: Some(dir.path().join("host-in")),
        clip_dir: Some(clip_base.clone()),
        ..Default::default()
    };
    let mut r = rig_full(
        grant(Permissions::VIEW | CLIP | FILES),
        Arc::new(NoPins),
        transfer,
    );
    let otp = r.otp().await;

    // Scripted viewer advertising clip_files: true
    let mut v = Viewer::open(r.dial().await).await;
    let ch = rc_proto::encode(&rc_proto::Control {
        body: Some(Body::ClientHello(rc_proto::ClientHello {
            opus_v1: false,
            preferred_display: None,
            initial_quality: 0,
            version_min: 1,
            version_max: 1,
            nonce: vec![7; 32],
            methods: vec![rc_proto::AuthMethod::Otp as i32],
            want_permissions: (Permissions::VIEW | CLIP | FILES).bits(),
            viewer_label: "new-viewer".into(),
            codecs: vec![rc_proto::CodecId::Vp9 as i32],
            clip_image: true,
            clip_files: true,
            transfer_limits_v2: true,
            screen_drop: false,
        })),
    });
    rc_proto::write_frame(&mut v.tx, &ch).await.unwrap();
    let (sh, _) = v.recv_raw().await.expect("ServerHello");
    let t = rc_auth::Transcript::new(&v.conn.local_id(), &v.conn.peer().device_id, &ch, &sh);
    let mut exp = [0u8; 32];
    v.conn
        .export_keying_material(rc_auth::EXPORTER_LABEL, &t.context(), &mut exp)
        .unwrap();
    let (mut st, msg_a) = rc_auth::ViewerOtp::start(&otp, t.with_exporter(exp)).unwrap();
    v.send(Body::AuthStep(rc_proto::AuthStep { payload: msg_a }))
        .await;
    let Some(Body::AuthStep(msg_b)) = v.recv().await else {
        panic!("msg_b")
    };
    let vc = st.on_msg_b(&msg_b.payload).unwrap();
    v.send(Body::AuthStep(rc_proto::AuthStep {
        payload: vc.to_vec(),
    }))
    .await;
    let Some(Body::AuthStep(hc)) = v.recv().await else {
        panic!("hc")
    };
    st.on_host_confirm(&hc.payload).unwrap();
    assert!(matches!(v.recv().await, Some(Body::AuthResult(a)) if a.ok));
    let g = v.until_grant().await.expect("grant");
    assert!(g.clip_files && g.transfer_limits_v2);

    // Start batch seq=1, accept file id=1, then overtake it with ClipboardText seq=2 before data arrives
    v.send(Body::ClipboardDirs(rc_proto::ClipboardDirs {
        seq: 1,
        dirs: vec!["empty".into()],
        ..Default::default()
    }))
    .await;
    v.send(Body::ClipboardDirs(rc_proto::ClipboardDirs {
        seq: 1,
        offset: 1,
        dirs: vec![],
        manifest: Some(rc_proto::ClipboardFiles {
            drop_at: None,
            seq: 1,
            roots: vec!["slow.bin".into(), "empty".into()],
            dirs: vec![],
            files: 1,
            bytes: 8,
        }),
    }))
    .await;
    v.send(Body::FileOffer(rc_proto::FileOffer {
        id: 1,
        name: "slow.bin".into(),
        size: 8,
        blake3: blake3::hash(b"12345678").as_bytes().to_vec(),
        clip_seq: 1,
        ..Default::default()
    }))
    .await;
    assert!(matches!(next(&mut v).await, Some(Body::FileAccept(a)) if a.id == 1));

    let mut s = v.open_uni(StreamKind::Clipboard).await;
    let b = rc_proto::encode(&rc_proto::ClipboardText {
        text: "newer text wins".into(),
        seq: 2,
    });
    rc_proto::write_frame(&mut s, &b).await.unwrap();
    s.shutdown().await.unwrap();

    assert!(matches!(next(&mut v).await, Some(Body::FileCancel(c)) if c.id == 1));
    wait_until("newer text applied", || {
        text(&host_clip) == "newer text wins"
    })
    .await;
    assert_eq!(host_clip.get_files(), Some(None));
    wait_until("pending stage deleted", || {
        active_stage_dirs(&clip_base) == 0
    })
    .await;
}

async fn connect_clip_files_viewer(
    r: &mut Rig,
    want: Permissions,
    transfer_limits_v2: bool,
) -> (Viewer, rc_proto::SessionGrant) {
    let otp = r.otp().await;
    let mut v = Viewer::open(r.dial().await).await;
    let ch = rc_proto::encode(&rc_proto::Control {
        body: Some(Body::ClientHello(rc_proto::ClientHello {
            opus_v1: false,
            preferred_display: None,
            initial_quality: 0,
            version_min: 1,
            version_max: 1,
            nonce: vec![7; 32],
            methods: vec![rc_proto::AuthMethod::Otp as i32],
            want_permissions: want.bits(),
            viewer_label: "scripted".into(),
            codecs: vec![rc_proto::CodecId::Vp9 as i32],
            clip_image: true,
            clip_files: true,
            transfer_limits_v2,
            screen_drop: want.contains(Permissions::INPUT),
        })),
    });
    rc_proto::write_frame(&mut v.tx, &ch).await.unwrap();
    let (sh, _) = v.recv_raw().await.expect("ServerHello");
    let t = rc_auth::Transcript::new(&v.conn.local_id(), &v.conn.peer().device_id, &ch, &sh);
    let mut exp = [0u8; 32];
    v.conn
        .export_keying_material(rc_auth::EXPORTER_LABEL, &t.context(), &mut exp)
        .unwrap();
    let (mut st, msg_a) = rc_auth::ViewerOtp::start(&otp, t.with_exporter(exp)).unwrap();
    v.send(Body::AuthStep(rc_proto::AuthStep { payload: msg_a }))
        .await;
    let Some(Body::AuthStep(msg_b)) = v.recv().await else {
        panic!("msg_b")
    };
    let vc = st.on_msg_b(&msg_b.payload).unwrap();
    v.send(Body::AuthStep(rc_proto::AuthStep {
        payload: vc.to_vec(),
    }))
    .await;
    let Some(Body::AuthStep(hc)) = v.recv().await else {
        panic!("hc")
    };
    st.on_host_confirm(&hc.payload).unwrap();
    assert!(matches!(v.recv().await, Some(Body::AuthResult(a)) if a.ok));
    let g = v.until_grant().await.expect("grant");
    (v, g)
}

fn active_stage_dirs(base: &Path) -> usize {
    let Ok(rd) = std::fs::read_dir(base) else {
        return 0;
    };
    rd.filter_map(Result::ok)
        .filter(|e| {
            e.file_type().is_ok_and(|t| t.is_dir())
                && e.file_name().to_str().is_some_and(|n| n.starts_with("p-"))
        })
        .flat_map(|p| std::fs::read_dir(p.path()).into_iter().flatten().flatten())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clip_files_not_granted_when_host_lacks_clipboard_or_stage_dir() {
    let dir = tempfile::tempdir().unwrap();
    let want = Permissions::VIEW | CLIP | FILES;

    // Host without clipboard (e.g. Windows SYSTEM service) -> clip_files: false
    let mut r_no_clip = rig_full(
        grant(want),
        Arc::new(NoPins),
        TransferConfig {
            clipboard: None,
            clip_dir: Some(dir.path().join("clip")),
            ..Default::default()
        },
    );
    let (_, g1) = connect_clip_files_viewer(&mut r_no_clip, want, false).await;
    assert!(!g1.clip_files && !g1.transfer_limits_v2);

    // Host without clip_dir -> clip_files: false
    let mut r_no_dir = rig_full(
        grant(want),
        Arc::new(NoPins),
        TransferConfig {
            clipboard: Some(clip("h")),
            clip_dir: None,
            ..Default::default()
        },
    );
    let (_, g2) = connect_clip_files_viewer(&mut r_no_dir, want, false).await;
    assert!(!g2.clip_files);

    // View-only session with existing `clip_dir` must NEVER read `Clipboard::get_files()`
    let existing_clip_dir = dir.path().join("existing-clip");
    std::fs::create_dir_all(&existing_clip_dir).unwrap();
    let untouched_clip = clip("untouched");
    let mut r_view = rig_full(
        grant(Permissions::VIEW),
        Arc::new(NoPins),
        TransferConfig {
            clipboard: Some(untouched_clip.clone()),
            clip_dir: Some(existing_clip_dir),
            ..Default::default()
        },
    );
    let (_v3, _g3) = connect_clip_files_viewer(&mut r_view, Permissions::VIEW, false).await;
    tokio::time::sleep(Duration::from_millis(650)).await;
    assert_eq!(
        untouched_clip
            .get_files_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "view-only session startup sweep must never touch OS clipboard"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clipboard_files_replacement_keeps_guard_and_stale_or_zero_seq_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let clip_base = dir.path().join("clip");
    let host_clip = clip("host initial");
    // Receive-only clipboard direction on host (`CLIP_VIEWER_TO_HOST | FILE_VIEWER_TO_HOST`, no `CLIP_HOST_TO_VIEWER`)
    let perms =
        Permissions::VIEW | Permissions::CLIP_VIEWER_TO_HOST | Permissions::FILE_VIEWER_TO_HOST;
    let mut r = rig_full(
        grant(perms),
        Arc::new(NoPins),
        TransferConfig {
            clipboard: Some(host_clip.clone()),
            clip_dir: Some(clip_base.clone()),
            ..Default::default()
        },
    );
    let (mut v, g) = connect_clip_files_viewer(&mut r, perms, false).await;
    assert!(g.clip_files);

    // Batch A (`seq = 1`, 4 bytes) accepted
    v.send(Body::ClipboardFiles(rc_proto::ClipboardFiles {
        drop_at: None,
        seq: 1,
        roots: vec!["a.txt".into()],
        dirs: vec![],
        files: 1,
        bytes: 4,
    }))
    .await;
    v.send(Body::FileOffer(rc_proto::FileOffer {
        id: 1,
        name: "a.txt".into(),
        size: 4,
        blake3: blake3::hash(b"aaaa").as_bytes().to_vec(),
        clip_seq: 1,
        ..Default::default()
    }))
    .await;
    assert!(matches!(next(&mut v).await, Some(Body::FileAccept(a)) if a.id == 1));

    // Batch B (`seq = 2`, 5 bytes) replaces Batch A; Batch A's cancellation must NOT clear Batch B's guard!
    v.send(Body::ClipboardFiles(rc_proto::ClipboardFiles {
        drop_at: None,
        seq: 2,
        roots: vec!["b.txt".into()],
        dirs: vec![],
        files: 1,
        bytes: 5,
    }))
    .await;
    assert!(matches!(next(&mut v).await, Some(Body::FileCancel(c)) if c.id == 1));

    // Stale (`seq = 1`) and zero (`seq = 0`) manifests while Batch B is active MUST NOT cancel B
    for bad_seq in [0, 1] {
        v.send(Body::ClipboardFiles(rc_proto::ClipboardFiles {
            drop_at: None,
            seq: bad_seq,
            roots: vec!["stale.txt".into()],
            dirs: vec![],
            files: 1,
            bytes: 4,
        }))
        .await;
    }
    v.send(Body::FileOffer(rc_proto::FileOffer {
        id: 3,
        name: "b.txt".into(),
        size: 5,
        blake3: blake3::hash(b"bbbbb").as_bytes().to_vec(),
        clip_seq: 2,
        ..Default::default()
    }))
    .await;
    assert!(
        matches!(next(&mut v).await, Some(Body::FileAccept(a)) if a.id == 3),
        "stale/0 manifests must not cancel Batch B"
    );

    // Local user copies on host BEFORE Batch B completes -> guard blocks Batch B publication
    // (either immediately on the 500 ms clip_tick via `FileCancel(3)` or at publication after `FileDone(3)`).
    host_clip.set_text("host local copy wins");
    if let Ok(mut fs) = v.conn.open_uni().await {
        let _ = fs.write_all(&rc_proto::preface(StreamKind::File)).await;
        let _ = rc_proto::write_frame(
            &mut fs,
            &rc_proto::encode(&rc_proto::FileData { id: 3, offset: 0 }),
        )
        .await;
        let _ = fs.write_all(b"bbbbb").await;
        let _ = fs.shutdown().await;
    }
    let reply = next(&mut v).await;
    assert!(
        matches!(&reply, Some(Body::FileDone(d)) if d.id == 3 && d.ok)
            || matches!(&reply, Some(Body::FileCancel(c)) if c.id == 3),
        "expected FileDone(3) or FileCancel(3), got {reply:?}"
    );

    wait_until(
        "Batch B (5 bytes) audited as Cancelled and stage deleted",
        || {
            r.events().iter().any(|e| {
                matches!(
                    e,
                    AuditEvent::ClipboardFiles {
                        direction: DataDirection::ViewerToHost,
                        files: 1,
                        bytes: 5,
                        state: TransferState::Cancelled,
                        ..
                    }
                )
            }) && active_stage_dirs(&clip_base) == 0
        },
    )
    .await;
    assert_eq!(text(&host_clip), "host local copy wins");
    assert_eq!(host_clip.get_files(), Some(None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clipboard_files_audit_failures_and_set_files_failure_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let clip_base = dir.path().join("clip");
    let host_clip = clip("host before");
    let want = Permissions::VIEW | CLIP | FILES;
    let mut r = rig_full(
        grant(want),
        Arc::new(NoPins),
        TransferConfig {
            clipboard: Some(host_clip.clone()),
            receive_dir: Some(dir.path().join("host-in")),
            clip_dir: Some(clip_base.clone()),
            ..Default::default()
        },
    );
    let (mut v, _) = connect_clip_files_viewer(&mut r, want, true).await;
    tokio::time::sleep(SETTLE).await;

    // 1) ViewerToHost Active audit failure: ZERO staging directories created on disk!
    r.audit
        .fail
        .store(true, std::sync::atomic::Ordering::SeqCst);
    v.send(Body::ClipboardFiles(rc_proto::ClipboardFiles {
        drop_at: None,
        seq: 1,
        roots: vec!["unlogged.txt".into()],
        dirs: vec![],
        files: 1,
        bytes: 3,
    }))
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !clip_base.exists(),
        "audit failure must prevent staging directory creation"
    );

    // 2) HostToViewer Active audit failure: NO ClipboardFiles and NO bogus FileCancel on wire!
    // Repeated relative paths push the directory manifest past one control frame.
    let hf = dir.path().join("host-src");
    let prefix = "d".repeat(180);
    let nested = hf.join(&prefix);
    std::fs::create_dir_all(&nested).unwrap();
    for id in 0..(rc_proto::limits::CONTROL_MSG / prefix.len() + 1) {
        std::fs::create_dir(nested.join(id.to_string())).unwrap();
    }
    host_clip.set_files(std::slice::from_ref(&hf));
    let wire = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match v.recv().await {
                Some(
                    b @ (Body::ClipboardDirs(_)
                    | Body::ClipboardFiles(_)
                    | Body::FileOffer(_)
                    | Body::FileCancel(_)),
                ) => {
                    break Some(b);
                }
                Some(_) => {}
                None => break None,
            }
        }
    })
    .await;
    assert!(
        wire.is_err(),
        "nothing should cross on HostToViewer audit failure: {wire:?}"
    );

    // 3) Re-enable audit, fail OS `set_files` on zero-byte file -> stage discarded + Failed audited!
    r.audit
        .fail
        .store(false, std::sync::atomic::Ordering::SeqCst);
    host_clip
        .fail_set_files
        .store(true, std::sync::atomic::Ordering::SeqCst);
    v.send(Body::ClipboardFiles(rc_proto::ClipboardFiles {
        drop_at: None,
        seq: 2,
        roots: vec!["empty.txt".into()],
        dirs: vec![],
        files: 1,
        bytes: 0,
    }))
    .await;
    v.send(Body::FileOffer(rc_proto::FileOffer {
        id: 1,
        name: "empty.txt".into(),
        size: 0,
        blake3: blake3::hash(b"").as_bytes().to_vec(),
        clip_seq: 2,
        ..Default::default()
    }))
    .await;
    assert!(matches!(next(&mut v).await, Some(Body::FileAccept(a)) if a.id == 1));
    let mut fs = v.open_uni(StreamKind::File).await;
    rc_proto::write_frame(
        &mut fs,
        &rc_proto::encode(&rc_proto::FileData { id: 1, offset: 0 }),
    )
    .await
    .unwrap();
    fs.shutdown().await.unwrap();
    assert!(matches!(next(&mut v).await, Some(Body::FileDone(d)) if d.id == 1 && d.ok));

    wait_until(
        "OS set_files failure audited as Failed and stage deleted",
        || {
            r.events().iter().any(|e| {
                matches!(
                    e,
                    AuditEvent::ClipboardFiles {
                        direction: DataDirection::ViewerToHost,
                        files: 1,
                        bytes: 0,
                        state: TransferState::Failed,
                        ..
                    }
                )
            }) && active_stage_dirs(&clip_base) == 0
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clipboard_files_non_cooperative_peer_violations_revocation_and_burst_throttle() {
    let dir = tempfile::tempdir().unwrap();

    // 1) Missing FILE_VIEWER_TO_HOST -> PermissionViolation on ClipboardFiles
    let mut r1 = rig_full(
        grant(Permissions::VIEW | CLIP),
        Arc::new(NoPins),
        TransferConfig {
            clipboard: Some(clip("h")),
            clip_dir: Some(dir.path().join("c1")),
            ..Default::default()
        },
    );
    let (mut v1, _) = connect_clip_files_viewer(&mut r1, Permissions::VIEW | CLIP, false).await;
    v1.send(Body::ClipboardFiles(rc_proto::ClipboardFiles {
        drop_at: None,
        seq: 1,
        roots: vec!["x.txt".into()],
        dirs: vec![],
        files: 1,
        bytes: 1,
    }))
    .await;
    assert_eq!(
        bye(&next(&mut v1).await),
        Some(ByeReason::PermissionViolation as i32)
    );

    // 2) Missing CLIP_VIEWER_TO_HOST -> PermissionViolation on tagged FileOffer { clip_seq != 0 }
    let mut r2 = rig_full(
        grant(Permissions::VIEW | FILES),
        Arc::new(NoPins),
        TransferConfig {
            clipboard: Some(clip("h")),
            receive_dir: Some(dir.path().join("in2")),
            clip_dir: Some(dir.path().join("c2")),
            ..Default::default()
        },
    );
    let (mut v2, _) = connect_clip_files_viewer(&mut r2, Permissions::VIEW | FILES, false).await;
    v2.send(Body::FileOffer(rc_proto::FileOffer {
        id: 1,
        name: "x.txt".into(),
        size: 1,
        blake3: vec![0; 32],
        clip_seq: 1,
        ..Default::default()
    }))
    .await;
    assert_eq!(
        bye(&next(&mut v2).await),
        Some(ByeReason::PermissionViolation as i32)
    );

    // 3) Unnegotiated tagged FileOffer { clip_seq != 0 } -> ProtocolError
    let mut r3 = rig_full(
        grant(Permissions::VIEW | CLIP | FILES),
        Arc::new(NoPins),
        TransferConfig {
            clipboard: Some(clip("h")),
            receive_dir: Some(dir.path().join("in3")),
            clip_dir: Some(dir.path().join("c3")),
            ..Default::default()
        },
    );
    let otp3 = r3.otp().await;
    let (mut v3, res3) =
        Viewer::connect(r3.dial().await, &otp3, Permissions::VIEW | CLIP | FILES).await;
    res3.unwrap();
    v3.until_grant().await.unwrap();
    v3.send(Body::FileOffer(rc_proto::FileOffer {
        id: 1,
        name: "x.txt".into(),
        size: 1,
        blake3: vec![0; 32],
        clip_seq: 1,
        ..Default::default()
    }))
    .await;
    assert_eq!(
        bye(&next(&mut v3).await),
        Some(ByeReason::ProtocolError as i32)
    );

    // 4) Mid-stream permission reduction + burst rate-limit preserving active 4th batch
    let clip_base = dir.path().join("c4");
    let rx_dir = dir.path().join("in4");
    std::fs::create_dir_all(&rx_dir).unwrap();
    let host_clip = clip("keep host");
    let mut r4 = rig_full(
        grant(Permissions::VIEW | CLIP | FILES),
        Arc::new(NoPins),
        TransferConfig {
            clipboard: Some(host_clip.clone()),
            receive_dir: Some(rx_dir.clone()),
            clip_dir: Some(clip_base.clone()),
            ..Default::default()
        },
    );
    let (mut v4, g4) =
        connect_clip_files_viewer(&mut r4, Permissions::VIEW | CLIP | FILES, false).await;
    let sid = session_id(&g4);

    // Flood 6 manifests in the same FakeClock instant: 1..=4 accepted (4 replaces 3..1), 5..=6 throttled without cancelling 4!
    for seq in 1..=6 {
        v4.send(Body::ClipboardFiles(rc_proto::ClipboardFiles {
            drop_at: None,
            seq,
            roots: vec!["mid.bin".into()],
            dirs: vec![],
            files: 1,
            bytes: 8,
        }))
        .await;
    }
    v4.send(Body::FileOffer(rc_proto::FileOffer {
        id: 1,
        name: "mid.bin".into(),
        size: 8,
        blake3: blake3::hash(b"12345678").as_bytes().to_vec(),
        clip_seq: 4,
        ..Default::default()
    }))
    .await;
    assert!(
        matches!(next(&mut v4).await, Some(Body::FileAccept(a)) if a.id == 1),
        "rate-limited manifests 5..=6 must not cancel active batch 4"
    );

    // Open File stream and write half the payload, then revoke FILE_VIEWER_TO_HOST mid-stream!
    let mut fs = v4.open_uni(StreamKind::File).await;
    rc_proto::write_frame(
        &mut fs,
        &rc_proto::encode(&rc_proto::FileData { id: 1, offset: 0 }),
    )
    .await
    .unwrap();
    fs.write_all(b"1234").await.unwrap();
    r4.host
        .commands
        .send(HostCommand::ReducePermissions {
            session: sid,
            keep: Permissions::VIEW | CLIP,
        })
        .await
        .unwrap();

    let mut saw_cancel = false;
    while !saw_cancel {
        if let Some(Body::FileCancel(c)) = next(&mut v4).await
            && c.id == 1
        {
            saw_cancel = true;
        }
    }
    wait_until("revoked mid-stream stage deleted", || {
        active_stage_dirs(&clip_base) == 0
    })
    .await;
    assert!(names(&rx_dir).is_empty(), "ordinary receive_dir untouched");
    assert_eq!(text(&host_clip), "keep host");
    assert_eq!(host_clip.get_files(), Some(None));
}
