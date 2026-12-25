//! SEC-AUTHZ: security PoCs for "what a viewer can do once it has some session".
//!
//! The `sec_authz_<n>_…` tests began as failing PoCs (Fable 5.2 security test, findings
//! SEC-AUTHZ-1..5) and are now regression tests for their fixes. The others confirm a defence
//! that held from the start.

#[path = "session_common.rs"]
mod common;

use common::*;
use rc_auth::{EXPORTER_LABEL, Transcript, ViewerPassword};
use rc_core::{
    AuditEvent, Clipboard, ConsentDecision, ConsentPrompt, ConsentRequest, DeviceAccess, DeviceId,
    HostCommand, NoPins, Permissions, PinLookup, PinStore, UnattendedLock, UnattendedStore,
};
use rc_proto::control::Body;
use rc_proto::{AuthMethod, ByeReason, StreamKind};
use rc_testkit::{NetProfile, device, mem_pair};
use rc_transfer::TransferConfig;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

const PW: &str = "unattended secret 1";
const VI: Permissions = Permissions::VIEW.union(Permissions::INPUT);
const FILE_IN: Permissions = Permissions::FILE_VIEWER_TO_HOST;
const CLIP_IN: Permissions = Permissions::CLIP_VIEWER_TO_HOST;
const ALL: Permissions = Permissions::all().difference(Permissions::AUDIO);

// ---- rig pieces (as in session_unattended.rs)

struct MemStore(Vec<u8>, Mutex<UnattendedLock>);
impl UnattendedStore for MemStore {
    fn record(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        Ok(Some(Zeroizing::new(self.0.clone())))
    }
    fn set_record(&self, _: Option<&[u8]>) -> Result<(), String> {
        Ok(())
    }
    fn lockout(&self) -> Result<UnattendedLock, String> {
        Ok(self.1.lock().unwrap().clone())
    }
    fn save_lockout(&self, l: &UnattendedLock) -> Result<(), String> {
        *self.1.lock().unwrap() = l.clone();
        Ok(())
    }
}

/// device(1) pinned with one access profile; `remembered` counts `remember*` calls.
struct MemPins {
    access: DeviceAccess,
    remembered: Mutex<usize>,
}
impl PinLookup for MemPins {
    fn is_pinned(&self, peer: &DeviceId) -> bool {
        *peer == device(1)
    }
    fn access(&self, peer: &DeviceId) -> Option<DeviceAccess> {
        self.is_pinned(peer)
            .then(|| self.access.clone().normalize())
    }
}
impl PinStore for MemPins {
    fn remember(&self, _: &DeviceId, _: &str) -> Result<(), String> {
        *self.remembered.lock().unwrap() += 1;
        Ok(())
    }
}
fn pins(p: Permissions) -> Arc<MemPins> {
    Arc::new(MemPins {
        access: DeviceAccess {
            permissions: p,
            ..Default::default()
        },
        remembered: Mutex::new(0),
    })
}

/// Answers the n-th prompt with `answers[n]` (None = deny; past the end = never answers).
struct Script {
    answers: Vec<Option<ConsentDecision>>,
    seen: Mutex<Vec<ConsentRequest>>,
}
#[async_trait::async_trait]
impl ConsentPrompt for Script {
    async fn ask(&self, req: ConsentRequest) -> ConsentDecision {
        let n = {
            let mut s = self.seen.lock().unwrap();
            s.push(req);
            s.len() - 1
        };
        match self.answers.get(n) {
            Some(Some(d)) => *d,
            Some(None) => ConsentDecision::Deny,
            None => std::future::pending().await,
        }
    }
}
fn script(answers: Vec<Option<ConsentDecision>>) -> Arc<Script> {
    Arc::new(Script {
        answers,
        seen: Mutex::new(vec![]),
    })
}
fn allow(permissions: Permissions) -> Option<ConsentDecision> {
    Some(ConsentDecision::Grant {
        permissions,
        remember: false,
    })
}
impl Script {
    fn prompts(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

/// PinnedPassword login of device(1) with the right password, up to the SessionGrant.
async fn unattended(r: &Rig, want: Permissions) -> (Viewer, rc_proto::SessionGrant) {
    let (vc, hc) = mem_pair(device(1), device(2), NetProfile::default());
    r.conns.send(hc).await.unwrap();
    let mut v = Viewer::open(vc).await;
    let ch = v.hello_with(want, &[AuthMethod::PinnedPassword]).await;
    let (sh, _) = v.recv_raw().await.expect("ServerHello");
    let t = Transcript::new(&v.conn.local_id(), &v.conn.peer().device_id, &ch, &sh);
    let mut e = [0u8; 32];
    v.conn
        .export_keying_material(EXPORTER_LABEL, &t.context(), &mut e)
        .unwrap();
    let (st, ke1) = ViewerPassword::start(PW, t.with_exporter(e)).unwrap();
    v.send(Body::AuthStep(rc_proto::AuthStep { payload: ke1 }))
        .await;
    let Some(Body::AuthStep(ke2)) = v.recv().await else {
        panic!("KE2")
    };
    let ke3 = st.on_ke2(&ke2.payload).unwrap();
    v.send(Body::AuthStep(rc_proto::AuthStep { payload: ke3 }))
        .await;
    assert!(matches!(v.recv().await, Some(Body::AuthResult(a)) if a.ok));
    let Some(Body::SessionGrant(g)) = v.recv().await else {
        panic!("grant")
    };
    (v, g)
}

/// Attended OTP session up to the grant.
async fn attended(r: &mut Rig, want: Permissions) -> (Viewer, rc_proto::SessionGrant) {
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, want).await;
    res.expect("auth");
    let g = v.until_grant().await.expect("grant");
    (v, g)
}

async fn next_perms(v: &mut Viewer) -> Permissions {
    loop {
        match v.recv().await {
            Some(Body::PermissionChange(p)) => {
                return Permissions::from_bits_truncate(p.permissions);
            }
            Some(_) => {}
            None => panic!("closed"),
        }
    }
}

async fn request(v: &mut Viewer, p: Permissions) {
    v.send(Body::PermissionRequest(rc_proto::PermissionRequest {
        permissions: p.bits(),
    }))
    .await;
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

#[derive(Default)]
struct MemClip(Mutex<String>);
impl Clipboard for MemClip {
    fn get_text(&self) -> Option<String> {
        Some(self.0.lock().unwrap().clone())
    }
    fn set_text(&self, t: &str) -> bool {
        *self.0.lock().unwrap() = t.into();
        true
    }
}

// ---- findings (fail on the current code)

/// SEC-AUTHZ-1. Unattended session, profile = view + control. The viewer asks for a permission
/// outside the profile, so the consent sheet opens; the host user (who is there) switches
/// "control" OFF in that sheet and allows the rest. router.rs `on_answer` applies the reduction
/// but does not record it in `host_reduced`, so `auto_grant` hands INPUT back on the viewer's
/// next PermissionRequest without any prompt.
#[tokio::test]
async fn sec_authz_1_sheet_reduction_is_given_back_without_consent() {
    let consent = script(vec![allow(Permissions::VIEW | FILE_IN), None]);
    let store = Arc::new(MemStore(
        rc_auth::unattended_record(PW).unwrap().to_vec(),
        Default::default(),
    ));
    let r = rig_with(consent.clone(), pins(VI), Default::default(), store);
    let (mut v, g) = unattended(&r, VI).await;
    assert_eq!(g.permissions, VI.bits());

    request(&mut v, FILE_IN).await;
    assert_eq!(next_perms(&mut v).await, Permissions::VIEW | FILE_IN);
    assert_eq!(consent.prompts(), 1);
    v.input(KEY_A).await.ok();

    // the viewer simply asks for control again (INPUT alone normalizes to nothing: VIEW with it)
    request(&mut v, VI).await;
    let got = next_perms(&mut v).await;
    assert_eq!(
        (got, consent.prompts()),
        (Permissions::VIEW | FILE_IN, 2),
        "control the host user took away came back without a prompt"
    );
}

/// Pinned login of device(1) that gets denied. -> the ServerHello's retry_after_ms (0 = it got
/// to the consent prompt).
async fn knock(r: &Rig) -> u32 {
    let mut v = Viewer::open(r.dial().await).await;
    v.hello_with(ALL, &[AuthMethod::Pinned]).await;
    let Some(Body::ServerHello(s)) = v.recv().await else {
        panic!("ServerHello")
    };
    if s.retry_after_ms == 0 {
        assert!(matches!(v.recv().await, Some(Body::AuthResult(a)) if a.ok));
        let _ = v.until_grant().await;
        let _ = close_code(&v.conn).await;
    }
    s.retry_after_ms
}

/// SEC-AUTHZ-2. A remembered (pinned) device skips the OTP. Once its consent prompt is denied
/// (or not answered) it must wait, longer each time, before it may put the sheet up again (the
/// sheet is modal in the UI: the user needs that time to revoke the device).
#[tokio::test]
async fn sec_authz_2_denied_pinned_device_is_prompted_again_at_once() {
    let consent = script(vec![None; 20]);
    let r = rig_pins(consent.clone(), pins(VI));
    for _ in 0..20 {
        knock(&r).await;
    }
    assert_eq!(consent.prompts(), 1, "one prompt, then the device waits");
    r.clock.advance(Duration::from_secs(10));
    assert_eq!(knock(&r).await, 0, "asked again after the wait");
    assert_eq!(consent.prompts(), 2);
    let wait = knock(&r).await;
    assert!((29_000..=30_000).contains(&wait), "longer wait: {wait} ms");
}

/// SEC-AUTHZ-3. With FILE_VIEWER_TO_HOST, every interrupted transfer leaves its bytes in the
/// hidden `.partial` folder for 7 days. A failed transfer no longer counts against
/// MAX_TRANSFERS, and nothing caps the partial files of one peer: the disk can be filled (down
/// to the 64 MiB margin) with data the user never sees in the receive folder.
#[tokio::test]
async fn sec_authz_3_interrupted_partials_are_not_capped() {
    let dir = tempfile::tempdir().unwrap();
    let transfer = TransferConfig {
        clipboard: None,
        receive_dir: Some(dir.path().to_owned()),
        ..Default::default()
    };
    let perms = Permissions::VIEW | FILE_IN;
    let mut r = rig_full(grant(perms), Arc::new(NoPins), transfer);
    let (mut v, _g) = attended(&mut r, perms).await;
    let data = vec![7u8; 64 * 1024];
    const N: u32 = 24;
    for i in 0..N {
        let id = 2 * i + 1;
        let mut o = offer(id, &format!("p{i}.bin"), &data);
        o.size += 1; // one byte is never sent
        v.send(Body::FileOffer(o)).await;
        loop {
            match v.recv().await {
                Some(Body::FileAccept(a)) if a.id == id => break,
                Some(_) => {}
                None => panic!("closed"),
            }
        }
        let mut s = v.open_uni(StreamKind::File).await;
        let h = rc_proto::encode(&rc_proto::FileData { id, offset: 0 });
        rc_proto::write_frame(&mut s, &h).await.unwrap();
        s.write_all(&data).await.unwrap();
        s.shutdown().await.unwrap();
        loop {
            match v.recv().await {
                Some(Body::FileDone(d)) if d.id == id => break,
                Some(_) => {}
                None => panic!("closed"),
            }
        }
    }
    let left: Vec<u64> = std::fs::read_dir(dir.path().join(".partial"))
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap().len())
        .collect();
    assert!(
        left.len() <= rc_proto::limits::MAX_TRANSFERS,
        "{} partial files ({} bytes) kept for one peer in one session",
        left.len(),
        left.iter().sum::<u64>()
    );
}

async fn send_clip(v: &Viewer, text: &str) {
    let mut s = v.open_uni(StreamKind::Clipboard).await;
    let b = rc_proto::encode(&rc_proto::ClipboardText {
        text: text.into(),
        seq: 0,
    });
    rc_proto::write_frame(&mut s, &b).await.unwrap();
    s.shutdown().await.unwrap();
}

/// SEC-AUTHZ-4. Every applied clipboard text of a viewer with CLIP_VIEWER_TO_HOST is one
/// fsync-ed audit record, and the audit log is never rotated (rc-store reads and verifies the
/// whole file at every start and for the History screen). A flood is applied at most twice a
/// second (the newest text wins), and the same text again is not applied (nor audited) at all.
#[tokio::test]
async fn sec_authz_4_clipboard_streams_are_not_rate_limited() {
    let clip = Arc::new(MemClip::default());
    let transfer = TransferConfig {
        clipboard: Some(clip.clone()),
        receive_dir: None,
        ..Default::default()
    };
    let perms = Permissions::VIEW | CLIP_IN;
    let mut r = rig_full(grant(perms), Arc::new(NoPins), transfer);
    let (v, _g) = attended(&mut r, perms).await;
    let clips = |r: &Rig| {
        r.events()
            .iter()
            .filter(|e| matches!(e, AuditEvent::Clipboard { .. }))
            .count()
    };
    let t0 = std::time::Instant::now();
    for i in 0..300 {
        send_clip(&v, &i.to_string()).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    send_clip(&v, "last").await;
    eventually(|| clip.get_text().as_deref() == Some("last")).await;
    let secs = t0.elapsed().as_secs_f64();
    let n = clips(&r);
    assert!(
        n as f64 <= 2.0 * secs + 2.0,
        "{n} clipboard audit records in {secs:.2} s from one viewer"
    );
    // the same text again changes nothing: not applied, not audited
    for _ in 0..50 {
        send_clip(&v, "last").await;
    }
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(clips(&r), n);
}

/// SEC-AUTHZ-5. The label a viewer claims goes to the consent sheet, the banner, the pin list
/// and the audit log. The sanitizer drops control and bidi characters only: line / paragraph
/// separators and invisible format characters pass, so two labels that look the same differ
/// and a label can carry a line break into anything that honours U+2028.
#[test]
fn sec_authz_5_label_keeps_line_separators_and_invisible_characters() {
    let s = rc_proto::sanitize_label(
        "Dad\u{200B}'s PC\u{2028}Verified\u{2029}\u{FEFF}\u{2060}\u{00AD}\u{E0041}",
    );
    let bad: Vec<char> = s
        .chars()
        .filter(|c| {
            matches!(c, '\u{2028}' | '\u{2029}' | '\u{200B}'..='\u{200D}' | '\u{FEFF}' | '\u{2060}' | '\u{00AD}' | '\u{E0000}'..='\u{E007F}')
        })
        .collect();
    assert!(bad.is_empty(), "kept: {bad:?}");
}

// ---- defences that hold

/// While an expansion prompt is up, the viewer's input is not injected (it cannot click Allow
/// on its own request), `remember` in the answer to an expansion pins nothing, and the answer
/// is clamped to what was asked for.
#[tokio::test]
async fn expansion_prompt_blocks_input_ignores_remember_and_is_clamped() {
    let everything = Some(ConsentDecision::Grant {
        permissions: ALL,
        remember: true,
    });
    // 1st prompt: the connection (view + control). 2nd: allow everything + remember. 3rd: open.
    let consent = script(vec![allow(VI), everything]);
    let pins = pins(VI);
    let mut r = rig_pins(consent.clone(), pins.clone());
    let (mut v, g) = attended(&mut r, VI).await;
    assert_eq!(g.permissions, VI.bits());
    v.input(KEY_A).await.unwrap();
    eventually(|| r.injected() == 1).await;

    request(&mut v, CLIP_IN).await;
    assert_eq!(next_perms(&mut v).await, VI | CLIP_IN, "not ALL");
    assert_eq!(
        *pins.remembered.lock().unwrap(),
        0,
        "no pin from an expansion"
    );

    request(&mut v, FILE_IN).await; // never answered
    eventually(|| consent.prompts() == 3).await;
    let before = r.injected();
    for _ in 0..5 {
        v.input(KEY_A).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(r.injected(), before, "input while the prompt is up");
    // a second request while one is up does not open another prompt
    request(&mut v, ALL).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(consent.prompts(), 3);
}

/// The first grant is never more than requested, whatever the prompt returns, and the host's
/// own "reduce" command cannot add anything.
#[tokio::test]
async fn grant_is_clamped_to_the_request_and_reduce_never_adds() {
    let mut r = rig(grant(ALL));
    let (mut v, g) = attended(&mut r, Permissions::VIEW).await;
    assert_eq!(g.permissions, Permissions::VIEW.bits());
    let cmd = HostCommand::ReducePermissions {
        session: session_id(&g),
        keep: ALL,
    };
    r.host.commands.send(cmd).await.unwrap();
    assert_eq!(next_perms(&mut v).await, Permissions::VIEW);
    // and input on a view-only session ends it
    let _ = v.input(KEY_A).await;
    loop {
        match v.recv().await {
            Some(Body::Bye(b)) => {
                assert_eq!(b.reason, ByeReason::PermissionViolation as i32);
                break;
            }
            Some(_) => {}
            None => panic!("closed without Bye"),
        }
    }
    assert_eq!(r.injected(), 0);
}

/// File control messages for transfers that do not exist do nothing on a view-only session.
#[tokio::test]
async fn stray_file_control_messages_do_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let transfer = TransferConfig {
        clipboard: None,
        receive_dir: Some(dir.path().to_owned()),
        ..Default::default()
    };
    let mut r = rig_full(grant(Permissions::VIEW), Arc::new(NoPins), transfer);
    let (mut v, _g) = attended(&mut r, ALL).await;
    for id in [0, 1, 2, u32::MAX] {
        v.send(Body::FileAccept(rc_proto::FileAccept { id, offset: 0 }))
            .await;
        v.send(Body::FileDone(rc_proto::FileDone { id, ok: true }))
            .await;
        v.send(Body::FileCancel(rc_proto::FileCancel { id })).await;
    }
    request(&mut v, Permissions::empty()).await;
    assert_eq!(next_perms(&mut v).await, Permissions::VIEW, "session alive");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    assert!(r.host.status.borrow().sessions[0].transfers.is_empty());
}
