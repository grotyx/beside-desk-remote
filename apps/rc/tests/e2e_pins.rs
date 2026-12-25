//! M2-PIN over real loopback iroh: (a) consent `remember` pins the viewer on the host and the
//! viewer remembers the host key, (b) the second dial uses both pins (no first-seen warning, INPUT
//! pre-checked, consent still asked), (c) a host with a new key at the same address is refused with
//! HostKeyMismatch before any OTP is spent, and the viewer audits it.

use rc::{HostOpts, RunningHost, ViewOpts, start_host, view};
use rc_core::{
    CloseReason, ConsentDecision, ConsentPrompt, ConsentRequest, DeviceId, HostCommand,
    Permissions, PixelFormat, ScreenCapturer, ViewerEvent, ViewerHandle, viewer_channels,
};
use rc_host::LocalMedia;
use rc_store::{AuditLog, HostPins, KnownHosts, Paths};
use rc_testkit::{RecordingInjector, SyntheticCapturer};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

const WAIT: Duration = Duration::from_secs(30);
const VI: Permissions = Permissions::VIEW.union(Permissions::INPUT);

/// Grants VIEW|INPUT with remember=true; records (peer, first_seen, suggested).
#[derive(Default)]
struct Remember(Mutex<Vec<(DeviceId, bool, Permissions)>>);

#[async_trait::async_trait]
impl ConsentPrompt for Remember {
    async fn ask(&self, req: ConsentRequest) -> ConsentDecision {
        self.0
            .lock()
            .unwrap()
            .push((req.peer, req.first_seen, req.suggested));
        ConsentDecision::Grant {
            permissions: VI,
            remember: true,
        }
    }
}

async fn host(dir: &tempfile::TempDir, probe_port: u16, consent: Arc<Remember>) -> RunningHost {
    let inj = RecordingInjector::default();
    let media = LocalMedia::new(
        Box::new(|| {
            Ok(
                Box::new(SyntheticCapturer::new(1280, 720, 15, PixelFormat::Bgra8))
                    as Box<dyn ScreenCapturer>,
            )
        }),
        Box::new(rc_codec::make_encoder),
        Box::new(move || Ok(Box::new(inj.clone()) as Box<dyn rc_core::InputInjector>)),
    );
    let opts = HostOpts {
        quic_port: 0,
        probe_port,
        bind_ips: vec!["127.0.0.1".parse().unwrap()],
        label: "pin host".into(),
        incoming: true,
        lan: false,
    };
    start_host(&Paths::at(dir.path()), opts, Arc::new(media), consent)
        .await
        .unwrap()
}

/// (address, OTP, OTP generation); issues a new OTP if none is current.
async fn fresh_otp(h: &RunningHost) -> (String, String, u64) {
    let mut st = h.handle.status.clone();
    let old = st.borrow().otp.as_ref().map(|o| o.generation);
    if old.is_none() {
        h.handle
            .commands
            .send(HostCommand::RotateOtp)
            .await
            .unwrap();
    }
    let s = st.wait_for(|s| s.otp.is_some()).await.unwrap();
    let o = s.otp.as_ref().unwrap();
    (
        s.listen_addrs[0].to_string(),
        o.code.to_string(),
        o.generation,
    )
}

fn start_view(dir: &tempfile::TempDir, addr: &str, otp: &str) -> ViewerHandle {
    start_view_with(dir, addr, otp, false)
}

fn start_view_with(
    dir: &tempfile::TempDir,
    addr: &str,
    otp: &str,
    tailnet_rule_only: bool,
) -> ViewerHandle {
    let (h, side) = viewer_channels();
    let paths = Paths::at(dir.path());
    let opts = ViewOpts {
        target: addr.into(),
        expected_host: None,
        want: VI,
        label: "pin viewer".into(),
        unattended: false,
        tailnet_rule_only,
        desktop_sound: false,
        clip_send_off: false,
        clip_recv_off: false,
    };
    let otp = Zeroizing::new(otp.to_owned());
    tokio::spawn(async move { view(&paths, opts, otp, side).await });
    h
}

/// Runs until Granted (Ok) or Closed (Err), collecting notices.
async fn outcome(h: &mut ViewerHandle, notices: &mut Vec<String>) -> Result<(), CloseReason> {
    tokio::time::timeout(WAIT, async {
        loop {
            match h.events.recv().await.expect("events open") {
                ViewerEvent::Granted { .. } => return Ok(()),
                ViewerEvent::Closed(c) => return Err(c),
                ViewerEvent::Notice(n) => notices.push(n),
                _ => {}
            }
        }
    })
    .await
    .expect("no outcome")
}

async fn close(h: ViewerHandle) {
    let mut h = h;
    let _ = h.commands.send(rc_core::ViewerCommand::Close).await;
    let _ = tokio::time::timeout(WAIT, async {
        while let Some(ev) = h.events.recv().await {
            if matches!(ev, ViewerEvent::Closed(_)) {
                return;
            }
        }
    })
    .await;
}

fn audit_types(path: &std::path::Path) -> Vec<String> {
    AuditLog::read_recent(path, 100)
        .unwrap()
        .iter()
        .map(|r| r.event["type"].as_str().unwrap().to_owned())
        .collect()
}

async fn wait_sessions(h: &RunningHost, n: usize) {
    let mut st = h.handle.status.clone();
    tokio::time::timeout(WAIT, st.wait_for(|s| s.sessions.len() == n))
        .await
        .expect("session count")
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remember_pins_reuse_and_key_change_blocks() {
    let (hdir, vdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let consent = Arc::new(Remember::default());
    let h1 = host(&hdir, 0, consent.clone()).await;
    let h1_id = h1.endpoint.device_id();
    let hpaths = Paths::at(hdir.path());
    let vpaths = Paths::at(vdir.path());

    // (a) first contact: warned, remember=true pins the viewer; the viewer pins the host key
    let (addr, otp, _) = fresh_otp(&h1).await;
    let mut v = start_view(&vdir, &addr, &otp);
    outcome(&mut v, &mut vec![]).await.unwrap();
    let viewer_id = consent.0.lock().unwrap()[0].0;
    assert_eq!(
        consent.0.lock().unwrap()[0],
        (viewer_id, true, Permissions::VIEW)
    );
    let pins = HostPins::new(&hpaths, Arc::new(rc_core::SystemClock));
    let pin = pins.get(&viewer_id).unwrap().expect("viewer pinned");
    assert_eq!(pin.label, "pin viewer");
    assert_eq!(
        KnownHosts::new(&vpaths).get(&addr).unwrap(),
        Some(h1_id),
        "host key remembered for the target"
    );
    close(v).await;
    wait_sessions(&h1, 0).await;

    // (b) second dial: the viewer expects the pinned key, the host knows the viewer
    let (addr2, otp, _) = fresh_otp(&h1).await;
    assert_eq!(addr2, addr);
    let mut v = start_view(&vdir, &addr, &otp);
    outcome(&mut v, &mut vec![]).await.unwrap();
    assert_eq!(
        consent.0.lock().unwrap()[1],
        (viewer_id, false, VI),
        "pinned: consent still asked, no first-seen warning, INPUT pre-checked"
    );
    assert!(pins.get(&viewer_id).unwrap().unwrap().last_seen_ms >= pin.last_seen_ms);
    close(v).await;
    wait_sessions(&h1, 0).await;
    let host_audit = audit_types(&hdir.path().join("data/audit.jsonl"));
    assert_eq!(
        host_audit.iter().filter(|t| *t == "PinAdded").count(),
        1,
        "{host_audit:?}"
    );

    // (c) another device (new key) answers at the same address
    let probe_port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();
    h1.shutdown().await;
    let h2dir = tempfile::tempdir().unwrap();
    let consent2 = Arc::new(Remember::default());
    let h2 = host(&h2dir, probe_port, consent2.clone()).await;
    assert_ne!(h2.endpoint.device_id(), h1_id);
    let (addr3, otp, generation) = fresh_otp(&h2).await;
    assert_eq!(addr3, addr);
    let mut v = start_view(&vdir, &addr, &otp);
    let mut notices = vec![];
    assert_eq!(
        outcome(&mut v, &mut notices).await,
        Err(CloseReason::HostKeyMismatch)
    );
    assert!(
        notices.iter().any(|n| n.contains("host key changed")),
        "{notices:?}"
    );
    // nothing reached the new host's auth: OTP unspent, no attempt, no prompt
    let st = h2.handle.status.borrow().clone();
    assert_eq!(st.otp.as_ref().map(|o| o.generation), Some(generation));
    assert!(consent2.0.lock().unwrap().is_empty());
    let h2_audit = audit_types(&h2dir.path().join("data/audit.jsonl"));
    assert!(!h2_audit.iter().any(|t| t == "AuthAttempt"), "{h2_audit:?}");
    // the pin is not overwritten, and the block is audited on the viewer
    assert_eq!(KnownHosts::new(&vpaths).get(&addr).unwrap(), Some(h1_id));
    let v_audit = audit_types(&vdir.path().join("data/viewer-audit.jsonl"));
    assert_eq!(v_audit, ["PinAdded", "HostKeyMismatch"]);

    // forgetting the old key is the only way through (audited)
    assert_eq!(rc::forget(&vpaths, &addr).unwrap(), Some(h1_id));
    assert_eq!(
        audit_types(&vdir.path().join("data/viewer-audit.jsonl")),
        ["PinAdded", "HostKeyMismatch", "PinRemoved"]
    );
    h2.shutdown().await;

    // revoke on the (stopped) first host
    assert!(rc::unpin(&hpaths, &viewer_id).unwrap());
    assert!(!pins.get(&viewer_id).unwrap().is_some());
    let host_audit = audit_types(&hdir.path().join("data/audit.jsonl"));
    assert_eq!(host_audit.last().map(String::as_str), Some("PinRemoved"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unpin_refused_while_the_host_runs() {
    let hdir = tempfile::tempdir().unwrap();
    let h = host(&hdir, 0, Arc::new(Remember::default())).await;
    let err = rc::unpin(&Paths::at(hdir.path()), &DeviceId([1; 32])).unwrap_err();
    assert!(err.contains("stop it first"), "{err}");
    h.shutdown().await;
}

/// Plan §4.3 Pinned: a pinned viewer redials a remembered host with an EMPTY OTP; consent is still
/// asked and the host's OTP is untouched. After `rc unpin` the host asks for the OTP again: an
/// empty-OTP dial closes cleanly without spending anything, an OTP dial works.
/// B11-TAILACL: that refusal is `OtpRequired` (what the GUI turns into "type the OTP"), and a
/// Tailscale rule that would let everything in does nothing off the tailnet (loopback here).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_redial_needs_no_otp() {
    let (hdir, vdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let consent = Arc::new(Remember::default());
    let h = host(&hdir, 0, consent.clone()).await;
    let (addr, otp, _) = fresh_otp(&h).await;
    let mut v = start_view(&vdir, &addr, &otp);
    outcome(&mut v, &mut vec![]).await.unwrap();
    let viewer_id = consent.0.lock().unwrap()[0].0;
    close(v).await;
    wait_sessions(&h, 0).await;

    let (_, code, generation) = fresh_otp(&h).await;
    let mut v = start_view(&vdir, &addr, "");
    outcome(&mut v, &mut vec![]).await.unwrap();
    assert_eq!(
        consent.0.lock().unwrap()[1],
        (viewer_id, false, VI),
        "consent still asked"
    );
    let st = h.handle.status.borrow().clone();
    let o = st.otp.as_ref().expect("OTP still current");
    assert_eq!((o.generation, o.code.to_string()), (generation, code));
    close(v).await;
    wait_sessions(&h, 0).await;

    // B11-TAILACL: the GUI's one-click tailnet connect offers the Tailscale rule only: a pinned
    // host is not asked (no Pinned), and with no tailnet dial nothing is sent at all
    let mut v = start_view_with(&vdir, &addr, "", true);
    assert_eq!(
        outcome(&mut v, &mut vec![]).await,
        Err(CloseReason::OtpRequired)
    );
    assert_eq!(consent.0.lock().unwrap().len(), 2, "no prompt");

    // revoke, then restart the same host (same key) at the same address
    let probe_port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();
    h.shutdown().await;
    assert!(rc::unpin(&Paths::at(hdir.path()), &viewer_id).unwrap());
    let allow_all = rc_core::TailnetRules {
        account: rc_core::TailnetRule {
            sound_allowed: false,
            mode: rc_core::TailnetMode::Allow,
            permissions: VI,
        },
        ..Default::default()
    };
    rc_store::HostTailnetRules::new(&Paths::at(hdir.path()))
        .save(&allow_all)
        .unwrap();
    let h = host(&hdir, probe_port, consent.clone()).await;
    let (addr2, otp, generation) = fresh_otp(&h).await;
    assert_eq!(addr2, addr);

    let mut v = start_view(&vdir, &addr, "");
    let mut notices = vec![];
    assert_eq!(
        outcome(&mut v, &mut notices).await,
        Err(CloseReason::OtpRequired)
    );
    assert!(
        notices
            .iter()
            .any(|n| n.contains("this host needs a one-time password")),
        "{notices:?}"
    );
    assert_eq!(consent.0.lock().unwrap().len(), 2, "no prompt");
    let host_audit = audit_types(&hdir.path().join("data/audit.jsonl"));
    assert!(
        !host_audit.iter().any(|t| t == "TailnetAdmitted"),
        "{host_audit:?}"
    );
    let st = h.handle.status.borrow().clone();
    assert_eq!(st.otp.as_ref().map(|o| o.generation), Some(generation));

    let mut v = start_view(&vdir, &addr, &otp);
    outcome(&mut v, &mut vec![]).await.unwrap();
    assert!(consent.0.lock().unwrap()[2].1, "unpinned: first-seen again");
    close(v).await;
    h.shutdown().await;
}

/// M2.5 connection code over loopback (no probe, no port mapping): the code's key is the pin,
/// OTP + consent still apply, the key is remembered as `device:<id>`; a code naming another key
/// at the same address is refused before any OTP is spent. The host's own code exists only
/// while incoming is on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_code_dial() {
    let (hdir, vdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let consent = Arc::new(Remember::default());
    let h = host(&hdir, 0, consent.clone()).await;
    let id = h.endpoint.device_id();
    let mut reach = h.reach.clone();
    let r = tokio::time::timeout(WAIT, reach.wait_for(|r| r.code.is_some()))
        .await
        .unwrap()
        .unwrap()
        .clone();
    assert_eq!(r.code.as_ref().unwrap().device_id, id);
    assert_eq!(
        r.mapping,
        rc_core::PortMapState::Off,
        "port mapping is opt-in"
    );

    // loopback is left out of the host's own code: build one for the test
    let code = rc_core::ConnectCode {
        device_id: id,
        addrs: h.endpoint.local_addrs(),
    }
    .encode();
    let (_, otp, _) = fresh_otp(&h).await;
    let mut v = start_view(&vdir, &code, &otp);
    outcome(&mut v, &mut vec![]).await.unwrap();
    assert_eq!(consent.0.lock().unwrap().len(), 1, "consent asked");
    let vpaths = Paths::at(vdir.path());
    assert_eq!(
        KnownHosts::new(&vpaths)
            .get(&format!("device:{id}"))
            .unwrap(),
        Some(id)
    );
    close(v).await;
    wait_sessions(&h, 0).await;

    let forged = rc_core::ConnectCode {
        device_id: DeviceId([0x42; 32]),
        addrs: h.endpoint.local_addrs(),
    }
    .encode();
    let (_, otp, generation) = fresh_otp(&h).await;
    let mut v = start_view(&vdir, &forged, &otp);
    assert_eq!(
        outcome(&mut v, &mut vec![]).await,
        Err(CloseReason::HostKeyMismatch)
    );
    let st = h.handle.status.borrow().clone();
    assert_eq!(st.otp.as_ref().map(|o| o.generation), Some(generation));
    assert_eq!(
        consent.0.lock().unwrap().len(),
        1,
        "no prompt for a forged code"
    );

    h.handle
        .commands
        .send(HostCommand::SetIncoming(false))
        .await
        .unwrap();
    tokio::time::timeout(WAIT, reach.wait_for(|r| r.code.is_none()))
        .await
        .expect("code hidden while not sharing")
        .unwrap();
    h.shutdown().await;
}

#[tokio::test]
async fn conflicting_and_legacy_pins_can_be_forgotten_with_audit() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::at(dir.path());
    std::fs::create_dir_all(&paths.data).unwrap();
    let keys = [DeviceId([1; 32]), DeviceId([2; 32]), DeviceId([3; 32])];
    std::fs::write(
        paths.data.join("known_hosts.json"),
        serde_json::to_vec(&serde_json::json!([
            {"target": "192.0.2.1:47809", "device_id": keys[0]},
            {"target": "[::ffff:192.0.2.1]:47809", "device_id": keys[1]},
            {"target": "MyHost", "device_id": keys[2]},
        ]))
        .unwrap(),
    )
    .unwrap();

    let mut viewer = start_view(&dir, "192.0.2.1", "");
    let mut notices = Vec::new();
    assert_eq!(
        outcome(&mut viewer, &mut notices).await,
        Err(CloseReason::HostKeyMismatch)
    );
    assert!(
        notices
            .iter()
            .any(|n| n.contains("besidedesk forget 192.0.2.1"))
    );
    assert_eq!(rc::forget(&paths, "192.0.2.1").unwrap(), Some(keys[0]));
    assert_eq!(rc::forget(&paths, "MyHost").unwrap(), Some(keys[2]));
    assert!(KnownHosts::new(&paths).list().unwrap().is_empty());
    assert_eq!(
        audit_types(&paths.data.join("viewer-audit.jsonl")),
        ["PinRemoved"; 3]
    );
}

#[path = "../../../crates/rc-host/tests/session_common.rs"]
mod session_common;

#[tokio::test]
async fn revoked_full_access_remember_reverts_json_pin_and_records_it() {
    use rc_core::{AuditEvent, PinLookup, PinStore, PinUndo};
    use rc_proto::{ByeReason, control::Body};
    use rc_testkit::{AutoConsent, FakeClock, device};
    use tokio::sync::oneshot;

    struct PausedInsert {
        pins: Arc<HostPins>,
        inserted: Mutex<Option<oneshot::Sender<()>>>,
        resume: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl PinLookup for PausedInsert {
        fn is_pinned(&self, peer: &DeviceId) -> bool {
            self.pins.is_pinned(peer)
        }
    }
    impl PinStore for PausedInsert {
        fn remember(&self, peer: &DeviceId, label: &str) -> Result<(), String> {
            PinStore::remember(&*self.pins, peer, label)
        }

        fn insert_granted(
            self: Arc<Self>,
            peer: &DeviceId,
            label: &str,
            granted: Permissions,
            login: Option<&str>,
        ) -> Result<Option<PinUndo>, String> {
            let undo = self
                .pins
                .clone()
                .insert_granted(peer, label, granted, login)?;
            self.inserted
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .send(())
                .unwrap();
            let _ = self.resume.lock().unwrap().recv();
            Ok(undo)
        }
    }

    let mask = Permissions::ALL_EXCEPT_SOUND;
    let dir = tempfile::tempdir().unwrap();
    let pins = Arc::new(HostPins::new(&Paths::at(dir.path()), FakeClock::new()));
    let (inserted, ready) = oneshot::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let mut rig = session_common::rig_pins(
        Arc::new(AutoConsent(ConsentDecision::Grant {
            permissions: mask,
            remember: true,
        })),
        Arc::new(PausedInsert {
            pins: pins.clone(),
            inserted: Mutex::new(Some(inserted)),
            resume: Mutex::new(resume),
        }),
    );
    let peer = device(1);
    let otp = rig.otp().await;
    let (mut viewer, auth) = session_common::Viewer::connect(rig.dial().await, &otp, mask).await;
    auth.unwrap();
    assert!(matches!(viewer.recv().await, Some(Body::ConsentPending(_))));
    assert!(
        matches!(viewer.recv().await, Some(Body::SessionGrant(g)) if g.permissions == mask.bits())
    );
    tokio::time::timeout(WAIT, ready).await.unwrap().unwrap();
    let pin = pins.get(&peer).unwrap().unwrap();
    assert!(!pin.access.sound_allowed);
    assert_eq!(pin.access.granted_permissions(), mask);
    rig.revoke_device(peer).await;
    release.send(()).unwrap();

    assert_eq!(
        session_common::bye(&viewer.recv().await),
        Some(ByeReason::Policy as i32)
    );
    assert!(!pins.is_pinned(&peer));
    assert!(rig.events().iter().any(|event| matches!(
        event, AuditEvent::AdmissionWriteReverted { peer: id, node_id: None } if *id == peer
    )));
}
