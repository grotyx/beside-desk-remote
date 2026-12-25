//! B11-TAILACL (§12 #16): the host's Tailscale access rules. A rule removes the OTP (and, for
//! "Allow", the prompt) only for a connection on the tailnet path whose identity came from the
//! host's own whois at accept, and only for the node and login the rule names.

#[path = "session_common.rs"]
mod common;

use common::*;
use rc_core::{
    AuditEvent, ConsentDecision, ConsentPrompt, ConsentRequest, DeviceId, HostCommand, PathKind,
    Permissions, TailnetDeviceRule, TailnetMode, TailnetRule, TailnetRuleKind, TailnetRules,
};
use rc_proto::control::Body;
use rc_proto::{AuthMethod, ByeReason};
use rc_testkit::{NetProfile, device, mem_pair};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

const ME: &str = "me@example.com";
const FRIEND: &str = "friend@example.com";
const VI: Permissions = Permissions::VIEW.union(Permissions::INPUT);
const ALL: Permissions = Permissions::all().difference(Permissions::AUDIO);

/// Grants what was asked (denies while `.1`), counting the prompts.
#[derive(Default)]
struct Counting(AtomicUsize, AtomicBool, AtomicBool, AtomicBool);

#[async_trait::async_trait]
impl ConsentPrompt for Counting {
    async fn ask(&self, req: ConsentRequest) -> ConsentDecision {
        self.3.store(req.rebind, SeqCst);
        self.0.fetch_add(1, SeqCst);
        if self.1.load(SeqCst) {
            return ConsentDecision::Deny;
        }
        ConsentDecision::Grant {
            permissions: req.suggested,
            remember: self.2.load(SeqCst),
        }
    }
}

fn host() -> (Rig, Arc<Counting>) {
    let c = Arc::new(Counting::default());
    (rig(c.clone()), c)
}

fn set(r: &Rig, rules: TailnetRules) {
    *r.rules.rules.lock().unwrap() = rules;
}

fn account(mode: TailnetMode, permissions: Permissions) -> TailnetRules {
    TailnetRules {
        account: TailnetRule {
            mode,
            permissions,
            sound_allowed: false,
        },
        ..Default::default()
    }
}

fn device_rule(node: &str, login: &str, mode: TailnetMode) -> TailnetDeviceRule {
    TailnetDeviceRule {
        node_id: node.into(),
        login: login.into(),
        name: "laptop".into(),
        rule: TailnetRule {
            sound_allowed: false,
            mode,
            permissions: VI,
        },
    }
}

/// What the host's own whois said about the observed address (None = it failed).
#[derive(Clone, Copy, Debug)]
struct Whois(Option<(&'static str, &'static str)>);

const MY_LAPTOP: Whois = Whois(Some(("nLAPTOP", ME)));

/// Hands the host a connection on `path` with `whois`; returns the viewer side.
async fn dial(r: &Rig, path: PathKind, whois: Whois) -> (Viewer, Arc<Mutex<PathKind>>) {
    dial_as(r, 1, path, whois).await
}

/// `dial` with the viewer key `device(key)`.
async fn dial_as(r: &Rig, key: u8, path: PathKind, whois: Whois) -> (Viewer, Arc<Mutex<PathKind>>) {
    let (vc, path) = dial_conn(r, key, path, whois).await;
    (Viewer::open(vc).await, path)
}

async fn dial_conn(
    r: &Rig,
    key: u8,
    path: PathKind,
    whois: Whois,
) -> (Arc<dyn rc_core::Connection>, Arc<Mutex<PathKind>>) {
    dial_with_profile(r, key, path, whois, NetProfile::default()).await
}

async fn dial_with_profile(
    r: &Rig,
    key: u8,
    path: PathKind,
    whois: Whois,
    profile: NetProfile,
) -> (Arc<dyn rc_core::Connection>, Arc<Mutex<PathKind>>) {
    let (vc, hc) = mem_pair(device(key), device(2), profile);
    let mut peer = hc.peer().clone();
    peer.tailnet = whois.0.map(|(node, login)| rc_core::TailnetIdentity {
        login_name: login.into(),
        node_name: "laptop".into(),
        tags: vec![],
        node_id: node.into(),
        host_login: Some(ME.into()),
    });
    let path = Arc::new(Mutex::new(path));
    r.conns
        .send(Arc::new(TailConn {
            inner: hc,
            peer,
            path_reads: None,
            path: path.clone(),
        }))
        .await
        .unwrap();
    let mut peer = vc.peer().clone();
    peer.tailnet = None;
    (
        Arc::new(TailConn {
            inner: vc,
            peer,
            path_reads: None,
            path: path.clone(),
        }),
        path,
    )
}

/// How the host answered a ClientHello.
#[derive(Debug, PartialEq)]
enum Answer {
    /// ServerHello{Tailnet}, then AuthResult{true}
    Tailnet,
    /// ServerHello{method} (not Tailnet)
    Method(i32),
    Bye(i32),
}

async fn hello(v: &mut Viewer, want: Permissions, methods: &[AuthMethod]) -> Answer {
    v.hello_with(want, methods).await;
    match v.recv().await {
        Some(Body::ServerHello(s)) if s.method == AuthMethod::Tailnet as i32 => {
            assert_eq!(s.retry_after_ms, 0);
            match v.recv().await {
                Some(Body::AuthResult(a)) if a.ok => Answer::Tailnet,
                other => panic!("want AuthResult, got {other:?}"),
            }
        }
        Some(Body::ServerHello(s)) => Answer::Method(s.method),
        Some(Body::Bye(b)) => Answer::Bye(b.reason),
        other => panic!("unexpected {other:?}"),
    }
}

const NEW_VIEWER_NO_OTP: &[AuthMethod] = &[AuthMethod::Tailnet];
const OTP_REQUIRED: Answer = Answer::Bye(ByeReason::OtpRequired as i32);

#[tokio::test]
async fn bound_key_reservation_requires_a_current_allow_rule_on_the_tailnet() {
    for (readable, mode, path, reserved) in [
        (true, TailnetMode::Allow, PathKind::Tailnet, true),
        (true, TailnetMode::Otp, PathKind::Tailnet, false),
        (true, TailnetMode::Allow, PathKind::Direct, false),
        (false, TailnetMode::Allow, PathKind::Tailnet, false),
    ] {
        let (r, _) = host();
        let mut rules = account(mode, VI);
        rules.bind_key("nLAPTOP", "laptop", device(3));
        set(&r, rules);
        r.rules.broken.store(!readable, SeqCst);
        let dial_shared = async |key, path| {
            let (vc, hc) = mem_pair(device(key), device(2), NetProfile::default());
            let mut peer = hc.peer().clone();
            peer.remote_addr = Some("100.64.0.2:1234".parse().unwrap());
            peer.tailnet = Some(rc_core::TailnetIdentity {
                node_id: "nLAPTOP".into(),
                login_name: ME.into(),
                host_login: Some(ME.into()),
                node_name: "laptop".into(),
                tags: vec![],
            });
            r.conns
                .send(Arc::new(TailConn {
                    inner: hc,
                    peer,
                    path_reads: None,
                    path: Arc::new(Mutex::new(path)),
                }))
                .await
                .unwrap();
            Viewer::open(vc).await
        };
        let mut first = dial_shared(1, PathKind::Tailnet).await;
        assert_eq!(
            hello(&mut first, VI, &[AuthMethod::Otp]).await,
            Answer::Method(AuthMethod::Otp as i32)
        );
        let mut bound = dial_shared(3, path).await;
        if reserved {
            assert_eq!(
                hello(&mut bound, VI, NEW_VIEWER_NO_OTP).await,
                Answer::Tailnet
            );
        } else {
            assert_eq!(close_code(&bound.conn).await, rc_proto::close_code::POLICY);
        }
    }
}

#[tokio::test]
async fn full_reservation_pool_checks_ordinary_quotas_without_looking_up_rules() {
    let (r, _) = host();
    let mut rules = account(TailnetMode::Allow, VI);
    rules.bind_key("nLAPTOP", "laptop", device(1));
    rules.bind_key("nOTHER", "other", device(3));
    set(&r, rules);

    let mut held = Vec::new();
    for (key, whois) in [(1, MY_LAPTOP), (3, Whois(Some(("nOTHER", ME))))] {
        let (mut v, _) = dial_as(&r, key, PathKind::Tailnet, whois).await;
        assert_eq!(
            hello(&mut v, VI, &[AuthMethod::Otp]).await,
            Answer::Method(AuthMethod::Otp as i32)
        );
        held.push(v);
    }
    let reads = r.rules.reads.load(SeqCst);
    for key in [4, 5] {
        let (mut v, _) = dial_as(&r, key, PathKind::Tailnet, MY_LAPTOP).await;
        assert_eq!(
            hello(&mut v, VI, &[AuthMethod::Otp]).await,
            Answer::Method(AuthMethod::Otp as i32)
        );
        held.push(v);
    }
    let (v, _) = dial_as(&r, 6, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(close_code(&v.conn).await, rc_proto::close_code::POLICY);
    assert_eq!(r.rules.reads.load(SeqCst), reads);
}

#[tokio::test]
async fn signin_check_requires_the_bound_key_and_leaves_the_active_session_alone() {
    use rc_core::CloseReason as C;

    let (r, prompts) = host();
    r.media.secure_only.store(true, SeqCst);
    r.media.secure_ok.store(true, SeqCst);
    let mut rules = account(TailnetMode::Allow, VI);
    rules.keys.push(rc_core::TailnetKey {
        node_id: "nLAPTOP".into(),
        name: "laptop".into(),
        key: device(1),
    });
    set(&r, rules);
    let (mut active, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(
        hello(&mut active, VI, NEW_VIEWER_NO_OTP).await,
        Answer::Tailnet
    );
    assert_eq!(active.until_grant_any().await, VI);
    eventually(|| r.host.status.borrow().sessions.len() == 1).await;
    let active_id = r.host.status.borrow().sessions[0].id;

    let check = |key, whois| {
        let r = &r;
        async move {
            let (conn, _) = dial_conn(r, key, PathKind::Tailnet, whois).await;
            rc_viewer::check_signin(&*conn, device(2)).await
        }
    };
    assert_eq!(check(3, MY_LAPTOP).await, Err(C::Policy));
    assert_eq!(check(1, Whois(None)).await, Err(C::Policy));
    assert_eq!(check(1, MY_LAPTOP).await, Ok(()));
    assert!(matches!(
        check(1, MY_LAPTOP).await,
        Err(C::RateLimited { .. })
    ));
    assert_eq!(r.host.status.borrow().sessions[0].id, active_id);
    assert_eq!(prompts.0.load(SeqCst), 0);
    assert_eq!(*r.media.follow.lock().unwrap(), [true]);
    assert_eq!(r.media.releases.load(SeqCst), 0);
    let events = r.events();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, AuditEvent::SessionStart { .. }))
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, AuditEvent::SignInCheck { allowed: true, .. }))
            .count(),
        1
    );
    finish(&r, active).await;
}

#[tokio::test]
async fn signin_check_refuses_unknown_rules_and_old_hosts_without_session_setup() {
    use rc_core::CloseReason as C;
    for mode in [TailnetMode::Ask, TailnetMode::Allow] {
        let (r, prompts) = host();
        r.media.secure_only.store(true, SeqCst);
        set(&r, account(mode, VI));
        let (conn, _) = dial_conn(&r, 1, PathKind::Tailnet, MY_LAPTOP).await;
        assert_eq!(
            rc_viewer::check_signin(&*conn, device(2)).await,
            Err(C::Policy)
        );
        assert!(r.rules.rules.lock().unwrap().keys.is_empty());
        assert!(r.host.status.borrow().sessions.is_empty());
        assert!(r.media.follow.lock().unwrap().is_empty());
        assert_eq!(prompts.0.load(SeqCst), 0);
    }

    let (vc, hc) = mem_pair(device(1), device(2), NetProfile::default());
    let viewer = TailConn {
        peer: vc.peer().clone(),
        inner: vc,
        path_reads: None,
        path: Arc::new(Mutex::new(PathKind::Tailnet)),
    };
    let old_host = async {
        use tokio::io::AsyncReadExt;
        let (mut tx, mut rx) = hc.accept_bi().await.unwrap();
        assert_eq!(
            rx.read_u32().await.unwrap().to_be_bytes(),
            rc_proto::preface(rc_proto::StreamKind::Control)
        );
        let bytes = rc_proto::read_frame(&mut rx, rc_proto::limits::PREAUTH_MSG)
            .await
            .unwrap()
            .unwrap();
        let Some(Body::ClientHello(hello)) =
            rc_proto::decode::<rc_proto::Control>(&bytes).unwrap().body
        else {
            panic!("expected ClientHello");
        };
        assert!(!(hello.version_min..=hello.version_max).contains(&rc_proto::PROTO_VERSION));
        let bye = rc_proto::Control {
            body: Some(Body::Bye(rc_proto::Bye {
                reason: ByeReason::Version as i32,
                retry_after_ms: 0,
            })),
        };
        rc_proto::write_frame(&mut tx, &rc_proto::encode(&bye))
            .await
            .unwrap();
        hc.closed().await;
    };
    let (result, ()) = tokio::join!(rc_viewer::check_signin(&viewer, device(2)), old_host);
    assert_eq!(result, Err(C::VersionMismatch));
}

/// Ends a granted session and waits until the host has none left.
async fn finish(r: &Rig, v: Viewer) {
    drop(v);
    eventually(|| r.host.status.borrow().sessions.is_empty()).await;
}

fn admitted(r: &Rig) -> Vec<(String, String, TailnetRuleKind, TailnetMode)> {
    r.events()
        .into_iter()
        .filter_map(|e| match e {
            AuditEvent::TailnetAdmitted {
                node_id,
                login,
                rule,
                mode,
                ..
            } => Some((node_id, login, rule, mode)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn revoke_during_session_start_audit_also_refuses_an_unpinned_rule_grant() {
    let pins = Arc::new(Pin::default());
    let consent = Arc::new(Counting::default());
    consent.2.store(true, SeqCst);
    let r = rig_pins(consent, pins.clone());
    let mut rules = account(TailnetMode::Allow, VI);
    rules.bind_key("nLAPTOP", "laptop", device(99));
    set(&r, rules);
    let (started, release) = r.hold_session_start();

    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    tokio::time::timeout(std::time::Duration::from_secs(5), started)
        .await
        .unwrap()
        .unwrap();
    r.revoke_device(device(1)).await;
    release.send(()).unwrap();

    assert_eq!(
        bye(&v.until_grant().await.unwrap_err()),
        Some(ByeReason::Policy as i32)
    );
    assert!(r.host.status.borrow().sessions.is_empty());
    assert!(!pins.0.load(SeqCst));
    assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(99))]);
    assert!(key_events(&r).is_empty());
}

#[tokio::test]
async fn pending_rule_grant_waits_for_policy_write() {
    for forget_key in [false, true] {
        let (r, _) = host();
        let mut rules = account(TailnetMode::Allow, VI);
        rules.bind_key("nLAPTOP", "laptop", device(1));
        set(&r, rules);
        let (audit_started, release_audit) = r.hold_session_start();
        let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
        assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
        audit_started.await.unwrap();

        let (write_entered, write_started) = oneshot::channel();
        let (release_write, resume_write) = std::sync::mpsc::channel();
        *r.rules.before_write.lock().unwrap() = Some(Box::new(move || {
            write_entered.send(()).unwrap();
            let _ = resume_write.recv();
        }));
        let (reply, done) = oneshot::channel();
        let cmd = if forget_key {
            HostCommand::ForgetTailnetKey {
                node_id: "nLAPTOP".into(),
                reply,
            }
        } else {
            HostCommand::SetTailnetRules {
                rules: TailnetRules::default(),
                reply,
            }
        };
        r.host.commands.send(cmd).await.unwrap();
        write_started.await.unwrap();
        release_audit.send(()).unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), v.until_grant())
                .await
                .is_err()
        );
        release_write.send(()).unwrap();
        done.await.unwrap().unwrap();
        assert_eq!(
            bye(&v.until_grant().await.unwrap_err()),
            Some(ByeReason::Policy as i32)
        );
    }
}

#[tokio::test]
async fn unattended_password_change_keeps_pending_tailnet_ask_grant() {
    struct Unattended(Mutex<Option<Vec<u8>>>);

    impl rc_core::UnattendedStore for Unattended {
        fn record(&self) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
            Ok(self.0.lock().unwrap().clone().map(zeroize::Zeroizing::new))
        }
        fn set_record(&self, record: Option<&[u8]>) -> Result<(), String> {
            *self.0.lock().unwrap() = record.map(<[u8]>::to_vec);
            Ok(())
        }
        fn lockout(&self) -> Result<rc_core::UnattendedLock, String> {
            Ok(Default::default())
        }
        fn save_lockout(&self, _: &rc_core::UnattendedLock) -> Result<(), String> {
            Ok(())
        }
    }

    let r = rig_with(
        Arc::new(Counting::default()),
        Arc::new(rc_core::NoPins),
        Default::default(),
        Arc::new(Unattended(Mutex::new(Some(vec![1])))),
    );
    set(&r, account(TailnetMode::Ask, VI));
    let (started, release) = r.hold_session_start();
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    started.await.unwrap();
    let (reply, done) = oneshot::channel();
    r.host
        .commands
        .send(HostCommand::SetUnattended {
            password: None,
            reply,
        })
        .await
        .unwrap();
    done.await.unwrap().unwrap();
    release.send(()).unwrap();
    v.until_grant().await.unwrap();
}

/// Tailnet only when rule match AND tailnet path AND whois ok AND login (+ node) match; anything
/// else falls back (here: no OTP offered = OtpRequired, before any prompt or OTP attempt).
#[tokio::test]
async fn account_rule_needs_tailnet_path_whois_and_this_hosts_login() {
    for mode in [TailnetMode::Ask, TailnetMode::Allow] {
        let (r, prompts) = host();
        set(&r, account(mode, VI));
        let eve = Whois(Some(("nEVE", "eve@example.com")));
        let tagged = Whois(Some(("nTAG", "tagged-devices")));
        for path in [PathKind::Lan, PathKind::Direct, PathKind::Tailnet] {
            for whois in [MY_LAPTOP, eve, tagged, Whois(None)] {
                let (mut v, _) = dial(&r, path, whois).await;
                let got = hello(&mut v, VI, NEW_VIEWER_NO_OTP).await;
                let ok = path == PathKind::Tailnet && whois.0 == MY_LAPTOP.0;
                let want = if ok { Answer::Tailnet } else { OTP_REQUIRED };
                assert_eq!(got, want, "{mode:?} {path:?} {whois:?}");
                if ok {
                    let g = v.until_grant_any().await;
                    assert!(g.contains(Permissions::VIEW) && g.difference(VI).is_empty());
                }
                finish(&r, v).await;
            }
        }
        // one admission, audited with node, login and rule
        assert_eq!(
            admitted(&r),
            vec![("nLAPTOP".into(), ME.into(), TailnetRuleKind::Account, mode)]
        );
        assert_eq!(
            prompts.0.load(SeqCst),
            usize::from(mode == TailnetMode::Ask)
        );
        // nothing that fell back used an OTP attempt
        let ev = r.events();
        assert!(
            !ev.iter()
                .any(|e| matches!(e, AuditEvent::AuthAttempt { .. }))
        );
        let consents = ev
            .iter()
            .filter(|e| matches!(e, AuditEvent::Consent { .. }))
            .count();
        assert_eq!(consents, usize::from(mode == TailnetMode::Ask));
    }
}

/// With an OTP typed the fallback is the OTP, exactly as before.
#[tokio::test]
async fn no_rule_falls_back_to_the_otp() {
    let (mut r, prompts) = host();
    set(&r, account(TailnetMode::Allow, VI));
    let otp = r.otp().await;
    let (vc, hc) = mem_pair(device(1), device(2), NetProfile::default());
    r.conns.send(hc).await.unwrap(); // no whois identity (a LAN dial)
    let (mut v, res) =
        Viewer::connect_methods(vc, &otp, VI, &[AuthMethod::Otp, AuthMethod::Tailnet]).await;
    res.expect("OTP accepted");
    v.until_grant().await.expect("prompted");
    assert_eq!(prompts.0.load(SeqCst), 1);
    assert!(admitted(&r).is_empty());
}

/// An old viewer offers no Tailnet: it gets Otp as before, even where a rule would match.
#[tokio::test]
async fn old_viewer_is_unchanged() {
    let (r, _) = host();
    set(&r, account(TailnetMode::Allow, VI));
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(
        hello(&mut v, VI, &[AuthMethod::Otp]).await,
        Answer::Method(AuthMethod::Otp as i32)
    );
    // End the first handshake before reconnecting with the same relay device key.
    tokio::io::AsyncWriteExt::shutdown(&mut v.tx).await.unwrap();
    close_code(&v.conn).await;
    // and one offering nothing usable is refused as before
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(
        hello(&mut v, VI, &[AuthMethod::Pinned]).await,
        Answer::Bye(ByeReason::Policy as i32)
    );
    assert!(admitted(&r).is_empty());
}

#[tokio::test]
async fn device_rule_overrides_the_account_rule() {
    let (r, prompts) = host();
    let mut rules = account(TailnetMode::Allow, ALL);
    rules.devices = vec![
        device_rule("nLAPTOP", ME, TailnetMode::Ask),
        device_rule("nPHONE", ME, TailnetMode::Otp),
        device_rule("nSHARED", FRIEND, TailnetMode::Allow),
        device_rule("nSOLD", FRIEND, TailnetMode::Allow),
    ];
    set(&r, rules);
    // Ask beats the account's Allow: prompted
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    v.until_grant().await.expect("Ask still prompts");
    assert_eq!(prompts.0.load(SeqCst), 1);
    finish(&r, v).await;
    // OTP required for this device, although the account allows
    let (mut v, _) = dial(&r, PathKind::Tailnet, Whois(Some(("nPHONE", ME)))).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, OTP_REQUIRED);
    // a node shared from another login: only its device rule, bound to that login
    let (mut v, _) = dial(&r, PathKind::Tailnet, Whois(Some(("nSHARED", FRIEND)))).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    assert_eq!(v.until_grant_any().await, VI, "the device preset");
    finish(&r, v).await;
    // the node now belongs to someone else: neither its rule nor the account rule
    let (mut v, _) = dial(&r, PathKind::Tailnet, Whois(Some(("nSOLD", ME)))).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, OTP_REQUIRED);
    // another login's node without a device rule: never the account rule
    let (mut v, _) = dial(&r, PathKind::Tailnet, Whois(Some(("nOTHER", FRIEND)))).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, OTP_REQUIRED);
    let kinds: Vec<_> = admitted(&r).into_iter().map(|a| (a.0, a.2, a.3)).collect();
    assert_eq!(
        kinds,
        vec![
            ("nLAPTOP".into(), TailnetRuleKind::Device, TailnetMode::Ask),
            (
                "nSHARED".into(),
                TailnetRuleKind::Device,
                TailnetMode::Allow
            ),
        ]
    );
}

#[tokio::test]
async fn allow_grants_its_preset_without_a_prompt_and_stays_on_the_tailnet() {
    let (r, prompts) = host();
    set(&r, account(TailnetMode::Allow, VI));
    let (mut v, path) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, ALL, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    assert_eq!(v.until_grant_any().await, VI, "never more than the preset");
    assert_eq!(prompts.0.load(SeqCst), 0);
    *path.lock().unwrap() = PathKind::Lan; // QUIC moved onto the LAN
    assert_eq!(bye(&v.recv().await), Some(ByeReason::Policy as i32));
    eventually(|| r.host.status.borrow().sessions.is_empty()).await;
}

#[tokio::test]
async fn unreadable_rules_apply_none() {
    let (r, _) = host();
    set(&r, account(TailnetMode::Allow, VI));
    r.rules.broken.store(true, SeqCst);
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, OTP_REQUIRED);
}

/// Every device is remembered.
struct Pinned;
impl rc_core::PinLookup for Pinned {
    fn is_pinned(&self, _: &rc_core::DeviceId) -> bool {
        true
    }
}
impl rc_core::PinStore for Pinned {
    fn remember(&self, _: &rc_core::DeviceId, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn refresh(&self, _: &rc_core::DeviceId, _: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Pinned still comes before an "Ask" rule's place only when no rule matched; a remembered
/// viewer without an OTP gets Pinned (consent asked), not OtpRequired.
#[tokio::test]
async fn remembered_viewer_reconnects_without_an_otp() {
    let c = Arc::new(Counting::default());
    let r = rig_pins(c.clone(), Arc::new(Pinned));
    // what a new viewer sends with an empty OTP field to a host it knows: [Pinned, Tailnet]
    let mut v = Viewer::open(r.dial().await).await;
    let got = hello(&mut v, VI, &[AuthMethod::Pinned, AuthMethod::Tailnet]).await;
    assert_eq!(got, Answer::Method(AuthMethod::Pinned as i32));
    assert!(matches!(v.recv().await, Some(Body::AuthResult(a)) if a.ok));
    v.until_grant().await.expect("consent is still asked");
    assert_eq!(c.0.load(SeqCst), 1);
}

#[tokio::test]
async fn rules_change_only_without_sessions_and_are_audited() {
    let (r, _) = host();
    let new = account(TailnetMode::Ask, VI);
    let send = |rules: TailnetRules| {
        let cmds = r.host.commands.clone();
        async move {
            let (tx, rx) = oneshot::channel();
            cmds.send(HostCommand::SetTailnetRules { rules, reply: tx })
                .await
                .unwrap();
            rx.await.unwrap()
        }
    };
    send(new.clone()).await.expect("no session: changed");
    assert_eq!(*r.rules.rules.lock().unwrap(), new);
    assert!(
        r.events()
            .iter()
            .any(|e| matches!(e, AuditEvent::TailnetRulesChanged { rules } if *rules == new))
    );
    // a session runs (here admitted by that rule): refused, unchanged
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    v.until_grant().await.unwrap();
    eventually(|| !r.host.status.borrow().sessions.is_empty()).await;
    let err = send(account(TailnetMode::Allow, ALL)).await.unwrap_err();
    assert!(err.contains("session"), "{err}");
    assert_eq!(*r.rules.rules.lock().unwrap(), new);
}

/// A denied viewer hangs up; the host frees the slot right after.
async fn denied_gone(v: Viewer) {
    v.conn.close(0, b"");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
}

fn bound(r: &Rig) -> Vec<(String, DeviceId)> {
    let rules = r.rules.rules.lock().unwrap();
    rules
        .keys
        .iter()
        .map(|k| (k.node_id.clone(), k.key))
        .collect()
}

fn key_events(r: &Rig) -> Vec<(String, Option<DeviceId>, Option<DeviceId>)> {
    r.events()
        .into_iter()
        .filter_map(|e| match e {
            AuditEvent::TailnetKeyBound {
                node_id,
                key,
                previous,
                ..
            } => Some((node_id, Some(key), previous)),
            AuditEvent::TailnetKeyForgotten { node_id, key } => Some((node_id, None, Some(key))),
            _ => None,
        })
        .collect()
}

async fn forget(r: &Rig, node: &str) -> Result<(), String> {
    let (tx, rx) = oneshot::channel();
    let node_id = node.into();
    r.host
        .commands
        .send(HostCommand::ForgetTailnetKey { node_id, reply: tx })
        .await
        .unwrap();
    rx.await.unwrap()
}

/// Review fix: an "Allow" rule trusted the node's address only, so anything behind it (another
/// account, a container, a VM) got in without asking. Now the node's first "Allow" admission
/// binds the viewer key; another key from it is asked (no OTP), and a grant moves the binding.
#[tokio::test]
async fn allow_binds_the_first_key_and_asks_for_another() {
    let (r, prompts) = host();
    set(&r, account(TailnetMode::Allow, VI));
    let (mut v, _) = dial_as(&r, 1, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    assert_eq!(v.until_grant_any().await, VI);
    finish(&r, v).await;
    assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(1))]);
    // the bound key again: still no prompt
    let (mut v, _) = dial_as(&r, 1, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    assert_eq!(v.until_grant_any().await, VI);
    finish(&r, v).await;
    assert_eq!(prompts.0.load(SeqCst), 0);
    // another key from the same node: asked; denied = binding unchanged
    prompts.1.store(true, SeqCst);
    let (mut v, _) = dial_as(&r, 3, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    assert!(v.until_grant().await.is_err(), "denied");
    denied_gone(v).await;
    assert_eq!(prompts.0.load(SeqCst), 1);
    assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(1))]);
    eventually(|| r.host.status.borrow().sessions.is_empty()).await;
    // accepted (after the node's backoff): this key is the node's key from now on
    r.clock.advance(std::time::Duration::from_secs(11));
    prompts.1.store(false, SeqCst);
    let (mut v, _) = dial_as(&r, 3, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    v.until_grant().await.expect("asked and granted");
    finish(&r, v).await;
    assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(1))]);
    prompts.2.store(true, SeqCst);
    let (mut v, _) = dial_as(&r, 3, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    v.until_grant().await.expect("asked again");
    finish(&r, v).await;
    assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(3))]);
    // so the old key is asked now
    let (mut v, _) = dial_as(&r, 1, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    v.until_grant().await.expect("asked");
    finish(&r, v).await;
    assert!(prompts.3.load(SeqCst));
    assert_eq!(prompts.0.load(SeqCst), 4);
    let modes: Vec<_> = admitted(&r).into_iter().map(|a| a.3).collect();
    use TailnetMode::{Allow, Ask};
    assert_eq!(modes, [Allow, Allow, Ask, Ask, Ask, Ask]);
    let lap = || "nLAPTOP".to_string();
    assert_eq!(
        key_events(&r),
        vec![
            (lap(), Some(device(1)), None),
            (lap(), Some(device(3)), Some(device(1))),
            (lap(), Some(device(1)), Some(device(3))),
        ]
    );
}

/// "Forget key" is local, audited, refused during a session; a rules change from the UI never
/// sets or drops keys.
#[tokio::test]
async fn keys_are_forgotten_only_locally_and_survive_rule_changes() {
    let (r, prompts) = host();
    set(&r, account(TailnetMode::Allow, VI));
    let (mut v, _) = dial_as(&r, 1, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    v.until_grant_any().await;
    eventually(|| !r.host.status.borrow().sessions.is_empty()).await;
    assert!(forget(&r, "nLAPTOP").await.unwrap_err().contains("session"));
    finish(&r, v).await;
    // the UI sends its own (stale or forged) keys: the host keeps its record
    let (tx, rx) = oneshot::channel();
    let mut ui = account(TailnetMode::Allow, ALL);
    ui.bind_key("nLAPTOP", "laptop", device(9));
    let cmd = HostCommand::SetTailnetRules {
        rules: ui,
        reply: tx,
    };
    r.host.commands.send(cmd).await.unwrap();
    rx.await.unwrap().unwrap();
    assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(1))]);
    forget(&r, "nLAPTOP").await.unwrap();
    assert!(bound(&r).is_empty());
    forget(&r, "nLAPTOP").await.unwrap(); // nothing bound: nothing to do
    // the next "Allow" admission binds again, without a prompt
    let (mut v, _) = dial_as(&r, 3, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    assert_eq!(v.until_grant_any().await, VI);
    assert_eq!(prompts.0.load(SeqCst), 0);
    eventually(|| bound(&r) == vec![("nLAPTOP".into(), device(3))]).await;
    let lap = || "nLAPTOP".to_string();
    assert_eq!(
        key_events(&r),
        vec![
            (lap(), Some(device(1)), None),
            (lap(), None, Some(device(1))),
            (lap(), Some(device(3)), None),
        ]
    );
}

/// Review fix: the "Ask" backoff was keyed by the viewer's key, which it makes up at will. Now
/// by the node: a new key from a node that was just refused needs an OTP; another node does not.
#[tokio::test]
async fn asked_node_backs_off_whatever_key_it_shows() {
    let (r, prompts) = host();
    set(&r, account(TailnetMode::Ask, VI));
    prompts.1.store(true, SeqCst);
    let (mut v, _) = dial_as(&r, 1, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    assert!(v.until_grant().await.is_err());
    denied_gone(v).await;
    eventually(|| r.host.status.borrow().sessions.is_empty()).await;
    for key in [1, 3, 4] {
        let (mut v, _) = dial_as(&r, key, PathKind::Tailnet, MY_LAPTOP).await;
        assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, OTP_REQUIRED);
    }
    assert_eq!(prompts.0.load(SeqCst), 1, "no new prompt");
    // another node of the account is not held back
    prompts.1.store(false, SeqCst);
    let (mut v, _) = dial_as(&r, 5, PathKind::Tailnet, Whois(Some(("nDESK", ME)))).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    v.until_grant().await.expect("prompted");
    finish(&r, v).await;
    // after the wait the node is asked again
    r.clock.advance(std::time::Duration::from_secs(11));
    let (mut v, _) = dial_as(&r, 6, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    v.until_grant().await.expect("prompted");
    assert_eq!(prompts.0.load(SeqCst), 3);
}

/// The host's answer is a rate limit (ServerHello with a wait).
async fn waits(r: &Rig, key: u8, methods: &[AuthMethod]) -> bool {
    let (mut v, _) = dial_as(r, key, PathKind::Tailnet, MY_LAPTOP).await;
    v.hello_with(VI, methods).await;
    match v.recv().await {
        Some(Body::ServerHello(s)) => s.retry_after_ms > 0,
        other => panic!("unexpected {other:?}"),
    }
}

/// The node wait and a pinned device's own wait hold each other: a pinned viewer refused under
/// an "Ask" rule cannot come right back as Pinned, nor one refused as Pinned under the rule.
#[tokio::test]
async fn pinned_viewer_cannot_skip_a_wait_by_switching_methods() {
    let c = Arc::new(Counting::default());
    c.1.store(true, SeqCst);
    let r = rig_pins(c.clone(), Arc::new(Pinned));
    set(&r, account(TailnetMode::Ask, VI));
    let both = &[AuthMethod::Pinned, AuthMethod::Tailnet];
    let (mut v, _) = dial_as(&r, 1, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, both).await, Answer::Tailnet);
    assert!(v.until_grant().await.is_err());
    denied_gone(v).await;
    assert!(
        waits(&r, 1, both).await,
        "the rule waits, and so does the pin"
    );
    r.clock.advance(std::time::Duration::from_secs(11));
    // refused as Pinned (no rule offered) ...
    let (mut v, _) = dial_as(&r, 1, PathKind::Tailnet, MY_LAPTOP).await;
    let pinned_only = &[AuthMethod::Pinned];
    assert_eq!(
        hello(&mut v, VI, pinned_only).await,
        Answer::Method(AuthMethod::Pinned as i32)
    );
    assert!(matches!(v.recv().await, Some(Body::AuthResult(a)) if a.ok));
    assert!(v.until_grant().await.is_err());
    denied_gone(v).await;
    // ... then the rule is no way around the device's wait
    assert!(waits(&r, 1, both).await);
    assert_eq!(c.0.load(SeqCst), 2);
}

impl Viewer {
    /// The SessionGrant's permissions, with or without a ConsentPending first.
    async fn until_grant_any(&mut self) -> Permissions {
        loop {
            match self.recv().await {
                Some(Body::ConsentPending(_)) => continue,
                Some(Body::SessionGrant(g)) => {
                    return Permissions::from_bits_truncate(g.permissions);
                }
                other => panic!("want SessionGrant, got {other:?}"),
            }
        }
    }
}

#[tokio::test]
async fn service_rejects_an_old_view_only_allow_rule() {
    let (r, prompts) = host();
    r.media.secure_only.store(true, SeqCst);
    r.media.secure_ok.store(true, SeqCst);
    let mut rules = account(TailnetMode::Allow, Permissions::VIEW);
    rules.bind_key("nLAPTOP", "laptop", device(1));
    set(&r, rules.clone());
    let (conn, _) = dial_conn(&r, 1, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(
        rc_viewer::check_signin(&*conn, device(2)).await,
        Err(rc_core::CloseReason::Policy)
    );
    assert!(
        !r.events()
            .iter()
            .any(|e| matches!(e, AuditEvent::SignInCheck { .. }))
    );
    rules.account.permissions = VI;
    set(&r, rules.clone());
    let (conn, _) = dial_conn(&r, 1, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(rc_viewer::check_signin(&*conn, device(2)).await, Ok(()));
    rules.account.permissions = Permissions::VIEW;
    set(&r, rules);
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(
        hello(&mut v, Permissions::VIEW, NEW_VIEWER_NO_OTP).await,
        Answer::Tailnet
    );
    assert_eq!(bye(&v.recv().await), Some(ByeReason::Policy as i32));
    assert!(r.media.follow.lock().unwrap().is_empty());
    assert_eq!(prompts.0.load(SeqCst), 0);
}

struct PendingConsent(
    tokio::sync::mpsc::Sender<(ConsentRequest, oneshot::Sender<ConsentDecision>)>,
);

#[async_trait::async_trait]
impl ConsentPrompt for PendingConsent {
    async fn ask(&self, req: ConsentRequest) -> ConsentDecision {
        let (send, wait) = oneshot::channel();
        self.0.send((req, send)).await.unwrap();
        wait.await.unwrap_or(ConsentDecision::Deny)
    }
}

#[derive(Default)]
struct Pin(AtomicBool, Mutex<Option<String>>, PinHooks);
type PinHook = Option<Box<dyn FnOnce() + Send>>;

#[derive(Default)]
struct PinHooks {
    before: Mutex<PinHook>,
    after: Mutex<PinHook>,
    fail_seen: AtomicBool,
    fail_insert: AtomicBool,
}

impl rc_core::PinLookup for Pin {
    fn is_pinned(&self, _: &DeviceId) -> bool {
        self.0.load(SeqCst)
    }
}
impl rc_core::PinStore for Pin {
    fn remember(&self, _: &DeviceId, _: &str) -> Result<(), String> {
        self.0.store(true, SeqCst);
        Ok(())
    }

    fn insert_granted(
        self: Arc<Self>,
        _: &DeviceId,
        _: &str,
        _: Permissions,
        login: Option<&str>,
    ) -> Result<Option<rc_core::PinUndo>, String> {
        if let Some(hook) = self.2.before.lock().unwrap().take() {
            hook();
        }
        if self.2.fail_insert.load(SeqCst) {
            return Err("test pin write failure".into());
        }
        if self.0.swap(true, SeqCst) {
            return Ok(None);
        }
        *self.1.lock().unwrap() = login.map(str::to_owned);
        if let Some(hook) = self.2.after.lock().unwrap().take() {
            hook();
        }
        Ok(Some(Box::new(move || {
            let removed = self.0.swap(false, SeqCst);
            if removed {
                *self.1.lock().unwrap() = None;
            }
            Ok(removed)
        })))
    }

    fn seen_tailnet(&self, peer: &DeviceId, login: &str) -> Result<(), String> {
        if self.2.fail_seen.load(SeqCst) {
            return Err("test write failure".into());
        }
        if rc_core::PinLookup::is_pinned(self, peer) {
            *self.1.lock().unwrap() = Some(login.to_owned());
        }
        Ok(())
    }
}

#[tokio::test]
async fn stale_tailnet_consent_cannot_remember_or_bind_a_key() {
    let pins = Arc::new(Pin::default());
    let (tx, mut consents) = tokio::sync::mpsc::channel(1);
    let r = rig_pins(Arc::new(PendingConsent(tx)), pins.clone());
    let mut rules = account(TailnetMode::Allow, VI);
    rules.bind_key("nLAPTOP", "laptop", device(99));
    set(&r, rules);
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    let (req, answer) = consents.recv().await.unwrap();
    assert!(req.rebind);

    let (reply, done) = oneshot::channel();
    r.host
        .commands
        .send(HostCommand::SetTailnetRules {
            rules: TailnetRules::default(),
            reply,
        })
        .await
        .unwrap();
    done.await.unwrap().unwrap();
    let (reply, done) = oneshot::channel();
    r.host
        .commands
        .send(HostCommand::ForgetTailnetKey {
            node_id: "nLAPTOP".into(),
            reply,
        })
        .await
        .unwrap();
    done.await.unwrap().unwrap();
    answer
        .send(ConsentDecision::Grant {
            permissions: VI,
            remember: true,
        })
        .unwrap();

    assert_eq!(
        bye(&v.until_grant().await.unwrap_err()),
        Some(ByeReason::Policy as i32)
    );
    assert!(!pins.0.load(SeqCst));
    assert_eq!(r.rules.rules.lock().unwrap().key("nLAPTOP"), None);
}

#[tokio::test]
async fn tailnet_grant_is_refused_after_path_changes_during_consent() {
    let (tx, mut consents) = tokio::sync::mpsc::channel(1);
    let r = rig(Arc::new(PendingConsent(tx)));
    set(&r, account(TailnetMode::Ask, VI));
    let (mut v, path) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    let (req, reply) = consents.recv().await.unwrap();
    assert!(req.tailnet.is_some());
    *path.lock().unwrap() = PathKind::Direct;
    reply
        .send(ConsentDecision::Grant {
            permissions: VI,
            remember: false,
        })
        .unwrap();
    assert_eq!(
        bye(&v.until_grant().await.unwrap_err()),
        Some(ByeReason::Policy as i32)
    );
    assert!(
        !r.events()
            .iter()
            .any(|e| matches!(e, AuditEvent::SessionStart { .. }))
    );
}

#[tokio::test]
async fn permission_prompt_omits_tailnet_identity_after_migration() {
    let (tx, mut consents) = tokio::sync::mpsc::channel(1);
    let mut r = rig(Arc::new(PendingConsent(tx)));
    let otp = r.otp().await;
    let (conn, path) = dial_conn(&r, 1, PathKind::Tailnet, MY_LAPTOP).await;
    let (mut v, result) = Viewer::connect(conn, &otp, Permissions::VIEW).await;
    result.unwrap();
    let (req, reply) = consents.recv().await.unwrap();
    assert!(req.tailnet.is_some());
    reply
        .send(ConsentDecision::Grant {
            permissions: Permissions::VIEW,
            remember: false,
        })
        .unwrap();
    v.until_grant().await.unwrap();
    *path.lock().unwrap() = PathKind::Direct;
    v.send(Body::PermissionRequest(rc_proto::PermissionRequest {
        permissions: VI.bits(),
    }))
    .await;
    let (req, reply) = consents.recv().await.unwrap();
    assert_eq!(req.path, PathKind::Direct);
    assert!(req.tailnet.is_none());
    reply.send(ConsentDecision::Deny).unwrap();
}

#[tokio::test]
async fn flow_controlled_grant_leaves_commands_and_other_handshakes_live() {
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::time::timeout;

    for shutdown in [true, false] {
        let pins = Arc::new(Pin::default());
        let consent = Arc::new(Counting::default());
        consent.2.store(true, SeqCst);
        let mut r = rig_pins(consent, pins.clone());
        let otp = r.otp().await;
        let mut rules = account(TailnetMode::Allow, VI);
        rules.bind_key("nLAPTOP", "laptop", device(99));
        set(&r, rules);
        *r.media.layout.lock().unwrap() = Some(
            (0..8)
                .map(|id| rc_core::DisplayInfo {
                    id,
                    width: 1280,
                    height: 720,
                    x: 1280 * i32::from(id),
                    y: 0,
                    scale_milli: 1000,
                    primary: id == 0,
                })
                .collect(),
        );
        let (conn, _) = dial_with_profile(
            &r,
            1,
            PathKind::Tailnet,
            MY_LAPTOP,
            NetProfile {
                stream_window: Some(64),
                ..Default::default()
            },
        )
        .await;
        let mut v = Viewer::open(conn.clone()).await;
        assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
        assert!(matches!(v.recv().await, Some(Body::ConsentPending(_))));
        let len = timeout(Duration::from_secs(1), v.rx.read_u32_le())
            .await
            .unwrap()
            .unwrap();
        assert!(len > 64);
        let (reply, done) = oneshot::channel();
        r.host
            .commands
            .send(HostCommand::SetTailnetRules {
                rules: TailnetRules::default(),
                reply,
            })
            .await
            .unwrap();
        timeout(Duration::from_secs(1), done)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        let (other, _) = dial_conn(&r, 3, PathKind::Direct, Whois(None)).await;
        let (mut other, result) = timeout(Duration::from_secs(2), Viewer::connect(other, &otp, VI))
            .await
            .unwrap();
        result.unwrap();
        assert_eq!(bye(&other.recv().await), Some(ByeReason::Busy as i32));
        assert!(r.host.status.borrow().sessions.is_empty());

        if shutdown {
            let audit = r.audit.clone();
            let (entered, stalled) = oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel();
            let lock = tokio::task::spawn_blocking(move || {
                let events = audit.events.lock().unwrap();
                let session = events
                    .iter()
                    .find_map(|event| match event {
                        AuditEvent::SessionStart { session, .. } => Some(*session),
                        _ => None,
                    })
                    .unwrap();
                entered.send(session).unwrap();
                let _ = wait.recv();
                drop(events);
            });
            let session = stalled.await.unwrap();

            r.host.commands.send(HostCommand::Shutdown).await.unwrap();
            assert_eq!(
                timeout(Duration::from_secs(2), close_code(&conn))
                    .await
                    .unwrap(),
                rc_proto::close_code::SHUTDOWN
            );
            assert!(
                timeout(Duration::from_millis(100), &mut r.task)
                    .await
                    .is_err(),
                "the host must wait for the end audit"
            );
            timeout(Duration::from_millis(2200), &mut r.task)
                .await
                .expect("the host must exit after the 2 s audit deadline")
                .unwrap();

            release.send(()).unwrap();
            lock.await.unwrap();
            timeout(Duration::from_secs(2), async {
                loop {
                    if r.audit.events.lock().unwrap().iter().any(|event| {
                        matches!(event, AuditEvent::SessionEnd {
                            session: ended,
                            reason: rc_core::CloseReason::Shutdown,
                        } if *ended == session)
                    }) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            assert!(!pins.0.load(SeqCst));
        } else {
            assert_eq!(
                timeout(Duration::from_secs(6), close_code(&conn))
                    .await
                    .unwrap(),
                rc_proto::close_code::TIMEOUT
            );
            eventually(|| {
                r.events().iter().any(|event| {
                    matches!(
                        event,
                        AuditEvent::SessionEnd {
                            reason: rc_core::CloseReason::Timeout,
                            ..
                        }
                    )
                })
            })
            .await;
            assert!(!pins.0.load(SeqCst));
            assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(99))]);
            let otp = r.otp().await;
            let (other, _) = dial_conn(&r, 4, PathKind::Direct, Whois(None)).await;
            let (mut other, result) = Viewer::connect(other, &otp, VI).await;
            result.unwrap();
            assert!(other.until_grant().await.is_ok());
        }
        assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(99))]);
    }
}

#[tokio::test]
async fn a_stalled_pin_audit_does_not_block_an_unrelated_otp_handshake() {
    let pins = Arc::new(Pin::default());
    let consent = Arc::new(Counting::default());
    consent.2.store(true, SeqCst);
    let mut r = rig_pins(consent, pins.clone());
    set(&r, account(TailnetMode::Ask, VI));
    let otp = r.otp().await;
    let (entered, started) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *r.audit.before_pin_added.lock().unwrap() = Some(Box::new(move || {
        entered.send(()).unwrap();
        let _ = wait.recv();
    }));
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    started.await.unwrap();
    assert_eq!(r.host.status.borrow().sessions.len(), 1);
    assert!(!pins.0.load(SeqCst));
    assert!(v.until_grant().await.is_ok());
    let (other, _) = dial_conn(&r, 3, PathKind::Direct, Whois(None)).await;
    let (mut other, result) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        Viewer::connect(other, &otp, VI),
    )
    .await
    .unwrap();
    result.unwrap();
    assert_eq!(bye(&other.recv().await), Some(ByeReason::Busy as i32));
    release.send(()).unwrap();
    eventually(|| pins.1.lock().unwrap().as_deref() == Some(ME)).await;
}

#[tokio::test]
async fn revoke_during_first_key_write_rolls_back_the_binding() {
    let (r, _) = host();
    set(&r, account(TailnetMode::Allow, VI));
    let (entered, started) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *r.rules.before_write.lock().unwrap() = Some(Box::new(move || {
        entered.send(()).unwrap();
        let _ = wait.recv();
    }));
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    v.hello_with(VI, NEW_VIEWER_NO_OTP).await;
    assert!(matches!(v.recv().await, Some(Body::ServerHello(_))));
    assert!(matches!(v.recv().await, Some(Body::AuthResult(a)) if a.ok));
    assert!(matches!(v.recv().await, Some(Body::SessionGrant(_))));
    started.await.unwrap();
    r.revoke_device(device(1)).await;
    release.send(()).unwrap();

    assert_eq!(bye(&v.recv().await), Some(ByeReason::Policy as i32));
    assert_eq!(r.rules.rules.lock().unwrap().key("nLAPTOP"), None);
}

#[tokio::test]
async fn revoking_or_leaving_the_tailnet_during_pin_audit_keeps_the_previous_key() {
    for revoke in [false, true] {
        let pins = Arc::new(Pin::default());
        let consent = Arc::new(Counting::default());
        consent.2.store(true, SeqCst);
        let r = rig_pins(consent, pins.clone());
        let mut rules = account(TailnetMode::Allow, VI);
        rules.bind_key("nLAPTOP", "laptop", device(99));
        set(&r, rules);
        let (entered, started) = oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        *r.audit.before_pin_added.lock().unwrap() = Some(Box::new(move || {
            entered.send(()).unwrap();
            let _ = wait.recv();
        }));
        let (mut v, path) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
        assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
        v.until_grant().await.unwrap();
        started.await.unwrap();
        if revoke {
            r.revoke_device(device(1)).await;
        } else {
            *path.lock().unwrap() = PathKind::Relay;
        }
        release.send(()).unwrap();

        assert_eq!(bye(&v.recv().await), Some(ByeReason::Policy as i32));
        assert!(!pins.0.load(SeqCst));
        assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(99))]);
        assert!(key_events(&r).is_empty());
    }
}

#[tokio::test]
async fn a_rule_edit_keeps_attended_direct_consent_for_a_remembered_viewer() {
    let pins = Arc::new(Pin(
        AtomicBool::new(true),
        Mutex::default(),
        PinHooks::default(),
    ));
    let (tx, mut consents) = tokio::sync::mpsc::channel(1);
    let r = rig_pins(Arc::new(PendingConsent(tx)), pins);
    let (mut v, _) = dial(&r, PathKind::Direct, Whois(None)).await;
    v.hello_with(VI, &[AuthMethod::Pinned]).await;
    let Some(Body::ServerHello(h)) = v.recv().await else {
        panic!("expected ServerHello");
    };
    assert_eq!(h.method, AuthMethod::Pinned as i32);
    assert!(matches!(v.recv().await, Some(Body::AuthResult(a)) if a.ok));
    let (_, approve) = consents.recv().await.unwrap();
    let (reply, done) = oneshot::channel();
    r.host
        .commands
        .send(HostCommand::SetTailnetRules {
            rules: TailnetRules {
                devices: vec![device_rule("other-node", ME, TailnetMode::Ask)],
                ..Default::default()
            },
            reply,
        })
        .await
        .unwrap();
    done.await.unwrap().unwrap();
    approve
        .send(ConsentDecision::Grant {
            permissions: VI,
            remember: false,
        })
        .unwrap();

    assert!(v.until_grant().await.is_ok());
}

#[tokio::test]
async fn a_pending_key_audit_does_not_publish_a_binding() {
    let (r, _) = host();
    set(&r, account(TailnetMode::Allow, VI));
    let (entered, started) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *r.audit.before_tailnet_key_bound.lock().unwrap() = Some(Box::new(move || {
        entered.send(()).unwrap();
        let _ = wait.recv();
    }));
    let (mut v, path) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    v.hello_with(VI, NEW_VIEWER_NO_OTP).await;
    assert!(matches!(v.recv().await, Some(Body::ServerHello(_))));
    assert!(matches!(v.recv().await, Some(Body::AuthResult(a)) if a.ok));
    assert!(matches!(v.recv().await, Some(Body::SessionGrant(_))));
    started.await.unwrap();
    assert!(bound(&r).is_empty());
    *path.lock().unwrap() = PathKind::Relay;
    release.send(()).unwrap();

    assert_eq!(bye(&v.recv().await), Some(ByeReason::Policy as i32));
    assert!(bound(&r).is_empty());
    assert!(r.events().iter().any(|event| matches!(event,
        AuditEvent::AdmissionWriteReverted { peer, node_id: Some(node) }
        if *peer == device(1) && node == "nLAPTOP"
    )));
}

#[tokio::test]
async fn rebinding_refuses_a_silent_handshake_with_the_previous_key() {
    let (r, prompts) = host();
    prompts.2.store(true, SeqCst);
    let mut rules = account(TailnetMode::Allow, VI);
    rules.bind_key("nLAPTOP", "laptop", device(1));
    set(&r, rules);

    let (entered, started) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *r.audit.before_tailnet_admitted.lock().unwrap() = Some(Box::new(move || {
        entered.send(()).unwrap();
        let _ = wait.recv();
    }));
    let (mut old, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    old.hello_with(VI, &[AuthMethod::TailnetSilent]).await;
    assert!(matches!(old.recv().await, Some(Body::ServerHello(_))));
    started.await.unwrap();

    let (mut replacement, _) = dial_as(&r, 3, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(
        hello(&mut replacement, VI, NEW_VIEWER_NO_OTP).await,
        Answer::Tailnet
    );
    assert!(replacement.until_grant().await.is_ok());
    finish(&r, replacement).await;
    assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(3))]);
    release.send(()).unwrap();

    assert!(matches!(old.recv().await, Some(Body::AuthResult(a)) if a.ok));
    assert_eq!(bye(&old.recv().await), Some(ByeReason::Policy as i32));
}

#[tokio::test]
async fn a_stalled_signin_check_does_not_block_a_rule_edit() {
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::time::timeout;

    let (r, _) = host();
    r.media.secure_only.store(true, SeqCst);
    let mut rules = account(TailnetMode::Allow, VI);
    rules.bind_key("nLAPTOP", "laptop", device(1));
    set(&r, rules);
    let (conn, _) = dial_with_profile(
        &r,
        1,
        PathKind::Tailnet,
        MY_LAPTOP,
        NetProfile {
            stream_window: Some(24),
            ..Default::default()
        },
    )
    .await;
    let mut check = Viewer::open(conn).await;
    let version = rc_proto::SERVICE_CHECK_VERSION;
    check
        .send(Body::ClientHello(rc_proto::ClientHello {
            version_min: version,
            version_max: version,
            nonce: vec![7; 32],
            methods: vec![AuthMethod::TailnetSilent as i32],
            want_permissions: Permissions::VIEW.bits(),
            codecs: vec![rc_core::Codec::Vp9 as i32],
            ..Default::default()
        }))
        .await;
    let length = timeout(Duration::from_secs(1), check.rx.read_u32_le())
        .await
        .unwrap()
        .unwrap();
    assert!(length > 24);
    let (reply, done) = oneshot::channel();
    r.host
        .commands
        .send(HostCommand::SetTailnetRules {
            rules: TailnetRules::default(),
            reply,
        })
        .await
        .unwrap();
    timeout(Duration::from_secs(1), done)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let mut hello = vec![0; length as usize];
    check.rx.read_exact(&mut hello).await.unwrap();
    assert!(matches!(
        rc_proto::decode::<rc_proto::Control>(&hello).unwrap().body,
        Some(Body::ServerHello(_))
    ));
    assert_eq!(bye(&check.recv().await), Some(ByeReason::Policy as i32));
}

#[tokio::test]
async fn cancelled_session_start_is_ended_before_the_next_start() {
    use rc_core::CloseReason;
    use std::time::Duration;
    use tokio::time::timeout;

    let (r, _) = host();
    let mut rules = account(TailnetMode::Allow, VI);
    rules.bind_key("nLAPTOP", "laptop", device(1));
    set(&r, rules);
    let (entered, release) = r.hold_session_start();
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    entered.await.unwrap();
    v.conn.close(0, b"cancel start");

    // Wait past the end deadline so the next session can take the slot while history is stalled.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let (mut next, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(
        hello(&mut next, VI, NEW_VIEWER_NO_OTP).await,
        Answer::Tailnet
    );
    let mut grant = Box::pin(next.recv());
    assert!(
        timeout(Duration::from_millis(100), &mut grant)
            .await
            .is_err()
    );
    release.send(()).unwrap();
    assert!(matches!(grant.await, Some(Body::SessionGrant(_))));
    let history: Vec<_> = r
        .events()
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                AuditEvent::SessionStart { .. } | AuditEvent::SessionEnd { .. }
            )
        })
        .collect();
    assert!(matches!(&history[..], [
        AuditEvent::SessionStart { session, .. },
        AuditEvent::SessionEnd { session: ended, reason: CloseReason::Network },
        AuditEvent::SessionStart { session: next, .. },
    ] if session == ended && session != next));
}

#[tokio::test]
async fn first_use_busy_or_cancelled_grant_does_not_bind_the_key() {
    let (r, _) = host();
    let mut rules = account(TailnetMode::Allow, VI);
    rules.bind_key("nOTHER", "other", device(3));
    set(&r, rules);
    let (mut active, _) = dial_as(&r, 3, PathKind::Tailnet, Whois(Some(("nOTHER", ME)))).await;
    assert_eq!(
        hello(&mut active, VI, NEW_VIEWER_NO_OTP).await,
        Answer::Tailnet
    );
    assert!(matches!(active.recv().await, Some(Body::SessionGrant(_))));
    let (mut busy, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(
        hello(&mut busy, VI, NEW_VIEWER_NO_OTP).await,
        Answer::Tailnet
    );
    assert_eq!(bye(&busy.recv().await), Some(ByeReason::Busy as i32));
    assert_eq!(bound(&r), vec![("nOTHER".into(), device(3))]);
    finish(&r, active).await;

    let (entered, release) = r.hold_session_start();
    let (mut cancelled, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(
        hello(&mut cancelled, VI, NEW_VIEWER_NO_OTP).await,
        Answer::Tailnet
    );
    entered.await.unwrap();
    cancelled.conn.close(0, b"cancel grant");
    release.send(()).unwrap();
    eventually(|| {
        r.events()
            .iter()
            .filter(|e| matches!(e, AuditEvent::SessionEnd { .. }))
            .count()
            == 2
    })
    .await;
    assert_eq!(bound(&r), vec![("nOTHER".into(), device(3))]);
}

#[tokio::test]
async fn concurrent_first_use_loser_is_asked() {
    let r = rig_sessions(
        Arc::new(Counting::default()),
        Arc::new(rc_core::NoPins),
        Default::default(),
        Arc::new(rc_core::NoUnattended),
        2,
    );
    set(&r, account(TailnetMode::Allow, VI));
    let (entered, release) = r.hold_session_start();
    let (mut winner, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(
        hello(&mut winner, VI, NEW_VIEWER_NO_OTP).await,
        Answer::Tailnet
    );
    entered.await.unwrap();
    let (mut loser, _) = dial_as(&r, 3, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(
        hello(&mut loser, VI, NEW_VIEWER_NO_OTP).await,
        Answer::Tailnet
    );
    let pending = tokio::time::timeout(std::time::Duration::from_secs(1), loser.recv()).await;
    release.send(()).unwrap();
    assert!(matches!(pending, Ok(Some(Body::ConsentPending(_)))));
    assert!(matches!(winner.recv().await, Some(Body::SessionGrant(_))));
    assert!(matches!(loser.recv().await, Some(Body::SessionGrant(_))));
    eventually(|| bound(&r) == vec![("nLAPTOP".into(), device(1))]).await;
}

#[tokio::test]
async fn refused_remember_undoes_its_pin_and_replacement() {
    for (replacement, after_pin, changed) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, true, true),
    ] {
        let pins = Arc::new(Pin::default());
        let consent = Arc::new(Counting::default());
        consent.2.store(true, SeqCst);
        let r = rig_pins(consent, pins.clone());
        let mut rules = account(TailnetMode::Ask, VI);
        if replacement {
            rules = account(TailnetMode::Allow, VI);
            rules.bind_key("nLAPTOP", "laptop", device(99));
        }
        let mut expected_keys = rules.keys.clone();
        set(&r, rules);
        let hook = if after_pin {
            &pins.2.after
        } else {
            &pins.2.before
        };
        let (entered, started) = oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        *hook.lock().unwrap() = Some(Box::new(move || {
            entered.send(()).unwrap();
            let _ = wait.recv();
        }));

        let (mut v, path) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
        assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
        v.until_grant().await.unwrap();
        started.await.unwrap();
        if replacement {
            assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(1))]);
        }
        assert_eq!(pins.0.load(SeqCst), after_pin);
        if after_pin {
            *path.lock().unwrap() = PathKind::Relay;
        } else {
            r.revoke_device(device(1)).await;
        }
        if changed {
            let mut rules = r.rules.rules.lock().unwrap();
            rules.bind_key("nLAPTOP", "laptop", device(98));
            expected_keys = rules.keys.clone();
            pins.0.store(false, SeqCst);
        }
        release.send(()).unwrap();

        assert_eq!(bye(&v.recv().await), Some(ByeReason::Policy as i32));
        assert!(!pins.0.load(SeqCst));
        assert_eq!(r.rules.rules.lock().unwrap().keys, expected_keys);
        for node_id in [None, Some("nLAPTOP")]
            .into_iter()
            .take(if replacement { 2 } else { 1 })
        {
            assert_eq!(
                r.events().iter().any(|event| matches!(event,
                    AuditEvent::AdmissionWriteReverted { peer, node_id: node }
                    if *peer == device(1) && node.as_deref() == node_id
                )),
                !changed
            );
        }
    }
}

#[tokio::test]
async fn path_change_during_pin_reversal_refuses_admission_and_restores_key() {
    let pins = Arc::new(Pin::default());
    pins.2.fail_insert.store(true, SeqCst);
    let consent = Arc::new(Counting::default());
    consent.2.store(true, SeqCst);
    let r = rig_pins(consent, pins.clone());
    let mut rules = account(TailnetMode::Allow, VI);
    rules.bind_key("nLAPTOP", "laptop", device(99));
    set(&r, rules);

    let (entered, started) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *r.audit.before_pin_reverted.lock().unwrap() = Some(Box::new(move || {
        entered.send(()).unwrap();
        let _ = wait.recv();
    }));

    let (mut v, path) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    v.until_grant().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), started)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(1))]);
    assert!(!pins.0.load(SeqCst));
    *path.lock().unwrap() = PathKind::Relay;
    release.send(()).unwrap();

    let response = v.recv().await;
    assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(99))]);
    assert_eq!(bye(&response), Some(ByeReason::Policy as i32));
    assert!(r.events().iter().any(|event| matches!(event,
        AuditEvent::AdmissionWriteReverted { peer, node_id: Some(node) }
        if *peer == device(1) && node == "nLAPTOP"
    )));
}

#[tokio::test]
async fn shutdown_restores_key_while_pin_reversal_is_stalled() {
    use std::time::Duration;
    use tokio::time::timeout;

    let pins = Arc::new(Pin::default());
    pins.2.fail_insert.store(true, SeqCst);
    let consent = Arc::new(Counting::default());
    consent.2.store(true, SeqCst);
    let r = rig_pins(consent, pins);
    let mut rules = account(TailnetMode::Allow, VI);
    rules.bind_key("nLAPTOP", "laptop", device(99));
    set(&r, rules);

    let (entered, started) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *r.audit.before_pin_reverted.lock().unwrap() = Some(Box::new(move || {
        entered.send(()).unwrap();
        let _ = wait.recv();
    }));

    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    v.until_grant().await.unwrap();
    timeout(Duration::from_secs(1), started)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(1))]);

    r.host.commands.send(HostCommand::Shutdown).await.unwrap();
    timeout(
        Duration::from_secs(1),
        eventually(|| bound(&r) == vec![("nLAPTOP".into(), device(99))]),
    )
    .await
    .expect("restore the previous key while the pin reversal append is blocked");
    release.send(()).unwrap();
    assert_eq!(bye(&v.recv().await), Some(ByeReason::Shutdown as i32));
    let reversals: Vec<_> = r
        .events()
        .into_iter()
        .filter_map(|event| match event {
            AuditEvent::AdmissionWriteReverted { peer, node_id } if peer == device(1) => {
                Some(node_id)
            }
            _ => None,
        })
        .collect();
    assert_eq!(reversals, vec![None, Some("nLAPTOP".into())]);
}

#[tokio::test]
async fn shutdown_does_not_wait_indefinitely_for_pin_audit() {
    use std::time::Duration;
    use tokio::time::timeout;

    let pins = Arc::new(Pin::default());
    let consent = Arc::new(Counting::default());
    consent.2.store(true, SeqCst);
    let mut r = rig_pins(consent, pins.clone());
    set(&r, account(TailnetMode::Ask, VI));
    let (entered, started) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *r.audit.before_pin_added.lock().unwrap() = Some(Box::new(move || {
        entered.send(()).unwrap();
        let _ = wait.recv();
    }));
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    v.until_grant().await.unwrap();
    started.await.unwrap();

    r.host.commands.send(HostCommand::Shutdown).await.unwrap();
    assert_eq!(bye(&v.recv().await), Some(ByeReason::Shutdown as i32));
    v.conn.close(0, b"");
    timeout(Duration::from_secs(2), &mut r.task)
        .await
        .unwrap()
        .unwrap();
    release.send(()).unwrap();
    eventually(|| {
        r.events().iter().any(|event| {
            matches!(
                event,
                AuditEvent::AdmissionWriteReverted { node_id: None, .. }
            )
        })
    })
    .await;
    assert!(!pins.0.load(SeqCst));
}

#[test]
fn abandoned_admission_writer_undoes_its_own_write() {
    for write_pin in [false, true] {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (pins, rules, release) = runtime.block_on(async {
            let pins = Arc::new(Pin::default());
            let consent = Arc::new(Counting::default());
            consent.2.store(true, SeqCst);
            let r = rig_pins(consent, pins.clone());
            let (entered, started) = oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel();
            let hook = if write_pin {
                set(&r, account(TailnetMode::Ask, VI));
                &pins.2.before
            } else {
                set(&r, account(TailnetMode::Allow, VI));
                &r.rules.before_write
            };
            *hook.lock().unwrap() = Some(Box::new(move || {
                entered.send(()).unwrap();
                let _ = wait.recv();
            }));
            let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
            assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
            if write_pin {
                v.until_grant().await.unwrap();
            } else {
                assert!(matches!(v.recv().await, Some(Body::SessionGrant(_))));
            }
            started.await.unwrap();
            r.task.abort();
            assert!(r.task.await.unwrap_err().is_cancelled());
            (pins, r.rules, release)
        });
        release.send(()).unwrap();
        // No async task can pick up the undo. Runtime drop joins the blocking writer.
        drop(runtime);
        assert!(!pins.0.load(SeqCst));
        assert_eq!(rules.rules.lock().unwrap().key("nLAPTOP"), None);
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_during_partial_consent_pending_closes_directly() {
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    let (r, _) = host();
    set(&r, account(TailnetMode::Ask, VI));
    let (conn, _) = dial_with_profile(
        &r,
        1,
        PathKind::Tailnet,
        MY_LAPTOP,
        NetProfile {
            stream_window: Some(1),
            ..Default::default()
        },
    )
    .await;
    let mut v = Viewer::open(conn).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    v.rx.read_u8().await.unwrap();
    r.host.commands.send(HostCommand::Shutdown).await.unwrap();
    // Leave the window blocked. A Bye would wait for the close timeout.
    tokio::time::timeout(Duration::from_millis(100), v.conn.closed())
        .await
        .unwrap();
}

#[tokio::test]
async fn first_use_requires_tailnet_identity_at_binding() {
    let (r, _) = host();
    set(&r, account(TailnetMode::Allow, VI));
    let (vc, hc) = mem_pair(device(1), device(2), NetProfile::default());
    let mut peer = hc.peer().clone();
    peer.tailnet = Some(rc_core::TailnetIdentity {
        node_id: "nLAPTOP".into(),
        login_name: ME.into(),
        host_login: Some(ME.into()),
        node_name: "laptop".into(),
        tags: vec![],
    });
    let path_reads = Arc::new(Mutex::new(std::collections::VecDeque::new()));
    r.conns
        .send(Arc::new(TailConn {
            inner: hc,
            peer,
            path: Arc::new(Mutex::new(PathKind::Tailnet)),
            path_reads: Some(path_reads.clone()),
        }))
        .await
        .unwrap();
    let rules = r.rules.clone();
    *r.audit.before_session_start.lock().unwrap() = Some(Box::new(move || {
        // The final rule check has already read Tailnet when it asks for the rules.
        // The subsequent identity lookup sees Relay once, then the path returns.
        let after_grant = rules.reads.load(SeqCst) + 2;
        *rules.before_read.lock().unwrap() = Some(Box::new(move |reads| {
            if reads == after_grant {
                path_reads.lock().unwrap().push_back(PathKind::Relay);
            }
        }));
    }));
    let mut v = Viewer::open(vc).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    assert!(matches!(v.recv().await, Some(Body::SessionGrant(_))));
    let reply = tokio::time::timeout(std::time::Duration::from_secs(1), v.recv())
        .await
        .unwrap();
    assert_eq!(bye(&reply), Some(ByeReason::Policy as i32));
    assert!(bound(&r).is_empty());
}

#[tokio::test]
async fn one_relay_read_before_pin_write_refuses_admission_and_restores_key() {
    for pinned in [false, true] {
        let pins = Arc::new(Pin::default());
        pins.0.store(pinned, SeqCst);
        let consent = Arc::new(Counting::default());
        consent.2.store(true, SeqCst);
        let r = rig_pins(consent, pins.clone());
        let mut rules = account(TailnetMode::Allow, VI);
        rules.bind_key("nLAPTOP", "laptop", device(99));
        set(&r, rules);

        let (vc, hc) = mem_pair(device(1), device(2), NetProfile::default());
        let mut peer = hc.peer().clone();
        peer.tailnet = Some(rc_core::TailnetIdentity {
            node_id: "nLAPTOP".into(),
            login_name: ME.into(),
            host_login: Some(ME.into()),
            node_name: "laptop".into(),
            tags: vec![],
        });
        let path_reads = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        r.conns
            .send(Arc::new(TailConn {
                inner: hc,
                peer,
                path: Arc::new(Mutex::new(PathKind::Tailnet)),
                path_reads: Some(path_reads.clone()),
            }))
            .await
            .unwrap();
        *r.rules.before_write.lock().unwrap() = Some(Box::new(move || {
            // The key postcheck and the async pin precheck still see Tailnet.
            path_reads.lock().unwrap().extend([
                PathKind::Tailnet,
                PathKind::Tailnet,
                PathKind::Relay,
            ]);
        }));

        let mut v = Viewer::open(vc).await;
        assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
        v.until_grant().await.unwrap();
        let response = tokio::time::timeout(std::time::Duration::from_secs(1), v.recv())
            .await
            .expect("refuse admission after the pin worker saw Relay");
        assert_eq!(bye(&response), Some(ByeReason::Policy as i32));
        assert_eq!(bound(&r), vec![("nLAPTOP".into(), device(99))]);
        assert_eq!(pins.0.load(SeqCst), pinned);
        let events = r.events();
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event,
                    AuditEvent::PinAdded { peer, .. } if *peer == device(1)
                ))
                .count(),
            usize::from(!pinned)
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event,
                    AuditEvent::AdmissionWriteReverted { peer, node_id: None } if *peer == device(1)
                ))
                .count(),
            usize::from(!pinned)
        );
    }
}

#[tokio::test]
async fn failed_tailnet_login_write_is_reported_without_remember_request() {
    let pins = Arc::new(Pin::default());
    pins.0.store(true, SeqCst);
    pins.2.fail_seen.store(true, SeqCst);
    let r = rig_pins(grant(VI), pins);
    let mut rule = account(TailnetMode::Allow, VI);
    rule.bind_key("nLAPTOP", "laptop", device(1));
    set(&r, rule);
    let (mut v, _) = dial(&r, PathKind::Tailnet, MY_LAPTOP).await;
    assert_eq!(hello(&mut v, VI, NEW_VIEWER_NO_OTP).await, Answer::Tailnet);
    assert!(matches!(v.recv().await, Some(Body::SessionGrant(_))));
    let mut status = r.host.status.clone();
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        status.wait_for(|s| s.last_error.is_some()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        status.borrow().last_error.as_deref(),
        Some("tailnet login not stored: test write failure")
    );
}
