//! G1 acceptance: render every shell screen in light/dark × ko/en offscreen (CPU wgpu
//! adapter via egui_kittest), assert no panic and that key AccessKit labels exist, and
//! drive the main actions through the real contracts (HostHandle, ConnectRequest,
//! consent_bridge). PNGs go to target/tmp/rc-ui-shell/ (not in git, no golden compare).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use egui_kittest::wgpu::{WgpuTestRenderer, create_render_state, default_wgpu_setup};
use rc_core::{
    Clock, ConsentDecision, ConsentPrompt, ConsentRequest, HostCommand, HostStatus, OtpView,
    PathKind, Permissions, SessionId, SessionInfo,
};
use rc_testkit::{FakeClock, FakeHostCtl, device, fake_host_handle};
use rc_ui::{ConsentInbox, MainApp, UiPorts, consent_bridge};
use zeroize::Zeroizing;

struct L {
    lang: &'static str,
    copy: &'static str,
    hide: &'static str,
    otp_hidden: &'static str,
    refresh: &'static str,
    pause: &'static str,
    connect: &'static str,
    partner: &'static str,
    ip_tab: &'static str,
    address: &'static str,
    verify: &'static str,
    cancel: &'static str,
    title: &'static str,
    deny: &'static str,
    allow_wait3: &'static str,
    control: &'static str,
    disconnect: &'static str,
    stop_control: &'static str,
    sharing_off: &'static str,
}

const KO: L = L {
    lang: "ko",
    copy: "복사",
    hide: "숨기기",
    otp_hidden: "일회용 비밀번호, 숨김",
    refresh: "새로 발급",
    pause: "수신 일시 중지",
    connect: "연결",
    partner: "상대 IP 주소 또는 호스트 이름",
    ip_tab: "연결 방식: IP / LAN",
    address: "내 주소 192.168.0.10:47810",
    verify: "비밀번호 확인",
    cancel: "취소",
    title: "화면 공유 요청",
    deny: "거절",
    allow_wait3: "화면 공유 허용 · 3초",
    control: "키보드·마우스 제어",
    disconnect: "끊기",
    stop_control: "제어 중지",
    sharing_off: "공유 꺼짐",
};

const EN: L = L {
    lang: "en",
    copy: "Copy",
    hide: "Hide",
    otp_hidden: "One-time password, hidden",
    refresh: "New password",
    pause: "Pause incoming",
    connect: "Connect",
    partner: "Partner IP address or host name",
    ip_tab: "Connect by: IP / LAN",
    address: "My address 192.168.0.10:47810",
    verify: "Verify password",
    cancel: "Cancel",
    title: "Screen sharing request",
    deny: "Deny",
    allow_wait3: "Allow screen sharing · 3s",
    control: "Keyboard & mouse control",
    disconnect: "Disconnect",
    stop_control: "Stop control",
    sharing_off: "Sharing off",
};

fn out_dir() -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("rc-ui-shell");
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn paths(name: &str, lang: &str, dark: bool) -> rc_store::Paths {
    let root = out_dir().join("cfg").join(name);
    let _ = std::fs::remove_dir_all(&root); // book.json / audit.jsonl from an earlier run
    let p = rc_store::Paths::at(&root);
    let cfg = rc_store::Config {
        language: lang.into(),
        theme: if dark {
            rc_store::Theme::Dark
        } else {
            rc_store::Theme::Light
        },
        ..Default::default()
    };
    rc_store::save_config(&p, &cfg).unwrap();
    p
}

fn status(clock: &FakeClock, sessions: Vec<SessionInfo>) -> HostStatus {
    HostStatus {
        device_id: device(1),
        short_id: None,
        listen_addrs: vec!["192.168.0.10:47810".parse().unwrap()],
        incoming_enabled: true,
        otp: Some(OtpView {
            code: Zeroizing::new("01234567".into()),
            generation: 1,
            expires_at: clock.now() + Duration::from_secs(272),
        }),
        sessions,
        last_error: None,
        clip_over_limit: 0,
    }
}

fn session(clock: &FakeClock) -> SessionInfo {
    SessionInfo {
        id: SID,
        peer: device(2),
        label: "Support laptop".into(),
        fingerprint: device(2).fingerprint(),
        permissions: Permissions::VIEW | Permissions::INPUT,
        path: PathKind::Lan,
        started_at: clock.now() - Duration::from_secs(204),
        input_paused: false,
        transfers: Default::default(),
        no_display: false,
        sharing_sound: false,
    }
}

fn request() -> ConsentRequest {
    ConsentRequest {
        request_id: [7; 16],
        peer: device(2),
        fingerprint: device(2).fingerprint(),
        claimed_label: "지원 노트북".into(),
        rebind: false,
        first_seen: true,
        path: PathKind::Relay,
        tailnet: None,
        requested: Permissions::VIEW | Permissions::INPUT,
        suggested: Permissions::VIEW,
        expires_in: Duration::from_secs(60),
        current: Permissions::empty(),
    }
}

const SID: SessionId = SessionId([9; 16]);

type Launched = Arc<Mutex<Vec<(String, String)>>>;

struct Rig {
    h: Harness<'static, MainApp>,
    clock: Arc<FakeClock>,
    ctl: Option<FakeHostCtl>,
    launched: Launched,
}

fn rig(
    name: &str,
    l: &L,
    dark: bool,
    host: Option<HostStatus>,
    consent: Option<ConsentInbox>,
    clock: Arc<FakeClock>,
) -> Rig {
    rig_at(paths(name, l.lang, dark), dark, host, consent, clock)
}

fn rig_at(
    paths: rc_store::Paths,
    dark: bool,
    host: Option<HostStatus>,
    consent: Option<ConsentInbox>,
    clock: Arc<FakeClock>,
) -> Rig {
    rig_full(
        paths, dark, host, consent, clock, None, None, None, None, None,
    )
}

fn rig_ts(
    paths: rc_store::Paths,
    dark: bool,
    host: Option<HostStatus>,
    consent: Option<ConsentInbox>,
    clock: Arc<FakeClock>,
    tailnet: Option<rc_core::TailnetStatus>,
) -> Rig {
    rig_full(
        paths, dark, host, consent, clock, None, None, tailnet, None, None,
    )
}

fn rig_reach(
    paths: rc_store::Paths,
    dark: bool,
    host: Option<HostStatus>,
    consent: Option<ConsentInbox>,
    clock: Arc<FakeClock>,
    reach: Option<tokio::sync::watch::Receiver<rc_core::HostReach>>,
) -> Rig {
    rig_full(
        paths, dark, host, consent, clock, None, reach, None, None, None,
    )
}

#[allow(clippy::too_many_arguments)] // test rig: every optional port spelled out
fn rig_full(
    paths: rc_store::Paths,
    dark: bool,
    host: Option<HostStatus>,
    consent: Option<ConsentInbox>,
    clock: Arc<FakeClock>,
    autostart: Option<Box<dyn rc_ui::AutostartPort>>,
    reach: Option<tokio::sync::watch::Receiver<rc_core::HostReach>>,
    tailnet: Option<rc_core::TailnetStatus>,
    update: Option<rc_ui::UpdatePort>,
    check: Option<rc_ui::SignInCheck>,
) -> Rig {
    let (host, ctl) = match host {
        Some(s) => {
            let (h, c) = fake_host_handle(s);
            (Some(h), Some(c))
        }
        None => (None, None),
    };
    let launched: Launched = Arc::default();
    let rec = launched.clone();
    let ports = UiPorts {
        host,
        consent,
        launch_viewer: Box::new(move |r| {
            rec.lock()
                .unwrap()
                .push((r.target.clone(), r.otp.as_str().to_owned()));
            Ok(())
        }),
        paths,
        autostart,
        service: None,
        start_hidden: false,
        otp_needed: None,
        // the sender drops at once: the UI keeps the last value
        tailnet: tailnet.map(|t| tokio::sync::watch::channel(t).1),
        update,
        lan_browse: None,
    };
    let c: Arc<dyn Clock> = clock.clone();
    let h = Harness::builder()
        .with_size([920.0, 660.0])
        .with_theme(if dark {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        })
        .renderer(WgpuTestRenderer::from_render_state(create_render_state(
            default_wgpu_setup(),
            Default::default(),
        )))
        .build_eframe(move |cc| {
            MainApp::new(&cc.egui_ctx, ports, c)
                .with_reach(reach)
                .with_signin_check(check)
        });
    Rig {
        h,
        clock,
        ctl,
        launched,
    }
}

impl Rig {
    fn step(&mut self, ms: u64) {
        self.clock.advance(Duration::from_millis(ms));
        self.h.step();
    }
    fn settle(&mut self) {
        for _ in 0..40 {
            self.step(16);
        }
    }
    fn has(&self, label: &str) -> bool {
        self.h.query_all_by_label(label).next().is_some()
    }
    fn assert_has(&self, labels: &[&str]) {
        for l in labels {
            assert!(self.has(l), "a11y label {l:?} missing");
        }
    }
    fn click(&mut self, label: &str) {
        self.h.get_by_label(label).click();
        self.step(16);
        self.step(16);
    }
    fn shot(&mut self, name: &str) {
        let img = self.h.render().expect("offscreen render");
        img.save(out_dir().join(format!("{name}.png"))).unwrap();
    }
    fn shot_at_other_sizes(&mut self, name: &str) {
        for (width, height) in [(720, 660), (1200, 800)] {
            self.h.set_size(egui::vec2(width as f32, height as f32));
            self.step(16);
            self.step(16);
            self.shot(&format!("{name}_{width}x{height}"));
        }
        self.h.set_size(egui::vec2(920.0, 660.0));
        self.step(16);
        self.step(16);
    }
    fn wait_for(&mut self, label: &str) {
        for _ in 0..400 {
            self.h.step();
            if self.has(label) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("{label:?} never appeared");
    }
    fn next_cmd(&mut self) -> Option<HostCommand> {
        self.ctl.as_mut()?.commands.try_recv().ok()
    }
}

/// Does egui's state for the OTP field still hold any text other than ""?
/// (`TextEditState`'s undoer keeps copies of the text, password or not.)
fn otp_in_egui_memory(ctx: &egui::Context) -> bool {
    let Some(st) = egui::text_edit::TextEditState::load(ctx, egui::Id::unique("otp_field")) else {
        return false;
    };
    let u = st.undoer();
    let empty = (egui::text::CCursorRange::default(), String::new());
    u.is_in_flux() || u.has_undo(&empty) || u.has_redo(&empty)
}

/// `ask` from a host-like tokio task on another thread.
fn ask_in_background(
    prompt: Arc<dyn ConsentPrompt>,
    req: ConsentRequest,
) -> mpsc::Receiver<ConsentDecision> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let _ = tx.send(rt.block_on(prompt.ask(req)));
    });
    rx
}

#[test]
fn shell_screens_light_dark_ko_en() {
    for dark in [false, true] {
        for l in [&KO, &EN] {
            let tag = format!("{}_{}", if dark { "dark" } else { "light" }, l.lang);

            // H1 Home with sharing on
            let clock = FakeClock::new();
            let st = status(&clock, vec![]);
            let mut r = rig(&format!("home_{tag}"), l, dark, Some(st), None, clock);
            r.settle();
            r.assert_has(&[l.hide, l.refresh, l.pause, l.connect, l.ip_tab, l.address]);
            assert!(r.has(l.copy));
            r.shot(&format!("home_{tag}"));
            // the screen reader reads the digits only while they are shown
            let digits = |r: &Rig| r.h.query_all_by_label_contains("0123").next().is_some();
            assert!(digits(&r) && !r.has(l.otp_hidden));
            r.click(l.hide);
            assert!(!digits(&r) && r.has(l.otp_hidden));
            r.click(l.refresh);
            assert!(matches!(r.next_cmd(), Some(HostCommand::RotateOtp)));
            r.click(l.pause);
            assert!(matches!(
                r.next_cmd(),
                Some(HostCommand::SetIncoming(false))
            ));

            // C1 connect sheet → launch_viewer(ConnectRequest); default tab is ID
            r.click(l.ip_tab);
            r.h.get_by_label(l.partner).focus();
            r.step(16);
            r.h.get_by_label(l.partner).type_text("192.168.0.20:47810");
            r.step(16);
            r.click(l.connect);
            r.settle();
            r.assert_has(&[l.connect, l.cancel]); // empty field: Connect
            assert!(
                !r.has(l.partner),
                "Home must leave the a11y tree under a modal"
            );
            r.h.event(egui::Event::Text("0123 4567".into())); // OTP field has default focus
            r.step(16);
            assert!(!otp_in_egui_memory(&r.h.ctx), "OTP kept in undo history");
            r.shot(&format!("connect_{tag}"));
            r.click(l.verify);
            assert_eq!(
                r.launched.lock().unwrap().as_slice(),
                &[("192.168.0.20:47810".to_owned(), "01234567".to_owned())]
            );
            r.settle();
            assert!(r.has(l.partner), "sheet closed after launch");
            assert!(
                !otp_in_egui_memory(&r.h.ctx),
                "OTP left in TextEdit undo state"
            );

            // H1 with sharing off (host: None) and no consent inbox
            let mut r = rig(&format!("off_{tag}"), l, dark, None, None, FakeClock::new());
            r.settle();
            assert!(r.has(l.connect) && !r.has(l.refresh));
            assert!(
                r.h.query_all_by_label_contains(l.sharing_off)
                    .next()
                    .is_some()
            );
            r.shot(&format!("home_off_{tag}"));

            // A1 consent sheet over Home
            let (prompt, inbox) = consent_bridge();
            let answer = ask_in_background(prompt, request());
            let clock = FakeClock::new();
            let st = status(&clock, vec![]);
            let mut r = rig(
                &format!("consent_{tag}"),
                l,
                dark,
                Some(st),
                Some(inbox),
                clock,
            );
            r.wait_for(l.deny);
            r.settle();
            r.assert_has(&[l.title, l.deny, l.allow_wait3, l.control]);
            assert!(
                !r.has(l.connect),
                "Home must leave the a11y tree under the consent sheet"
            );
            r.shot(&format!("consent_{tag}"));
            r.click(l.deny);
            assert_eq!(
                answer.recv_timeout(Duration::from_secs(5)).unwrap(),
                ConsentDecision::Deny
            );

            // B1 session banner (own viewport; embedded as a window under kittest)
            let clock = FakeClock::new();
            let st = status(&clock, vec![session(&clock)]);
            let mut r = rig(&format!("banner_{tag}"), l, dark, Some(st), None, clock);
            r.settle();
            r.assert_has(&[l.disconnect, l.stop_control]);
            r.shot(&format!("banner_{tag}"));
            r.click(l.stop_control);
            assert!(matches!(
                r.next_cmd(),
                Some(HostCommand::PauseInput { session, paused: true }) if session == SID
            ));
            r.click(l.disconnect);
            assert!(matches!(r.next_cmd(), Some(HostCommand::EndSession(s)) if s == SID));
        }
    }
}

// ---------------------------------------------------------------- M2-UI (U2) pages

struct L2 {
    lang: &'static str,
    home: &'static str,
    devices: &'static str,
    history: &'static str,
    settings: &'static str,
    add: &'static str,
    name: &'static str,
    target: &'static str,
    save: &'static str,
    delete: &'static str,
    edit: &'static str,
    my_id: &'static str,
    id_field: &'static str,
    fill: &'static str,
    theme_dark: &'static str,
    relay: &'static str,
    relay_urls: &'static str,
    directory: &'static str,
    incoming: &'static str,
    session_start: &'static str,
    session_end: &'static str,
    page1: &'static str,
    page2: &'static str,
    next: &'static str,
    name_empty: &'static str,
    book_error: &'static str,
    corrupt: &'static str,
}

const KO2: L2 = L2 {
    lang: "ko",
    home: "홈",
    devices: "주소록",
    history: "접속 기록",
    settings: "설정",
    add: "기기 추가",
    name: "이름",
    target: "ID 또는 주소",
    save: "저장",
    delete: "삭제",
    edit: "편집",
    my_id: "내 ID 123 456 789",
    id_field: "상대 ID",
    fill: ", 입력란에 채우기",
    theme_dark: "테마: 어둡게",
    relay: "중계 서버 사용",
    relay_urls: "중계 서버 주소 (한 줄에 하나)",
    directory: "ID 서버 주소",
    incoming: "수신 연결 허용",
    session_start: "원격 접속 시작 · 작업 PC",
    session_end: "원격 접속 종료 · 작업 PC",
    page1: "1 / 2",
    page2: "2 / 2",
    next: "다음",
    name_empty: "이름을 입력하세요.",
    book_error: "주소록 파일을 읽지 못했습니다",
    corrupt: "기록 무결성 확인 실패",
};

const EN2: L2 = L2 {
    lang: "en",
    home: "Home",
    devices: "Address book",
    history: "History",
    settings: "Settings",
    add: "Add device",
    name: "Name",
    target: "ID or address",
    save: "Save",
    delete: "Delete",
    edit: "Edit",
    my_id: "My ID 123 456 789",
    id_field: "Partner ID",
    fill: ", fill in",
    theme_dark: "Theme: Dark",
    relay: "Use relay server",
    relay_urls: "Relay server URLs (one per line)",
    directory: "ID server URL",
    incoming: "Allow incoming connections",
    session_start: "Session started · 작업 PC",
    session_end: "Session ended · 작업 PC",
    page1: "1 of 2",
    page2: "2 of 2",
    next: "Next",
    name_empty: "Enter a name.",
    book_error: "Could not read the address book",
    corrupt: "Log integrity check failed",
};

fn seed_book(p: &rc_store::Paths) {
    use rc_store::book::Entry;
    rc_store::book::update_book(p, |b| {
        b.entries.push(Entry {
            label: "작업 PC".into(),
            target: "987 654 321".into(),
            fingerprint: Some(device(2).fingerprint()),
        });
        b.entries.push(Entry {
            label: "Family Mac".into(),
            target: "192.168.0.30".into(),
            fingerprint: None,
        });
        b.touch_recent("192.168.0.30", 1_763_000_000_000);
        b.touch_recent("987 654 321", 1_763_100_000_000);
        b.note_fingerprint("987 654 321", &device(2).fingerprint());
    })
    .unwrap();
}

/// 26 records: 20 OTP rotations, then a failed + rate-limited stranger, then a full session
/// from the address-book device (source IP 192.168.0.20 is in the log, never on screen).
fn seed_audit(p: &rc_store::Paths) {
    use rc_core::{AuditEvent, AuditSink, AuthKind, CloseReason};
    let log = rc_store::AuditLog::open(&p.data.join("audit.jsonl"), FakeClock::new()).unwrap();
    let peer = device(2);
    for g in 0..20 {
        log.append(AuditEvent::OtpRotated { generation: g })
            .unwrap();
    }
    let evs = [
        AuditEvent::AuthAttempt {
            peer: device(3),
            addr: None,
            path: PathKind::Direct,
            method: AuthKind::Otp,
            ok: false,
        },
        AuditEvent::RateLimited {
            peer: device(3),
            addr: None,
            retry_after_ms: 4000,
        },
        AuditEvent::AuthAttempt {
            peer,
            addr: Some("192.168.0.20:5000".parse().unwrap()),
            path: PathKind::Lan,
            method: AuthKind::Otp,
            ok: true,
        },
        AuditEvent::Consent {
            peer,
            requested: Permissions::VIEW | Permissions::INPUT,
            granted: Some(Permissions::VIEW),
        },
        AuditEvent::SessionStart {
            session: SID,
            peer,
            permissions: Permissions::VIEW,
            path: PathKind::Lan,
        },
        AuditEvent::SessionEnd {
            session: SID,
            reason: CloseReason::Kicked,
        },
    ];
    for e in evs {
        log.append(e).unwrap();
    }
}

impl Rig {
    /// Click a node that may sit below the fold (AccessKit click, no pointer position).
    fn tap(&mut self, label: &str) {
        self.h.get_by_label(label).click_accesskit();
        self.step(16);
        self.step(16);
    }
    fn type_into(&mut self, label: &str, text: &str) {
        self.h.get_by_label(label).scroll_to_me();
        self.step(16);
        self.h.get_by_label(label).focus();
        self.step(16);
        self.h.get_by_label(label).type_text(text);
        self.step(16);
    }
    fn has_contains(&self, s: &str) -> bool {
        self.h.query_all_by_label_contains(s).next().is_some()
    }
}

#[test]
fn signin_check_address_book_snapshots() {
    use egui_kittest::kittest::NodeT;
    use rc_store::book::{Entry, SignInCheck, SignInOutcome as O};
    for dark in [false, true] {
        for l in [&KO2, &EN2] {
            let ko = l.lang == "ko";
            let tag = format!("{}_{}", if dark { "dark" } else { "light" }, l.lang);
            let p = paths(&format!("signin_check_{tag}"), l.lang, dark);
            let clock = FakeClock::new();
            let now = clock.unix_ms();
            rc_store::book::update_book(&p, |book| {
                for (i, (label, result)) in [
                    ("Studio PC", None),
                    ("Office PC", Some((O::Reachable, 0))),
                    ("Workshop PC", Some((O::Reachable, 9))),
                    ("Support PC", Some((O::Refused, 0))),
                    ("Home PC", Some((O::NoResponse, 1))),
                ]
                .into_iter()
                .enumerate()
                {
                    let target = format!("100.64.0.{}", i + 1);
                    book.entries.push(Entry {
                        label: label.into(),
                        target: target.clone(),
                        fingerprint: (i != 0).then(|| device(2).fingerprint()),
                    });
                    if let Some((outcome, days)) = result {
                        book.signin_checks.insert(
                            target,
                            SignInCheck {
                                outcome,
                                at_ms: now - days * 86_400_000,
                            },
                        );
                    }
                }
            })
            .unwrap();
            let (started, requests) = mpsc::channel();
            let (release, finishes) = mpsc::channel();
            let finishes = Mutex::new(finishes);
            let check = Arc::new(move |target: &str| {
                started.send(target.to_owned()).unwrap();
                finishes
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(3))
                    .unwrap();
                O::Reachable
            });
            let mut r = rig_full(
                p.clone(),
                dark,
                None,
                None,
                clock,
                None,
                None,
                None,
                None,
                Some(check),
            );
            r.settle();
            r.click(l.devices);
            r.settle();
            let bulk = if ko {
                "로그인 화면 확인"
            } else {
                "Check sign-in access"
            };
            let row = if ko {
                "로그인 화면 접속 확인"
            } else {
                bulk
            };
            let reachable = if ko {
                "접속 가능 ·"
            } else {
                "Reachable ·"
            };
            let old = if ko { "오래된 결과" } else { "Old result" };
            let refusal = if ko { "거부됨 ·" } else { "Refused ·" };
            let no_response = if ko {
                "응답 없음 ·"
            } else {
                "No response ·"
            };
            let description = if ko {
                "로그인하기 전에"
            } else {
                "before anyone signs in"
            };
            for width in [920, 720, 480] {
                r.h.set_size(egui::vec2(width as f32, 660.0));
                r.settle();
                r.assert_has(&[bulk, l.add, &format!("{} Studio PC", l.edit)]);
                for label in [reachable, old, refusal, no_response, description] {
                    assert!(r.has_contains(label), "{tag} {width}: missing {label}");
                }
                let actions: Vec<_> = r.h.query_all_by_label(row).collect();
                assert_eq!(actions.len(), if ko { 5 } else { 6 });
                let edit_bounds = |name| {
                    r.h.get_by_label(&format!("{} {name}", l.edit))
                        .accesskit_node()
                        .raw_bounds()
                        .unwrap()
                };
                assert_eq!(
                    edit_bounds("Office PC").y0 - edit_bounds("Studio PC").y0,
                    64.0
                );
                for action in actions {
                    let bounds = action.accesskit_node().raw_bounds().unwrap();
                    assert!(bounds.x0 >= 0.0 && bounds.x1 <= f64::from(width));
                }
                r.shot(&format!("signin_check_{tag}_{width}x660"));
            }
            if ko && !dark {
                r.h.query_all_by_label(row).next().unwrap().click();
                r.step(16);
                r.wait_for("확인 중…");
                assert_eq!(
                    requests.recv_timeout(Duration::from_secs(2)).unwrap(),
                    "100.64.0.1"
                );
                assert!(r.h.get_by_label("확인 중…").accesskit_node().is_disabled());
                release.send(()).unwrap();
                r.wait_for(bulk);
                assert_eq!(
                    rc_store::book::load_book(&p).unwrap().signin_checks["100.64.0.1"].outcome,
                    O::Reachable
                );
                r.click(bulk);
                for i in 1..=5 {
                    assert_eq!(
                        requests.recv_timeout(Duration::from_secs(2)).unwrap(),
                        format!("100.64.0.{i}")
                    );
                    release.send(()).unwrap();
                }
                r.wait_for(bulk);
            }
        }
    }
}

#[test]
fn m2_pages_light_dark_ko_en() {
    for dark in [false, true] {
        for l in [&KO2, &EN2] {
            let tag = format!("{}_{}", if dark { "dark" } else { "light" }, l.lang);
            let clock = FakeClock::new();
            let mut st = status(&clock, vec![]);
            st.short_id = rc_core::ShortId::new(123_456_789);
            let p = paths(&format!("m2_{tag}"), l.lang, dark);
            let mut c = rc_store::load_config(&p).unwrap();
            c.directory_url = Some("https://id.example.com".into()); // ID tab needs an ID server
            rc_store::save_config(&p, &c).unwrap();
            seed_book(&p);
            seed_audit(&p);
            let (actions, _updates) = tokio::sync::mpsc::channel(4);
            let (_, view) = tokio::sync::watch::channel(rc_ui::UpdateView {
                automatic: Some(true),
                status: rc_ui::UpdateStatus::Pending {
                    version: "0.1.24".into(),
                },
                ..Default::default()
            });
            let update = rc_ui::UpdatePort {
                view,
                actions,
                updated: false,
                hidden: Default::default(),
            };
            let autostart = FakeAutostart(Arc::new(Mutex::new((true, Vec::new()))));
            let mut r = rig_full(
                p,
                dark,
                Some(st),
                None,
                clock,
                Some(Box::new(autostart)),
                None,
                Some(ts_running()),
                Some(update),
                None,
            );
            r.settle();

            // H1 final: ShortId, ID tab, recent rows (labels from the address book)
            r.assert_has(&[
                l.my_id, l.id_field, l.home, l.devices, l.history, l.settings,
            ]);
            assert!(r.has_contains("Family Mac"));
            r.shot(&format!("m2_home_{tag}"));
            r.shot_at_other_sizes(&format!("m2_home_{tag}"));
            r.click(&format!("작업 PC{}", l.fill));
            assert_eq!(
                r.h.get_by_label(l.id_field).value().as_deref(),
                Some("987 654 321"),
                "recent row fills the ID field"
            );

            // D1 address book + edit sheet
            r.click(l.devices);
            r.settle();
            assert!(r.has_contains(&device(2).fingerprint()));
            r.shot(&format!("m2_devices_{tag}"));
            r.shot_at_other_sizes(&format!("m2_devices_{tag}"));
            r.click(&format!("{} 작업 PC", l.edit));
            r.settle();
            r.assert_has(&[l.name, l.target, l.save, l.delete]);
            assert!(!r.has(l.add), "page leaves the a11y tree under the sheet");
            r.shot(&format!("m2_devices_edit_{tag}"));
            r.h.key_press(egui::Key::Escape);
            r.settle();
            assert!(r.has(l.add));

            // L1 history: newest first, label from the book, IP never shown, paging
            r.click(l.history);
            r.settle();
            assert!(r.has_contains(l.session_end) && r.has_contains(l.session_start));
            assert!(r.has(l.page1));
            assert!(
                !r.has_contains("192.168.0.20"),
                "source IP must not be displayed"
            );
            r.shot(&format!("m2_history_{tag}"));
            r.tap(l.next);
            r.settle();
            assert!(r.has(l.page2) && !r.has_contains(l.session_end));

            r.click(l.settings);
            r.settle();
            let tabs = if l.lang == "ko" {
                ["일반", "원격 접속", "보안", "네트워크"]
            } else {
                ["General", "Remote access", "Security", "Network"]
            };
            for (tab, pane) in tabs
                .into_iter()
                .zip(["general", "access", "security", "network"])
            {
                r.click(&format!("{}: {tab}", l.settings));
                r.settle();
                r.shot(&format!("m2_settings_{pane}_{tag}"));
                if matches!(pane, "general" | "security") {
                    r.shot_at_other_sizes(&format!("m2_settings_{pane}_{tag}"));
                }
                if pane == "security" {
                    r.click("Laptop");
                    r.settle();
                    r.shot(&format!("m2_settings_device_rule_{tag}"));
                    r.h.key_press(egui::Key::Escape);
                    r.settle();
                }
            }
            assert!(!r.has(l.directory));
            r.click(if l.lang == "ko" { "고급" } else { "Advanced" });
            r.settle();
            assert!(r.has(l.directory) && !r.has(l.relay_urls));
            r.shot(&format!("m2_settings_advanced_{tag}"));
        }
    }
}

#[test]
fn address_book_crud_round_trip() {
    use rc_store::book::{Entry, load_book};
    let l = &KO2;
    let p = paths("m2_crud", l.lang, false);
    let mut r = rig_at(p.clone(), false, None, None, FakeClock::new());
    r.settle();
    r.click(l.devices);
    r.settle();

    // add: an empty name is refused, nothing is written
    r.click(l.add);
    r.settle();
    r.type_into(l.target, "123-456-789");
    r.click(l.save);
    assert!(r.has_contains(l.name_empty));
    assert!(load_book(&p).unwrap().entries.is_empty());
    r.type_into(l.name, "작업 PC");
    r.click(l.save);
    r.settle();
    let e = Entry {
        label: "작업 PC".into(),
        target: "123 456 789".into(),
        fingerprint: None,
    };
    assert_eq!(load_book(&p).unwrap().entries, std::slice::from_ref(&e));

    // rename
    r.click(&format!("{} 작업 PC", l.edit));
    r.settle();
    r.type_into(l.name, " 2");
    r.click(l.save);
    r.settle();
    let renamed = Entry {
        label: "작업 PC 2".into(),
        ..e
    };
    assert_eq!(load_book(&p).unwrap().entries, [renamed]);
    assert!(r.has_contains("작업 PC 2"));

    // remove
    r.click(&format!("{} 작업 PC 2", l.edit));
    r.settle();
    r.click(l.delete);
    r.settle();
    assert!(load_book(&p).unwrap().entries.is_empty());

    // corrupt file: shown as an error, add disabled, file untouched
    let book = p.data.join("book.json");
    std::fs::write(&book, "{ broken").unwrap();
    r.click(l.home);
    r.settle();
    r.click(l.devices);
    r.settle();
    assert!(r.has_contains(l.book_error));
    r.click(l.add);
    assert!(
        !r.has(l.save),
        "add is disabled while the book is unreadable"
    );
    assert_eq!(std::fs::read_to_string(&book).unwrap(), "{ broken");
}

#[test]
fn settings_apply_on_toggle_enter_blur_and_navigation() {
    let l = &KO2;
    let p = paths("m2_settings", l.lang, false);
    let clock = FakeClock::new();
    let st = status(&clock, vec![]);
    let mut r = rig_at(p.clone(), false, Some(st), None, clock);
    let load = || rc_store::load_config(&p).unwrap();
    r.settle();
    r.click(l.settings);
    r.settle();
    r.tap(l.theme_dark);
    assert_eq!(load().theme, rc_store::Theme::Dark);
    assert_eq!(r.h.ctx.theme(), egui::Theme::Dark);
    r.tap("설정: 원격 접속");
    r.tap(l.incoming);
    assert!(load().incoming_enabled);
    assert!(matches!(r.next_cmd(), Some(HostCommand::SetIncoming(true))));

    r.tap("설정: 네트워크");
    r.tap("고급");
    assert!(!r.has(l.relay_urls));
    r.tap(l.relay);
    assert!(!load().relay_enabled, "relay needs a URL");
    r.type_into(l.relay_urls, "https://relay.example.com");
    assert!(load().relay_urls.is_empty());
    r.h.key_press_modifiers(egui::Modifiers::SHIFT, egui::Key::Enter);
    r.step(16);
    r.h.get_by_label(l.relay_urls)
        .type_text("https://backup.example.com");
    r.step(16);
    assert!(load().relay_urls.is_empty());
    r.h.key_press(egui::Key::Enter);
    r.settle();
    assert_eq!(
        load().relay_urls,
        ["https://relay.example.com", "https://backup.example.com"]
    );
    assert!(load().relay_enabled);

    r.type_into(l.directory, "invalid");
    r.h.key_press(egui::Key::Enter);
    r.settle();
    assert!(load().directory_url.is_none());
    assert_eq!(
        r.h.get_by_label(l.directory).value().as_deref(),
        Some("invalid")
    );
    assert!(r.has(l.directory));
    r.tap("고급");
    assert!(r.has(l.directory), "an invalid field keeps Advanced open");
    r.h.get_by_label(l.directory).focus();
    r.step(16);
    r.h.key_press(egui::Key::Escape);
    r.settle();
    assert_eq!(
        r.h.get_by_label(l.directory)
            .value()
            .as_deref()
            .unwrap_or(""),
        ""
    );

    r.type_into(l.directory, "https://id.example.com");
    assert!(load().directory_url.is_none());
    r.h.key_press(egui::Key::Tab);
    r.settle();
    assert_eq!(
        load().directory_url.as_deref(),
        Some("https://id.example.com")
    );

    let name = "이 컴퓨터 이름";
    r.tap("설정: 원격 접속");
    r.h.get_by_label(name).focus();
    r.step(16);
    r.h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    r.step(16);
    r.h.get_by_label(name).type_text("Office PC");
    r.step(16);
    r.tap(l.home);
    assert_eq!(load().host_label, "Office PC");
    r.tap(l.settings);
    assert_eq!(r.h.get_by_label(name).value().as_deref(), Some("Office PC"));

    r.tap("설정: 네트워크");
    r.h.get_by_label(l.directory).scroll_to_me();
    r.step(16);
    r.h.get_by_label(l.directory).focus();
    r.step(16);
    r.h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    r.step(16);
    r.h.get_by_label(l.directory)
        .type_text("https://id.example.com/new");
    r.step(16);
    r.h.input_mut()
        .viewports
        .get_mut(&egui::ViewportId::ROOT)
        .unwrap()
        .events
        .push(egui::ViewportEvent::Close);
    r.step(16);
    assert_eq!(
        load().directory_url.as_deref(),
        Some("https://id.example.com/new")
    );
}

#[test]
fn reachability_links_to_home_when_incoming_is_paused_for_this_run() {
    let p = paths("settings_incoming_paused", "en", false);
    let mut cfg = rc_store::load_config(&p).unwrap();
    cfg.incoming_enabled = true;
    rc_store::save_config(&p, &cfg).unwrap();
    let clock = FakeClock::new();
    let mut host = status(&clock, vec![]);
    host.incoming_enabled = false;
    let mut r = rig_at(p, false, Some(host), None, clock);
    r.settle();
    r.tap("Settings");
    r.tap("Settings: Remote access");
    r.tap("Resume incoming connections on Home");
    assert!(r.has("Resume incoming"));
    assert!(r.next_cmd().is_none());
}

#[test]
fn settings_language_picker_applies_on_selection() {
    let p = paths("settings_language", "en", false);
    let mut r = rig_at(p.clone(), false, None, None, FakeClock::new());
    r.settle();
    r.click("Settings");
    r.click("Language");
    r.tap("한국어");
    assert!(r.has("설정"));
    assert_eq!(rc_store::load_config(&p).unwrap().language, "ko");
}

#[test]
fn settings_lock_during_session_and_block_unreadable_config() {
    use egui_kittest::kittest::NodeT;
    let l = &EN2;
    let p = paths("settings_locked", l.lang, false);
    let clock = FakeClock::new();
    let st = status(&clock, vec![session(&clock)]);
    let mut r = rig_at(p.clone(), false, Some(st), None, clock);
    r.settle();
    r.tap(l.settings);
    r.tap(l.theme_dark);
    assert_eq!(
        rc_store::load_config(&p).unwrap().theme,
        rc_store::Theme::Dark
    );
    r.tap("Settings: Remote access");
    assert!(r.h.get_by_label(l.incoming).accesskit_node().is_disabled());
    assert!(
        r.h.get_by_label("Computer name")
            .accesskit_node()
            .is_disabled()
    );
    assert!(r.has_contains("only appearance"));
    drop(r);

    let path = p.config.join("config.toml");
    std::fs::write(&path, "broken = [").unwrap();
    let mut r = rig_at(p, false, None, None, FakeClock::new());
    r.settle();
    r.tap(l.settings);
    assert!(
        r.h.query_all_by_label_contains("Theme: Dark")
            .any(|node| node.accesskit_node().is_disabled())
    );
    assert_eq!(std::fs::read_to_string(path).unwrap(), "broken = [");
}

/// A fake OS login entry: settings shows its state, and saving only calls `set` on a change.
struct FakeAutostart(Arc<Mutex<(bool, Vec<bool>)>>);
impl rc_ui::AutostartPort for FakeAutostart {
    fn is_on(&self) -> Result<bool, String> {
        Ok(self.0.lock().unwrap().0)
    }
    fn set(&self, on: bool) -> Result<(), String> {
        let mut g = self.0.lock().unwrap();
        g.0 = on;
        g.1.push(on);
        Ok(())
    }
}

#[test]
fn settings_autostart_follows_os_entry() {
    use egui_kittest::kittest::NodeT;
    let label = "로그인하면 자동 시작";
    let p = paths("m25_autostart", KO2.lang, false);
    // config.toml says on, the OS entry says off: the OS wins
    let cfg = rc_store::Config {
        autostart: true,
        language: KO2.lang.into(),
        ..Default::default()
    };
    rc_store::save_config(&p, &cfg).unwrap();
    let os = Arc::new(Mutex::new((false, vec![])));
    let port = Box::new(FakeAutostart(os.clone()));
    let mut r = rig_full(
        p.clone(),
        false,
        None,
        None,
        FakeClock::new(),
        Some(port),
        None,
        None,
        None,
        None,
    );
    r.settle();
    r.click(KO2.settings);
    r.settle();
    let toggled = |r: &Rig| r.h.get_by_label(label).accesskit_node().toggled();
    assert_eq!(toggled(&r), Some(egui::accesskit::Toggled::False));
    assert!(
        !r.has_contains("저장하지 않은"),
        "OS state is not a pending change"
    );
    r.shot("m25_settings_autostart_ko");
    r.tap(label);
    r.settle();
    assert_eq!(*os.lock().unwrap(), (true, vec![true]));
    assert!(rc_store::load_config(&p).unwrap().autostart);
    // an unrelated save does not touch the entry
    r.tap(KO2.theme_dark);
    r.settle();
    assert_eq!(os.lock().unwrap().1, [true]);
    r.tap(label);
    r.settle();
    assert_eq!(*os.lock().unwrap(), (false, vec![true, false]));
}

#[test]
fn failed_autostart_write_restores_the_switch() {
    use egui_kittest::kittest::NodeT;
    struct Unwritable;
    impl rc_ui::AutostartPort for Unwritable {
        fn is_on(&self) -> Result<bool, String> {
            Ok(false)
        }
        fn set(&self, _on: bool) -> Result<(), String> {
            Err("test write refused".into())
        }
    }
    let p = paths("autostart_write_error", "ko", false);
    let mut r = rig_full(
        p.clone(),
        false,
        None,
        None,
        FakeClock::new(),
        Some(Box::new(Unwritable)),
        None,
        None,
        None,
        None,
    );
    r.settle();
    r.click("설정");
    let label = "로그인하면 자동 시작";
    r.tap(label);
    assert!(r.has_contains("test write refused"));
    assert_eq!(
        r.h.get_by_label(label).accesskit_node().toggled(),
        Some(egui::accesskit::Toggled::False)
    );
    assert!(!rc_store::load_config(&p).unwrap().autostart);
}

#[test]
fn history_shows_integrity_failure() {
    let l = &KO2;
    let p = paths("m2_hist_bad", l.lang, false);
    seed_audit(&p);
    let log = p.data.join("audit.jsonl");
    let text = std::fs::read_to_string(&log).unwrap();
    std::fs::write(
        &log,
        text.replacen("\"generation\":3", "\"generation\":9", 1),
    )
    .unwrap();
    let mut r = rig_at(p, false, None, None, FakeClock::new());
    r.settle();
    r.click(l.history);
    r.settle();
    assert!(r.has_contains(l.corrupt));
}

/// Every UI language renders Home, the consent sheet and the banner without panicking (CJK falls
/// back to a system font). PNGs `lang_<screen>_<tag>.png` are for a visual overflow check.
#[test]
fn every_language_renders() {
    let tags = [
        ("en", "Settings", "Open Source Notices"),
        ("ko", "설정", "오픈소스 고지"),
        ("ja", "設定", "オープンソースに関する通知"),
        ("zh-Hans", "设置", "开源声明"),
        ("zh-Hant", "設定", "開放原始碼聲明"),
        ("es", "Ajustes", "Avisos de código abierto"),
        ("fr", "Réglages", "Avis relatifs aux logiciels libres"),
        ("de", "Einstellungen", "Open-Source-Hinweise"),
        ("pt-BR", "Ajustes", "Avisos de código aberto"),
        ("ru", "Настройки", "Уведомления об открытом ПО"),
        ("it", "Impostazioni", "Avvisi sul software open source"),
        ("vi", "Cài đặt", "Thông báo về mã nguồn mở"),
        ("id", "Pengaturan", "Pemberitahuan sumber terbuka"),
        ("tr", "Ayarlar", "Açık kaynak bildirimleri"),
        ("pl", "Ustawienia", "Informacje o otwartym oprogramowaniu"),
    ];
    for (tag, settings, notices) in tags {
        let l = L { lang: tag, ..EN };
        let clock = FakeClock::new();
        let mut r = rig(
            &format!("lang_home_{tag}"),
            &l,
            false,
            Some(status(&clock, vec![])),
            None,
            clock,
        );
        r.settle();
        r.shot(&format!("lang_home_{tag}"));
        r.click(settings);
        // Keep the whole About card in the reference render.
        r.h.set_size(egui::vec2(480.0, 560.0));
        r.settle();
        r.h.get_by_label(notices).scroll_to_me();
        r.settle();
        r.shot(&format!("lang_about_{tag}"));

        let (prompt, inbox) = consent_bridge();
        let _answer = ask_in_background(prompt, request());
        let clock = FakeClock::new();
        let st = status(&clock, vec![]);
        let mut r = rig(
            &format!("lang_consent_{tag}"),
            &l,
            false,
            Some(st),
            Some(inbox),
            clock,
        );
        for _ in 0..100 {
            r.h.step();
            std::thread::sleep(Duration::from_millis(5));
        }
        r.settle();
        r.shot(&format!("lang_consent_{tag}"));

        let clock = FakeClock::new();
        let st = status(&clock, vec![session(&clock)]);
        let mut r = rig(
            &format!("lang_banner_{tag}"),
            &l,
            false,
            Some(st),
            None,
            clock,
        );
        r.settle();
        r.shot(&format!("lang_banner_{tag}"));
    }
}

/// M2.5: Home shows the connection code (copy) and the router mapping line; the IP / LAN tab
/// takes a pasted code and launches it in canonical form.
#[test]
fn home_connection_code_ko_en() {
    use rc_core::{ConnectCode, HostReach, PortMapState};
    let code = ConnectCode {
        device_id: device(1),
        addrs: vec![
            "203.0.113.9:40000".parse().unwrap(),
            "[2001:db8::10]:47810".parse().unwrap(),
            "192.168.0.10:47810".parse().unwrap(),
        ],
    };
    let text = code.encode();
    let cases: [(&L, &str, &str, &str); 2] = [
        (
            &KO,
            "연결 코드",
            "공유기 포트 열림: 203.0.113.9:40000",
            "통신사 NAT",
        ),
        (
            &EN,
            "Connection code",
            "Router port open: 203.0.113.9:40000",
            "carrier NAT",
        ),
    ];
    for dark in [false, true] {
        for (l, label, mapped, cgnat) in cases {
            let tag = format!("{}_{}", if dark { "dark" } else { "light" }, l.lang);
            let (tx, rx) = tokio::sync::watch::channel(HostReach {
                code: Some(code.clone()),
                mapping: PortMapState::Mapped("203.0.113.9:40000".parse().unwrap()),
            });
            let clock = FakeClock::new();
            let st = status(&clock, vec![]);
            let p = paths(&format!("code_{tag}"), l.lang, dark);
            let mut r = rig_reach(p, dark, Some(st), None, clock, Some(rx));
            r.settle();
            assert!(r.has(&format!("{label} {text}")), "code label");
            assert!(r.has(mapped), "mapping line");
            r.assert_has(&[l.hide, l.refresh, l.pause, l.address]);
            r.shot(&format!("home_code_{tag}"));
            tx.send_replace(HostReach {
                code: Some(code.clone()),
                mapping: PortMapState::Cgnat("100.64.3.4:40000".parse().unwrap()),
            });
            r.settle();
            assert!(r.has_contains(cgnat), "CGNAT line");
            r.shot(&format!("home_code_cgnat_{tag}"));

            // paste the code (lower case, line break) into IP / LAN
            r.click(l.ip_tab);
            r.h.get_by_label(l.partner).focus();
            r.step(16);
            let messy = format!(" RC1-{} ", text[4..].to_lowercase());
            r.h.get_by_label(l.partner).type_text(&messy);
            r.step(16);
            r.click(l.connect);
            r.settle();
            r.h.event(egui::Event::Text("0123 4567".into()));
            r.step(16);
            r.click(l.verify);
            assert_eq!(
                r.launched.lock().unwrap().as_slice(),
                &[(text.clone(), "01234567".to_owned())]
            );
        }
    }
}

// ---- M4-TS: Tailscale tab, share card line, settings section

struct Ts {
    l: &'static L,
    tab: &'static str,
    field: &'static str,
    pick: &'static str,
    this_pc: &'static str,
    settings: &'static str,
    only: &'static str,
    status: &'static str,
}

const TS_KO: Ts = Ts {
    l: &KO,
    tab: "연결 방식: Tailscale",
    field: "Tailscale 기기 이름 또는 IP",
    pick: "내 Tailscale 기기",
    this_pc: "Tailscale: this-pc · 100.101.102.103",
    settings: "설정",
    only: "Tailscale로만 연결",
    status: "상태: 연결됨 · this-pc.tail1234.ts.net 100.101.102.103",
};

const TS_EN: Ts = Ts {
    l: &EN,
    tab: "Connect by: Tailscale",
    field: "Tailscale device name or IP",
    pick: "My Tailscale devices",
    this_pc: "Tailscale: this-pc · 100.101.102.103",
    settings: "Settings",
    only: "Tailscale only",
    status: "Status: Connected · this-pc.tail1234.ts.net 100.101.102.103",
};

fn ts_running() -> rc_core::TailnetStatus {
    use rc_core::{TailnetPeer, TailnetState, TailnetStatus};
    let peer = |name: &str, ip: &str, online| TailnetPeer {
        name: name.into(),
        dns_name: format!("{}.tail1234.ts.net", name.to_lowercase()),
        ips: vec![ip.parse().unwrap()],
        os: String::new(),
        online,
        id: format!("n{name}"),
        login: "me@example.com".into(),
    };
    TailnetStatus {
        state: TailnetState::Running,
        self_name: "this-pc.tail1234.ts.net".into(),
        self_ips: vec!["100.101.102.103".parse().unwrap()],
        peers: vec![
            peer("Laptop", "100.64.0.3", true),
            peer("Work-PC", "100.64.0.2", true),
            peer("Old-NAS", "100.64.0.9", false),
        ],
        self_login: "me@example.com".into(),
    }
}

#[test]
fn tailscale_tab_ko_en() {
    use egui_kittest::kittest::NodeT;
    for dark in [false, true] {
        for t in [&TS_KO, &TS_EN] {
            let l = t.l;
            let tag = format!("{}_{}", if dark { "dark" } else { "light" }, l.lang);

            // running: pick an online peer, connect to its tailnet IP
            let clock = FakeClock::new();
            let p = paths(&format!("ts_{tag}"), l.lang, dark);
            let st = status(&clock, vec![]);
            let mut r = rig_ts(p.clone(), dark, Some(st), None, clock, Some(ts_running()));
            r.settle();
            assert!(
                r.has(t.this_pc),
                "share card shows this PC's tailnet address"
            );
            // Tailscale runs here: Home opens on its tab without a click
            r.assert_has(&[t.field, t.pick, l.connect]);
            r.click(t.tab);
            r.settle();
            r.assert_has(&[t.field, t.pick, l.connect]);
            r.shot(&format!("ts_home_{tag}"));
            r.click(t.pick);
            r.settle();
            assert!(r.has("Laptop · 100.64.0.3"));
            assert!(
                !r.has_contains("Old-NAS"),
                "offline devices are not offered"
            );
            r.shot(&format!("ts_pick_{tag}"));
            r.click("Work-PC · 100.64.0.2");
            r.settle();
            assert_eq!(
                r.h.get_by_label(t.field).value().as_deref(),
                Some("100.64.0.2")
            );
            // B11-TAILACL: an online tailnet device is dialed without the OTP sheet
            r.click(l.connect);
            r.settle();
            assert!(!r.has(l.verify), "no OTP sheet for a tailnet device");
            assert_eq!(
                r.launched.lock().unwrap().as_slice(),
                &[("100.64.0.2".to_owned(), String::new())]
            );

            // settings: status line + the TailnetOnly switch, saved to config.toml
            r.click(t.settings);
            r.tap(if l.lang == "ko" {
                "설정: 네트워크"
            } else {
                "Settings: Network"
            });
            r.settle();
            r.h.get_by_label(t.only).scroll_to_me();
            r.settle();
            r.assert_has(&[t.status]);
            r.shot(&format!("ts_settings_{tag}"));
            r.tap(t.only);
            r.settle();
            assert!(rc_store::load_config(&p).unwrap().tailnet_only);

            // not running: a hint with where to get it, nothing to type, no connect
            let clock = FakeClock::new();
            let st = status(&clock, vec![]);
            let p = paths(&format!("ts_off_{tag}"), l.lang, dark);
            let mut r = rig_ts(p, dark, Some(st), None, clock, Some(Default::default()));
            r.settle();
            assert!(
                !r.has_contains("Tailscale: "),
                "no tailnet line without Tailscale"
            );
            r.click(t.tab);
            r.settle();
            assert!(r.has_contains("tailscale.com/download"));
            assert!(!r.has(t.field));
            assert!(r.h.get_by_label(l.connect).accesskit_node().is_disabled());
            r.shot(&format!("ts_home_off_{tag}"));
            r.click(t.settings);
            r.tap(if l.lang == "ko" {
                "설정: 네트워크"
            } else {
                "Settings: Network"
            });
            r.settle();
            r.h.get_by_label(t.only).scroll_to_me();
            r.settle();
            assert!(
                r.h.get_by_label(t.only).accesskit_node().is_disabled(),
                "TailnetOnly cannot be turned on while Tailscale is not running"
            );
        }
    }
}

/// B7-VDD: a session without a monitor shows the Home warning with its help link (not clicked
/// here: on Linux it opens the guide in a browser).
#[test]
fn no_display_home_links_to_help() {
    for dark in [false, true] {
        for l in [&KO, &EN] {
            let clock = FakeClock::new();
            let mut s = session(&clock);
            s.no_display = true;
            let st = status(&clock, vec![s]);
            let tag = format!(
                "home_no_display_{}_{}",
                if dark { "dark" } else { "light" },
                l.lang
            );
            let mut r = rig(&tag, l, dark, Some(st), None, clock);
            r.settle();
            let fix = match (cfg!(windows), l.lang) {
                (true, "ko") => "설정 → 디스플레이에서 가상 디스플레이 확인 ›",
                (true, _) => "Virtual display in Settings → Display ›",
                (false, "ko") => "모니터 없이 화면을 공유하는 방법 ›",
                (false, _) => "How to share a screen without a monitor ›",
            };
            r.assert_has(&[fix, l.pause]);
            r.shot(&tag);
        }
    }
}
