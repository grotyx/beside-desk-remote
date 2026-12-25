//! M4-DATA: consent rows for clipboard/file (only when requested, default off) and the banner's
//! transfer lines, EN/KO light/dark. PNGs go to target/tmp/rc-ui-data/ for a visual check.

use std::sync::{Arc, mpsc};
use std::time::Duration;

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use egui_kittest::wgpu::{WgpuTestRenderer, create_render_state, default_wgpu_setup};
use rc_core::{
    Clock, ConsentDecision, ConsentPrompt, ConsentRequest, DataDirection, HostCommand, HostStatus,
    PathKind, Permissions, SessionId, SessionInfo, TransferInfo, TransferState,
};
use rc_testkit::{FakeClock, device, fake_host_handle};
use rc_ui::{MainApp, UiPorts, consent_bridge};

const DATA: Permissions = Permissions::CLIP_HOST_TO_VIEWER
    .union(Permissions::CLIP_VIEWER_TO_HOST)
    .union(Permissions::FILE_HOST_TO_VIEWER)
    .union(Permissions::FILE_VIEWER_TO_HOST);

struct L {
    lang: &'static str,
    allow: &'static str,
    deny: &'static str,
    control: &'static str,
    rows: [&'static str; 4], // clip send, clip receive, file receive, file send
    cancel: &'static str,
}

const EN: L = L {
    lang: "en",
    allow: "Allow screen sharing",
    deny: "Deny",
    control: "Keyboard & mouse control",
    rows: [
        "Send my clipboard",
        "Receive their clipboard",
        "Receive files",
        "Send files",
    ],
    cancel: "Cancel",
};

const KO: L = L {
    lang: "ko",
    allow: "화면 공유 허용",
    deny: "거절",
    control: "키보드·마우스 제어",
    rows: [
        "내 클립보드 보내기",
        "상대 클립보드 받기",
        "파일 받기",
        "파일 보내기",
    ],
    cancel: "취소",
};

fn out_dir() -> std::path::PathBuf {
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("rc-ui-data");
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn paths(name: &str, lang: &str, dark: bool) -> rc_store::Paths {
    let p = rc_store::Paths::at(&out_dir().join("cfg").join(name));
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

fn harness(
    p: rc_store::Paths,
    dark: bool,
    host: Option<rc_core::HostHandle>,
    consent: Option<rc_ui::ConsentInbox>,
    clock: Arc<FakeClock>,
    size: [f32; 2],
) -> Harness<'static, MainApp> {
    let c: Arc<dyn Clock> = clock;
    let ports = UiPorts {
        host,
        consent,
        launch_viewer: Box::new(|_| Ok(())),
        paths: p,
        autostart: None,
        service: None,
        start_hidden: false,
        otp_needed: None,
        tailnet: None,
        update: None,
        lan_browse: None,
    };
    Harness::builder()
        .with_size(size)
        .with_theme(if dark {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        })
        .renderer(WgpuTestRenderer::from_render_state(create_render_state(
            default_wgpu_setup(),
            Default::default(),
        )))
        .build_eframe(move |cc| MainApp::new(&cc.egui_ctx, ports, c))
}

fn request(requested: Permissions) -> ConsentRequest {
    ConsentRequest {
        request_id: [7; 16],
        peer: device(2),
        fingerprint: device(2).fingerprint(),
        claimed_label: "Support laptop".into(),
        rebind: false,
        first_seen: true,
        path: PathKind::Lan,
        tailnet: None,
        requested,
        suggested: Permissions::VIEW,
        expires_in: Duration::from_secs(60),
        current: Permissions::empty(),
    }
}

/// Shows `req`, screenshots it, runs `act` after the 3 s delay, clicks Allow -> decision.
fn decide(
    l: &L,
    dark: bool,
    shot: &str,
    req: ConsentRequest,
    act: impl FnOnce(&mut Harness<'static, MainApp>),
) -> ConsentDecision {
    decide_at([920.0, 660.0], l, dark, shot, req, act)
}

fn decide_at(
    size: [f32; 2],
    l: &L,
    dark: bool,
    shot: &str,
    req: ConsentRequest,
    act: impl FnOnce(&mut Harness<'static, MainApp>),
) -> ConsentDecision {
    let (prompt, inbox) = consent_bridge();
    let prompt: Arc<dyn ConsentPrompt> = prompt;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let _ = tx.send(rt.block_on(prompt.ask(req)));
    });
    let clock = FakeClock::new();
    let mut h = harness(
        paths(shot, l.lang, dark),
        dark,
        None,
        Some(inbox),
        clock.clone(),
        size,
    );
    for _ in 0..400 {
        h.step();
        if h.query_by_label(l.deny).is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let end = clock.now() + Duration::from_millis(3_500);
    while clock.now() < end {
        clock.advance(Duration::from_millis(16));
        h.step();
    }
    let img = h.render().expect("offscreen render");
    img.save(out_dir().join(format!("{shot}.png"))).unwrap();
    act(&mut h);
    h.get_by_label(l.allow).click();
    h.step();
    h.step();
    rx.recv_timeout(Duration::from_secs(5)).expect("answered")
}

#[test]
fn data_rows_only_when_requested_default_off() {
    for dark in [false, true] {
        for l in [&EN, &KO] {
            let tag = format!("{}_{}", if dark { "dark" } else { "light" }, l.lang);
            // clipboard + files requested on top of control: four extra rows, all off
            let d = decide(
                l,
                dark,
                &format!("consent_data_{tag}"),
                request(Permissions::VIEW | Permissions::INPUT | DATA),
                |h| {
                    for r in l.rows {
                        assert!(h.query_by_label(r).is_some(), "row {r:?} missing");
                    }
                    assert!(h.query_by_label(l.control).is_some());
                    // the Allow button is still on screen below six rows + the scam warning
                    let allow = h.get_by_label(l.allow);
                    let r = allow.rect();
                    assert!(r.max.y <= 660.0, "allow button cut off: {r:?}");
                    h.get_by_label(l.rows[2]).click(); // receive files
                    h.step();
                    h.step();
                },
            );
            assert_eq!(
                d,
                ConsentDecision::Grant {
                    permissions: Permissions::VIEW | Permissions::FILE_VIEWER_TO_HOST,
                    remember: false
                }
            );
        }
    }
    // the toolbar's mid-session request (one kind, both directions): full rows with notes
    let clip = Permissions::CLIP_HOST_TO_VIEWER | Permissions::CLIP_VIEWER_TO_HOST;
    let d = decide(
        &KO,
        false,
        "consent_clip_ko",
        request(Permissions::VIEW | Permissions::INPUT | clip),
        |h| {
            assert!(h.query_by_label(KO.rows[2]).is_none());
            for r in &KO.rows[..2] {
                h.get_by_label(r).click();
                h.step();
            }
            h.step();
        },
    );
    assert_eq!(
        d,
        ConsentDecision::Grant {
            permissions: Permissions::VIEW | clip,
            remember: false
        }
    );
    // not requested: no rows
    let d = decide(
        &EN,
        false,
        "consent_no_data",
        request(Permissions::VIEW),
        |h| {
            for r in EN.rows {
                assert!(h.query_by_label(r).is_none(), "row {r:?} shown");
            }
        },
    );
    assert_eq!(
        d,
        ConsentDecision::Grant {
            permissions: Permissions::VIEW,
            remember: false
        }
    );
}

/// F-UI: at the 480 px minimum window the body scrolls and the buttons stay on screen; the
/// all-at-once request's two-column grid still says what the other side can do here.
#[test]
fn minimum_window_keeps_the_buttons_and_the_warnings() {
    for l in [&EN, &KO] {
        let d = decide_at(
            [480.0, 480.0],
            l,
            false,
            &format!("consent_small_{}", l.lang),
            request(Permissions::VIEW | Permissions::INPUT | DATA),
            |h| {
                for bit in ["clip", "file"] {
                    let note = match (l.lang, bit) {
                        ("ko", "clip") => "상대가 복사한 텍스트로 내 클립보드가 바뀝니다",
                        ("ko", _) => "제어 중인 상대도 끌어 놓을 수 있습니다",
                        (_, "clip") => "text they copy replaces your clipboard",
                        _ => "they can drop files too",
                    };
                    assert!(h.query_by_label_contains(note).is_some(), "{note}");
                }
                for b in [l.allow, l.deny] {
                    let r = h.get_by_label(b).rect();
                    assert!(r.max.y <= 480.0 && r.min.y > 0.0, "{b} off screen: {r:?}");
                }
            },
        );
        assert_eq!(
            d,
            ConsentDecision::Grant {
                permissions: Permissions::VIEW,
                remember: false
            }
        );
    }
}

#[test]
fn banner_shows_transfers_and_cancels() {
    const SID: SessionId = SessionId([9; 16]);
    for dark in [false, true] {
        for l in [&EN, &KO] {
            let tag = format!("{}_{}", if dark { "dark" } else { "light" }, l.lang);
            let clock = FakeClock::new();
            let t = |id, direction, name: &str, done, state| TransferInfo {
                id,
                direction,
                name: name.into(),
                size: 4_000_000,
                done,
                state,
            };
            let st = HostStatus {
                device_id: device(1),
                short_id: None,
                listen_addrs: vec!["192.168.0.10:47810".parse().unwrap()],
                incoming_enabled: true,
                otp: None,
                clip_over_limit: 0,
                sessions: vec![SessionInfo {
                    id: SID,
                    peer: device(2),
                    label: "Support laptop".into(),
                    fingerprint: device(2).fingerprint(),
                    permissions: Permissions::VIEW | Permissions::AUDIO | DATA,
                    path: PathKind::Lan,
                    started_at: clock.now(),
                    input_paused: false,
                    transfers: vec![
                        t(
                            1,
                            DataDirection::ViewerToHost,
                            "a.pdf",
                            4_000_000,
                            TransferState::Done,
                        ),
                        t(
                            3,
                            DataDirection::ViewerToHost,
                            "아주 긴 파일 이름이 들어간 보고서 최종본 (수정) 2026.hwp",
                            1_700_000,
                            TransferState::Active,
                        ),
                        t(
                            2,
                            DataDirection::HostToViewer,
                            "log.txt",
                            0,
                            TransferState::Waiting,
                        ),
                    ]
                    .into(),
                    no_display: false,
                    sharing_sound: true,
                }],
                last_error: None,
            };
            let (handle, mut ctl) = fake_host_handle(st);
            let p = paths(&format!("banner_data_{tag}"), l.lang, dark);
            let mut h = harness(p, dark, Some(handle), None, clock.clone(), [920.0, 660.0]);
            for _ in 0..40 {
                clock.advance(Duration::from_millis(16));
                h.step();
            }
            let img = h.render().expect("offscreen render");
            img.save(out_dir().join(format!("banner_data_{tag}.png")))
                .unwrap();
            // F-UI: each line is one accessible label (name and state)
            let line = "↓ 아주 긴 파일 이름이 들어간 보고서 최종본 (수정) 2026.hwp · 42 %";
            assert!(h.query_by_label(line).is_some(), "transfer line label");
            // two live transfers, two cancel buttons; the first is the newest shown first-in-order
            let n = h.query_all_by_label(l.cancel).count();
            assert_eq!(n, 2, "cancel buttons");
            h.query_all_by_label(l.cancel).next().unwrap().click();
            h.step();
            h.step();
            let mut got = None;
            while let Ok(c) = ctl.commands.try_recv() {
                if let HostCommand::CancelTransfer { session, id } = c {
                    got = Some((session, id));
                }
            }
            assert_eq!(got, Some((SID, 3)));
            let (mark, paused, stop) = if l.lang == "ko" {
                (
                    "컴퓨터 소리 공유 중",
                    "컴퓨터 소리 공유 일시 정지",
                    "소리 공유 중지",
                )
            } else {
                (
                    "Sharing computer sound",
                    "Computer sound sharing paused",
                    "Stop sound",
                )
            };
            assert!(h.query_by_label(mark).is_some());
            h.get_by_label(stop).click();
            h.run_steps(2);
            assert!(matches!(
                ctl.commands.try_recv(),
                Ok(HostCommand::ReducePermissions { session: SID, keep })
                    if keep == Permissions::ALL_EXCEPT_SOUND
            ));
            ctl.status
                .send_modify(|status| status.sessions[0].sharing_sound = false);
            h.run_steps(2);
            assert!(h.query_by_label(mark).is_none());
            assert!(h.query_by_label(paused).is_some());
            h.get_by_label(stop).click();
            h.run_steps(2);
            assert!(matches!(
                ctl.commands.try_recv(),
                Ok(HostCommand::ReducePermissions { session: SID, keep })
                    if keep == Permissions::ALL_EXCEPT_SOUND
            ));
        }
    }
}

#[test]
fn sound_consent_shows_warning_and_requires_a_local_choice() {
    use rc_core::Permissions as P;
    for (locale, label, warning) in [
        (
            &EN,
            "Computer sound",
            "Calls and notifications can be heard.",
        ),
        (&KO, "컴퓨터 소리", "통화와 알림 소리도 들릴 수 있습니다."),
    ] {
        let make = || request(P::VIEW | P::AUDIO);
        let default = decide(
            locale,
            false,
            &format!("consent_sound_{}", locale.lang),
            make(),
            |h| {
                assert!(h.query_by_label(label).is_some());
                assert!(h.query_by_label_contains(warning).is_some());
            },
        );
        assert_eq!(
            default,
            ConsentDecision::Grant {
                permissions: P::VIEW,
                remember: false
            }
        );
        let chosen = decide(
            locale,
            false,
            &format!("consent_sound_opt_in_{}", locale.lang),
            make(),
            |h| {
                h.get_by_label(label).click();
                h.run_steps(2);
            },
        );
        assert_eq!(
            chosen,
            ConsentDecision::Grant {
                permissions: P::VIEW | P::AUDIO,
                remember: false
            }
        );
    }
}
