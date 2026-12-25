//! H1 acceptance: wrong OTP, consent denied/timeout, handshake timeout, audit failure (plan §9).
//! Paused tokio time: the 10 s / 60 s limits and the close linger elapse instantly.

#[path = "session_common.rs"]
mod common;

use common::*;
use rc_core::{AuditEvent, ConsentDecision, Permissions};
use rc_proto::control::Body;
use rc_proto::{ByeReason, StreamKind, close_code};
use rc_testkit::AutoConsent;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

fn auth_attempts(r: &Rig) -> Vec<bool> {
    r.events()
        .iter()
        .filter_map(|e| match e {
            AuditEvent::AuthAttempt { ok, .. } => Some(*ok),
            _ => None,
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn wrong_otp_backoff_and_discard_after_three() {
    let mut r = rig(grant(Permissions::VIEW));
    let otp = r.otp().await;
    let bad = wrong(&otp);

    let (v, res) = Viewer::connect(r.dial().await, &bad, Permissions::VIEW).await;
    assert!(matches!(res, Err(Body::AuthResult(ref a)) if !a.ok));
    assert_eq!(close_code(&v.conn).await, close_code::AUTH);
    assert!(r.has_otp(), "one failure keeps the OTP");
    assert_eq!(auth_attempts(&r), [false]);

    // backoff: even the right OTP is refused before any PAKE
    let (v, res) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW).await;
    match res {
        Err(Body::ServerHello(s)) => assert_eq!(s.retry_after_ms, 1000),
        other => panic!("expected rate limit, got {other:?}"),
    }
    assert_eq!(close_code(&v.conn).await, close_code::POLICY);
    // more refusals in the same backoff window are not audited again (no unauthenticated log growth)
    for _ in 0..3 {
        let (v, _) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW).await;
        close_code(&v.conn).await;
    }
    let limited = r
        .events()
        .iter()
        .filter(|e| matches!(e, AuditEvent::RateLimited { .. }))
        .count();
    assert_eq!(limited, 1);

    for wait in [1, 2] {
        r.clock.advance(Duration::from_secs(wait));
        let (v, res) = Viewer::connect(r.dial().await, &bad, Permissions::VIEW).await;
        assert!(matches!(res, Err(Body::AuthResult(ref a)) if !a.ok));
        close_code(&v.conn).await;
    }
    assert!(!r.has_otp(), "3 failures discard the OTP");

    r.clock.advance(Duration::from_secs(4));
    let (_v, res) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW).await;
    assert!(
        matches!(res, Err(Body::AuthResult(ref a)) if !a.ok),
        "discarded OTP never works"
    );
}

#[tokio::test(start_paused = true)]
async fn backoff_after_server_hello_sends_the_wait_in_bye() {
    let mut r = rig(grant(Permissions::VIEW));
    let otp = r.otp().await;
    let (viewer, host) = rc_testkit::mem_pair(
        rc_testkit::device(3),
        rc_testkit::device(2),
        Default::default(),
    );
    r.conns.send(host).await.unwrap();
    let mut waiting = Viewer::open(viewer).await;
    waiting.hello(Permissions::VIEW).await;
    assert!(matches!(waiting.recv().await, Some(Body::ServerHello(s)) if s.retry_after_ms == 0));
    let (failed, result) = Viewer::connect(r.dial().await, &wrong(&otp), Permissions::VIEW).await;
    assert!(matches!(result, Err(Body::AuthResult(a)) if !a.ok));
    assert_eq!(close_code(&failed.conn).await, close_code::AUTH);

    waiting
        .send(Body::AuthStep(rc_proto::AuthStep { payload: vec![0] }))
        .await;
    assert!(matches!(waiting.recv().await, Some(Body::Bye(b)) if b.retry_after_ms == 1000));
}

#[tokio::test(start_paused = true)]
async fn consent_denied() {
    let mut r = rig(Arc::new(AutoConsent(ConsentDecision::Deny)));
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW).await;
    res.expect("auth ok");
    assert!(!r.has_otp(), "a successful auth consumes the OTP");
    let end = v.until_grant().await.unwrap_err();
    assert_eq!(bye(&end), Some(ByeReason::Denied as i32));
    assert_eq!(close_code(&v.conn).await, close_code::POLICY);
    let ev = r.events();
    assert!(
        ev.iter()
            .any(|e| matches!(e, AuditEvent::Consent { granted: None, .. }))
    );
    assert!(
        !ev.iter()
            .any(|e| matches!(e, AuditEvent::SessionStart { .. }))
    );
}

#[tokio::test(start_paused = true)]
async fn consent_timeout() {
    let mut r = rig(Arc::new(NeverConsent));
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW).await;
    res.expect("auth ok");
    let end = v.until_grant().await.unwrap_err();
    assert_eq!(bye(&end), Some(ByeReason::ConsentTimeout as i32));
    assert_eq!(close_code(&v.conn).await, close_code::POLICY);
}

#[tokio::test(start_paused = true)]
async fn handshake_timeout_counts_as_failure() {
    let mut r = rig(grant(Permissions::VIEW));
    let otp = r.otp().await;

    // silent after the preface: no OTP attempt, no failure
    let mut v = Viewer::open(r.dial().await).await;
    let started = tokio::time::Instant::now();
    assert_eq!(bye(&v.recv().await), Some(ByeReason::Timeout as i32));
    assert_eq!(close_code(&v.conn).await, close_code::TIMEOUT);
    assert!(started.elapsed() < rc_proto::limits::HANDSHAKE_TIMEOUT);
    assert!(auth_attempts(&r).is_empty());

    // stalls mid-attempt (after msg_a): one failure, so the next dial is backed off
    let mut v = Viewer::open(r.dial().await).await;
    v.hello(Permissions::VIEW).await;
    assert!(matches!(v.recv().await, Some(Body::ServerHello(_))));
    let t = rc_auth::Transcript::new(&rc_testkit::device(1), &rc_testkit::device(2), b"", b"");
    let (_st, msg_a) = rc_auth::ViewerOtp::start(&otp, t.with_exporter([0; 32])).unwrap();
    v.send(Body::AuthStep(rc_proto::AuthStep { payload: msg_a }))
        .await;
    assert!(matches!(v.recv().await, Some(Body::AuthStep(_))), "msg_b");
    assert_eq!(close_code(&v.conn).await, close_code::TIMEOUT);
    assert_eq!(auth_attempts(&r), [false]);
    let (_v, res) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW).await;
    assert!(matches!(res, Err(Body::ServerHello(ref s)) if s.retry_after_ms > 0));
}

#[tokio::test(start_paused = true)]
async fn rotating_the_otp_cancels_an_attempt_in_flight() {
    let mut r = rig(grant(Permissions::VIEW));
    let otp = r.otp().await;
    let mut v = Viewer::open(r.dial().await).await;
    let ch = v.hello(Permissions::VIEW).await;
    let (sh, _) = v.recv_raw().await.expect("ServerHello");
    let t = rc_auth::Transcript::new(&v.conn.local_id(), &v.conn.peer().device_id, &ch, &sh);
    let mut e = [0u8; 32];
    v.conn
        .export_keying_material(rc_auth::EXPORTER_LABEL, &t.context(), &mut e)
        .unwrap();
    let (mut st, msg_a) = rc_auth::ViewerOtp::start(&otp, t.with_exporter(e)).unwrap();
    v.send(Body::AuthStep(rc_proto::AuthStep { payload: msg_a }))
        .await;
    let Some(Body::AuthStep(msg_b)) = v.recv().await else {
        panic!("msg_b")
    };
    // the host user replaces the OTP while this attempt runs
    r.host
        .commands
        .send(rc_core::HostCommand::RotateOtp)
        .await
        .unwrap();
    eventually(|| r.host.status.borrow().otp.as_ref().map(|o| o.generation) == Some(2)).await;
    let vc = st.on_msg_b(&msg_b.payload).unwrap();
    v.send(Body::AuthStep(rc_proto::AuthStep {
        payload: vc.to_vec(),
    }))
    .await;
    assert!(matches!(v.recv().await, Some(Body::AuthResult(a)) if !a.ok));
    assert_eq!(auth_attempts(&r), [false]);
    assert!(r.has_otp(), "the new OTP stays");
}

#[tokio::test(start_paused = true)]
async fn audit_failure_refuses_session() {
    let mut r = rig(grant(Permissions::VIEW | Permissions::INPUT));
    let otp = r.otp().await;
    r.audit.fail.store(true, Ordering::SeqCst);
    let (v, res) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW).await;
    assert_eq!(bye(&res.err()), Some(ByeReason::Policy as i32));
    assert_eq!(close_code(&v.conn).await, close_code::POLICY);
    assert!(r.host.status.borrow().sessions.is_empty());
}

#[tokio::test(start_paused = true)]
async fn non_control_first_stream_is_rejected() {
    let r = rig(grant(Permissions::VIEW));
    let conn = r.dial().await;
    let (mut tx, _rx) = conn.open_bi().await.unwrap();
    tx.write_all(&rc_proto::preface(StreamKind::Input))
        .await
        .unwrap();
    assert_eq!(close_code(&conn).await, close_code::PROTOCOL);
}

/// B10-VP9: the host picks its first codec the viewer decodes and grants exactly that one; a
/// viewer with no common codec gets Bye{Version} before any OTP attempt or consent prompt.
#[tokio::test(start_paused = true)]
async fn codec_negotiation() {
    use rc_proto::{AuthMethod, CodecId};
    let mut r = rig(grant(Permissions::VIEW));
    let otp = r.otp().await;
    let (mut v, res) = Viewer::connect(r.dial().await, &otp, Permissions::VIEW).await;
    res.expect("auth ok");
    let g = v.until_grant().await.expect("grant");
    assert_eq!(g.codecs, [CodecId::Vp9 as i32], "VP9 viewer, VP9 granted");

    // an empty list is an older viewer (H.264 only); 3 (AV1) is reserved, unknown here
    let h264 = rc_codec::CODECS.contains(&rc_core::Codec::H264);
    for (codecs, ok) in [(vec![], h264), (vec![3], false)] {
        let mut v = Viewer::open(r.dial().await).await;
        v.hello_codecs(Permissions::VIEW, &[AuthMethod::Otp], &codecs)
            .await;
        let got = v.recv().await;
        if ok {
            assert!(matches!(got, Some(Body::ServerHello(_))), "{codecs:?}");
            continue;
        }
        assert_eq!(bye(&got), Some(ByeReason::Version as i32), "{codecs:?}");
        assert_eq!(close_code(&v.conn).await, close_code::PROTOCOL);
    }
    assert_eq!(
        auth_attempts(&r),
        [true],
        "no OTP attempt for a codec refusal"
    );
}

#[tokio::test(start_paused = true)]
async fn local_rotation_clears_backoff_but_automatic_rotation_does_not() {
    let mut r = rig(grant(Permissions::VIEW));
    let otp = r.otp().await;
    let (v, res) = Viewer::connect(r.dial().await, &wrong(&otp), Permissions::VIEW).await;
    assert!(matches!(res, Err(Body::AuthResult(ref a)) if !a.ok));
    close_code(&v.conn).await;

    r.host
        .commands
        .send(rc_core::HostCommand::InitializeOtp)
        .await
        .unwrap();
    r.host
        .status
        .wait_for(|s| s.otp.as_ref().is_some_and(|o| o.generation == 2))
        .await
        .unwrap();
    let automatic = r
        .host
        .status
        .borrow()
        .otp
        .as_ref()
        .unwrap()
        .code
        .to_string();
    let (v, res) = Viewer::connect(r.dial().await, &automatic, Permissions::VIEW).await;
    assert!(matches!(res, Err(Body::ServerHello(ref s)) if s.retry_after_ms > 0));
    close_code(&v.conn).await;

    r.host
        .commands
        .send(rc_core::HostCommand::RotateOtp)
        .await
        .unwrap();
    r.host
        .status
        .wait_for(|s| s.otp.as_ref().is_some_and(|o| o.generation == 3))
        .await
        .unwrap();
    let local = r
        .host
        .status
        .borrow()
        .otp
        .as_ref()
        .unwrap()
        .code
        .to_string();
    let (_v, res) = Viewer::connect(r.dial().await, &local, Permissions::VIEW).await;
    assert!(res.is_ok());
}

#[tokio::test(start_paused = true)]
async fn secure_service_neither_generates_nor_offers_an_otp() {
    let r = rig(grant(Permissions::VIEW));
    r.media.secure_only.store(true, Ordering::SeqCst);
    r.host
        .commands
        .send(rc_core::HostCommand::InitializeOtp)
        .await
        .unwrap();
    r.host
        .commands
        .send(rc_core::HostCommand::RotateOtp)
        .await
        .unwrap();
    r.host
        .commands
        .send(rc_core::HostCommand::SetIncoming(false))
        .await
        .unwrap();
    let mut status = r.host.status.clone();
    status.wait_for(|s| !s.incoming_enabled).await.unwrap();
    assert!(status.borrow().otp.is_none());
    r.host
        .commands
        .send(rc_core::HostCommand::SetIncoming(true))
        .await
        .unwrap();
    status.wait_for(|s| s.incoming_enabled).await.unwrap();

    let mut v = Viewer::open(r.dial().await).await;
    v.hello(Permissions::VIEW).await;
    assert_eq!(bye(&v.recv().await), Some(ByeReason::Policy as i32));
}
