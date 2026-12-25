//! Viewer session: handshake, receive/reorder/decode, input send, feedback. No GUI (plan §4.5). Owner: V1.

mod audio;
mod reorder;

use bytes::Bytes;
use rand_core::{OsRng, RngCore};
use rc_auth::{EXPORTER_LABEL, Transcript, ViewerOtp, ViewerPassword, normalize_otp};
use rc_core::{
    CloseReason, Codec, ConnectPhase, Connection, CursorState, DataDirection, DecoderFactory,
    DeviceId, EncodedPacket, InputEvent, Permissions, RecvStream, SendStream, SessionId,
    TransferState, VideoDecoder, ViewerCommand, ViewerEvent, ViewerSide, ViewerStats,
};
use rc_proto::control::Body;
use rc_proto::limits::{
    CONSENT_TIMEOUT, CONTROL_MSG, FEEDBACK_INTERVAL, HANDSHAKE_TIMEOUT, KEYFRAME_REQ_MIN_INTERVAL,
    MAX_DISPLAYS, MAX_HEIGHT, MAX_WIDTH, PEER_TIMEOUT, PING_INTERVAL, PREAUTH_MSG,
    TEXT_INPUT_BYTES,
};
use rc_proto::{
    AuthMethod, AuthStep, Bye, ByeReason, ClientHello, Control, PROTO_VERSION, ProtoError,
    StreamKind, VIDEO_HEADER_LEN, VideoHeader, close_code, reset_code, video_flags,
};
use rc_transfer::{Action, Clip, ClipSync, Files};
use reorder::{Arrived, Out, Reorder};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};
use zeroize::Zeroizing;

pub struct ViewerConfig {
    pub preferences: rc_core::ViewPreferences,
    pub preferences_key: Option<DeviceId>,
    pub want: Permissions,
    pub label: String,
    pub expected_host: Option<DeviceId>,
    /// M4: viewer clipboard + receive folder. Default = clipboard off, host files refused.
    pub transfer: rc_transfer::TransferConfig,
    /// M4: the secret is the host's unattended password (PinnedPassword only), not an OTP.
    /// Needs `expected_host`: the host must already pin this viewer and be pinned here.
    pub unattended: bool,
    /// B11-TAILACL: the dialer checked that this is a tailnet dial: its own tailscaled runs, its
    /// status lists a peer holding the target address, and the socket is bound to its own
    /// tailnet IPs only. Only then may a host this viewer does not know (no `expected_host`) be
    /// offered the Tailscale rule, and only with no OTP typed. Never from the address range
    /// (100.64.0.0/10 is also carrier-grade NAT and other VPNs).
    pub tailnet_checked: bool,
}

/// Viewer clipboard change check (same cadence as the host).
const CLIP_POLL: Duration = Duration::from_millis(500);

/// Minimum interval between incoming image decodes, matching the host clipboard gate.
const CLIP_IN_MIN_INTERVAL: Duration = Duration::from_millis(500);

/// M1 OTP length (decision #6). A wrong length fails locally and costs the host no attempt.
const OTP_DIGITS: u8 = 8;
/// Decoded-in-order packets waiting for the decode thread; overflow drops and waits for a keyframe.
const DECODE_QUEUE: usize = 8;
/// After our last message, how long we let the host read it before the connection is closed.
const CLOSE_GRACE: Duration = Duration::from_millis(500);
/// VideoPrefs.max_fps (top of the host AIMD range, plan §4.5 VideoSender).
const MAX_FPS: u32 = 60;

/// 끝날 때 반드시 ViewerEvent::Closed. Input stream 을 닫기 전에 ReleaseAll 을 보낸다.
pub async fn run_viewer(
    conn: Arc<dyn Connection>,
    otp: Zeroizing<String>,
    cfg: ViewerConfig,
    decoders: DecoderFactory,
    side: ViewerSide,
) {
    run_viewer_inner(conn, otp, cfg, decoders, side, false).await;
}

/// Silent return to an authenticated app. Uses only methods that never request consent.
pub async fn run_viewer_silent(
    conn: Arc<dyn Connection>,
    cfg: ViewerConfig,
    decoders: DecoderFactory,
    side: ViewerSide,
) {
    run_viewer_inner(conn, Zeroizing::default(), cfg, decoders, side, true).await;
}

/// Check admission on an already verified tailnet dial. Never starts a viewer session.
pub async fn check_signin(conn: &dyn Connection, expected: DeviceId) -> Result<(), CloseReason> {
    use rc_proto::SERVICE_CHECK_VERSION as VERSION;
    let method = AuthMethod::TailnetSilent as i32;
    let result = timeout(Duration::from_secs(5), async {
        if conn.peer().device_id != expected {
            return Err(CloseReason::HostKeyMismatch);
        }
        if conn.stats().path != rc_core::PathKind::Tailnet {
            return Err(CloseReason::Policy);
        }
        let (mut w, mut r) = conn.open_bi().await.map_err(|_| CloseReason::Network)?;
        w.write_all(&rc_proto::preface(StreamKind::Control))
            .await
            .map_err(|_| CloseReason::Network)?;
        let mut nonce = vec![0; 32];
        OsRng.fill_bytes(&mut nonce);
        send(
            &mut w,
            Body::ClientHello(ClientHello {
                opus_v1: false,
                version_min: VERSION,
                version_max: VERSION,
                nonce,
                methods: vec![method],
                want_permissions: Permissions::VIEW.bits(),
                codecs: vec![Codec::H264 as i32, Codec::Vp9 as i32],
                ..ClientHello::default()
            }),
        )
        .await?;
        let Body::ServerHello(hello) = recv_body(&mut r, PREAUTH_MSG).await? else {
            return Err(CloseReason::ProtocolError);
        };
        if hello.version != VERSION || hello.method != method || hello.nonce.len() != 32 {
            return Err(CloseReason::ProtocolError);
        }
        if hello.retry_after_ms != 0 {
            return Err(CloseReason::RateLimited {
                retry_after_ms: hello.retry_after_ms.into(),
            });
        }
        auth_result(&mut r).await
    })
    .await
    .unwrap_or(Err(CloseReason::Timeout));
    conn.close(
        close_code_for(result.err().unwrap_or(CloseReason::LocalClose)),
        b"",
    );
    result
}

async fn run_viewer_inner(
    conn: Arc<dyn Connection>,
    otp: Zeroizing<String>,
    cfg: ViewerConfig,
    decoders: DecoderFactory,
    side: ViewerSide,
    silent: bool,
) {
    let events = side.events.clone();
    let reason = session(&conn, otp, cfg, decoders, side, silent).await;
    let _ = timeout(CLOSE_GRACE, conn.closed()).await;
    conn.close(close_code_for(reason), b"");
    // every other event sender is gone by now, so this is the last event
    let _ = events.send(ViewerEvent::Closed(reason)).await;
}

async fn session(
    conn: &Arc<dyn Connection>,
    otp: Zeroizing<String>,
    cfg: ViewerConfig,
    decoders: DecoderFactory,
    mut side: ViewerSide,
    silent: bool,
) -> CloseReason {
    let ev = side.events.clone();
    let _ = ev
        .send(ViewerEvent::Phase(ConnectPhase::Authenticating))
        .await;
    let host = conn.peer().device_id;
    if cfg.expected_host.is_some_and(|e| e != host) {
        return CloseReason::HostKeyMismatch;
    }
    // B11-TAILACL: the host's Tailscale rule needs no secret. Offered to a host whose key the
    // transport checked, or on a dial the dialer checked was a tailnet one (WireGuard names the
    // node): never to an unknown host elsewhere, where it would skip the OTP's proof of who the
    // host is. With an OTP typed an unknown host gets the OTP only (`offered_methods`).
    let tailnet = cfg.expected_host.is_some() || cfg.tailnet_checked;
    // empty = try without: Pinned (only a host verified by `expected_host`, plan §4.3) and the
    // Tailscale rule; the host answers OtpRequired if it needs one
    let otp = if cfg.unattended {
        if cfg.expected_host.is_none() {
            let _ = ev.send(ViewerEvent::Notice(NEED_KNOWN_HOST.into())).await;
            return CloseReason::Policy; // refused before any attempt: not a wrong password
        }
        // the password, checked by rc-auth; empty = the Tailscale login only (§12 #11 B: the
        // host decides whether this device may)
        Some(otp).filter(|p| !p.is_empty())
    } else if otp.trim().is_empty() {
        if !tailnet {
            let _ = ev.send(ViewerEvent::Notice(NEED_OTP.into())).await;
            return CloseReason::OtpRequired; // nothing to offer: refused here, nothing sent
        }
        None
    } else {
        let Some(otp) = normalize_otp(&otp, OTP_DIGITS) else {
            return CloseReason::AuthFailed;
        };
        Some(otp)
    };
    // B10-VP9: the decoders this build has; the host picks one of them
    let mut have: Vec<(Codec, Box<dyn VideoDecoder>)> = [Codec::Vp9, Codec::H264]
        .into_iter()
        .filter_map(|c| decoders(c).ok().map(|d| (c, d)))
        .collect();
    if have.is_empty() {
        let _ = ev
            .send(ViewerEvent::Notice("video decoder unavailable".into()))
            .await;
        return CloseReason::LocalClose;
    }
    let codecs: Vec<i32> = have.iter().map(|(c, _)| *c as i32).collect();
    let Ok((mut w, mut r)) = conn.open_bi().await else {
        return CloseReason::Network;
    };
    w.set_priority(10);
    let offered_files = cfg.transfer.clip_files_supported();
    let setup = async {
        w.write_all(&rc_proto::preface(StreamKind::Control))
            .await
            .map_err(|_| CloseReason::Network)?;
        let negotiated = timeout(
            HANDSHAKE_TIMEOUT,
            handshake(
                conn.as_ref(),
                otp.as_deref().map(|s| s.as_str()),
                &cfg,
                &codecs,
                offered_files,
                &mut w,
                &mut r,
                &ev,
                silent,
            ),
        )
        .await
        .map_err(|_| CloseReason::Timeout)??;
        // A user can approve just before the prompt expires. Allow bounded time
        // for display discovery, virtual setup and the control-device handshake.
        let setup_grace = if cfg.want.contains(Permissions::VIEW) {
            Duration::from_secs(30)
        } else {
            Duration::ZERO
        };
        let consent_grace = if silent {
            Duration::ZERO
        } else {
            CONSENT_TIMEOUT
        };
        let grant = timeout(
            consent_grace + HANDSHAKE_TIMEOUT + setup_grace,
            await_grant(&mut w, &mut r, &ev, silent),
        )
        .await
        .map_err(|_| CloseReason::Timeout)??;
        Ok((grant, negotiated))
    };
    let grant = tokio::select! {
        g = setup => g,
        () = until_close(&mut side.commands) => Err(CloseReason::LocalClose),
    };
    let checked = grant.and_then(|(mut g, (credential_verified, opus_v1))| {
        g.clip_files &= offered_files;
        let (ev, perms) = check_grant(&g, host, &cfg, credential_verified, opus_v1)?;
        // the host's pick, which must be one we offered (older hosts: [H264])
        let i = g
            .codecs
            .iter()
            .find_map(|&id| have.iter().position(|(c, _)| *c as i32 == id))
            .ok_or(CloseReason::VersionMismatch)?;
        Ok((
            ev,
            perms,
            g.secure_desktop,
            g.clip_image,
            g.clip_files,
            g.transfer_limits_v2,
            (g.screen_drop && g.clip_files, g.screen_drop_only),
            i,
            opus_v1,
        ))
    });
    let (g, perms, secure, clip_image, clip_files, transfer_limits_v2, screen_drop, i, opus_v1) =
        match checked {
            Ok(g) => g,
            Err(e) => return e,
        };
    let decoder = have.swap_remove(i).1;
    let _ = ev.send(g).await;
    if secure {
        let _ = ev.send(ViewerEvent::SecureDesktop).await;
    }
    let _ = ev.send(ViewerEvent::Phase(ConnectPhase::Active)).await;
    active(
        conn,
        w,
        r,
        perms,
        cfg.want,
        decoder,
        side,
        cfg.transfer,
        clip_image,
        clip_files,
        transfer_limits_v2,
        screen_drop,
        audio::Audio::new(cfg.preferences.sound, opus_v1),
    )
    .await
}

/// Cancel during handshake/consent: `Close` or the UI dropping its handle. Other commands wait for the grant.
async fn until_close(cmds: &mut mpsc::Receiver<ViewerCommand>) {
    while let Some(c) = cmds.recv().await {
        if matches!(c, ViewerCommand::Close) {
            return;
        }
    }
}

async fn send(w: &mut SendStream, body: Body) -> Result<(), CloseReason> {
    let b = rc_proto::encode(&Control { body: Some(body) });
    rc_proto::write_frame(w, &b)
        .await
        .map_err(|_| CloseReason::Network)
}

fn proto_reason(e: ProtoError) -> CloseReason {
    match e {
        ProtoError::Io(_) => CloseReason::Network,
        _ => CloseReason::ProtocolError,
    }
}

/// One Control frame: raw body bytes + decoded body (None = unknown oneof tag). EOF = Network, Bye = its reason.
async fn read_ctl(r: &mut RecvStream, max: usize) -> Result<(Bytes, Option<Body>), CloseReason> {
    let raw = rc_proto::read_frame(r, max)
        .await
        .map_err(proto_reason)?
        .ok_or(CloseReason::Network)?;
    let body = rc_proto::decode::<Control>(&raw)
        .map_err(proto_reason)?
        .body;
    match body {
        Some(Body::Bye(b)) => Err(bye_reason(&b)),
        body => Ok((raw, body)),
    }
}

/// During the handshake every message must be known.
async fn recv_body(r: &mut RecvStream, max: usize) -> Result<Body, CloseReason> {
    read_ctl(r, max).await?.1.ok_or(CloseReason::ProtocolError)
}

const NEED_OTP: &str = "this host needs a one-time password";
const NEED_KNOWN_HOST: &str = "unattended access works only with a host this viewer already knows: connect once to this address with a one-time password, or pass --expect <host device ID> (`besidedesk pins` lists the remembered ones)";

/// Pinned only to a host whose key the transport already checked against `expected_host`
/// (remembered or given). Otp only with an OTP typed. Unattended = the password (and the host's
/// Tailscale check, which the host may accept instead), or without a password the Tailscale
/// check only: never a fallback that would send the password as an OTP. B11-TAILACL: the host's
/// Tailscale access rule (no secret) is offered to an expected host (the transport checked its
/// key), and to an unknown one only on a checked tailnet dial (`tailnet_checked`) with no OTP
/// typed: a typed OTP is never traded for it (SPAKE2 also proves who the host is).
fn offered_methods(
    expected_host: Option<DeviceId>,
    unattended: bool,
    secret: bool,
    tailnet_checked: bool,
) -> Vec<i32> {
    let tailnet = expected_host.is_some() || (tailnet_checked && !secret);
    let mut m = match expected_host {
        Some(_) if unattended && secret => {
            vec![AuthMethod::PinnedTailnet, AuthMethod::PinnedPassword]
        }
        Some(_) if unattended => vec![AuthMethod::PinnedTailnet],
        Some(_) if secret => vec![AuthMethod::Pinned, AuthMethod::Otp],
        Some(_) => vec![AuthMethod::Pinned],
        None if secret && !unattended => vec![AuthMethod::Otp],
        None => vec![],
    };
    if tailnet {
        m.push(AuthMethod::Tailnet);
    }
    m.into_iter().map(|m| m as i32).collect()
}

fn silent_methods(cfg: &ViewerConfig) -> Vec<i32> {
    if cfg.expected_host.is_none() || !cfg.tailnet_checked {
        return vec![];
    }
    let mut methods = vec![AuthMethod::TailnetSilent as i32];
    if cfg.unattended {
        methods.push(AuthMethod::PinnedTailnet as i32);
    }
    methods
}

/// Plan §4.3 steps 1–6 (OTP / SPAKE2, or Pinned / Tailnet: steps 3–5 skipped). `otp` None = no
/// OTP offered.
#[allow(clippy::too_many_arguments)]
async fn handshake(
    conn: &dyn Connection,
    otp: Option<&str>,
    cfg: &ViewerConfig,
    codecs: &[i32],
    offered_files: bool,
    w: &mut SendStream,
    r: &mut RecvStream,
    ev: &mpsc::Sender<ViewerEvent>,
    silent: bool,
) -> Result<(bool, bool), CloseReason> {
    let methods = if silent {
        silent_methods(cfg)
    } else {
        offered_methods(
            cfg.expected_host,
            cfg.unattended,
            otp.is_some(),
            cfg.tailnet_checked,
        )
    };
    // B11-TAILACL: "this host needs an OTP" (the user types one and tries again)
    let need_otp = || async {
        let _ = ev.send(ViewerEvent::Notice(NEED_OTP.into())).await;
        CloseReason::OtpRequired
    };
    if methods.is_empty() {
        return Err(need_otp().await);
    }
    let mut nonce = vec![0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let offer_audio = conn.local_id() != conn.peer().device_id
        && conn
            .max_datagram_size()
            .is_some_and(|max| max >= rc_proto::AUDIO_DATAGRAM_BYTES);
    let ch = rc_proto::encode(&Control {
        body: Some(Body::ClientHello(ClientHello {
            opus_v1: offer_audio,
            version_min: PROTO_VERSION,
            version_max: PROTO_VERSION,
            nonce,
            methods: methods.clone(),
            want_permissions: sound_permissions(cfg.want, offer_audio).bits(),
            viewer_label: rc_proto::sanitize_label(&cfg.label),
            codecs: codecs.to_vec(),
            clip_image: true, // this viewer takes images; the host says in the grant if it does
            clip_files: offered_files,
            transfer_limits_v2: true,
            screen_drop: true,
            preferred_display: cfg.preferences.display.map(|d| rc_proto::Display {
                width: d.width,
                height: d.height,
                x: d.x,
                y: d.y,
                ..Default::default()
            }),
            initial_quality: cfg.preferences.quality as u32,
        })),
    });
    rc_proto::write_frame(w, &ch)
        .await
        .map_err(|_| CloseReason::Network)?;

    let (sh_raw, sh) = match read_ctl(r, PREAUTH_MSG).await {
        // unattended: refused like any other unattended refusal
        Err(CloseReason::OtpRequired) if cfg.unattended => return Err(CloseReason::Policy),
        // a host without Tailscale rules refuses an offer without OTP with Policy
        Err(CloseReason::Policy | CloseReason::OtpRequired) if otp.is_none() && !cfg.unattended => {
            return Err(need_otp().await);
        }
        r => r?,
    };
    let Some(Body::ServerHello(sh)) = sh else {
        return Err(CloseReason::ProtocolError);
    };
    if sh.retry_after_ms > 0 {
        return Err(CloseReason::RateLimited {
            retry_after_ms: sh.retry_after_ms.into(),
        });
    }
    if sh.version != PROTO_VERSION {
        return Err(CloseReason::VersionMismatch);
    }
    if sh.nonce.len() != 32 || !methods.contains(&sh.method) {
        return Err(CloseReason::ProtocolError); // includes method downgrade
    }
    let opus_v1 = offer_audio && sh.opus_v1;
    let no_secret = [
        AuthMethod::Pinned,
        AuthMethod::PinnedTailnet,
        AuthMethod::Tailnet,
        AuthMethod::TailnetSilent,
    ];
    if no_secret.iter().any(|m| sh.method == *m as i32) {
        return auth_result(r).await.map(|()| (false, opus_v1)); // no OTP / password is sent
    }
    let Some(otp) = otp else {
        // not reached (Otp / PinnedPassword are offered only with a secret); closing before
        // msg_a costs the host no attempt
        return Err(need_otp().await);
    };

    let t = Transcript::new(&conn.local_id(), &conn.peer().device_id, &ch, &sh_raw);
    let mut e = Zeroizing::new([0u8; 32]);
    conn.export_keying_material(EXPORTER_LABEL, &t.context(), &mut e)
        .map_err(|_| CloseReason::AuthFailed)?;
    let fail = |_| CloseReason::AuthFailed;
    if sh.method == AuthMethod::PinnedPassword as i32 {
        return password(otp, t.with_exporter(*e), w, r)
            .await
            .map(|()| (true, opus_v1));
    }
    let (mut v, msg_a) = ViewerOtp::start(otp, t.with_exporter(*e)).map_err(fail)?;
    send(w, Body::AuthStep(AuthStep { payload: msg_a })).await?;
    let viewer_confirm = v.on_msg_b(&auth_step(r).await?).map_err(fail)?;
    send(
        w,
        Body::AuthStep(AuthStep {
            payload: viewer_confirm.to_vec(),
        }),
    )
    .await?;
    v.on_host_confirm(&auth_step(r).await?).map_err(fail)?;
    auth_result(r).await.map(|()| (true, opus_v1))
}

/// PinnedPassword (OPAQUE): KE1 → KE2 → KE3 → AuthResult. A wrong password fails here before
/// KE3: nothing more is sent (the host counts the failure).
async fn password(
    pw: &str,
    t: Transcript,
    w: &mut SendStream,
    r: &mut RecvStream,
) -> Result<(), CloseReason> {
    let (v, ke1) = ViewerPassword::start(pw, t).map_err(|_| CloseReason::AuthFailed)?;
    send(w, Body::AuthStep(AuthStep { payload: ke1 })).await?;
    let ke2 = auth_step(r).await?;
    // the Argon2id KSF (~60 ms release) stays off the async threads
    let ke3 = tokio::task::spawn_blocking(move || v.on_ke2(&ke2))
        .await
        .map_err(|_| CloseReason::AuthFailed)?
        .map_err(|_| CloseReason::AuthFailed)?;
    send(w, Body::AuthStep(AuthStep { payload: ke3 })).await?;
    auth_result(r).await
}

async fn auth_result(r: &mut RecvStream) -> Result<(), CloseReason> {
    match recv_body(r, PREAUTH_MSG).await? {
        Body::AuthResult(a) if a.ok => Ok(()),
        Body::AuthResult(_) => Err(CloseReason::AuthFailed),
        _ => Err(CloseReason::ProtocolError),
    }
}

async fn auth_step(r: &mut RecvStream) -> Result<Vec<u8>, CloseReason> {
    match recv_body(r, PREAUTH_MSG).await? {
        Body::AuthStep(s) => Ok(s.payload),
        Body::AuthResult(_) => Err(CloseReason::AuthFailed),
        _ => Err(CloseReason::ProtocolError),
    }
}

/// Step 7: ConsentPending* → SessionGrant (Bye is mapped by `read_ctl`).
async fn await_grant(
    w: &mut SendStream,
    r: &mut RecvStream,
    ev: &mpsc::Sender<ViewerEvent>,
    silent: bool,
) -> Result<rc_proto::SessionGrant, CloseReason> {
    loop {
        match recv_body(r, CONTROL_MSG).await? {
            Body::ConsentPending(_) if silent => return Err(CloseReason::Policy),
            Body::ConsentPending(c) => {
                let expires_in = Duration::from_millis(c.expires_in_ms.into());
                let _ = ev
                    .send(ViewerEvent::Phase(ConnectPhase::AwaitingConsent {
                        expires_in,
                    }))
                    .await;
            }
            Body::SessionGrant(g) => return Ok(g),
            Body::Ping(p) => {
                send(
                    w,
                    Body::Pong(rc_proto::Pong {
                        id: p.id,
                        t_us: p.t_us,
                    }),
                )
                .await?
            }
            _ => return Err(CloseReason::ProtocolError),
        }
    }
}

/// `want`: what we asked for. A host claiming more is clamped (a malicious host could otherwise
/// switch on our clipboard upload or file receive without us asking).
fn check_grant(
    g: &rc_proto::SessionGrant,
    host: DeviceId,
    cfg: &ViewerConfig,
    credential_verified: bool,
    opus_v1: bool,
) -> Result<(ViewerEvent, Permissions), CloseReason> {
    let bad = CloseReason::ProtocolError;
    let session = SessionId(g.session_id.as_slice().try_into().map_err(|_| bad)?);
    if g.displays.len() > MAX_DISPLAYS {
        return Err(bad);
    }
    let displays = g
        .displays
        .iter()
        .map(rc_proto::display_to_core)
        .collect::<Result<Vec<_>, _>>();
    let permissions =
        sound_permissions(rc_proto::perms_from_wire(g.permissions) & cfg.want, opus_v1);
    let ev = ViewerEvent::Granted {
        screen_drop: g.screen_drop && g.clip_files,
        preferences: cfg.preferences_key.map(|key| (key, cfg.preferences)),
        capture_preferences: g.capture_preferences,
        sound_supported: opus_v1,
        session,
        permissions,
        host_label: rc_proto::sanitize_label(&g.host_label),
        host_keyboard: g.host_keyboard().family(),
        host_fingerprint: host.fingerprint(),
        displays: displays.map_err(|_| bad)?,
        active: u8::try_from(g.active_display).map_err(|_| bad)?,
        service_host: service_host(&g.service_host)?,
        credential_verified,
    };
    Ok((ev, permissions))
}

fn sound_permissions(mut p: Permissions, negotiated: bool) -> Permissions {
    if !negotiated {
        p.remove(Permissions::AUDIO);
    }
    p.normalize()
}

/// Empty: no service named. Any length but 32 is a broken grant, never "no key" (that would
/// fall back to trusting the first key at the service's port).
fn service_host(b: &[u8]) -> Result<Option<DeviceId>, CloseReason> {
    match b.len() {
        0 => Ok(None),
        _ => <[u8; 32]>::try_from(b)
            .map(|k| Some(DeviceId(k)))
            .map_err(|_| CloseReason::ProtocolError),
    }
}

fn bye_reason(b: &Bye) -> CloseReason {
    if b.retry_after_ms > 0 {
        return CloseReason::RateLimited {
            retry_after_ms: b.retry_after_ms.into(),
        };
    }
    match ByeReason::try_from(b.reason).unwrap_or(ByeReason::Unspecified) {
        ByeReason::Denied => CloseReason::Denied,
        ByeReason::Busy => CloseReason::Busy,
        ByeReason::Version => CloseReason::VersionMismatch,
        ByeReason::Policy => CloseReason::Policy,
        ByeReason::Kicked => CloseReason::Kicked,
        ByeReason::PermissionViolation => CloseReason::PermissionViolation,
        ByeReason::Timeout => CloseReason::Timeout,
        ByeReason::ProtocolError => CloseReason::ProtocolError,
        ByeReason::ConsentTimeout => CloseReason::ConsentTimeout,
        ByeReason::OtpRequired => CloseReason::OtpRequired,
        // host ended the session without a specific reason
        ByeReason::Shutdown | ByeReason::Unspecified => CloseReason::Shutdown,
    }
}

fn close_code_for(r: CloseReason) -> u32 {
    match r {
        CloseReason::AuthFailed | CloseReason::HostKeyMismatch => close_code::AUTH,
        CloseReason::ProtocolError
        | CloseReason::PermissionViolation
        | CloseReason::VersionMismatch => close_code::PROTOCOL,
        CloseReason::Timeout => close_code::TIMEOUT,
        CloseReason::Policy => close_code::POLICY,
        _ => close_code::NORMAL,
    }
}

/// Host closed the connection without Bye: use its close code when there is one.
async fn net_reason(conn: &dyn Connection) -> CloseReason {
    match timeout(Duration::ZERO, conn.closed()).await {
        Ok(rc_core::NetError::Closed { code, .. }) => match code {
            close_code::PROTOCOL => CloseReason::ProtocolError,
            close_code::AUTH => CloseReason::AuthFailed,
            close_code::POLICY => CloseReason::Policy,
            close_code::TIMEOUT => CloseReason::Timeout,
            close_code::SHUTDOWN => CloseReason::Shutdown,
            _ => CloseReason::Network,
        },
        _ => CloseReason::Network,
    }
}

enum DecOut {
    Decoded {
        seq: u64,
        decode_us: u32,
        queue_us: u32,
    },
    /// decode error or a frame skipped while waiting for a keyframe
    NeedKey,
}

/// Decode on a dedicated OS thread (plan §2.3); the newest frame goes to the watch.
fn spawn_decoder(
    mut dec: Box<dyn VideoDecoder>,
    frames: watch::Sender<Option<Arc<rc_core::Frame>>>,
    broken: Arc<AtomicBool>,
) -> std::io::Result<(mpsc::Sender<Arrived>, mpsc::UnboundedReceiver<DecOut>)> {
    let (tx, mut rx) = mpsc::channel::<Arrived>(DECODE_QUEUE);
    let (out, out_rx) = mpsc::unbounded_channel();
    std::thread::Builder::new()
        .name("rc-decode".into())
        .spawn(move || {
            let mut need_key = false;
            while let Some((p, arrived)) = rx.blocking_recv() {
                // the session dropped a packet because this queue was full
                need_key |= broken.swap(false, Ordering::AcqRel);
                if need_key && !p.keyframe {
                    let _ = out.send(DecOut::NeedKey);
                    continue;
                }
                let start = Instant::now();
                let queue_us = start
                    .duration_since(arrived)
                    .as_micros()
                    .min(u32::MAX.into()) as u32;
                match dec.decode(&p) {
                    Ok(f) => {
                        need_key = false;
                        let decode_us = start.elapsed().as_micros().min(u32::MAX.into()) as u32;
                        if let Some(f) = f {
                            frames.send_replace(Some(Arc::new(f)));
                        }
                        let _ = out.send(DecOut::Decoded {
                            seq: p.seq,
                            decode_us,
                            queue_us,
                        });
                    }
                    Err(_) => {
                        need_key = true;
                        let _ = out.send(DecOut::NeedKey);
                    }
                }
            }
        })?;
    Ok((tx, out_rx))
}

const MAX_VIDEO_READERS: usize = 4;
const MAX_UNI_READERS: usize =
    MAX_VIDEO_READERS + rc_proto::limits::MAX_TRANSFERS + CLIP_READERS + 1;
/// Drop (and stop) a frame stream that has not finished in this time; a stalled host cannot pin buffers.
const VIDEO_READ_TIMEOUT: Duration = Duration::from_secs(2);

type DataStream = (StreamKind, RecvStream);

/// Accept host uni streams: video (`preface | VideoHeader | payload | FIN`) is read here,
/// clipboard/file streams go to the session loop after their preface.
async fn video_rx(
    conn: Arc<dyn Connection>,
    tx: mpsc::Sender<Arrived>,
    data: mpsc::Sender<DataStream>,
) {
    let mut set = JoinSet::new();
    let video_slots = Arc::new(tokio::sync::Semaphore::new(MAX_VIDEO_READERS));
    while let Ok(mut s) = conn.accept_uni().await {
        while set.try_join_next().is_some() {}
        // The stream kind is unknown until its preface arrives. Allow room for files and clipboard.
        if set.len() >= MAX_UNI_READERS {
            s.stop(reset_code::VIDEO_DEADLINE);
            continue;
        }
        let (tx, data, video_slots) = (tx.clone(), data.clone(), video_slots.clone());
        set.spawn(async move {
            let mut pre = [0u8; 4];
            let r = tokio::time::timeout(VIDEO_READ_TIMEOUT, s.read_exact(&mut pre)).await;
            if !matches!(r, Ok(Ok(_))) {
                return;
            }
            match rc_proto::parse_preface(pre) {
                Ok(StreamKind::Video) => {
                    let Ok(_slot) = video_slots.try_acquire() else {
                        s.stop(reset_code::VIDEO_DEADLINE);
                        return;
                    };
                    let r = tokio::time::timeout(VIDEO_READ_TIMEOUT, read_video(s)).await;
                    if let Ok(Some(p)) = r {
                        let _ = tx.send((p, Instant::now())).await;
                    }
                }
                Ok(
                    k @ (StreamKind::Clipboard
                    | StreamKind::ClipboardImage
                    | StreamKind::File
                    | StreamKind::Cursor),
                ) => {
                    let _ = data.send((k, s)).await;
                }
                _ => s.stop(reset_code::UNKNOWN_KIND),
            }
        });
    }
}

/// M3 cursor stream -> `out`. A bad message ends the stream (the video keeps going); `out` is
/// cleared when the stream ends.
async fn read_cursor(mut s: RecvStream, out: watch::Sender<Option<CursorState>>) {
    let mut shape = None;
    while let Ok(Some(b)) = rc_proto::read_frame(&mut s, rc_proto::CURSOR_MSG).await {
        let m = rc_proto::decode::<rc_proto::CursorMsg>(&b);
        let Ok(c) = m.and_then(|m| rc_proto::cursor_to_core(&m, shape.as_ref())) else {
            s.stop(reset_code::UNKNOWN_KIND);
            break;
        };
        shape.clone_from(&c.shape);
        out.send_replace(Some(c));
    }
    out.send_replace(None);
}

/// After the Video preface. A bad or reset stream is dropped; the reorder gap then asks for a keyframe.
async fn read_video(mut s: RecvStream) -> Option<EncodedPacket> {
    let mut hb = [0u8; VIDEO_HEADER_LEN];
    s.read_exact(&mut hb).await.ok()?;
    let Ok(h) = VideoHeader::parse(&hb) else {
        s.stop(reset_code::UNKNOWN_KIND);
        return None;
    };
    // Grow with the bytes that actually arrive instead of trusting payload_len (≤ 8 MiB per parse).
    let mut data = Vec::with_capacity((h.payload_len as usize).min(64 * 1024));
    (&mut s)
        .take(u64::from(h.payload_len))
        .read_to_end(&mut data)
        .await
        .ok()?;
    if data.len() != h.payload_len as usize {
        return None;
    }
    if s.read(&mut [0u8; 1]).await.ok()? != 0 {
        return None; // more bytes than payload_len
    }
    Some(EncodedPacket {
        display: h.display,
        codec: rc_proto::codec_from_wire(h.codec.into())?, // parse() checked it
        seq: h.seq,
        config_epoch: h.config_epoch,
        capture_ts_us: h.capture_ts_us,
        keyframe: h.flags & video_flags::KEY != 0,
        width: h.width,
        height: h.height,
        data: Bytes::from(data),
    })
}

/// Consecutive pointer moves collapse into the last one; order against buttons/keys is kept.
fn coalesce(batch: Vec<InputEvent>) -> Vec<InputEvent> {
    let mut out: Vec<InputEvent> = Vec::with_capacity(batch.len());
    for ev in batch {
        if matches!(&ev, InputEvent::Text(t) if t.len() > TEXT_INPUT_BYTES) {
            continue; // the host would reject it as invalid
        }
        if matches!(ev, InputEvent::PointerAbs { .. })
            && let Some(last @ InputEvent::PointerAbs { .. }) = out.last_mut()
        {
            *last = ev;
            continue;
        }
        out.push(ev);
    }
    out
}

/// Input uni stream while INPUT is granted. Events queued during a slow write are coalesced on the next round.
/// `allowed` sender dropped = session over: ReleaseAll, FIN, exit.
async fn input_tx(
    conn: Arc<dyn Connection>,
    mut rx: mpsc::Receiver<InputEvent>,
    mut allowed: watch::Receiver<bool>,
) {
    let mut stream: Option<SendStream> = None;
    let mut seq = 0u64;
    if *allowed.borrow_and_update() {
        stream = open_input(conn.as_ref()).await;
    }
    loop {
        tokio::select! {
            ev = rx.recv() => {
                let Some(ev) = ev else { break };
                let mut batch = vec![ev];
                while let Ok(e) = rx.try_recv() {
                    batch.push(e);
                }
                // a failed write left none while INPUT still holds (the host reset the stream on a
                // revoke whose re-grant merged into one watch update): open a new one
                if stream.is_none() && *allowed.borrow() {
                    stream = open_input(conn.as_ref()).await;
                }
                let Some(s) = stream.as_mut() else { continue }; // no INPUT: discard
                for ev in coalesce(batch) {
                    seq += 1;
                    let m = rc_proto::encode(&rc_proto::input_from_core(&ev, seq));
                    if rc_proto::write_frame(s, &m).await.is_err() {
                        stream = None;
                        break;
                    }
                }
            }
            r = allowed.changed() => {
                if r.is_err() {
                    break;
                }
                if *allowed.borrow_and_update() {
                    if stream.is_none() {
                        stream = open_input(conn.as_ref()).await;
                    }
                } else {
                    close_input(&mut stream, &mut seq).await;
                }
            }
        }
    }
    close_input(&mut stream, &mut seq).await;
}

async fn open_input(conn: &dyn Connection) -> Option<SendStream> {
    let mut s = conn.open_uni().await.ok()?;
    s.set_priority(10);
    s.write_all(&rc_proto::preface(StreamKind::Input))
        .await
        .ok()?;
    Some(s)
}

async fn close_input(stream: &mut Option<SendStream>, seq: &mut u64) {
    if let Some(mut s) = stream.take() {
        *seq += 1;
        let m = rc_proto::encode(&rc_proto::input_from_core(&InputEvent::ReleaseAll, *seq));
        if rc_proto::write_frame(&mut s, &m).await.is_ok() {
            let _ = s.shutdown().await;
        }
    }
}

/// Transfer actions: Control messages to the host, progress to the UI, and staged clipboard files.
async fn flush(
    w: &mut SendStream,
    events: &mpsc::Sender<ViewerEvent>,
    files: &mut Files,
    clip: &mut Option<ClipSync>,
    clip_in_guard: &mut Option<(u64, rc_transfer::ClipGuard)>,
    (perms, clip_recv): (Permissions, bool),
    a: Vec<Action>,
) -> Result<(), CloseReason> {
    let mut actions = std::collections::VecDeque::from(a);
    while let Some(a) = actions.pop_front() {
        match a {
            Action::Validated(b) => {
                actions.extend(files.receive_clip_manifest(*b));
            }
            Action::Send(b) => send(w, b).await?,
            Action::CancelledQueued(rows) => {
                for i in rows {
                    let _ = events.send(ViewerEvent::Transfer(i)).await;
                }
            }
            Action::Changed(i) => {
                let _ = events.send(ViewerEvent::Transfer(i)).await;
            }
            Action::DropUnavailable => {
                let _ = events
                    .send(ViewerEvent::HostNotice {
                        code: rc_proto::notice_code::DROP_UNAVAILABLE,
                        text: "Screen drop unavailable.".into(),
                    })
                    .await;
            }
            Action::SessionFileLimit => {
                let _ = events
                    .send(ViewerEvent::Notice(
                        "This session has reached its file transfer limit.".into(),
                    ))
                    .await;
            }
            Action::ClipSkipped(reason) => {
                let _ = events.send(ViewerEvent::ClipFilesSkipped(reason)).await;
            }
            Action::ClipOverLimit => {
                let _ = events.send(ViewerEvent::ClipFilesOverLimit).await;
            }
            Action::ClipProgress(b) => report_clip(events, &b, None).await,
            Action::ClipBatch(mut b) => {
                use rc_core::ClipboardFileFailure as Failure;
                let mut failure = (b.state == TransferState::Failed).then_some(Failure::Transfer);
                if b.direction == DataDirection::HostToViewer {
                    let guard = if b.state.is_final()
                        && clip_in_guard.as_ref().is_some_and(|(s, _)| *s == b.seq)
                    {
                        clip_in_guard.take().map(|(_, guard)| guard)
                    } else {
                        None
                    };
                    if b.state == TransferState::Done {
                        let need =
                            Permissions::CLIP_HOST_TO_VIEWER | Permissions::FILE_HOST_TO_VIEWER;
                        let unchanged = match (&guard, clip.as_ref()) {
                            (Some(g), Some(c)) => c.guard_intact(g, true).await,
                            _ => false,
                        };
                        failure = if !perms.contains(need) || !clip_recv || !unchanged {
                            Some(Failure::ClipboardChanged)
                        } else if clip
                            .as_mut()
                            .expect("guard checked")
                            .apply(Clip::Files(std::mem::take(&mut b.staged_roots)))
                            .await
                        {
                            None
                        } else {
                            Some(Failure::Publish)
                        };
                        if let Some(stage) = &b.stage_dir {
                            if failure.is_none() {
                                files.commit_stage(stage).await;
                            } else {
                                files.discard_stage(stage);
                            }
                        }
                    }
                }
                report_clip(events, &b, failure).await;
            }
        }
    }
    Ok(())
}

async fn report_clip(
    events: &mpsc::Sender<ViewerEvent>,
    batch: &rc_transfer::ClipBatchInfo,
    failure: Option<rc_core::ClipboardFileFailure>,
) {
    if batch.drop_at.is_some() {
        return;
    }
    let state = if failure.is_some() {
        TransferState::Failed
    } else {
        batch.state
    };
    let _ = events
        .send(ViewerEvent::ClipboardFiles(rc_core::ClipboardFileStatus {
            seq: batch.seq,
            direction: batch.direction,
            roots: batch.roots,
            bytes: batch.bytes,
            done: if batch.state == TransferState::Done {
                batch.bytes
            } else {
                batch.done
            },
            state,
            failure,
        }))
        .await;
}

/// Clipboard streams read at once (text 1 MiB, image 16 MiB each); more are stopped.
const CLIP_READERS: usize = 2;

/// After the grant: control loop + video/decode + input + Ping + feedback + clipboard/files.
#[allow(clippy::too_many_arguments)] // the session's parts, each moved in once
async fn active(
    conn: &Arc<dyn Connection>,
    mut w: SendStream,
    mut r: RecvStream,
    mut perms: Permissions,
    mut requested: Permissions,
    decoder: Box<dyn VideoDecoder>,
    side: ViewerSide,
    transfer: rc_transfer::TransferConfig,
    clip_image: bool,
    clip_files: bool,
    transfer_limits_v2: bool,
    (screen_drop, drop_only): (bool, bool),
    mut audio: audio::Audio,
) -> CloseReason {
    let ViewerSide {
        frames,
        input,
        mut commands,
        mut clipboard_sync,
        cancel_rejected: _,
        events,
        stats,
        cursor,
    } = side;
    let mut cursor_task: Option<tokio::task::AbortHandle> = None;
    let broken = Arc::new(AtomicBool::new(false));
    let Ok((dec_tx, mut dec_rx)) = spawn_decoder(decoder, frames, broken.clone()) else {
        return CloseReason::LocalClose;
    };
    let mut tasks = JoinSet::new();
    if audio.supported {
        tasks.spawn(audio.receive_task(conn.clone()));
    }
    if perms.contains(Permissions::AUDIO) {
        audio.start();
    }
    let mut audio_tick = tokio::time::interval(Duration::from_millis(50));
    audio_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let (ctl_tx, mut ctl_rx) = mpsc::channel(32);
    tasks.spawn(async move {
        loop {
            let m = read_ctl(&mut r, CONTROL_MSG).await;
            let end = m.is_err();
            if ctl_tx.send(m).await.is_err() || end {
                break;
            }
        }
    });
    let (vid_tx, mut vid_rx) = mpsc::channel(DECODE_QUEUE);
    let (data_tx, mut data_rx) = mpsc::channel::<DataStream>(4);
    tasks.spawn(video_rx(conn.clone(), vid_tx, data_tx));
    let (send_off, recv_off) = (transfer.clip_send_off, transfer.clip_recv_off);
    let mut files = Files::new(conn.clone(), false, transfer.receive_dir)
        .with_clip_dir(transfer.clip_dir)
        .with_clip_progress();
    files.set_transfer_limits_v2(transfer_limits_v2);
    let mut file_rx = files.updates();
    let mut clip = transfer.clipboard.map(|c| {
        let mut c = ClipSync::new(c);
        c.images = clip_image;
        c.files = clip_files;
        c
    });
    // local toggles; only granted directions ever sync. clip_live = baseline taken.
    let (mut clip_send, mut clip_recv, mut clip_live) = (!send_off, !recv_off, false);
    let mut pending_image = None;
    let mut next_image = Instant::now();
    let mut clip_in_guard: Option<(u64, rc_transfer::ClipGuard)> = None;
    // the one viewer → host clipboard send in flight; aborted when the grant or the toggle goes
    let mut clip_sending: Option<tokio::task::AbortHandle> = None;
    let (clip_tx, mut clip_rx) = mpsc::channel::<Option<(u64, Clip)>>(2);
    let clip_readers = Arc::new(tokio::sync::Semaphore::new(CLIP_READERS));
    let mut clip_tick = tokio::time::interval(CLIP_POLL);
    let (allow_tx, allow_rx) = watch::channel(perms.contains(Permissions::INPUT));
    let mut input_task = tokio::spawn(input_tx(conn.clone(), input, allow_rx));

    let start = Instant::now();
    let mut reorder = Reorder::new();
    let mut ping = tokio::time::interval(PING_INTERVAL);
    let mut fb = tokio::time::interval(FEEDBACK_INTERVAL);
    let (mut ping_id, mut ping_sent) = (0u64, None::<(u64, Instant)>);
    let mut queued_paths = std::collections::VecDeque::new();
    let mut last_rx = Instant::now();
    let mut last_key_req: Option<Instant> = None;
    let mut st = ViewerStats {
        path: Some(conn.stats().path),
        ..Default::default()
    };
    // per feedback interval
    let (mut frames_n, mut bytes_n, mut dec_us_sum, mut queue_us_max, mut last_seq, mut drop_n) =
        (0u32, 0u64, 0u64, 0u32, 0u64, 0u32);
    let mut last_fb = Instant::now();

    let reason = loop {
        let settings = *clipboard_sync.borrow_and_update();
        if let Some((send, receive)) = settings
            && (send, receive) != (clip_send, clip_recv)
        {
            if send && !clip_send {
                clip_live = false; // what was copied while off stays here
            }
            let mut actions = Vec::new();
            if !send {
                if let Some(t) = clip_sending.take() {
                    t.abort();
                }
                actions.extend(files.cancel_clip_out());
            }
            if !receive {
                pending_image = None;
                clip_in_guard = None;
                actions.extend(files.abandon_clip_in());
            }
            (clip_send, clip_recv) = (send, receive);
            if let Err(why) = flush(
                &mut w,
                &events,
                &mut files,
                &mut clip,
                &mut clip_in_guard,
                (perms, clip_recv),
                actions,
            )
            .await
            {
                break why;
            }
            continue;
        }

        let mut out = Out::default();
        let deadline = reorder.deadline();
        let clip_deadline = files.clip_in_deadline();
        let mut want_key = false;
        tokio::select! {
            Ok(()) = clipboard_sync.changed() => continue,
            _ = audio_tick.tick(), if audio.pending() => {
                if let Some(body) = audio.poll(&events) {
                    let _ = send(&mut w, body).await;
                }
            }

            () = reap_finished(&mut tasks), if !tasks.is_empty() => {}
            m = ctl_rx.recv() => {
                let body = match m {
                    Some(Ok((_, b))) => b,
                    Some(Err(CloseReason::Network)) | None => break net_reason(conn.as_ref()).await,
                    Some(Err(e)) => break e,
                };
                last_rx = Instant::now();
                let chunked = matches!(body, Some(Body::ClipboardDirs(_)));
                let body = if let Some(Body::ClipboardDirs(chunk)) = body {
                    if !clip_files { break CloseReason::ProtocolError; }
                    let need = Permissions::CLIP_HOST_TO_VIEWER | Permissions::FILE_HOST_TO_VIEWER;
                    let may = perms.contains(need) && clip_recv && clip.as_mut().is_some_and(|c| chunk.offset != 0 || c.admit_batch(chunk.seq, Instant::now().into_std()));
                    if may && chunk.offset == 0 { pending_image = None; }
                    match files.clip_dirs(chunk, may) {
                        Ok(Some(manifest)) => Some(Body::ClipboardFiles(manifest)),
                        Ok(None) => continue,
                        Err(_) => break CloseReason::ProtocolError,
                    }
                } else { body };
                let r = match body {
                    None => Ok(()), // unknown message from a newer host
                    Some(Body::Ping(p)) => send(&mut w, Body::Pong(rc_proto::Pong { id: p.id, t_us: p.t_us })).await,
                    Some(Body::Pong(p)) => {
                        if let Some((_, t)) = ping_sent.filter(|s| s.0 == p.id) {
                            st.rtt = t.elapsed();
                        }
                        Ok(())
                    }
                    Some(Body::PermissionChange(c)) => {
                        // never more than we asked for (initial want + later requests)
                        let p = sound_permissions(rc_proto::perms_from_wire(c.permissions) & requested, audio.supported);
                        if perms.contains(Permissions::AUDIO) && !p.contains(Permissions::AUDIO) {
                            audio.stop();
                            audio.report(&events, rc_core::SoundStatus::Stopped);
                        } else if p.contains(Permissions::AUDIO) && !perms.contains(Permissions::AUDIO) {
                            audio.report(&events, rc_core::SoundStatus::Ready);
                            audio.start();
                        }
                        allow_tx.send_replace(p.contains(Permissions::INPUT));
                        let lost = perms.difference(p);
                        perms = p;
                        let mut a = vec![];
                        if lost.contains(Permissions::CLIP_VIEWER_TO_HOST) {
                            clip_live = false;
                            if let Some(t) = clip_sending.take() {
                                t.abort();
                            }
                            a.extend(files.cancel_clip_out());
                        }
                        if lost.contains(Permissions::CLIP_HOST_TO_VIEWER) {
                            pending_image = None;
                            clip_in_guard = None;
                            a.extend(files.abandon_clip_in());
                        }
                        if lost.contains(Permissions::FILE_VIEWER_TO_HOST) {
                            let discarded = std::mem::take(&mut queued_paths);
                            tokio::task::spawn_blocking(move || drop(discarded));
                            a.extend(files.cancel_all(true));
                        }
                        if lost.contains(Permissions::FILE_HOST_TO_VIEWER) {
                            clip_in_guard = None;
                            a.extend(files.cancel_all(false));
                        }
                        let _ = events.send(ViewerEvent::PermissionsChanged(p)).await;
                        flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await
                    }
                    Some(Body::ClipboardFiles(cf)) => {
                        if !clip_files || cf.drop_at.is_some() {
                            Err(CloseReason::ProtocolError)
                        } else {
                            let need = Permissions::CLIP_HOST_TO_VIEWER | Permissions::FILE_HOST_TO_VIEWER;
                            if !perms.contains(need) || !clip_recv || clip.is_none() {
                                Ok(())
                            } else {
                                if !chunked && !clip.as_mut().expect("checked").admit_batch(cf.seq, Instant::now().into_std()) {
                                    Ok(())
                                } else {
                                    pending_image = None;
                                    let a = if let Some(g) = clip.as_ref().expect("checked").capture_guard().await {
                                        clip_in_guard = Some((cf.seq,g));
                                        files.validate_manifest(cf)
                                    } else {files.abandon_clip_in()};
                                    flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await

                                }
                            }
                        }
                    }
                    Some(Body::ClipboardFilesCancel(c)) => {
                        if !clip_files {
                            Err(CloseReason::ProtocolError)
                        } else {
                            let a = files.on_control(&Body::ClipboardFilesCancel(c), false);
                            flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await
                        }
                    }
                    Some(Body::FileOffer(o)) if o.clip_seq != 0 => {
                        if !clip_files {
                            Err(CloseReason::ProtocolError)
                        } else {
                            let need = Permissions::CLIP_HOST_TO_VIEWER | Permissions::FILE_HOST_TO_VIEWER;
                            let may = perms.contains(need) && clip_recv && clip.is_some();
                            let a = files.on_control(&Body::FileOffer(o), may);
                            flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await
                        }
                    }
                    Some(b @ Body::FileOffer(_)) => {
                        let a = files.on_control(&b, perms.contains(Permissions::FILE_HOST_TO_VIEWER));
                        flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await
                    }
                    Some(b @ (Body::FileAccept(_) | Body::FileCancel(_) | Body::FileDone(_))) => {
                        let a = files.on_control(&b, false);
                        flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await
                    }
                    Some(Body::DisplayList(d)) => {
                        let ds = d.displays.iter().map(rc_proto::display_to_core).collect::<Result<Vec<_>, _>>();
                        match ds {
                            Ok(ds) if ds.len() <= MAX_DISPLAYS => {
                                let _ = events.send(ViewerEvent::DisplaysChanged(ds)).await;
                                Ok(())
                            }
                            _ => Err(CloseReason::ProtocolError),
                        }
                    }
                    Some(Body::ServiceDesktop(state)) => {
                        let _ = events.send(ViewerEvent::ServiceDesktop { normal: state.normal }).await;
                        Ok(())
                    }
                    Some(Body::AudioState(state)) if audio.supported => {
                        audio.on_state(state, &events);
                        Ok(())
                    }
                    Some(Body::AudioState(_)) => Ok(()),
                    Some(Body::Notice(n)) => {
                        let ev = if n.code == rc_proto::notice_code::NO_DISPLAY {
                            ViewerEvent::NoDisplay // shown in the viewer's own language
                        } else {
                            let text = rc_proto::sanitize_text(&n.text, rc_proto::limits::NOTICE_CHARS);
                            ViewerEvent::HostNotice { code: n.code, text }
                        };
                        let _ = events.send(ev).await;
                        Ok(())
                    }
                    Some(_) => Err(CloseReason::ProtocolError),
                };
                if let Err(e) = r {
                    break e;
                }
            }
            Some((kind, mut s)) = data_rx.recv() => match kind {
                // file data comes only for a host-to-viewer transfer: never without its grant
                StreamKind::File if perms.contains(Permissions::FILE_HOST_TO_VIEWER) => {
                    files.on_stream(s)
                }
                StreamKind::File => s.stop(reset_code::UNKNOWN_KIND),
                // one per video run; a newer one replaces the old
                StreamKind::Cursor if perms.contains(Permissions::VIEW) => {
                    if let Some(t) = cursor_task.take() {
                        t.abort();
                    }
                    cursor_task = Some(tasks.spawn(read_cursor(s, cursor.clone())));
                }
                StreamKind::Cursor => s.stop(reset_code::UNKNOWN_KIND),
                StreamKind::ClipboardImage if !clip_image => break CloseReason::ProtocolError,
                _ => {
                    let take = perms.contains(Permissions::CLIP_HOST_TO_VIEWER) && clip_recv && clip.is_some();
                    match clip_readers.clone().try_acquire_owned() {
                        Ok(slot) if take => {
                            let tx = clip_tx.clone();
                            tasks.spawn(async move {
                                let t = rc_transfer::read_clip(kind, s).await;
                                drop(slot);
                                let _ = tx.send(t).await;
                            });
                        }
                        _ => s.stop(reset_code::UNKNOWN_KIND),
                    }
                }
            },
            Some(t) = clip_rx.recv() => {
                // re-checked: the grant or the toggle may have changed while it was read
                if let (Some((seq, t)), Some(c)) = (t, clip.as_mut())
                    && perms.contains(Permissions::CLIP_HOST_TO_VIEWER)
                    && clip_recv
                    && c.fresh(seq) // a late image overtaken by a newer text is dropped
                {
                    clip_in_guard = None;
                    let a = files.abandon_clip_in();
                    if let Err(e) = flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await {
                        break e;
                    }
                    if matches!(t, Clip::Png(_)) {
                        pending_image = Some(t);
                    } else if let Some(c) = clip.as_mut() {
                        pending_image = None;
                        c.apply(t).await;
                    }
                }
            }
            () = sleep_until(next_image), if pending_image.is_some() => {
                if let (Some(image), Some(c)) = (pending_image.take(), clip.as_mut()) {
                    c.apply(image).await;
                    next_image = Instant::now() + CLIP_IN_MIN_INTERVAL;
                }
            }
            _ = clip_tick.tick(), if !drop_only && clip.is_some() && ((clip_send && perms.contains(Permissions::CLIP_VIEWER_TO_HOST)) || files.has_clip_in()) => {
                let sending_on = clip_send
                    && clipboard_sync.borrow().is_none_or(|(send, _)| send)
                    && perms.contains(Permissions::CLIP_VIEWER_TO_HOST);
                let mut actions = Vec::new();
                if !sending_on {
                    if let (Some((_, g)), Some(c)) = (&clip_in_guard, clip.as_ref())
                        && !c.guard_intact(g, false).await
                    {
                        clip_in_guard = None;
                        actions = files.abandon_clip_in();
                    }
                } else if let Some(c) = clip.as_mut() {
                    if !clip_live {
                        c.baseline().await;
                        clip_live = true;
                    } else {
                        let guard_broken = match (files.has_clip_in(), &clip_in_guard) {
                            (true, Some((_, g))) => !c.guard_intact(g, false).await,
                            _ => false,
                        };
                        if clip_sending.as_ref().is_some_and(|t| !t.is_finished()) {
                            if guard_broken {
                                clip_in_guard = None;
                                actions = files.abandon_clip_in();
                            }
                        } else if !files.has_outgoing_drop()
                            && let Some(t) = c.poll().await
                            && clipboard_sync.borrow().is_none_or(|(send, _)| send)
                        {
                            pending_image = None;
                            clip_in_guard = None;
                            actions = files.abandon_clip_in();
                            match t {
                                Clip::Files(paths) => {
                                    if clip_files && perms.contains(Permissions::FILE_VIEWER_TO_HOST) {
                                        let seq = c.next_seq();
                                        actions.extend(files.offer_clip(seq, paths));
                                    } else {
                                        actions.extend(files.cancel_clip_out());
                                    }
                                }
                                t @ (Clip::Text(_) | Clip::Png(_)) => {
                                    actions.extend(files.cancel_clip_out());
                                    let (conn, seq) = (conn.clone(), c.next_seq());
                                    let mut sync = clipboard_sync.clone();
                                    clip_sending = Some(tasks.spawn(async move {
                                        tokio::select! {
                                            biased;
                                            _ = sync.wait_for(|settings| settings.is_some_and(|(send, _)| !send)) => {}
                                            _ = rc_transfer::send_clip(&*conn, seq, t) => {}
                                        }
                                    }));
                                }
                            }
                        } else if guard_broken {
                            clip_in_guard = None;
                            actions = files.abandon_clip_in();
                        }
                    }
                }
                if !actions.is_empty()
                    && let Err(e) = flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), actions).await
                {
                    break e;
                }
            }
            Some(u) = file_rx.recv() => {
                let a = files.on_update(u);
                if let Err(e) = flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await {
                    break e;
                }
            }
            Some((p, t)) = vid_rx.recv() => {
                bytes_n += p.data.len() as u64;
                reorder.push(p, t, Instant::now(), &mut out);
            }
            Some(d) = dec_rx.recv() => match d {
                DecOut::Decoded { seq, decode_us, queue_us } => {
                    frames_n += 1;
                    dec_us_sum += u64::from(decode_us);
                    queue_us_max = queue_us_max.max(queue_us);
                    last_seq = last_seq.max(seq);
                }
                DecOut::NeedKey => {
                    drop_n += 1;
                    want_key = true;
                }
            },
            c = commands.recv() => {
                let r = match c {
                    None | Some(ViewerCommand::Close) => {
                        break CloseReason::LocalClose;
                    }
                    Some(ViewerCommand::ReturnToApp) => Ok(()), // handled by the app's session relay
                    Some(ViewerCommand::SelectDisplay(d)) => {
                        send(&mut w, Body::SelectDisplay(rc_proto::SelectDisplay { display: d.into() })).await
                    }
                    Some(ViewerCommand::SetQuality(q)) => {
                        let prefs = rc_proto::VideoPrefs { max_width: MAX_WIDTH, max_height: MAX_HEIGHT, max_fps: MAX_FPS, quality: q as u32 };
                        send(&mut w, Body::VideoPrefs(prefs)).await
                    }
                    Some(ViewerCommand::RequestPermissions(p)) => {
                        let mut p = p;
                        if !audio.supported || !(p | perms).contains(Permissions::VIEW) {
                            p.remove(Permissions::AUDIO);
                        }
                        requested = (requested | p).normalize();
                        if p.is_empty() {
                            Ok(())
                        } else {
                            send(&mut w, Body::PermissionRequest(rc_proto::PermissionRequest { permissions: p.bits() })).await
                        }
                    }
                    Some(ViewerCommand::SetSound { preferences, retry }) => {
                        if let Some(body) = audio.update(preferences, perms.contains(Permissions::AUDIO), retry) {
                            let _ = send(&mut w, body).await;
                        }
                        Ok(())
                    }
                    // an offer without the grant would be a violation at the host: never sent
                    Some(ViewerCommand::DropFiles { paths, at }) => {
                        let mut actions = Vec::new();
                        if rc_core::DropPoint::supported(screen_drop, perms, clip_send) && let Some(c) = clip.as_mut() {
                            let seq = c.next_seq();
                            actions.extend(files.offer_drop(seq, paths, at));
                        } else if drop_only {
                            actions.push(Action::DropUnavailable);
                        } else if perms.contains(Permissions::FILE_VIEWER_TO_HOST) {
                            // A permission change between hit testing and this command can route a
                            // whole desktop gesture here. Yield to control and input between files.
                            if !queue_paths(&mut queued_paths, paths) {
                                actions.push(Action::DropUnavailable);
                            }
                        }
                        flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), actions).await
                    }
                    Some(ViewerCommand::SendFile(_) | ViewerCommand::SendFiles(_)) if drop_only => {
                        flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), vec![Action::DropUnavailable]).await
                    }
                    Some(ViewerCommand::SendFile(path)) if perms.contains(Permissions::FILE_VIEWER_TO_HOST) => {
                        let a = files.offer(path);
                        flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await
                    }
                    Some(ViewerCommand::SendFiles(paths)) if perms.contains(Permissions::FILE_VIEWER_TO_HOST) => {
                        if queue_paths(&mut queued_paths, paths) {
                            Ok(())
                        } else {
                            flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), vec![Action::SessionFileLimit]).await
                        }
                    }
                    Some(ViewerCommand::SendFile(_) | ViewerCommand::SendFiles(_)) => Ok(()),
                    Some(ViewerCommand::CancelClipboardFiles { direction, seq }) => {
                        let a = files.cancel_clip_batch(direction, seq);
                        flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await
                    }
                    Some(ViewerCommand::CancelTransfer(id)) => {
                        let a = files.cancel(id);
                        flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await
                    }
                    // only offered after SecureDesktop; the host ends a session not granted it
                    Some(ViewerCommand::SecureAttention) => {
                        send(&mut w, Body::SecureAttention(rc_proto::SecureAttention {})).await
                    }
                };
                if let Err(e) = r {
                    break e;
                }
            }
            () = std::future::ready(()), if !queued_paths.is_empty() => {
                let a = files.offer(queued_paths.pop_front().expect("nonempty file selection"));
                if let Err(why) = flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await {
                    break why;
                }
            }
            () = sleep_until(clip_deadline.unwrap_or(last_rx)), if clip_deadline.is_some() => {
                let a = files.on_clip_in_timeout();
                if let Err(e) = flush(&mut w, &events, &mut files, &mut clip, &mut clip_in_guard, (perms, clip_recv), a).await {
                    break e;
                }
            }
            () = sleep_until(deadline.unwrap_or(last_rx)), if deadline.is_some() => {
                reorder.tick(Instant::now(), &mut out);
            }
            _ = ping.tick() => {
                ping_id += 1;
                ping_sent = Some((ping_id, Instant::now()));
                let t_us = start.elapsed().as_micros() as u64;
                if let Err(e) = send(&mut w, Body::Ping(rc_proto::Ping { id: ping_id, t_us })).await {
                    break e;
                }
            }
            _ = fb.tick() => {
                let secs = last_fb.elapsed().as_secs_f32().max(0.001);
                last_fb = Instant::now();
                let dropped = drop_n.saturating_add(std::mem::take(&mut reorder.dropped));
                let decode_us = if frames_n > 0 { (dec_us_sum / u64::from(frames_n)) as u32 } else { 0 };
                let fbm = rc_proto::VideoFeedback { last_seq, decode_us, dropped, queue_ms: queue_us_max / 1000 };
                st.fps = frames_n as f32 / secs;
                st.bitrate_bps = (bytes_n as f32 * 8.0 / secs) as u32;
                st.decode_us = decode_us;
                st.dropped = st.dropped.saturating_add(dropped);
                st.path = Some(conn.stats().path);
                stats.send_replace(st.clone());
                (frames_n, bytes_n, dec_us_sum, queue_us_max, drop_n) = (0, 0, 0, 0, 0);
                if let Err(e) = send(&mut w, Body::VideoFeedback(fbm)).await {
                    break e;
                }
            }
            () = sleep_until(last_rx + PEER_TIMEOUT) => break CloseReason::Timeout,
        }
        for (p, t) in out.ready {
            if dec_tx.try_send((p, t)).is_err() {
                broken.store(true, Ordering::Release);
                drop_n += 1;
                want_key = true;
            }
        }
        want_key |= out.want_key;
        if want_key && last_key_req.is_none_or(|t| t.elapsed() >= KEYFRAME_REQ_MIN_INTERVAL) {
            last_key_req = Some(Instant::now());
            if let Err(e) = send(&mut w, Body::RequestKeyframe(rc_proto::RequestKeyframe {})).await
            {
                break e;
            }
        }
    };

    audio.stop();
    // ReleaseAll + FIN on the input stream before the connection goes away
    drop(allow_tx);
    let grace = if reason == CloseReason::LocalClose {
        Duration::from_millis(150)
    } else {
        CLOSE_GRACE
    };
    let _ = timeout(grace, &mut input_task).await;
    input_task.abort();
    if reason == CloseReason::LocalClose {
        let _ = send(
            &mut w,
            Body::Bye(Bye {
                reason: ByeReason::Unspecified as i32,
                retry_after_ms: 0,
            }),
        )
        .await;
    }
    let _ = w.shutdown().await;
    tasks.abort_all();
    reason
}

fn queue_paths(
    queue: &mut std::collections::VecDeque<std::path::PathBuf>,
    paths: Vec<std::path::PathBuf>,
) -> bool {
    if queue.len().saturating_add(paths.len()) > rc_proto::limits::FOLDER_MAX_FILES as usize {
        return false;
    }
    queue.extend(paths);
    true
}

/// Wait for a session task and discard any other completions already queued.
async fn reap_finished(tasks: &mut JoinSet<()>) {
    tasks.join_next().await;
    while tasks.try_join_next().is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batches_larger_than_the_command_queue_keep_every_file() {
        let mut queue = std::collections::VecDeque::new();
        let paths: Vec<_> = (0..64)
            .map(|i| std::path::PathBuf::from(i.to_string()))
            .collect();
        assert!(queue_paths(&mut queue, paths.clone()));
        assert!(queue_paths(&mut queue, paths.clone()));
        assert_eq!(
            queue.into_iter().collect::<Vec<_>>(),
            [paths.clone(), paths].concat()
        );
    }

    #[tokio::test]
    async fn reaps_short_lived_tasks_while_session_readers_stay_active() {
        let mut tasks = JoinSet::new();
        tasks.spawn(std::future::pending());
        for _ in 0..100 {
            tasks.spawn(async {});
        }
        while tasks.len() > 1 {
            reap_finished(&mut tasks).await;
        }
        assert_eq!(tasks.len(), 1);
    }

    #[test]
    fn unattended_offers_tailscale_and_never_falls_back_to_otp() {
        let p = AuthMethod::PinnedPassword as i32;
        let t = AuthMethod::PinnedTailnet as i32;
        let tn = AuthMethod::Tailnet as i32;
        let host = Some(DeviceId([1; 32]));
        assert_eq!(offered_methods(host, true, true, false), vec![t, p, tn]);
        assert_eq!(
            offered_methods(host, true, false, false),
            vec![t, tn],
            "no password: Tailscale only"
        );
        assert_eq!(
            offered_methods(host, false, true, false),
            vec![AuthMethod::Pinned as i32, AuthMethod::Otp as i32, tn]
        );
        assert_eq!(
            offered_methods(None, false, true, false),
            vec![AuthMethod::Otp as i32]
        );
    }

    /// B11-TAILACL: Tailnet (no secret) is added when allowed; Otp only with an OTP typed.
    #[test]
    fn tailnet_rule_is_offered_and_otp_only_with_a_code() {
        let (o, pi, tn) = (
            AuthMethod::Otp as i32,
            AuthMethod::Pinned as i32,
            AuthMethod::Tailnet as i32,
        );
        let host = Some(DeviceId([1; 32]));
        assert_eq!(offered_methods(host, false, false, true), vec![pi, tn]);
        assert_eq!(offered_methods(host, false, true, true), vec![pi, o, tn]);
        assert_eq!(offered_methods(None, false, false, true), vec![tn]);
        // review fix: an unknown host with an OTP typed gets the OTP only (no downgrade)
        assert_eq!(offered_methods(None, false, true, true), vec![o]);
        assert_eq!(offered_methods(None, false, true, false), vec![o]);
        // an expected host: its key is checked by the transport, whatever the dial
        assert_eq!(offered_methods(host, false, false, false), vec![pi, tn]);
        assert_eq!(
            offered_methods(None, false, false, false),
            Vec::<i32>::new()
        );
        assert_eq!(
            offered_methods(host, true, false, true),
            vec![AuthMethod::PinnedTailnet as i32, tn]
        );
        assert!(offered_methods(host, true, true, true).len() <= 4);
    }

    #[test]
    fn service_host_is_empty_or_32_bytes() {
        assert_eq!(service_host(&[]), Ok(None));
        assert_eq!(service_host(&[3; 31]), Err(CloseReason::ProtocolError));
        assert_eq!(service_host(&[3; 32]), Ok(Some(DeviceId([3; 32]))));
        assert_eq!(service_host(&[3; 33]), Err(CloseReason::ProtocolError));
    }
}
