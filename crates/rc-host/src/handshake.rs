//! Pre-auth: ClientHello checks, rate limit, SPAKE2 OTP (plan §4.3 steps 1–6). Owner: H1.
//! M4: PinnedPassword (pin AND OPAQUE AND local enablement, persistent lockout). Owner: M4-UNAT.

use crate::session::{Ctrl, recv, send};
use crate::{Shared, random};
use rc_auth::{EXPORTER_LABEL, HostOtp, HostPassword, LimitKey, OtpLease, Transcript};
use rc_core::{
    AuditEvent, AuthKind, CloseReason, Codec, Connection, KeyCheck, LOCK_MS, PathKind, Permissions,
    TailnetGrant, TailnetMode, UnattendedLock,
};
use rc_proto::control::Body;
use rc_proto::{AuthMethod, PROTO_VERSION, SERVICE_CHECK_VERSION, StreamKind, limits};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use zeroize::Zeroizing;

#[derive(Clone)]
pub(crate) struct Hello {
    pub want: Permissions,
    pub opus_v1: bool,
    pub known: bool,
    pub label: String,
    /// PinnedPassword succeeded: no consent prompt (nobody may be at the host).
    pub unattended: bool,
    /// `Shared::unattended_gen` before the record was read: a later change ends the session.
    pub unattended_gen: u64,
    pub access_gen: u64,
    pub rules_gen: u64,
    /// §12 #11: unattended under "Require Tailscale": the session ends if it leaves the tailnet.
    pub tailnet_bound: bool,
    /// B10-VP9: the codec picked for this viewer (pre-auth, from ClientHello.codecs).
    pub codec: Codec,
    /// The viewer takes clipboard images (ClientHello.clip_image).
    pub clip_image: bool,
    /// The viewer syncs clipboard file lists (ClientHello.clip_files).
    pub clip_files: bool,
    pub transfer_limits_v2: bool,
    pub screen_drop: bool,
    pub preferred_display: Option<rc_core::DisplayGeometry>,
    pub initial_quality: u32,
    /// B11-TAILACL: the Tailscale access rule that let this connection in without an OTP.
    pub rule: Option<TailnetGrant>,
    /// B11-TAILACL: an "Allow" rule's node has another key bound: asked, and a grant binds this
    /// viewer's key in its place.
    pub rebind: bool,
    pub first_key: bool,
}

impl Hello {
    /// B11-TAILACL: admitted by an "Allow without asking" rule: no prompt, its permissions.
    pub fn allowed(&self) -> Option<Permissions> {
        self.rule
            .filter(|g| g.mode == TailnetMode::Allow)
            .map(|g| g.permissions)
    }

    pub fn rule_still_allows(&self, sh: &Shared, conn: &dyn Connection) -> bool {
        self.rule.is_none_or(|rule| {
            rule.mode != TailnetMode::Allow
                || tailnet_rule(sh, conn).is_some_and(|(current, check)| {
                    current == rule
                        && (check == KeyCheck::Keep || self.first_key && check == KeyCheck::First)
                })
        })
    }
    pub fn recheck_first_key(
        &mut self,
        sh: &Shared,
        conn: &dyn Connection,
        reserved: bool,
    ) -> Result<(), CloseReason> {
        let (mut current, check) = tailnet_rule(sh, conn).ok_or(CloseReason::Policy)?;
        if check != KeyCheck::Replace && self.rule != Some(current) {
            return Err(CloseReason::Policy);
        }
        if !reserved || check == KeyCheck::Replace {
            if crate::session::node_key(conn)
                .is_some_and(|key| crate::session::deny_wait(sh, &key).is_err())
                || (self.known
                    && crate::session::deny_wait(
                        sh,
                        &crate::session::DenyKey::Device(conn.peer().device_id),
                    )
                    .is_err())
            {
                return Err(CloseReason::Policy);
            }
            current.mode = TailnetMode::Ask;
            self.rule = Some(current);
            self.rebind = check == KeyCheck::Replace;
        }
        self.first_key = reserved && check == KeyCheck::First;
        Ok(())
    }
}

/// B11-TAILACL: the rule for this connection, if one removes the OTP. Only on the tailnet path
/// with an identity from the host's own whois at accept (none = whois failed); an unreadable
/// rules file = no rule (fail closed). "Allow" without asking only for the key bound to the
/// node; another key is asked.
fn tailnet_rule(sh: &Shared, conn: &dyn Connection) -> Option<(TailnetGrant, KeyCheck)> {
    let id = conn.peer().tailnet.as_ref()?;
    if conn.stats().path != PathKind::Tailnet {
        return None;
    }
    sh.tailnet_rules
        .rules()
        .ok()?
        .decide_key(id, &conn.peer().device_id)
}

fn silent_rule(rule: Option<(TailnetGrant, KeyCheck)>) -> Option<(TailnetGrant, KeyCheck)> {
    rule.filter(|(g, check)| g.mode == TailnetMode::Allow && *check == KeyCheck::Keep)
}

pub(crate) fn has_bound_allow_rule(sh: &Shared, conn: &dyn Connection) -> bool {
    silent_rule(tailnet_rule(sh, conn)).is_some()
}

/// §12 #11: the connection is on the tailnet now and the host's own whois (rc-tailnet `confirm`
/// at accept, observed address only) named `login`. A whois failure leaves no identity = false.
pub(crate) fn on_tailnet(conn: &dyn Connection, login: &str) -> bool {
    conn.stats().path == PathKind::Tailnet
        && conn
            .peer()
            .tailnet
            .as_ref()
            .is_some_and(|t| t.login_name == login)
}

/// An auth attempt in flight: if the handshake ends without success, `finish(.., false)`.
pub(crate) enum Lease {
    Otp(OtpLease, u64),
    /// Already counted as a failure in the persistent lockout at this unix ms; success takes
    /// back that one entry only.
    Password(u64, PasswordAttempt),
}

pub(crate) struct PasswordAttempt {
    active: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<rc_core::DeviceId>>>,
    peer: rc_core::DeviceId,
}

impl Drop for PasswordAttempt {
    fn drop(&mut self) {
        crate::lock(&self.active).remove(&self.peer);
    }
}

pub(crate) enum Outcome {
    Session(Hello),
    Checked,
}

/// Runs under HANDSHAKE_TIMEOUT. `ctrl` and `lease` live outside so the caller can answer and
/// count the failure when the timeout drops this future.
pub(crate) async fn run(
    sh: &Arc<Shared>,
    conn: &Arc<dyn Connection>,
    ctrl: &mut Option<Ctrl>,
    lease: &mut Option<Lease>,
) -> Result<Outcome, CloseReason> {
    // Allow relay latency while bounding how long a silent peer can hold a slot.
    let (client_hello, body) = tokio::time::timeout(Duration::from_secs(5), async {
        let (mut tx, mut rx) = conn.accept_bi().await.map_err(|_| CloseReason::Network)?;
        let mut pre = [0u8; 4];
        rx.read_exact(&mut pre)
            .await
            .map_err(|_| CloseReason::Network)?;
        if rc_proto::parse_preface(pre).ok() != Some(StreamKind::Control) {
            return Err(CloseReason::ProtocolError);
        }
        tx.set_priority(10);
        let c = ctrl.insert(Ctrl { tx, rx });
        recv(&mut c.rx, limits::PREAUTH_MSG).await
    })
    .await
    .map_err(|_| CloseReason::Timeout)??;
    let c = ctrl.as_mut().expect("ClientHello stream");
    let Body::ClientHello(h) = body else {
        return Err(CloseReason::ProtocolError);
    };
    if h.nonce.len() != 32 || !(1..=4).contains(&h.methods.len()) {
        return Err(CloseReason::ProtocolError);
    }
    let check = h.version_min == SERVICE_CHECK_VERSION && h.version_max == SERVICE_CHECK_VERSION;
    if !check && !(h.version_min..=h.version_max).contains(&PROTO_VERSION) {
        return Err(CloseReason::VersionMismatch);
    }
    if check
        && (h.methods != [AuthMethod::TailnetSilent as i32]
            || h.want_permissions != Permissions::VIEW.bits())
    {
        return Err(CloseReason::Policy);
    }
    // B10-VP9: our first codec the viewer decodes (an empty list = an older viewer: H.264 only);
    // none = Bye{Version} now, before any consent prompt or OTP attempt
    let theirs = |c: Codec| match h.codecs.as_slice() {
        [] => c == Codec::H264,
        list => list.contains(&(c as i32)),
    };
    let codec = sh
        .codecs
        .iter()
        .copied()
        .find(|&c| theirs(c))
        .ok_or(CloseReason::VersionMismatch)?;
    let peer = conn.peer();
    let offers = |m: AuthMethod| h.methods.contains(&(m as i32));
    let mut access = sh.pins.access(&peer.device_id);
    let access_gen = if access.is_some() {
        let generation = sh.access_gen.settled().await;
        access = sh.pins.access(&peer.device_id);
        generation
    } else {
        0
    };
    let known = access.is_some();
    // §12 #11 A: a device bound to a Tailscale login gets unattended access only over the
    // tailnet from that login; B: then also without the password, if the host's user allowed it.
    let login = access.as_ref().and_then(|a| a.tailnet_login.as_deref());
    let tailnet_ok = login.is_some_and(|l| on_tailnet(&**conn, l));
    let unattended_ok = known && (login.is_none() || tailnet_ok);
    // PinnedPassword (decision #8): offered AND pinned AND turned on locally (a record in the OS
    // keystore). An unknown device, a revoked pin, "off" and a failed Tailscale rule all get the
    // same refusal below.
    let mut gen_ = 0;
    let record = if unattended_ok
        && (offers(AuthMethod::PinnedPassword) || offers(AuthMethod::PinnedTailnet))
    {
        gen_ = sh.unattended_gen.settled().await;
        unattended_record(sh).await
    } else {
        None
    };
    let no_password = record.is_some()
        && offers(AuthMethod::PinnedTailnet)
        && tailnet_ok
        && access.as_ref().is_some_and(|a| a.tailnet_no_password);
    // Pinned (plan §4.3): only if offered AND the transport-authenticated id is pinned; else OTP
    let pinned = known && offers(AuthMethod::Pinned);
    // B11-TAILACL (§12 #16): a rule of this host for this tailnet device. "Allow" comes before
    // everything; "Ask" only takes the place of the OTP (an unattended credential still wins).
    // An asked admission from a node (or a pinned device) whose last prompt ended without a
    // grant waits out the backoff (keyed by the node: a viewer can make up keys); meanwhile it
    // needs an OTP.
    let waits = || {
        let device = Some(crate::session::DenyKey::Device(peer.device_id));
        [crate::session::node_key(&**conn), device]
            .into_iter()
            .flatten()
            .any(|k| crate::session::deny_wait(sh, &k).is_err())
    };
    let silent = offers(AuthMethod::TailnetSilent);
    let (rules_gen, rule) = if (silent || offers(AuthMethod::Tailnet))
        && peer.tailnet.is_some()
        && conn.stats().path == PathKind::Tailnet
    {
        let generation = sh.rules_gen.settled().await;
        let rule = tailnet_rule(sh, &**conn);
        let rule = if silent {
            silent_rule(rule)
        } else {
            rule.filter(|(g, _)| g.mode == TailnetMode::Allow || !waits())
        };
        (generation, rule)
    } else {
        (0, None)
    };
    let rule_is = |m: TailnetMode| rule.is_some_and(|(g, _)| g.mode == m);
    // No Busy here: an unauthenticated dialer must not learn that a session is active. A busy
    // host runs the same handshake (usually no OTP is left: AuthResult{false}); session.rs
    // answers Busy only after auth succeeded, even though that uses up the OTP.
    let method = if rule_is(TailnetMode::Allow) {
        if silent {
            AuthMethod::TailnetSilent
        } else {
            AuthMethod::Tailnet
        }
    } else if no_password {
        AuthMethod::PinnedTailnet
    } else if silent {
        return Err(CloseReason::Policy);
    } else if record.is_some() && offers(AuthMethod::PinnedPassword) {
        AuthMethod::PinnedPassword
    } else if rule_is(TailnetMode::Ask) {
        AuthMethod::Tailnet
    } else if pinned {
        AuthMethod::Pinned
    } else if offers(AuthMethod::Otp) {
        AuthMethod::Otp
    } else if offers(AuthMethod::Tailnet) {
        // a new viewer with no OTP typed: it asks its user for one (nothing was attempted)
        return Err(CloseReason::OtpRequired);
    } else {
        return Err(CloseReason::Policy); // no downgrade to anything else
    };
    if method == AuthMethod::Otp && sh.media.secure_sessions_only() {
        return Err(CloseReason::Policy);
    }
    let opus_v1 = h.opus_v1
        && !check
        && !sh.media.secure_sessions_only()
        && conn.local_id() != peer.device_id
        && conn
            .max_datagram_size()
            .is_some_and(|max| max >= rc_proto::AUDIO_DATAGRAM_BYTES);
    let mut server_hello = rc_proto::ServerHello {
        opus_v1,
        version: if check {
            SERVICE_CHECK_VERSION
        } else {
            PROTO_VERSION
        },
        nonce: random::<32>().to_vec(),
        method: method as i32,
        retry_after_ms: 0,
    };
    let admitted = || {
        sh.media.secure_sessions_only()
            && silent_rule(tailnet_rule(sh, &**conn))
                .is_some_and(|(g, _)| g.permissions.contains(Permissions::INPUT))
            && sh.rules_gen.get() == rules_gen
    };
    if check && !admitted() {
        return Err(CloseReason::Policy);
    }
    let limited = match method {
        AuthMethod::Otp => sh
            .auth()
            .rate
            .check_refusal(&LimitKey::Host, sh.clock.now()),
        AuthMethod::PinnedPassword => sh
            .auth()
            .rate
            .check_refusal(&LimitKey::Peer(peer.device_id), sh.clock.now()),
        _ => Ok(()),
    };
    // Only a bound, control-capable rule on the service may charge the sign-in throttle.
    let limited = limited.and_then(|()| {
        if check {
            let now = sh.clock.now();
            let mut next = crate::lock(&sh.next_signin_check);
            if let Some(until) = *next
                && now < until
            {
                return Err((until - now, false));
            }
            *next = Some(now + Duration::from_secs(1));
        }
        Ok(())
    });
    // the unattended lock is shown only to a pinned device that offered the password
    let limited = match (limited, method) {
        // lock start was audited; a lock (someone guessing) holds for the Tailscale way in too
        (Ok(()), AuthMethod::PinnedPassword | AuthMethod::PinnedTailnet) => {
            locked(sh).await.map_err(|d| (d, false))
        }
        (Ok(()), AuthMethod::Tailnet | AuthMethod::TailnetSilent)
            if rule_is(TailnetMode::Allow) =>
        {
            locked(sh).await.map_err(|d| (d, false))
        }
        // SEC-AUTHZ-2: a pinned device just denied (or not answered) waits before it may put
        // the consent sheet up again ("Ask" rule nodes: checked above)
        (Ok(()), AuthMethod::Pinned) => {
            let key = crate::session::DenyKey::Device(peer.device_id);
            crate::session::deny_wait(sh, &key).map_err(|d| (d, false))
        }
        (l, _) => l,
    };
    if let Err((d, first)) = limited {
        let ms = retry_ms(d);
        server_hello.retry_after_ms = ms;
        let _ = send(&mut c.tx, Body::ServerHello(server_hello)).await;
        return Err(audit_refusal(sh, &**conn, ms, first).await);
    }

    if check {
        let id = peer.tailnet.as_ref().ok_or(CloseReason::Policy)?;
        if !admitted() {
            return Err(CloseReason::Policy);
        }
        sh.audit(AuditEvent::SignInCheck {
            peer: peer.device_id,
            addr: peer.remote_addr,
            node_id: id.node_id.clone(),
            allowed: true,
        })
        .await
        .map_err(|_| CloseReason::Policy)?;
        if !admitted() {
            return Err(CloseReason::Policy);
        }
        send(&mut c.tx, Body::ServerHello(server_hello))
            .await
            .map_err(|_| CloseReason::Network)?;
        if !admitted() {
            return Err(CloseReason::Policy);
        }
        send(
            &mut c.tx,
            Body::AuthResult(rc_proto::AuthResult { ok: true }),
        )
        .await
        .map_err(|_| CloseReason::Network)?;
        return Ok(Outcome::Checked);
    }

    // 2. ServerHello; both sides bind C and E
    let server_hello = rc_proto::encode(&rc_proto::Control {
        body: Some(Body::ServerHello(server_hello)),
    });
    rc_proto::write_frame(&mut c.tx, &server_hello)
        .await
        .map_err(|_| CloseReason::Network)?;
    let mut hello = Hello {
        want: sound_permissions(rc_proto::perms_from_wire(h.want_permissions), opus_v1),
        opus_v1,
        known,
        label: rc_proto::sanitize_label(&h.viewer_label),
        unattended: false,
        unattended_gen: gen_,
        access_gen,
        rules_gen,
        tailnet_bound: false,
        codec,
        clip_image: h.clip_image,
        clip_files: h.clip_files,
        transfer_limits_v2: h.transfer_limits_v2,
        screen_drop: h.screen_drop,
        preferred_display: h.preferred_display.map(|d| rc_core::DisplayGeometry {
            width: d.width,
            height: d.height,
            x: d.x,
            y: d.y,
        }),
        initial_quality: h.initial_quality,
        rule: None,
        rebind: false,
        first_key: false,
    };
    if let (AuthMethod::Tailnet | AuthMethod::TailnetSilent, Some((mut g, check)), Some(id)) =
        (method, rule, &peer.tailnet)
    {
        // steps 3–5 skipped: tailnet path + the host's own whois + a local rule (checked above).
        // The session must stay on the tailnet.
        hello.tailnet_bound = true;
        hello.rebind = check == KeyCheck::Replace;
        if check == KeyCheck::First && sh.media.secure_sessions_only() {
            // The service only uses bindings copied by service setup.
            g.mode = TailnetMode::Ask;
        } else {
            hello.first_key = check == KeyCheck::First;
        }
        hello.rule = Some(g);
        let ev = AuditEvent::TailnetAdmitted {
            peer: peer.device_id,
            addr: peer.remote_addr,
            node_id: id.node_id.clone(),
            node_name: id.node_name.clone(),
            login: id.login_name.clone(),
            rule: g.kind,
            mode: g.mode,
            permissions: hello.allowed(),
        };
        sh.audit(ev).await.map_err(|_| CloseReason::Policy)?;
        send(
            &mut c.tx,
            Body::AuthResult(rc_proto::AuthResult { ok: true }),
        )
        .await
        .map_err(|_| CloseReason::Network)?;
        return Ok(Outcome::Session(hello));
    }
    if method == AuthMethod::Pinned || method == AuthMethod::PinnedTailnet {
        // steps 3–5 skipped. Pinned: consent is still asked (session.rs), no OTP attempt is used.
        // PinnedTailnet: pin + local enablement + tailnet path + whois login match (checked above).
        let tailnet = method == AuthMethod::PinnedTailnet;
        hello.unattended = tailnet;
        hello.tailnet_bound = tailnet;
        let ev = AuditEvent::AuthAttempt {
            peer: peer.device_id,
            addr: peer.remote_addr,
            path: crate::session::path(&**conn),
            method: if tailnet {
                AuthKind::PinnedTailnet
            } else {
                AuthKind::Pinned
            },
            ok: true,
        };
        sh.audit(ev).await.map_err(|_| CloseReason::Policy)?;
        send(
            &mut c.tx,
            Body::AuthResult(rc_proto::AuthResult { ok: true }),
        )
        .await
        .map_err(|_| CloseReason::Network)?;
        return Ok(Outcome::Session(hello));
    }
    let t = Transcript::new(
        &peer.device_id,
        &conn.local_id(),
        &client_hello,
        &server_hello,
    );
    let mut e = [0u8; 32];
    conn.export_keying_material(EXPORTER_LABEL, &t.context(), &mut e)
        .map_err(|_| CloseReason::Network)?;
    let t = t.with_exporter(e);
    if let Some(record) = record.filter(|_| method == AuthMethod::PinnedPassword) {
        password(sh, &**conn, c, lease, &record, t).await?;
        hello.unattended = true;
        hello.tailnet_bound = login.is_some();
        return Ok(Outcome::Session(hello));
    }

    // 3–4. msg_a → msg_b
    let msg_a = step(c).await?;
    let attempt = {
        let mut a = sh.auth();
        let now = sh.clock.now();
        // A concurrent failure can impose backoff after ClientHello.
        a.rate.check_refusal(&LimitKey::Host, now).map(|()| {
            let r = a.otp.begin_attempt(now);
            sh.refresh_otp(&a);
            (r, a.otp_reset)
        })
    };
    let (attempt, reset) = match attempt {
        Ok(attempt) => attempt,
        Err((d, first)) => return Err(audit_refusal(sh, &**conn, retry_ms(d), first).await),
    };
    let Ok(l) = attempt else {
        return reject(c).await; // expired / in use: same answer as a wrong OTP
    };
    let Lease::Otp(l, _) = lease.insert(Lease::Otp(l, reset)) else {
        unreachable!("just inserted")
    };
    let Ok((host, msg_b)) = HostOtp::respond(l.secret(), t, &msg_a) else {
        return reject(c).await;
    };
    send_step(c, msg_b).await?;

    // 5–6. viewer proves first
    let vc = step(c).await?;
    let Ok(hc) = host.on_viewer_confirm(&vc) else {
        return reject(c).await;
    };
    let l = lease.take().expect("lease taken above");
    match finish(sh, &**conn, l, true).await {
        Err(CloseReason::AuthFailed) => return reject(c).await, // the OTP was replaced meanwhile
        r => r?,                                                // no audit record = no session
    }
    send_step(c, hc.to_vec()).await?;
    send(
        &mut c.tx,
        Body::AuthResult(rc_proto::AuthResult { ok: true }),
    )
    .await
    .map_err(|_| CloseReason::Network)?;
    Ok(Outcome::Session(hello))
}

/// Ends an attempt: OtpManager / unattended lockout, RateLimiter, status, AuthAttempt audit.
/// `ok` = the attempt passed; Err(AuthFailed) = it did not, or its OTP was rotated meanwhile
/// (then the replacement code is unaffected); Err(Policy) = passed but not audited.
pub(crate) async fn finish(
    sh: &Shared,
    conn: &dyn Connection,
    l: Lease,
    ok: bool,
) -> Result<(), CloseReason> {
    let (method, password) = match l {
        Lease::Otp(..) => (AuthKind::Otp, None),
        Lease::Password(started_ms, _) => (AuthKind::PinnedPassword, Some(started_ms)),
    };
    // SEC-NET-2: the bookkeeping comes before the first await. The handshake timeout may drop
    // this future at any await, and the lease is already out of the caller's hands.
    let ok = {
        let now = sh.clock.now();
        let mut a = sh.auth();
        let ok = match l {
            Lease::Otp(l, reset) => {
                let ok = a.otp.finish_attempt(l, ok, now) && ok;
                // A failed lease for a code the user replaced cannot throttle the new code.
                if reset == a.otp_reset {
                    a.rate.record(&LimitKey::Host, ok, now);
                }
                ok
            }
            Lease::Password(_, ref attempt) => {
                a.rate.record(&LimitKey::Peer(attempt.peer), ok, now);
                ok
            }
        };
        sh.refresh_otp(&a);
        ok
    };
    // success takes back the failure counted at the start (a failure is already stored)
    if let (Some(started_ms), true) = (password, ok)
        && let Err(e) = lockout(sh, move |lk| {
            lk.succeed(started_ms);
            ((), true)
        })
        .await
    {
        sh.status
            .send_modify(|s| s.last_error = Some(format!("unattended lockout: {e}")));
    }
    let peer = conn.peer();
    let audited = sh
        .audit(AuditEvent::AuthAttempt {
            peer: peer.device_id,
            addr: peer.remote_addr,
            path: crate::session::path(conn),
            method,
            ok,
        })
        .await
        .is_ok();
    match (ok, audited) {
        (false, _) => Err(CloseReason::AuthFailed),
        (true, false) => Err(CloseReason::Policy),
        (true, true) => Ok(()),
    }
}

/// Read-modify-write of the persistent lockout, one at a time and off the async threads (a
/// synced file write). `f` -> (result, save).
async fn lockout<T: Send + 'static>(
    sh: &Shared,
    f: impl FnOnce(&mut UnattendedLock) -> (T, bool) + Send + 'static,
) -> Result<T, String> {
    // held by the blocking task: a timeout that drops this future cannot let the next one in early
    let one = sh.lockout_io.clone().lock_owned().await;
    let store = sh.unattended.clone();
    tokio::task::spawn_blocking(move || {
        let _one = one;
        let mut l = store.lockout()?;
        let (t, save) = f(&mut l);
        if save {
            store.save_lockout(&l)?;
        }
        Ok(t)
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()))
}

/// The OPAQUE record, read off the async threads (keystore over D-Bus). An unreadable keystore
/// = off (fail closed).
async fn unattended_record(sh: &Shared) -> Option<Zeroizing<Vec<u8>>> {
    let store = sh.unattended.clone();
    match tokio::task::spawn_blocking(move || store.record()).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            sh.status
                .send_modify(|s| s.last_error = Some(format!("unattended access: {e}")));
            None
        }
        Err(_) => None,
    }
}

/// Err = locked (or the lockout state cannot be read: refuse), retry after.
async fn locked(sh: &Shared) -> Result<(), Duration> {
    let now_ms = sh.clock.unix_ms();
    let r = lockout(sh, move |l| (l.check(now_ms), false)).await;
    let ms = match r {
        Ok(r) => r,
        Err(_) => Err(LOCK_MS),
    };
    ms.map_err(Duration::from_millis)
}

/// PinnedPassword steps after ServerHello: KE1 → KE2 → KE3 → AuthResult. The viewer proves
/// first; a wrong password ends at the viewer, which sends no KE3 (EOF / timeout = failure).
async fn password(
    sh: &Shared,
    conn: &dyn Connection,
    c: &mut Ctrl,
    lease: &mut Option<Lease>,
    record: &[u8],
    t: Transcript,
) -> Result<(), CloseReason> {
    let ke1 = step(c).await?;
    // count the attempt as failed before it runs, one at a time (`lockout`): parallel
    // connections and a crash mid-attempt cannot get extra guesses past the lockout (5 / 15 min,
    // plan §6)
    let peer = conn.peer().device_id;
    let active = sh.password_attempts.clone();
    if !crate::lock(&active).insert(peer) {
        return Err(CloseReason::RateLimited {
            retry_after_ms: 1_000,
        });
    }
    let attempt = PasswordAttempt { active, peer };
    let limited = sh
        .auth()
        .rate
        .check_refusal(&LimitKey::Peer(peer), sh.clock.now());
    if let Err((d, first)) = limited {
        return Err(audit_refusal(sh, conn, retry_ms(d), first).await);
    }
    let now_ms = sh.clock.unix_ms();
    // set first: a timeout while the count is written still ends as one failure
    *lease = Some(Lease::Password(now_ms, attempt));
    let r = lockout(sh, move |l| match l.check(now_ms) {
        Err(ms) => (Err(ms), false),
        Ok(()) => (Ok(l.begin(now_ms)), true),
    })
    .await;
    let started_lock = match r {
        Ok(Ok(started)) => started,
        Ok(Err(ms)) => {
            *lease = None;
            return Err(CloseReason::RateLimited { retry_after_ms: ms });
        }
        Err(_) => {
            *lease = None; // no stored count = no attempt
            return Err(CloseReason::Policy);
        }
    };
    if started_lock {
        let peer = conn.peer();
        let ev = AuditEvent::RateLimited {
            peer: peer.device_id,
            addr: peer.remote_addr,
            retry_after_ms: LOCK_MS,
        };
        let _ = sh.audit(ev).await; // the lock holds either way
    }
    let Ok((host, ke2)) = HostPassword::respond(record, t, &ke1) else {
        return reject(c).await.map(drop);
    };
    send_step(c, ke2).await?;
    let ke3 = step(c).await?;
    if host.on_ke3(&ke3).is_err() {
        return reject(c).await.map(drop);
    }
    let l = lease.take().expect("lease set above");
    finish(sh, conn, l, true).await?; // no audit record = no session
    send(
        &mut c.tx,
        Body::AuthResult(rc_proto::AuthResult { ok: true }),
    )
    .await
    .map_err(|_| CloseReason::Network)
}

fn retry_ms(delay: Duration) -> u32 {
    delay.as_millis().clamp(1, u32::MAX.into()) as u32
}

async fn audit_refusal(sh: &Shared, conn: &dyn Connection, ms: u32, first: bool) -> CloseReason {
    if first {
        let peer = conn.peer();
        let _ = sh
            .audit(AuditEvent::RateLimited {
                peer: peer.device_id,
                addr: peer.remote_addr,
                retry_after_ms: ms.into(),
            })
            .await;
    }
    CloseReason::RateLimited {
        retry_after_ms: ms.into(),
    }
}

async fn reject(c: &mut Ctrl) -> Result<Outcome, CloseReason> {
    let _ = send(
        &mut c.tx,
        Body::AuthResult(rc_proto::AuthResult { ok: false }),
    )
    .await;
    Err(CloseReason::AuthFailed)
}

async fn step(c: &mut Ctrl) -> Result<Vec<u8>, CloseReason> {
    match recv(&mut c.rx, limits::PREAUTH_MSG).await? {
        (_, Body::AuthStep(s)) => Ok(s.payload),
        _ => Err(CloseReason::ProtocolError),
    }
}

async fn send_step(c: &mut Ctrl, payload: Vec<u8>) -> Result<(), CloseReason> {
    send(&mut c.tx, Body::AuthStep(rc_proto::AuthStep { payload }))
        .await
        .map_err(|_| CloseReason::Network)
}

pub(crate) fn sound_permissions(mut p: Permissions, negotiated: bool) -> Permissions {
    if !negotiated {
        p.remove(Permissions::AUDIO);
    }
    p.normalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silent_return_never_asks_or_enrolls_a_key() {
        use rc_core::TailnetRuleKind;
        let grant = TailnetGrant {
            mode: TailnetMode::Allow,
            permissions: Permissions::VIEW,
            kind: TailnetRuleKind::Account,
        };
        assert!(silent_rule(Some((grant, KeyCheck::Keep))).is_some());
        assert!(silent_rule(Some((grant, KeyCheck::First))).is_none());
        assert!(
            silent_rule(Some((
                TailnetGrant {
                    mode: TailnetMode::Ask,
                    ..grant
                },
                KeyCheck::Keep
            )))
            .is_none()
        );
    }
}
