//! One connection: handshake → slot → consent → grant → router → teardown. Owner: H1.

use crate::{Shared, handshake, lock, random, router};
use rc_core::{
    AuditEvent, CloseReason, Connection, ConsentDecision, ConsentRequest, MediaError, PathKind,
    Permissions, RecvStream, SendStream, SessionId, SessionInfo,
};
use rc_proto::control::Body;
use rc_proto::{ByeReason, ProtoError, close_code, limits};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

/// QUIC close discards unsent stream data, so the last frame gets this long to reach the peer.
const LINGER: Duration = Duration::from_secs(1);
/// SEC-AUTHZ-2: wait of a pinned device after its 1st, 2nd, 3rd, 4th+ consent prompt in a row
/// that ended without a grant (plan has no number; the user gets time to revoke the device).
const DENY_BACKOFF: [Duration; 4] = [
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(120),
    Duration::from_secs(600),
];

/// B11-TAILACL: most remembered denials; past it, expired ones go first, then the oldest.
pub(crate) const MAX_DENIED: usize = 256;

/// Whose consent prompts back off (SEC-AUTHZ-2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum DenyKey {
    /// A pinned device (transport-authenticated key).
    Device(rc_core::DeviceId),
    /// B11-TAILACL: a tailnet node an "Ask" rule let in (the host's whois): a viewer can make
    /// up any number of keys, not nodes.
    Node(String),
}

/// Err(wait) = `key` may not ask for consent again yet (SEC-AUTHZ-2).
pub(crate) fn deny_wait(sh: &Shared, key: &DenyKey) -> Result<(), Duration> {
    let now = sh.clock.now();
    match sh.auth().denied.get(key) {
        Some(&(_, until)) if now < until => Err(until - now),
        _ => Ok(()),
    }
}

/// The node backoff of a connection a Tailscale rule may let in (its host-side whois).
pub(crate) fn node_key(conn: &dyn Connection) -> Option<DenyKey> {
    let t = conn.peer().tailnet.as_ref()?;
    Some(DenyKey::Node(t.node_id.clone()))
}

/// A connection consent prompt ended: a grant clears the backoff; anything else (deny,
/// timeout, viewer gone) starts the next, longer one. It counts for the node a Tailscale rule
/// let in (`rule`) and for a pinned device (an unknown device needs a fresh OTP for every
/// prompt): a pinned viewer cannot skip its node's wait by coming in as Pinned.
fn prompt_ended(sh: &Shared, conn: &dyn Connection, granted: bool, rule: bool) {
    let peer = conn.peer().device_id;
    let pinned = sh.pins.is_pinned(&peer).then_some(DenyKey::Device(peer)); // not under the lock
    let node = node_key(conn).filter(|_| rule);
    let now = sh.clock.now();
    let mut a = sh.auth();
    for key in [node, pinned].into_iter().flatten() {
        note_prompt(&mut a.denied, key, granted, now);
    }
}

fn note_prompt(
    denied: &mut std::collections::HashMap<DenyKey, (usize, std::time::Instant)>,
    key: DenyKey,
    granted: bool,
    now: std::time::Instant,
) {
    if granted {
        denied.remove(&key);
        return;
    }
    if !denied.contains_key(&key) && denied.len() >= MAX_DENIED {
        denied.retain(|_, e| e.1 > now);
        let oldest = denied
            .iter()
            .min_by_key(|(_, e)| e.1)
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest.filter(|_| denied.len() >= MAX_DENIED) {
            denied.remove(&k);
        }
    }
    let n = denied.get(&key).map_or(0, |e| e.0);
    let until = now + DENY_BACKOFF[n.min(DENY_BACKOFF.len() - 1)];
    denied.insert(key, (n + 1, until));
}

pub(crate) struct Ctrl {
    pub tx: SendStream,
    pub rx: RecvStream,
}

pub(crate) async fn send(tx: &mut SendStream, body: Body) -> Result<(), ProtoError> {
    let b = rc_proto::encode(&rc_proto::Control { body: Some(body) });
    rc_proto::write_frame(tx, &b).await
}

/// -> (exact frame bytes, body). EOF = LocalClose, transport error = Network, anything malformed = ProtocolError.
pub(crate) async fn recv(
    rx: &mut RecvStream,
    max: usize,
) -> Result<(bytes::Bytes, Body), CloseReason> {
    let b = match rc_proto::read_frame(rx, max).await {
        Ok(Some(b)) => b,
        Ok(None) => return Err(CloseReason::LocalClose),
        Err(ProtoError::Io(_)) => return Err(CloseReason::Network),
        Err(_) => return Err(CloseReason::ProtocolError),
    };
    match rc_proto::decode::<rc_proto::Control>(&b) {
        Ok(rc_proto::Control { body: Some(body) }) => Ok((b, body)),
        _ => Err(CloseReason::ProtocolError),
    }
}

/// Bye (if the reason has one) → FIN → wait for the peer to go (≤ LINGER) → close.
pub(crate) async fn close(conn: &dyn Connection, tx: Option<&mut SendStream>, why: CloseReason) {
    let (bye, code) = wire(why);
    if let Some(tx) = tx {
        let _ = timeout(LINGER, async {
            if let Some(reason) = bye {
                let bye = rc_proto::Bye {
                    reason: reason as i32,
                    retry_after_ms: match why {
                        CloseReason::RateLimited { retry_after_ms } => {
                            retry_after_ms.clamp(1, u32::MAX.into()) as u32
                        }
                        _ => 0,
                    },
                };
                let _ = send(tx, Body::Bye(bye)).await;
            }
            let _ = tx.shutdown().await;
            conn.closed().await
        })
        .await;
    }
    conn.close(code, b"");
}

/// CloseReason → (Bye to send, connection close code). AuthFailed is already answered in the handshake.
fn wire(why: CloseReason) -> (Option<ByeReason>, u32) {
    use CloseReason as C;
    match why {
        C::LocalClose | C::Network => (None, close_code::NORMAL),
        C::AuthFailed => (None, close_code::AUTH),
        C::RateLimited { .. } => (Some(ByeReason::Policy), close_code::POLICY),
        C::HostKeyMismatch => (None, close_code::PROTOCOL),
        C::Denied => (Some(ByeReason::Denied), close_code::POLICY),
        C::ConsentTimeout => (Some(ByeReason::ConsentTimeout), close_code::POLICY),
        C::Busy => (Some(ByeReason::Busy), close_code::POLICY),
        C::VersionMismatch => (Some(ByeReason::Version), close_code::PROTOCOL),
        C::Policy => (Some(ByeReason::Policy), close_code::POLICY),
        C::Kicked => (Some(ByeReason::Kicked), close_code::NORMAL),
        C::PermissionViolation => (Some(ByeReason::PermissionViolation), close_code::POLICY),
        C::ProtocolError => (Some(ByeReason::ProtocolError), close_code::PROTOCOL),
        C::Timeout => (Some(ByeReason::Timeout), close_code::TIMEOUT),
        C::Shutdown => (Some(ByeReason::Shutdown), close_code::SHUTDOWN),
        C::OtpRequired => (Some(ByeReason::OtpRequired), close_code::POLICY),
    }
}

#[derive(Clone)]
pub(crate) struct Admission {
    pub sh: Arc<Shared>,
    pub conn: Arc<dyn Connection>,
    pending: Arc<AtomicBool>,
    stop: watch::Receiver<bool>,
    access: Option<u64>,
    tailnet_bound: bool,
    rules: Option<u64>,
    password: Option<u64>,
}

impl Admission {
    pub fn new(
        sh: &Arc<Shared>,
        conn: &Arc<dyn Connection>,
        pending: &Arc<AtomicBool>,
        stop: &watch::Receiver<bool>,
        hello: &handshake::Hello,
    ) -> Self {
        Self {
            sh: sh.clone(),
            conn: conn.clone(),
            pending: pending.clone(),
            stop: stop.clone(),
            access: hello.known.then_some(hello.access_gen),
            tailnet_bound: hello.tailnet_bound || conn.requires_tailnet(),
            rules: hello.rule.map(|_| hello.rules_gen),
            password: hello.unattended.then_some(hello.unattended_gen),
        }
    }

    pub fn stale(&self) -> bool {
        self.stop.has_changed().is_err()
            || *self.stop.borrow()
            || self.pending.load(Ordering::Acquire)
            || self.check_tailnet().is_err()
            || self.access.is_some_and(|n| {
                !self.sh.pins.is_pinned(&self.conn.peer().device_id)
                    || self.sh.access_gen.get() != n
            })
            || self.rules.is_some_and(|n| self.sh.rules_gen.get() != n)
            || self
                .password
                .is_some_and(|n| self.sh.unattended_gen.get() != n)
    }

    fn check_tailnet(&self) -> Result<(), CloseReason> {
        if self.tailnet_bound && path(&*self.conn) != PathKind::Tailnet {
            return Err(CloseReason::Policy);
        }
        Ok(())
    }

    async fn settled(&self) {
        if self.access.is_some() {
            self.sh.access_gen.settled().await;
        }
        if self.rules.is_some() {
            self.sh.rules_gen.settled().await;
        }
        if self.password.is_some() {
            self.sh.unattended_gen.settled().await;
        }
    }
}

struct FirstKey<'a>(&'a Shared, &'a str);

impl Drop for FirstKey<'_> {
    fn drop(&mut self) {
        lock(&self.0.first_keys).remove(self.1);
    }
}

pub(crate) async fn run(
    sh: Arc<Shared>,
    conn: Arc<dyn Connection>,
    preauth: crate::PreAuth,
    mut stop: watch::Receiver<bool>,
) {
    let peer = conn.peer().device_id;
    let pending = {
        let mut grants = lock(&sh.pending_grants);
        grants.retain(|_, grant| grant.strong_count() > 0);
        let entry = grants.entry(peer).or_default();
        entry.upgrade().unwrap_or_else(|| {
            let pending = Arc::new(AtomicBool::new(false));
            *entry = Arc::downgrade(&pending);
            pending
        })
    };
    let (mut ctrl, mut lease) = (None, None);
    let hs = tokio::select! {
        r = timeout(limits::HANDSHAKE_TIMEOUT, handshake::run(&sh, &conn, &mut ctrl, &mut lease)) => {
            r.unwrap_or(Err(CloseReason::Timeout))
        }
        _ = crate::stopped(&mut stop) => Err(CloseReason::Shutdown),
    };
    if let Some(l) = lease.take() {
        // timeout, EOF or error mid-attempt: one failure (plan §4.3)
        tokio::select! {
            _ = handshake::finish(&sh, &*conn, l, false) => {}
            _ = crate::stopped(&mut stop) => {}
        }
    }
    drop(preauth);
    let (mut hello, Ctrl { mut tx, rx }) = match (hs, ctrl) {
        (Ok(handshake::Outcome::Session(h)), Some(c)) => (h, c),
        (Ok(handshake::Outcome::Checked), Some(mut c)) => {
            return close(&*conn, Some(&mut c.tx), CloseReason::LocalClose).await;
        }
        (r, c) => {
            let why = r.err().unwrap_or(CloseReason::ProtocolError);
            return close(&*conn, c.map(|c| c.tx).as_mut(), why).await;
        }
    };
    let Ok(slot) = sh.slots.clone().try_acquire_owned() else {
        return close(&*conn, Some(&mut tx), CloseReason::Busy).await;
    };
    let admission = Admission::new(&sh, &conn, &pending, &stop, &hello);
    let first_key = if hello.first_key
        && let Some(identity) = &conn.peer().tailnet
    {
        let node = identity.node_id.as_str();
        let reserved = lock(&sh.first_keys).insert(node.to_owned());
        let guard = reserved.then(|| FirstKey(&sh, node));
        if let Err(reason) = hello.recheck_first_key(&sh, &*conn, reserved) {
            drop(guard);
            drop(slot);
            return close(&*conn, Some(&mut tx), reason).await;
        }
        guard
    } else {
        None
    };
    let mut view = crate::view::View::new(sh.media.clone());
    let mut notifying = false;
    let granted = tokio::select! {
        r = consent(&sh, &*conn, &mut tx, &hello, &mut view, &admission, &mut notifying) => r,
        _ = crate::stopped(&mut stop) => Err(CloseReason::Shutdown),
    };
    let (perms, host_reduced, remember) = match granted {
        Ok(granted) => granted,
        Err(why) => {
            view.end(&sh.media).await;
            drop(first_key);
            drop(slot);
            return close(&*conn, (!notifying).then_some(&mut tx), why).await;
        }
    };
    let guarded_drop = hello.screen_drop && view.backend.supports_guarded_drop();
    let secure = follow_on(&sh, &hello, conn.peer().device_id).await;
    // a session banner shows on the host for every granted session, unattended ones included
    let grant = grant(
        &sh,
        &conn,
        &mut tx,
        &hello,
        perms,
        (&view.displays, guarded_drop, secure),
        (&admission, &mut stop),
    )
    .await;
    let (info, clip_files, history) = match grant {
        Ok(granted) => granted,
        Err((why, writing, start)) => {
            view.end(&sh.media).await;
            if secure {
                follow_off(&sh).await;
            }
            if let Some(history) = start {
                history.end(&sh, why).await;
            }
            drop(first_key);
            drop(slot);
            if !writing {
                close(&*conn, Some(&mut tx), why).await;
            }
            return;
        }
    };
    let (id, perms) = (info.id, info.permissions);
    // reachable before it is listed: a revoke or "end" that sees it in the status finds its
    // command channel
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let audio = crate::audio::Cutoff::default();
    lock(&sh.sessions).insert(
        id,
        crate::SessionCommands {
            tx: cmd_tx,
            audio: audio.clone(),
        },
    );
    if hello.unattended {
        lock(&sh.unattended_sessions).insert(id, conn.peer().device_id);
    }
    sh.status.send_modify(|s| s.sessions.push(info));
    // Publish before rechecking so a concurrent writer sees the session or changes its revision.
    let settled = tokio::select! {
        result = timeout(Duration::from_secs(5), admission.settled()) => result.is_ok(),
        _ = crate::stopped(&mut stop) => false,
    };
    let admitted = settled && !admission.stale() && hello.rule_still_allows(&sh, &*conn);
    let admitted = if admitted {
        let checked = admission.clone();
        let hello = hello.clone();
        let mut writes =
            Box::pin(async move { remember_admission(&checked, &hello, remember, perms).await });
        tokio::select! {
            result = &mut writes => result,
            _ = crate::stopped(&mut stop) => {
                // Let in-flight writes finish and roll back during ordinary shutdown.
                if timeout(Duration::from_secs(2), &mut writes).await.is_err() {
                    tokio::spawn(writes);
                }
                false
            }
        }
    } else {
        false
    };
    drop(first_key);
    drop(admission);
    drop(pending);
    // Dropping the receive stream sends STOP_SENDING. Keep it alive until Bye
    // reaches the viewer, so feedback writes cannot fail first during teardown.
    let mut control_reader = tokio::task::JoinSet::new();
    let why = if *stop.borrow() {
        CloseReason::Shutdown
    } else if !admitted {
        CloseReason::Policy
    } else {
        let mut r = router::Router::new(&sh, &mut view, &conn, id, perms, hello.label.clone());
        r.host_reduced = host_reduced;
        r.tailnet_bound = hello.tailnet_bound || conn.requires_tailnet();
        r.secure = secure;
        r.opus_v1 = hello.opus_v1;
        r.audio_cutoff = audio.clone();
        r.codec = hello.codec;
        r.preferred_display = hello.preferred_display;
        r.set_initial_quality(hello.initial_quality);
        r.clip_image = hello.clip_image;
        r.clip_files = clip_files;
        r.screen_drop = clip_files && guarded_drop;
        r.files.set_transfer_limits_v2(hello.transfer_limits_v2);
        if let Some(c) = r.clip.as_mut() {
            c.images = hello.clip_image;
            c.files = clip_files;
        }
        let connection = conn.clone();
        let mut disconnect = tokio::task::JoinSet::new();
        if hello.opus_v1 {
            disconnect.spawn(async move {
                connection.closed().await;
                audio.revoke();
            });
        }
        let (ctl_tx, ctl_rx) = mpsc::channel(16);
        control_reader.spawn(router::read_control(rx, ctl_tx));
        r.run(&mut tx, ctl_rx, cmd_rx, stop).await
    };

    // teardown: no stuck keys, whatever ended the session
    if Arc::ptr_eq(&view.backend, &sh.media) {
        let _ = sh.media.release_all().await;
    }
    view.end(&sh.media).await;
    if secure {
        follow_off(&sh).await; // B6-SECDESK: back to pausing on the secure desktop
    }
    let last = {
        let mut s = lock(&sh.sessions);
        s.remove(&id);
        s.is_empty()
    };
    if last {
        sh.media.session_end().await;
    }
    lock(&sh.unattended_sessions).remove(&id);
    sh.status.send_modify(|s| s.sessions.retain(|i| i.id != id));
    history.end(&sh, why).await;
    drop(view);
    // A viewer that reconnects on Bye must find the slot free.
    drop(slot);
    close(&*conn, Some(&mut tx), why).await;
}

/// Wire form of a host display. A size past what the viewer accepts (an X root without RandR
/// larger than 7680x4320) is clamped, else the viewer refuses the whole list. Pointer mapping
/// keeps the real size (host side).
pub(crate) fn wire_display(d: &rc_core::DisplayInfo) -> rc_proto::Display {
    let mut w = rc_proto::display_from_core(d);
    (w.width, w.height) = (w.width.clamp(1, 7680), w.height.clamp(1, 4320));
    w.scale_milli = w.scale_milli.max(1);
    w
}

pub(crate) fn wire_displays(
    displays: &[rc_core::DisplayInfo],
    active: rc_core::DisplayId,
) -> Vec<rc_proto::Display> {
    let mut wire: Vec<_> = displays
        .iter()
        .take(limits::MAX_DISPLAYS)
        .map(wire_display)
        .collect();
    if !wire.iter().any(|d| d.id == u32::from(active))
        && let (Some(last), Some(selected)) =
            (wire.last_mut(), displays.iter().find(|d| d.id == active))
    {
        *last = wire_display(selected);
    }
    wire
}

pub(crate) fn consent_request(
    sh: &Shared,
    conn: &dyn Connection,
    label: &str,
    requested: Permissions,
    current: Permissions,
) -> ConsentRequest {
    let peer = conn.peer();
    // decision #9 + §12 #10: a pinned device's access profile is pre-checked (default view +
    // control); an unknown device gets view only. The user still decides.
    let access = sh.pins.access(&peer.device_id);
    let pinned = access.is_some();
    let path = path(conn);
    let suggested = Permissions::VIEW
        | current
        | access.map_or(Permissions::empty(), |a| a.granted_permissions());
    ConsentRequest {
        request_id: random(),
        peer: peer.device_id,
        fingerprint: peer.device_id.fingerprint(),
        claimed_label: label.to_owned(),
        rebind: false,
        first_seen: !pinned,
        path,
        tailnet: peer.tailnet.clone().filter(|_| path == PathKind::Tailnet),
        requested,
        suggested: (suggested & requested).normalize(),
        expires_in: limits::CONSENT_TIMEOUT,
        current,
    }
}

/// INPUT only where the host can inject (a ScreenCast-only Wayland portal is view only, plan §11),
/// so the viewer never shows control it does not have. Asked after the user's consent.
pub(crate) async fn input_check(media: &dyn rc_core::MediaBackend, p: Permissions) -> Permissions {
    if p.contains(Permissions::INPUT) && !media.input_supported().await {
        return p.difference(Permissions::INPUT);
    }
    p
}

async fn prepare_view(
    conn: &dyn Connection,
    view: &mut crate::view::View,
    p: Permissions,
) -> Result<Permissions, CloseReason> {
    if !p.contains(Permissions::VIEW) {
        return Ok(p);
    }
    let prepared = tokio::select! {
        r = crate::view::View::prepare(&view.backend, p, true) => r,
        _ = conn.closed() => return Err(CloseReason::Network),
    };
    match prepared {
        Ok(ready) => Ok(view.install(ready)),
        Err(MediaError::NoDisplay(_)) => {
            view.provision(view.backend.clone(), p, true);
            Ok(p)
        }
        Err(MediaError::Busy) => Err(CloseReason::Busy),
        Err(_) => Err(CloseReason::Policy),
    }
}

pub(crate) fn path(conn: &dyn Connection) -> PathKind {
    conn.stats().path
}

async fn send_consent_pending(tx: &mut SendStream) -> Result<(), CloseReason> {
    let pending = rc_proto::ConsentPending {
        expires_in_ms: limits::CONSENT_TIMEOUT.as_millis() as u32,
    };
    timeout(
        Duration::from_secs(5),
        send(tx, Body::ConsentPending(pending)),
    )
    .await
    .map_err(|_| CloseReason::Timeout)?
    .map_err(|_| CloseReason::Network)
}

/// Returns the normalized grant and the rights declined in an attended consent prompt.
async fn consent(
    sh: &Shared,
    conn: &dyn Connection,
    tx: &mut SendStream,
    hello: &handshake::Hello,
    view: &mut crate::view::View,
    admission: &Admission,
    notifying: &mut bool,
) -> Result<(Permissions, Permissions, Option<bool>), CloseReason> {
    // B7-SECFIX: SYSTEM input reaches elevated windows (no UIPI), so such a host (the service)
    // takes only sessions that may follow the secure desktop anyway; refused before any prompt
    if sh.media.secure_sessions_only() && !may_follow(sh, hello, conn.peer().device_id) {
        let ev = AuditEvent::Consent {
            peer: conn.peer().device_id,
            requested: hello.want,
            granted: None,
        };
        sh.audit(ev).await.map_err(|_| CloseReason::Policy)?;
        return Err(CloseReason::Policy);
    }
    if hello.unattended {
        // pin AND password AND local enablement passed (decision #8). Nobody may be at the host,
        // so the device's access profile set locally on this host decides (§12 #10).
        let Some(access) = sh.pins.access(&conn.peer().device_id) else {
            return Err(CloseReason::Policy); // revoked during the handshake
        };
        let granted = (hello.want & access.granted_permissions()).normalize();
        let granted = prepare_view(conn, view, granted).await?;
        if granted.is_empty() {
            return Err(CloseReason::Denied);
        }
        // revoked while the portal asked: refuse. No last-seen refresh: `remember` would re-add a
        // pin revoked between this check and the write.
        if !sh.pins.is_pinned(&conn.peer().device_id) {
            return Err(CloseReason::Policy);
        }
        return Ok((granted, Permissions::empty(), None));
    }
    if let Some(allowed) = hello.allowed() {
        // B11-TAILACL "Allow without asking": the rule's preset, set locally on this host
        let granted = prepare_view(conn, view, (hello.want & allowed).normalize()).await?;
        if granted.is_empty() {
            return Err(CloseReason::Denied);
        }
        return Ok((granted, Permissions::empty(), None));
    }
    *notifying = true;
    send_consent_pending(tx).await?;
    *notifying = false;
    let mut req = consent_request(sh, conn, &hello.label, hello.want, Permissions::empty());
    req.rebind = hello.rebind;
    let peer = conn.peer().device_id;
    let decision = tokio::select! {
        d = timeout(limits::CONSENT_TIMEOUT, sh.consent.ask(req)) => d.ok(),
        _ = conn.closed() => {
            prompt_ended(sh, conn, false, hello.rule.is_some());
            return Err(CloseReason::Network);
        }
    };
    let (granted, remember) = match decision {
        Some(ConsentDecision::Grant {
            permissions,
            remember,
        }) => ((permissions & hello.want).normalize(), remember),
        _ => (Permissions::empty(), false),
    };
    prompt_ended(sh, conn, !granted.is_empty(), hello.rule.is_some());
    let ev = AuditEvent::Consent {
        peer,
        requested: hello.want,
        granted: (!granted.is_empty()).then_some(granted),
    };
    sh.audit(ev).await.map_err(|_| CloseReason::Policy)?;
    match decision {
        None => Err(CloseReason::ConsentTimeout),
        Some(_) if granted.is_empty() => Err(CloseReason::Denied),
        Some(_) => {
            let host_reduced = hello.want.difference(granted);
            let granted = prepare_view(conn, view, granted).await?;
            if granted.is_empty() {
                return Err(CloseReason::Denied);
            }
            if admission.stale() {
                return Err(CloseReason::Policy);
            }
            Ok((granted, host_reduced, Some(remember)))
        }
    }
}

async fn remember_admission(
    admission: &Admission,
    hello: &handshake::Hello,
    remember: Option<bool>,
    granted: Permissions,
) -> bool {
    let sh = &admission.sh;
    let peer = admission.conn.peer();
    let identity = peer
        .tailnet
        .as_ref()
        .filter(|_| path(&*admission.conn) == PathKind::Tailnet);
    if hello.first_key && identity.is_none() {
        return false;
    }
    let pinned = hello.known || sh.pins.is_pinned(&peer.device_id);
    let pin_needed = remember == Some(true) && !pinned;
    if pin_needed
        && sh
            .audit(AuditEvent::PinAdded {
                peer: peer.device_id,
                label: hello.label.clone(),
            })
            .await
            .is_err()
    {
        return false;
    }

    let key = if let Some(id) = identity
        && (hello.first_key || hello.rebind && remember == Some(true))
    {
        crate::unattended::bind_key(admission, id, !hello.first_key).await
    } else {
        Ok(None)
    };
    let mut pin = None;
    let mut pin_reverted = pin_needed;
    let mut pin_stale = false;
    let refresh = pinned && remember.is_some();
    if (pin_needed || refresh || identity.is_some()) && key.is_ok() && !admission.stale() {
        let (pins, label, device) = (sh.pins.clone(), hello.label.clone(), peer.device_id);
        let login = identity.map(|id| id.login_name.clone());
        let checked = admission.clone();
        let result = tokio::task::spawn_blocking(move || {
            if checked.stale() {
                return Ok((None, Some(pin_needed)));
            }
            if pin_needed {
                // shortcut: a pin write stalled past runtime shutdown loses the key undo;
                // use durable pending state when cross-store shutdown recovery is required.
                let undo = pins.insert_granted(&device, &label, granted, login.as_deref())?;
                if let Some(undo) = undo {
                    if checked.stale() {
                        return Ok((None, Some(rollback_result(&checked.sh, undo(), "pin"))));
                    }
                    return Ok((Some(undo), None));
                }
                return Ok((None, None));
            }
            if refresh {
                pins.refresh(&device, &label)?;
            }
            // Only the host's own whois login can be used for Require Tailscale.
            if let Some(login) = login {
                pins.seen_tailnet(&device, &login)?;
            }
            Ok((None, None))
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        match result {
            Ok((undo, rollback)) => {
                pin = undo;
                pin_reverted = pin_needed && pin.is_none();
                if let Some(rollback) = rollback {
                    pin_stale = true;
                    pin_reverted = rollback;
                }
            }
            Err(e) => {
                let message = if pin_needed || refresh {
                    "device not remembered"
                } else {
                    "tailnet login not stored"
                };
                sh.status
                    .send_modify(|s| s.last_error = Some(format!("{message}: {e}")));
            }
        }
    }
    let mut admitted = key.is_ok() && !pin_stale && !admission.stale();
    let pin_reversal = sh.audit_reverted(peer.device_id, None);
    tokio::pin!(pin_reversal);
    let mut pin_reversal_pending = false;
    if admitted && pin_reverted {
        let mut stop = admission.stop.clone();
        tokio::select! {
            biased;
            _ = &mut pin_reversal => {},
            _ = crate::stopped(&mut stop) => pin_reversal_pending = true,
        }
        pin_reverted = false;
        admitted = !admission.stale();
    }
    let mut key_reverted = None;
    if !admitted {
        if let (Ok(Some(undo)), Some(id)) = (key, identity)
            && rollback_result(sh, undo.run(sh).await, "key")
        {
            key_reverted = Some(id.node_id.clone());
        }
        if let Some(undo) = pin {
            let result = tokio::task::spawn_blocking(undo)
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
            pin_reverted = rollback_result(sh, result, "pin");
        }
    }
    if let Some(node) = key_reverted {
        if pin_reversal_pending {
            pin_reversal.await;
        }
        sh.audit_reverted(peer.device_id, Some(node)).await;
    }
    if pin_reverted {
        sh.audit_reverted(peer.device_id, None).await;
    }
    admitted
}

pub(crate) fn rollback_result(sh: &Shared, result: Result<bool, String>, kind: &str) -> bool {
    result.unwrap_or_else(|e| {
        sh.status
            .send_modify(|s| s.last_error = Some(format!("{kind} rollback failed: {e}")));
        false
    })
}

/// B6-SECDESK gate (fail closed): the secure desktop only for an unattended session of a pinned
/// device whose access profile allows it (set in the host's local UI), or, in the service only,
/// for a node an "Allow" rule of the service's own rules let in (the administrator copied those
/// rules there with `besidedesk service setup`, as the devices)...
fn may_follow(sh: &Shared, hello: &handshake::Hello, peer: rc_core::DeviceId) -> bool {
    (hello.unattended && sh.pins.access(&peer).is_some_and(|a| a.secure_desktop))
        || (sh.media.secure_sessions_only()
            && hello
                .allowed()
                .is_some_and(|p| p.contains(Permissions::INPUT)))
}

/// ...and only where the media backend can follow it (the SYSTEM agent of `besidedesk service`).
/// Counted: every `true` here is matched by one `follow_off`.
async fn follow_on(sh: &Shared, hello: &handshake::Hello, peer: rc_core::DeviceId) -> bool {
    if !may_follow(sh, hello, peer) {
        return false;
    }
    let mut n = sh.following.lock().await;
    let on = sh.media.secure_desktop(true).await;
    *n += usize::from(on);
    on
}

/// B7-SECFIX: following stops when the last session that follows ends, not the first.
async fn follow_off(sh: &Shared) {
    let mut n = sh.following.lock().await;
    *n = n.saturating_sub(1);
    if *n == 0 {
        sh.media.secure_desktop(false).await;
    }
}

struct SessionHistory {
    id: SessionId,
    committed: Arc<AtomicBool>,
    slot: tokio::sync::OwnedSemaphorePermit,
}

impl SessionHistory {
    async fn end(self, sh: &Shared, reason: CloseReason) {
        let Self {
            id,
            committed,
            slot,
        } = self;
        let result = sh.session_audit(move |audit| {
            let _slot = slot;
            if committed.load(Ordering::Acquire) {
                audit.append(AuditEvent::SessionEnd {
                    session: id,
                    reason,
                })?;
            }
            Ok(())
        });
        let _ = timeout(Duration::from_secs(2), result).await;
    }
}

type GrantError = (CloseReason, bool, Option<SessionHistory>);

/// SessionStart audit must succeed before SessionGrant goes out (plan §4.3 step 7).
/// -> (the session, to list in the status once reachable; follows the secure desktop)
async fn grant(
    sh: &Shared,
    conn: &Arc<dyn Connection>,
    tx: &mut SendStream,
    hello: &handshake::Hello,
    perms: Permissions,
    (displays, guarded_drop, secure): (&[rc_core::DisplayInfo], bool, bool),
    (admission, stop): (&Admission, &mut watch::Receiver<bool>),
) -> Result<(SessionInfo, bool, SessionHistory), GrantError> {
    let id = SessionId(random());
    let peer = conn.peer().device_id;
    let drop_only = sh
        .transfer
        .clipboard
        .as_ref()
        .is_some_and(|c| c.drop_only().is_some());
    let clip_files =
        hello.clip_files && (!drop_only || guarded_drop) && sh.transfer.clip_files_supported();
    let active = rc_core::choose_display(displays, hello.preferred_display).map_or(0, |d| d.id);
    let g = rc_proto::SessionGrant {
        permissions: perms.bits(),
        session_id: id.0.to_vec(),
        host_label: sh.host_label.clone(),
        displays: wire_displays(displays, active),
        active_display: active.into(),
        codecs: vec![hello.codec as i32], // the codec ClientHello negotiated
        secure_desktop: secure,
        clip_image: hello.clip_image, // this host always takes images
        service_host: (sh.service_host)()
            .map(|d| d.0.to_vec())
            .unwrap_or_default(),
        clip_files,
        transfer_limits_v2: hello.transfer_limits_v2,
        screen_drop: clip_files && guarded_drop,
        screen_drop_only: drop_only,
        capture_preferences: true,
        host_keyboard: rc_core::KeyboardFamily::local()
            .map(|family| rc_proto::HostKeyboard::from(family) as i32),
    };
    let mut start = None;
    let mut writing = false;
    let write = async {
        if !secure && sh.media.secure_sessions_only() {
            return Err(CloseReason::Policy); // B7-SECFIX: allowed, but the agent cannot follow now
        }
        admission.check_tailnet()?;
        // Each start reserves space for its end even if an older append is stalled.
        let slot = sh
            .session_audit_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| CloseReason::Policy)?;
        let committed = Arc::new(AtomicBool::new(false));
        start = Some(SessionHistory {
            id,
            committed: committed.clone(),
            slot,
        });
        let path = path(&**conn);
        sh.session_audit(move |audit| {
            audit.append(AuditEvent::SessionStart {
                session: id,
                peer,
                permissions: perms,
                path,
            })?;
            committed.store(true, Ordering::Release);
            Ok(())
        })
        .await
        .map_err(|_| CloseReason::Policy)?
        .map_err(|_| CloseReason::Policy)?;
        timeout(limits::HANDSHAKE_TIMEOUT, admission.settled())
            .await
            .map_err(|_| CloseReason::Timeout)?;
        if admission.stale() || !hello.rule_still_allows(sh, &**conn) {
            return Err(CloseReason::Policy);
        }
        writing = true;
        timeout(Duration::from_secs(5), send(tx, Body::SessionGrant(g)))
            .await
            .map_err(|_| CloseReason::Timeout)?
            .map_err(|_| CloseReason::Network)
    };
    let result = tokio::select! {
        result = write => result,
        _ = conn.closed() => Err(CloseReason::Network),
        _ = crate::stopped(stop) => Err(CloseReason::Shutdown),
    };
    if let Err(reason) = result {
        if writing {
            close(&**conn, None, reason).await;
        }
        return Err((reason, writing, start));
    }
    let info = SessionInfo {
        id,
        peer,
        label: hello.label.clone(),
        fingerprint: peer.fingerprint(),
        permissions: perms,
        path: path(&**conn),
        started_at: sh.clock.now(),
        input_paused: false,
        transfers: Default::default(),
        no_display: false, // the router owns it
        sharing_sound: false,
    };
    Ok((
        info,
        clip_files,
        start.expect("successful grant has a history record"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[tokio::test(start_paused = true)]
    async fn consent_pending_write_has_a_deadline() {
        let (viewer, host) = rc_testkit::mem_pair(
            rc_testkit::device(1),
            rc_testkit::device(2),
            rc_testkit::NetProfile {
                stream_window: Some(1),
                ..Default::default()
            },
        );
        let _stream = viewer.open_bi().await.unwrap();
        let (mut tx, _rx) = host.accept_bi().await.unwrap();
        let start = tokio::time::Instant::now();
        assert_eq!(
            timeout(Duration::from_secs(6), send_consent_pending(&mut tx)).await,
            Ok(Err(CloseReason::Timeout))
        );
        assert_eq!(start.elapsed(), Duration::from_secs(5));
    }

    /// B11-TAILACL: denials back off per key, a grant clears one, and the map never grows past
    /// MAX_DENIED (expired entries go first, then the oldest).
    #[test]
    fn denials_back_off_and_stay_bounded() {
        let mut m = std::collections::HashMap::new();
        let t0 = Instant::now();
        let node = |i: usize| DenyKey::Node(format!("n{i}"));
        note_prompt(&mut m, node(0), false, t0);
        note_prompt(&mut m, node(0), false, t0);
        assert_eq!(m[&node(0)], (2, t0 + DENY_BACKOFF[1]));
        note_prompt(&mut m, node(0), true, t0);
        assert!(m.is_empty());
        for i in 0..MAX_DENIED {
            note_prompt(&mut m, node(i), false, t0 + Duration::from_millis(i as u64));
        }
        assert_eq!(m.len(), MAX_DENIED);
        // nothing expired yet: the oldest goes
        let t1 = t0 + Duration::from_millis(MAX_DENIED as u64);
        note_prompt(&mut m, node(MAX_DENIED), false, t1);
        assert_eq!(m.len(), MAX_DENIED);
        assert!(!m.contains_key(&node(0)) && m.contains_key(&node(MAX_DENIED)));
        // a known key counts up without evicting anything
        note_prompt(&mut m, node(5), false, t1);
        assert_eq!((m.len(), m[&node(5)].0), (MAX_DENIED, 2));
        // all expired: they all go
        let late = t1 + Duration::from_secs(3600);
        note_prompt(
            &mut m,
            DenyKey::Device(rc_core::DeviceId([1; 32])),
            false,
            late,
        );
        assert_eq!(m.len(), 1);
    }
}
