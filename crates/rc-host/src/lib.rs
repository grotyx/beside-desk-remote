//! Host session (plan §4.5). Owners: H1 (lib.rs, session.rs, handshake.rs, router.rs),
//! H2 (local_media.rs, video.rs, rate.rs).

mod audio;
mod cursor;
mod handshake;
mod local_media;
mod rate;
mod router;
mod session;
mod unattended;
mod video;
mod view;

pub use local_media::LocalMedia;
pub use rate::quality_preset;
pub use video::VideoSender;

use rc_auth::{OtpManager, OtpPolicy, RateLimiter, RatePolicy};
use rc_core::{
    AuditError, AuditEvent, AuditSink, Clock, Codec, Connection, ConsentPrompt, DeviceId,
    HostCommand, HostHandle, HostStatus, MediaBackend, PinStore, SessionId, TailnetRuleStore,
    UnattendedStore, VideoStart,
};
use rc_proto::{close_code, limits};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;

pub struct HostPolicy {
    pub max_sessions: u8, // 1
    pub otp: OtpPolicy,
    pub rate: RatePolicy,
    pub video: VideoStart, // ≤1920x1080, 30 fps, 4 Mbps (codec: set per session)
    /// B10-VP9: what the encoder factory makes, preferred first (apps: `rc_codec::CODECS`). A
    /// viewer with none of them is refused with Bye{Version} before auth.
    pub codecs: Vec<Codec>,
    pub host_label: String,
    /// Called for every SessionGrant: the device id of this machine's Windows sign-in service
    /// (read then, so a service set up or re-keyed while the host runs is named right).
    pub service_host: fn() -> Option<DeviceId>,
    /// Copied into `HostStatus.listen_addrs` (addresses a viewer types; the host loop never sees the endpoint).
    pub listen_addrs: Vec<SocketAddr>,
}

pub struct HostDeps {
    pub device_id: DeviceId,
    pub conns: mpsc::Receiver<Arc<dyn Connection>>,
    pub media: Arc<dyn MediaBackend>,
    pub consent: Arc<dyn ConsentPrompt>,
    pub audit: Arc<dyn AuditSink>,
    pub pins: Arc<dyn PinStore>,
    pub clock: Arc<dyn Clock>,
    /// M4: host clipboard + receive folder. Default = clipboard off, incoming files refused.
    pub transfer: rc_transfer::TransferConfig,
    /// M4: unattended access (OPAQUE record + persistent lockout). `NoUnattended` = off.
    pub unattended: Arc<dyn UnattendedStore>,
    /// B11-TAILACL: Tailscale access rules (`NoTailnetRules` = none: the Windows service).
    pub tailnet_rules: Arc<dyn TailnetRuleStore>,
}

pub(crate) struct Auth {
    pub otp: OtpManager,
    pub rate: RateLimiter,
    pub otp_reset: u64,
    /// SEC-AUTHZ-2: pinned devices whose consent prompt ended without a grant: (such prompts
    /// in a row, no Pinned handshake before this). In memory only; a grant removes the entry.
    /// B11-TAILACL: keyed by the whois node for prompts a Tailscale rule put up (a viewer can
    /// make up new keys). At most `session::MAX_DENIED` entries.
    pub denied: HashMap<session::DenyKey, (usize, std::time::Instant)>,
}

/// State every connection task shares with the host loop.
pub(crate) struct Shared {
    pub media: Arc<dyn MediaBackend>,
    pub consent: Arc<dyn ConsentPrompt>,
    pub audit: Arc<dyn AuditSink>,
    pub pins: Arc<dyn PinStore>,
    session_audit: mpsc::UnboundedSender<SessionAuditJob>,
    pub session_audit_slots: Arc<Semaphore>,
    pub clock: Arc<dyn Clock>,
    pub video: VideoStart,
    pub codecs: Vec<Codec>,
    pub host_label: String,
    pub service_host: fn() -> Option<DeviceId>,
    pub transfer: rc_transfer::TransferConfig,
    pub unattended: Arc<dyn UnattendedStore>,
    pub tailnet_rules: Arc<dyn TailnetRuleStore>,
    pub auth: Mutex<Auth>,
    pub status: watch::Sender<HostStatus>,
    pub first_keys: Mutex<HashSet<String>>,
    pub pending_grants: Mutex<HashMap<DeviceId, Weak<AtomicBool>>>,
    /// Active sessions: where the host loop forwards session commands.
    pub sessions: Mutex<HashMap<SessionId, SessionCommands>>,
    /// max_sessions permits; held from auth success (so also one consent prompt at a time) to session end.
    pub slots: Arc<Semaphore>,
    pub unattended_gen: unattended::Revision,
    pub access_gen: unattended::Revision,
    pub rules_gen: unattended::Revision,
    /// M4: sessions granted by PinnedPassword, and their peer.
    pub unattended_sessions: Mutex<HashMap<SessionId, DeviceId>>,
    /// B7-SECFIX: sessions following the secure desktop; the media stops following at 0.
    pub following: tokio::sync::Mutex<usize>,
    pub password_attempts: Arc<Mutex<std::collections::HashSet<DeviceId>>>,
    /// Serializes the unattended lockout read-modify-write (file I/O on a blocking thread, so
    /// not under `auth`): parallel attempts cannot lose a counted failure.
    pub lockout_io: Arc<tokio::sync::Mutex<()>>,
    /// B11-TAILACL: serializes the Tailscale rules read-modify-write (UI change, key binding).
    pub rules_io: unattended::RulesIo,
    pub next_signin_check: Mutex<Option<std::time::Instant>>,
}

#[derive(Clone)]
pub(crate) struct SessionCommands {
    tx: mpsc::Sender<HostCommand>,
    audio: audio::Cutoff,
}

impl SessionCommands {
    async fn send(&self, command: HostCommand) {
        if matches!(
            command,
            HostCommand::EndSession(_)
                | HostCommand::RevokeDevice(_)
                | HostCommand::MediaTimeout(_)
        ) || matches!(command, HostCommand::ReducePermissions { keep, .. }
                if !keep.contains(rc_core::Permissions::VIEW | rc_core::Permissions::AUDIO))
        {
            self.audio.revoke();
        }
        let _ = self.tx.send(command).await;
    }
}

/// Pre-auth connections one source may hold at once (of `MAX_PREAUTH_CONNS`): a single
/// unauthenticated peer cannot keep every legitimate viewer out (plan §6, M2 peer/IP backoff).
const MAX_PREAUTH_PER_SOURCE: usize = 1;
/// Relayed connections have no address: together they count as one source holding at most
/// half the slots, so the rest stays for direct and tailnet viewers.
const MAX_PREAUTH_RELAYED: usize = limits::MAX_PREAUTH_CONNS / 2;

/// Pre-auth connections a site (IPv4 /24, IPv6 /48: one subscriber's addresses, however many
/// /64s it holds) may hold at once: half, so one network cannot take every slot either.
const MAX_PREAUTH_PER_SITE: usize = limits::MAX_PREAUTH_CONNS / 2;

/// What a pre-auth connection counts against: its source, or its source's site.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Source(IpAddr),
    Relay,
    Device(DeviceId),
    Site(IpAddr),
}

/// Pre-auth connections per key.
type Sources = Arc<Mutex<HashMap<Key, usize>>>;

/// One pre-auth slot, and one of each of its keys'.
pub(crate) struct PreAuth {
    _slot: OwnedSemaphorePermit,
    src: (Sources, Vec<Key>),
}

impl Drop for PreAuth {
    fn drop(&mut self) {
        let (m, keys) = &self.src;
        let mut m = lock(m);
        for k in keys {
            if let Some(n) = m.get_mut(k) {
                *n -= 1;
                if *n == 0 {
                    m.remove(k);
                }
            }
        }
    }
}

/// Same rule as rc-transport's accept loop: IPv6 counts per /64 (one host usually owns one).
fn source(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & (u128::MAX << 64)).into()),
        v4 => v4,
    }
}

/// The /24 (IPv4) or /48 (IPv6) holding `ip`. A tailnet address is its own site: every node of a
/// tailnet shares fd7a:115c:a1e0::/48, and tailscaled vouches for each address.
fn site(ip: IpAddr) -> IpAddr {
    if rc_core::is_tailnet_ip(ip) {
        return source(ip);
    }
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & (u128::MAX << 80)).into()),
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) & 0xFFFF_FF00).into()),
    }
}

const MAX_PREAUTH_REMEMBERED: usize = 2;

/// None = refuse: all pre-auth slots taken, or this source (or its site) holds its share.
fn preauth(
    slots: &Arc<Semaphore>,
    sources: &Sources,
    addr: Option<SocketAddr>,
    peer: DeviceId,
    reserved: Option<&Arc<Semaphore>>,
) -> Option<PreAuth> {
    let reserved = reserved.and_then(|slots| slots.clone().try_acquire_owned().ok());
    let remembered = reserved.is_some();
    let slot = reserved.or_else(|| slots.clone().try_acquire_owned().ok())?;
    let keys = match (remembered, addr) {
        (true, _) => vec![(Key::Device(peer), 1)],
        (false, Some(a)) => vec![
            (Key::Source(source(a.ip())), MAX_PREAUTH_PER_SOURCE),
            (Key::Site(site(a.ip())), MAX_PREAUTH_PER_SITE),
        ],
        (false, None) => vec![(Key::Relay, MAX_PREAUTH_RELAYED), (Key::Device(peer), 1)],
    };
    let mut m = lock(sources);
    if keys
        .iter()
        .any(|(k, max)| m.get(k).is_some_and(|n| n >= max))
    {
        return None;
    }
    for (k, _) in &keys {
        *m.entry(*k).or_insert(0) += 1;
    }
    Some(PreAuth {
        _slot: slot,
        src: (sources.clone(), keys.into_iter().map(|(k, _)| k).collect()),
    })
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS RNG unavailable"); // fail closed: no ids or nonces without a CSPRNG
    b
}

/// Resolves once the host loop signals shutdown (or is gone).
pub(crate) async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

type SessionAuditJob = Box<dyn FnOnce(&dyn AuditSink) + Send>;

impl Shared {
    pub fn auth(&self) -> MutexGuard<'_, Auth> {
        lock(&self.auth)
    }

    /// fsync-ed append (plan §4.1: on a blocking thread).
    pub async fn audit(&self, ev: AuditEvent) -> Result<(), AuditError> {
        let a = self.audit.clone();
        tokio::task::spawn_blocking(move || a.append(ev))
            .await
            .unwrap_or_else(|e| Err(AuditError(e.to_string())))
    }

    pub async fn audit_reverted(&self, peer: DeviceId, node_id: Option<String>) {
        if let Err(error) = self
            .audit(AuditEvent::AdmissionWriteReverted { peer, node_id })
            .await
        {
            self.status
                .send_modify(|s| s.last_error = Some(error.to_string()));
        }
    }

    pub fn session_audit(
        &self,
        append: impl FnOnce(&dyn AuditSink) -> Result<(), AuditError> + Send + 'static,
    ) -> tokio::sync::oneshot::Receiver<Result<(), AuditError>> {
        let (reply, result) = tokio::sync::oneshot::channel();
        let _ = self.session_audit.send(Box::new(move |audit| {
            let _ = reply.send(append(audit));
        }));
        result
    }

    /// Publish the current OTP (None once expired, consumed or discarded).
    pub fn refresh_otp(&self, auth: &Auth) {
        let otp = auth.otp.current(self.clock.now());
        self.status.send_modify(|s| s.otp = otp);
    }
}

pub fn spawn_host(deps: HostDeps, policy: HostPolicy) -> (HostHandle, tokio::task::JoinHandle<()>) {
    let (status, status_rx) = watch::channel(HostStatus {
        device_id: deps.device_id,
        short_id: None,
        listen_addrs: policy.listen_addrs,
        incoming_enabled: true,
        otp: None,
        sessions: vec![],
        last_error: None,
        clip_over_limit: 0,
    });
    let (cmd_tx, cmd_rx) = mpsc::channel(32);
    // Keep start/end in submission order even when the caller stops waiting.
    let (session_audit, mut history) = mpsc::unbounded_channel::<SessionAuditJob>();
    let audit = deps.audit.clone();
    tokio::spawn(async move {
        while let Some(job) = history.recv().await {
            let audit = audit.clone();
            let Ok(queue) = tokio::task::spawn_blocking(move || {
                job(&*audit);
                // Drain records already submitted even if runtime shutdown cancels this task.
                while let Ok(job) = history.try_recv() {
                    job(&*audit);
                }
                history
            })
            .await
            else {
                break;
            };
            history = queue;
        }
    });
    let sh = Arc::new(Shared {
        media: deps.media,
        consent: deps.consent,
        audit: deps.audit,
        session_audit,
        session_audit_slots: Arc::new(Semaphore::new(2 * usize::from(policy.max_sessions))),
        pins: deps.pins,
        clock: deps.clock,
        video: policy.video,
        codecs: policy.codecs,
        host_label: rc_proto::sanitize_label(&policy.host_label),
        service_host: policy.service_host,
        transfer: deps.transfer,
        unattended: deps.unattended,
        tailnet_rules: deps.tailnet_rules.clone(),
        auth: Mutex::new(Auth {
            otp: OtpManager::new(policy.otp),
            otp_reset: 0,
            rate: RateLimiter::new(policy.rate),
            denied: HashMap::new(),
        }),
        status,
        first_keys: Mutex::default(),
        pending_grants: Mutex::default(),
        sessions: Mutex::default(),
        slots: Arc::new(Semaphore::new(policy.max_sessions.into())),
        unattended_gen: Default::default(),
        access_gen: Default::default(),
        rules_gen: Default::default(),
        unattended_sessions: Mutex::default(),
        following: Default::default(),
        lockout_io: Default::default(),
        password_attempts: Default::default(),
        rules_io: unattended::rules_worker(deps.tailnet_rules),
        next_signin_check: Default::default(),
    });
    let task = tokio::spawn(host_loop(sh, deps.conns, cmd_rx));
    (
        HostHandle {
            commands: cmd_tx,
            status: status_rx,
        },
        task,
    )
}

async fn host_loop(
    sh: Arc<Shared>,
    mut conns: mpsc::Receiver<Arc<dyn Connection>>,
    mut cmds: mpsc::Receiver<HostCommand>,
) {
    let (stop_tx, stop) = watch::channel(false);
    let preauth_slots = Arc::new(Semaphore::new(limits::MAX_PREAUTH_CONNS));
    let remembered_slots = Arc::new(Semaphore::new(MAX_PREAUTH_REMEMBERED));
    let sources = Sources::default();
    let mut lookups = JoinSet::new();
    let mut tasks = JoinSet::new();
    let mut accepting = true;
    let mut policy: Option<tokio::task::JoinHandle<()>> = None;
    loop {
        tokio::select! {
            c = conns.recv(), if accepting && lookups.len() < limits::MAX_PREAUTH_CONNS => match c {
                None => accepting = false,
                Some(conn) if sh.status.borrow().incoming_enabled => {
                    if remembered_slots.available_permits() == 0 {
                        let peer = conn.peer();
                        // No reserved capacity right now. Apply ordinary quotas without disk I/O.
                        if let Some(p) = preauth(
                            &preauth_slots, &sources, peer.remote_addr, peer.device_id, None,
                        ) {
                            tasks.spawn(session::run(sh.clone(), conn, p, stop.clone()));
                        } else {
                            conn.close(close_code::POLICY, b"busy");
                        }
                    } else {
                        let sh = sh.clone();
                        lookups.spawn_blocking(move || {
                            let remembered = sh.pins.is_pinned(&conn.peer().device_id)
                                || handshake::has_bound_allow_rule(&sh, &*conn);
                            (conn, remembered)
                        });
                    }
                }
                Some(conn) => conn.close(close_code::POLICY, b"busy"),
            },
            Some(Ok((conn, remembered))) = lookups.join_next(), if !lookups.is_empty() => {
                let peer = conn.peer();
                match preauth(
                    &preauth_slots, &sources, peer.remote_addr, peer.device_id,
                    remembered.then_some(&remembered_slots),
                ) {
                    Some(p) if sh.status.borrow().incoming_enabled => {
                        tasks.spawn(session::run(sh.clone(), conn, p, stop.clone()));
                    }
                    _ => conn.close(close_code::POLICY, b"busy"),
                }
            },
            _ = async { policy.as_mut().expect("active policy command").await }, if policy.is_some() => {
                policy = None;
            }
            cmd = cmds.recv(), if policy.is_none() => match cmd {
                None | Some(HostCommand::Shutdown) => break,
                Some(HostCommand::ShutdownIfIdle(reply)) => {
                    let idle = tasks.is_empty() && lookups.is_empty();
                    if reply.send(idle).is_ok() && idle {
                        break;
                    }
                }
                Some(c @ (HostCommand::SetUnattended { .. } | HostCommand::SetAccess { .. }
                    | HostCommand::SetTailnetRules { .. } | HostCommand::ForgetTailnetKey { .. })) => {
                    // Keep the revision guard alive if the host loop is dropped during blocking I/O.
                    let sh = sh.clone();
                    policy = Some(tokio::spawn(async move { command(&sh, c).await }));
                }
                Some(c) => command(&sh, c).await,
            },
            Some(_) = tasks.join_next() => {}
        }
    }
    for session in lock(&sh.sessions).values() {
        session.audio.revoke();
    }
    let _ = stop_tx.send(true);
    while tasks.join_next().await.is_some() {}
}

async fn command(sh: &Shared, c: HostCommand) {
    let c = match c {
        HostCommand::SetUnattended { password, reply } => {
            let _ = reply.send(unattended::set(sh, password).await);
            return;
        }
        HostCommand::RevokeDevice(peer) => return unattended::revoke(sh, peer).await,
        HostCommand::SetAccess {
            peer,
            access,
            reply,
        } => {
            let _ = reply.send(unattended::set_access(sh, peer, access).await);
            return;
        }
        HostCommand::SetTailnetRules { rules, reply } => {
            let _ = reply.send(unattended::set_tailnet_rules(sh, rules).await);
            return;
        }
        HostCommand::ForgetTailnetKey { node_id, reply } => {
            let _ = reply.send(unattended::forget_key(sh, node_id).await);
            return;
        }
        c => c,
    };
    let target = match &c {
        HostCommand::RotateOtp | HostCommand::InitializeOtp => {
            if sh.media.secure_sessions_only() {
                return;
            }
            let generation = {
                let mut a = sh.auth();
                let now = sh.clock.now();
                if matches!(c, HostCommand::RotateOtp) {
                    a.otp_reset += 1;
                    a.rate.record(&rc_auth::LimitKey::Host, true, now);
                }
                let v = a.otp.rotate(now);
                let g = v.generation;
                sh.status.send_modify(|s| s.otp = Some(v));
                g
            };
            if let Err(e) = sh.audit(AuditEvent::OtpRotated { generation }).await {
                sh.status
                    .send_modify(|s| s.last_error = Some(e.to_string()));
            }
            return;
        }
        HostCommand::SetIncoming(on) => {
            sh.status.send_modify(|s| s.incoming_enabled = *on);
            return;
        }
        HostCommand::SetShortId(id) => {
            sh.status
                .send_if_modified(|s| std::mem::replace(&mut s.short_id, *id) != *id);
            return;
        }
        HostCommand::PauseInput { session, .. }
        | HostCommand::ReducePermissions { session, .. }
        | HostCommand::EndSession(session)
        | HostCommand::MediaTimeout(session)
        | HostCommand::SendFile { session, .. }
        | HostCommand::CancelTransfer { session, .. } => *session,
        // handled by host_loop / above
        HostCommand::Shutdown
        | HostCommand::ShutdownIfIdle(_)
        | HostCommand::SetUnattended { .. }
        | HostCommand::RevokeDevice(_)
        | HostCommand::SetAccess { .. }
        | HostCommand::SetTailnetRules { .. }
        | HostCommand::ForgetTailnetKey { .. } => {
            return;
        }
    };
    let tx = lock(&sh.sessions).get(&target).cloned();
    if let Some(tx) = tx {
        tx.send(c).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preauth_share_per_source() {
        let slots = Arc::new(Semaphore::new(limits::MAX_PREAUTH_CONNS));
        let src = Sources::default();
        let at = |s: &str| Some(SocketAddr::new(s.parse().unwrap(), 1));
        let a = preauth(&slots, &src, at("10.0.0.1"), DeviceId([0; 32]), None).unwrap();
        assert!(
            preauth(&slots, &src, at("10.0.0.1"), DeviceId([0; 32]), None).is_none(),
            "2nd from one source"
        );
        assert!(
            preauth(&slots, &src, at("::ffff:10.0.0.1"), DeviceId([0; 32]), None).is_none(),
            "mapped v4"
        );
        let b = preauth(&slots, &src, at("2001:db8::1"), DeviceId([0; 32]), None).unwrap();
        assert!(
            preauth(&slots, &src, at("2001:db8::2"), DeviceId([0; 32]), None).is_none(),
            "same /64"
        );
        let c = preauth(&slots, &src, at("2001:db8:0:1::1"), DeviceId([0; 32]), None).unwrap();
        let d = preauth(&slots, &src, None, DeviceId([42; 32]), None).unwrap(); // relayed: no address
        assert!(
            preauth(&slots, &src, None, DeviceId([42; 32]), None).is_none(),
            "all slots taken"
        );
        drop((a, d));
        let _a = preauth(&slots, &src, at("10.0.0.1"), DeviceId([0; 32]), None).unwrap();
        drop((b, c));
        assert_eq!(
            lock(&src).len(),
            2,
            "freed sources are forgotten (one source + its site left)"
        );
    }

    #[test]
    fn one_site_holds_at_most_half_the_preauth_slots() {
        let slots = Arc::new(Semaphore::new(limits::MAX_PREAUTH_CONNS));
        let src = Sources::default();
        let at = |s: &str| Some(SocketAddr::new(s.parse().unwrap(), 1));
        // four /64s of one /48 (one IPv6 subscriber)
        let a = preauth(&slots, &src, at("2001:db8:0:1::1"), DeviceId([0; 32]), None).unwrap();
        let _b = preauth(&slots, &src, at("2001:db8:0:2::1"), DeviceId([0; 32]), None).unwrap();
        assert!(
            preauth(&slots, &src, at("2001:db8:0:3::1"), DeviceId([0; 32]), None).is_none(),
            "site share"
        );
        let _x = preauth(&slots, &src, at("10.0.0.1"), DeviceId([0; 32]), None)
            .expect("others still get in");
        let _y = preauth(&slots, &src, at("10.0.0.2"), DeviceId([0; 32]), None).unwrap();
        drop(a);
        assert!(
            preauth(&slots, &src, at("10.0.0.3"), DeviceId([0; 32]), None).is_none(),
            "an IPv4 /24 is one site too"
        );
        assert!(preauth(&slots, &src, at("2001:db8:0:3::1"), DeviceId([0; 32]), None).is_some());
        drop((_b, _x, _y));
        // tailnet nodes all live in one /48 but are separate sites
        let _t: Vec<_> = (1..=3)
            .map(|n| {
                preauth(
                    &slots,
                    &src,
                    at(&format!("fd7a:115c:a1e0:{n}::1")),
                    DeviceId([0; 32]),
                    None,
                )
                .unwrap()
            })
            .collect();
    }

    /// Relayed connections (no address) never take more than half the slots.
    #[test]
    fn relayed_preauth_leaves_slots_for_direct() {
        let slots = Arc::new(Semaphore::new(limits::MAX_PREAUTH_CONNS));
        let src = Sources::default();
        let relayed: Vec<_> = (0..MAX_PREAUTH_RELAYED)
            .map(|i| preauth(&slots, &src, None, DeviceId([i as u8; 32]), None).unwrap())
            .collect();
        assert!(
            preauth(&slots, &src, None, DeviceId([42; 32]), None).is_none(),
            "relayed share used up"
        );
        let direct: Vec<_> = (0..limits::MAX_PREAUTH_CONNS - MAX_PREAUTH_RELAYED)
            .map(|i| {
                preauth(
                    &slots,
                    &src,
                    Some(SocketAddr::from(([10, 0, 0, i as u8], 1))),
                    DeviceId([0; 32]),
                    None,
                )
            })
            .collect();
        assert!(
            direct.iter().all(Option::is_some),
            "direct viewers still get in"
        );
        drop(relayed);
        assert!(
            !lock(&src).contains_key(&Key::Relay),
            "freed relayed share is forgotten"
        );
    }

    #[test]
    fn relayed_device_gets_one_slot_and_remembered_devices_have_reserved_slots() {
        let ordinary = Arc::new(Semaphore::new(2));
        let reserved = Arc::new(Semaphore::new(MAX_PREAUTH_REMEMBERED));
        let src = Sources::default();
        let a = DeviceId([1; 32]);
        let b = DeviceId([2; 32]);
        let c = DeviceId([3; 32]);
        let _first = preauth(&ordinary, &src, None, a, None).unwrap();
        assert!(preauth(&ordinary, &src, None, a, None).is_none());
        let addr = Some("192.0.2.1:1".parse().unwrap());
        let _second = preauth(&ordinary, &src, addr, b, None).unwrap();
        let _direct = preauth(&ordinary, &src, addr, c, Some(&reserved)).unwrap();
        assert!(preauth(&ordinary, &src, None, c, Some(&reserved)).is_none());
        let _relayed = preauth(&ordinary, &src, None, b, Some(&reserved)).unwrap();
    }
    #[test]
    fn remembered_devices_overflow_into_ordinary_slots_with_ordinary_quotas() {
        let ordinary = Arc::new(Semaphore::new(limits::MAX_PREAUTH_CONNS));
        let reserved = Arc::new(Semaphore::new(MAX_PREAUTH_REMEMBERED));
        let src = Sources::default();
        let addr = Some("192.0.2.1:1".parse().unwrap());
        let admit = |id| preauth(&ordinary, &src, addr, DeviceId([id; 32]), Some(&reserved));
        let _a = admit(1).unwrap();
        let _b = admit(2).unwrap();
        assert_eq!(ordinary.available_permits(), limits::MAX_PREAUTH_CONNS);
        let _c = admit(3).unwrap();
        assert!(
            admit(4).is_none(),
            "ordinary per-source quota still applies"
        );
    }
}
