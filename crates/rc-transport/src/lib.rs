//! iroh Endpoint (DirectOnly in M1), probe, dial target parsing (plan §4.5). Owner: T1.

mod conn;
pub mod directory;
pub mod fetch;
mod ip_limit;
pub mod mdns;
#[cfg(test)]
mod net_tests;
mod portmap;
mod probe;
#[cfg(test)]
mod tailnet_tests;
#[cfg(test)]
mod tests;

use iroh::endpoint::{
    ConnectError, ConnectingError, ConnectionError, IncomingAddr, PortmapperConfig, presets,
};
use iroh::{EndpointAddr, PublicKey, RelayMode, RelayUrl, SecretKey};
use rc_core::{Connection, DeviceId, NetError, PathKind, PortMapState, ShortId};
use rc_proto::limits::HANDSHAKE_TIMEOUT;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

pub const DEFAULT_QUIC_PORT: u16 = 47810;
pub const DEFAULT_PROBE_PORT: u16 = 47809;

/// QUIC handshakes in flight at once; more are refused before any crypto work.
const MAX_HANDSHAKES: usize = 16;
/// Of those, relayed ones (no source address, so no per-source limit) at most: the rest stays
/// for direct and tailnet dials.
const MAX_RELAYED_HANDSHAKES: usize = MAX_HANDSHAKES / 2;

/// A handshake slot, plus one of the relayed share for a relayed incoming. None = refuse.
fn handshake_slot(
    slots: &Arc<Semaphore>,
    relayed: Option<&Arc<Semaphore>>,
) -> Option<(OwnedSemaphorePermit, Option<OwnedSemaphorePermit>)> {
    let share = match relayed {
        Some(r) => Some(r.clone().try_acquire_owned().ok()?),
        None => None,
    };
    Some((slots.clone().try_acquire_owned().ok()?, share))
}

/// DirectOnly is the default and never touches a relay. Full/RelayOnly use only `relay_urls`
/// (self-hosted; never n0's public relays or DNS/pkarr lookup).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetMode {
    DirectOnly, // M1
    /// IP sockets + relay: starts on the relay, iroh hole punching moves it to a direct path.
    Full,
    /// No IP socket at all: only the relay sees this device's IP.
    RelayOnly,
    TailnetOnly,
}

pub struct TransportConfig {
    pub secret_key: Zeroizing<[u8; 32]>,
    pub mode: NetMode,
    pub quic_port: u16,
    pub probe_port: Option<u16>,
    pub bind_ips: Vec<IpAddr>, // 빈 값 = 0.0.0.0 + ::
    pub relay_urls: Vec<String>,
    pub directory_url: Option<String>,
}

/// `Addr`/`Host` 의 port 는 **probe port** 다 (생략 시 47809). QUIC port 는 probe 응답에서 받는다.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DialTarget {
    Addr(SocketAddr),
    Host(String), // hostname[:port], MagicDNS
    Device {
        id: DeviceId,
        addrs: Vec<SocketAddr>,
    },
    Short(ShortId), // M2
}

/// connection code → ShortId → SocketAddr → [v6]:port → hostname 순.
/// A code dials its own QUIC addresses with its DeviceId as the expected key (no probe).
/// Asks the probe port at `addr` for its host's key (Timeout: nothing answers, or incoming off).
pub async fn probe_host(addr: SocketAddr) -> Result<DeviceId, NetError> {
    probe::query(addr).await.map(|(_, id)| id)
}

/// Query a tailnet probe port from a specific local tailnet address.
pub async fn probe_tailnet_host(addr: SocketAddr, local: IpAddr) -> Result<DeviceId, NetError> {
    if !rc_core::is_tailnet_ip(addr.ip()) || !rc_core::is_tailnet_ip(local) {
        return Err(NetError::NotSupported("expected tailnet addresses"));
    }
    probe::query_from(addr, SocketAddr::new(local, 0))
        .await
        .map(|(_, id)| id)
}

pub fn parse_target(s: &str) -> Option<DialTarget> {
    let s = s.trim();
    if rc_core::ConnectCode::looks_like(s) {
        // never falls through to a host name: a damaged code is an error, not "rc1-…" in DNS
        let c = rc_core::ConnectCode::parse(s)?;
        return Some(DialTarget::Device {
            id: c.device_id,
            addrs: c.addrs.into_iter().map(canonical_addr).collect(),
        });
    }
    if let Some(id) = ShortId::parse(s) {
        return Some(DialTarget::Short(id));
    }
    if let Ok(a) = s.parse::<SocketAddr>() {
        return (a.port() != 0).then_some(DialTarget::Addr(canonical_addr(a)));
    }
    let bare = s
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(s);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some(DialTarget::Addr(SocketAddr::new(
            ip.to_canonical(),
            DEFAULT_PROBE_PORT,
        )));
    }
    let host = match s.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok_and(|p| p != 0) => h,
        Some(_) => return None,
        None => s,
    };
    valid_hostname(host).then(|| DialTarget::Host(s.to_owned()))
}

pub fn canonical_addr(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(a, |ip| SocketAddr::new(ip.into(), a.port())),
        SocketAddr::V4(_) => a,
    }
}

/// RFC 1123 labels. An all-digit last label is refused so getaddrinfo never reads it as a short IPv4 form.
fn valid_hostname(h: &str) -> bool {
    let h = h.strip_suffix('.').unwrap_or(h);
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    (1..=253).contains(&h.len())
        && h.split('.').all(label_ok)
        && !h
            .rsplit('.')
            .next()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
}

/// 사설·ULA·link-local·loopback = Lan, 100.64/10·fd7a:115c:a1e0::/48 = Tailnet, 그 외 Direct
pub fn classify_path(a: &SocketAddr) -> PathKind {
    match a.ip().to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 100 && o[1] & 0xc0 == 64 {
                PathKind::Tailnet
            } else if v4.is_private() || v4.is_link_local() || v4.is_loopback() {
                PathKind::Lan
            } else {
                PathKind::Direct
            }
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if s[..3] == [0xfd7a, 0x115c, 0xa1e0] {
                PathKind::Tailnet
            } else if v6.is_unique_local() || v6.is_unicast_link_local() || v6.is_loopback() {
                PathKind::Lan
            } else {
                PathKind::Direct
            }
        }
    }
}

fn bind_opts(ip: IpAddr, default: bool) -> iroh::endpoint::BindOpts {
    let opts = iroh::endpoint::BindOpts::default().set_is_required(!(default && ip.is_ipv6()));
    if tailnet_ip(&ip) {
        // shortcut: iroh source-routed QUIC traffic can bypass these destination prefixes,
        // require a socket-level filter when iroh exposes one.
        opts.set_prefix_len(if ip.is_ipv4() { 10 } else { 48 })
            .set_is_default_route(false)
    } else {
        opts
    }
}

fn tailnet_ip(ip: &IpAddr) -> bool {
    classify_path(&SocketAddr::new(*ip, 0)) == PathKind::Tailnet
}

/// What TailnetOnly may dial: tailnet addresses only. No name lookup (the caller resolves
/// MagicDNS names from tailscaled) and no ID (no directory).
fn tailnet_target(t: &DialTarget) -> bool {
    match t {
        DialTarget::Addr(a) => tailnet_ip(&a.ip()),
        DialTarget::Device { addrs, .. } => {
            !addrs.is_empty() && addrs.iter().all(|a| tailnet_ip(&a.ip()))
        }
        DialTarget::Host(_) | DialTarget::Short(_) => false,
    }
}

pub struct Endpoint {
    ep: iroh::Endpoint,
    id: DeviceId,
    probe_addrs: Vec<SocketAddr>,
    probe_on: Arc<AtomicBool>,
    incoming: Mutex<mpsc::Receiver<conn::IrohConn>>,
    mode: NetMode,
    directory_url: Option<String>,
    /// The only relays a ShortId dial may use: a directory can't steer us to its own relay.
    relays: Vec<RelayUrl>,
    tasks: std::sync::Mutex<JoinSet<()>>, // probe responders + accept loop, aborted on drop/close
    /// (port mapping setting, incoming) -> the mapper task; both on = router port open.
    map_ctl: watch::Sender<(bool, bool)>,
    map_state: watch::Receiver<PortMapState>,
}

/// Caps what a peer (authenticated or not) can make us buffer. noq defaults are 100+100 streams,
/// 1.25 MB per stream and an unlimited connection window (~250 MB per connection before auth).
/// We use 1 bidi (Control) and uni streams for Input + stream-per-frame Video (≤ a few in flight).
fn quic_limits() -> iroh::endpoint::QuicTransportConfig {
    use iroh::endpoint::{QuicTransportConfig, VarInt};
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(2))
        // File streams can fill every negotiated slot while media and input remain active.
        .max_concurrent_uni_streams(VarInt::from_u32(
            16 + rc_proto::limits::MAX_TRANSFERS as u32,
        ))
        // ≤ ~870 MTU-sized chunks: noq closes the connection when one unread stream buffers > 1024
        // chunks ("too many gaps"), so a bigger window lets a briefly stalled reader kill the link.
        // Bigger frames just need the reader to keep reading (1 MiB / 50 ms RTT ≈ 160 Mbit/s).
        .stream_receive_window(VarInt::from_u32(1 << 20))
        .receive_window(VarInt::from_u32(16 << 20))
        .datagram_receive_buffer_size(Some(4096))
        .datagram_send_buffer_size(320)
        .build()
}

/// B9-AUTO: the id `Endpoint::bind` gives this key, without binding (the Windows service writes
/// it before it listens anywhere).
pub fn device_id_for(secret_key: &[u8; 32]) -> DeviceId {
    DeviceId(*SecretKey::from_bytes(secret_key).public().as_bytes())
}

impl Endpoint {
    /// ALPN rc/1, 0-RTT 끔, probe 응답기 포함
    pub async fn bind(cfg: TransportConfig) -> Result<Self, NetError> {
        Self::bind_incoming(cfg, true).await
    }

    /// Bind a host with its initial incoming policy already in effect.
    pub async fn bind_incoming(cfg: TransportConfig, enabled: bool) -> Result<Self, NetError> {
        Self::bind_with(cfg, Arc::new(portmap::Router::default()), Some(enabled)).await
    }

    pub async fn bind_dialer(cfg: TransportConfig) -> Result<Self, NetError> {
        Self::bind_with(cfg, Arc::new(portmap::Router::default()), None).await
    }

    async fn bind_with(
        cfg: TransportConfig,
        gateway: Arc<dyn portmap::Gateway>,
        incoming: Option<bool>,
    ) -> Result<Self, NetError> {
        let listening = incoming.is_some();
        let enabled = incoming.unwrap_or(false);
        let bind_err = |e: &dyn std::fmt::Display| NetError::Bind(e.to_string());
        let relay = relay_mode(&cfg)?;
        let default = cfg.bind_ips.is_empty();
        let ips = if cfg.mode == NetMode::RelayOnly {
            vec![] // no UDP socket, no probe responder
        } else if default {
            vec![Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()]
        } else {
            cfg.bind_ips.clone()
        };
        // Minimal = no relay, no address lookup. Never presets::N0 (public relay + DNS).
        let mut b = iroh::Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&cfg.secret_key))
            .clear_ip_transports();
        for ip in &ips {
            // the default [::] is optional so IPv4-only hosts still bind
            let opts = bind_opts(*ip, default);
            b = b
                .bind_addr_with_opts(SocketAddr::new(*ip, cfg.quic_port), opts)
                .map_err(|e| bind_err(&e))?;
        }
        if let Some(m) = relay {
            b = b.relay_mode(m);
        }
        let ep = b
            .portmapper_config(PortmapperConfig::Disabled)
            .transport_config(quic_limits())
            .alpns(if listening {
                vec![rc_proto::ALPN.to_vec()]
            } else {
                Vec::new()
            })
            .max_tls_tickets(0) // no session tickets = no 0-RTT
            .bind()
            .await
            .map_err(|e| match e {
                iroh::endpoint::BindError::Sockets { source, .. } => NetError::Io(source),
                e => bind_err(&e),
            })?;
        let id = DeviceId(*ep.id().as_bytes());

        let mut tasks = JoinSet::new();
        let mut probe_addrs = vec![];
        let probe_on = Arc::new(AtomicBool::new(enabled));
        if let Some(port) = cfg.probe_port.filter(|_| listening) {
            let quic = ep.bound_sockets();
            for ip in &ips {
                let sock = match probe::bind_udp(SocketAddr::new(*ip, port)) {
                    Ok(s) => s,
                    Err(_) if default && ip.is_ipv6() => continue,
                    Err(e) => {
                        ep.close().await;
                        return Err(e.into());
                    }
                };
                let local = sock.local_addr()?;
                // reply with the QUIC port of the same IP (or at least the same family)
                let Some(q) = quic
                    .iter()
                    .find(|q| q.ip() == local.ip())
                    .or_else(|| quic.iter().find(|q| q.is_ipv4() == local.is_ipv4()))
                else {
                    continue;
                };
                probe_addrs.push(local);
                tasks.spawn(probe::respond(
                    sock,
                    q.port(),
                    id,
                    probe_on.clone(),
                    tailnet_ip(ip),
                ));
            }
        }
        let (tx, rx) = mpsc::channel(rc_proto::limits::MAX_PREAUTH_CONNS);
        if listening {
            tasks.spawn(accept_loop(ep.clone(), id, tx, probe_on.clone()));
        }
        let (map_ctl, ctl_rx) = watch::channel((false, enabled));
        let (state_tx, map_state) = watch::channel(PortMapState::Off);
        // only an IPv4 QUIC socket can be mapped (UPnP / NAT-PMP / PCP here are IPv4)
        let v4_port = ep
            .bound_sockets()
            .iter()
            .find(|a| a.is_ipv4())
            .map(|a| a.port());
        if listening && let Some(port) = v4_port.and_then(std::num::NonZeroU16::new) {
            tasks.spawn(portmap::run(gateway, port, ctl_rx, state_tx));
        }
        Ok(Self {
            ep,
            id,
            probe_addrs,
            probe_on,
            incoming: Mutex::new(rx),
            mode: cfg.mode,
            directory_url: cfg.directory_url,
            relays: cfg
                .relay_urls
                .iter()
                .filter_map(|u| u.parse().ok())
                .collect(),
            tasks: std::sync::Mutex::new(tasks),
            map_ctl,
            map_state,
        })
    }

    pub fn device_id(&self) -> DeviceId {
        self.id
    }

    /// QUIC sockets.
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.ep.bound_sockets()
    }

    /// UDP probe sockets. This is the address a viewer types (`DialTarget::Addr`).
    pub fn probe_addrs(&self) -> Vec<SocketAddr> {
        self.probe_addrs.clone()
    }

    /// Incoming on/off (default on): probe replies AND QUIC handshakes. Off, both are dropped
    /// silently before TLS, so a host that takes no connections never hands its DeviceId (probe
    /// reply or TLS certificate) to anyone who asks.
    /// Also releases a router port mapping while off (a host that is not sharing has no open port).
    pub fn set_incoming_enabled(&self, on: bool) {
        self.probe_on.store(on, Ordering::Relaxed);
        self.map_ctl
            .send_if_modified(|c| std::mem::replace(&mut c.1, on) != on);
    }

    /// M2.5 opt-in: ask the router (UPnP-IGD / NAT-PMP / PCP) to forward the QUIC port while
    /// incoming is on. Default off. No effect in RelayOnly (no socket to map).
    pub fn set_port_mapping(&self, on: bool) {
        self.map_ctl
            .send_if_modified(|c| std::mem::replace(&mut c.0, on) != on);
    }

    /// Router port mapping state, `Off` unless [`Self::set_port_mapping`] and incoming are on.
    pub fn port_mapping(&self) -> watch::Receiver<PortMapState> {
        self.map_state.clone()
    }

    /// Signs and sends `POST /v1/register` with this endpoint's home relay. Call every `HEARTBEAT`.
    pub async fn register(&self) -> Result<ShortId, NetError> {
        let url = self.directory()?;
        tokio::time::timeout(HANDSHAKE_TIMEOUT, self.ep.online())
            .await
            .map_err(|_| NetError::Dial("relay not reachable".into()))?;
        let relay = self.ep.addr().relay_urls().next().cloned();
        let relay = relay.ok_or_else(|| NetError::Dial("no home relay".into()))?;
        directory::register(url, self.ep.secret_key(), relay.as_str()).await
    }

    fn directory(&self) -> Result<&str, NetError> {
        match (&self.directory_url, self.mode) {
            (Some(u), NetMode::Full | NetMode::RelayOnly) => Ok(u),
            _ => Err(NetError::NotSupported(
                "ID connections need relay_enabled, relay_urls and directory_url",
            )),
        }
    }

    /// Addr/Host 는 probe 후 dial. Short = directory lookup, then dial the DeviceId it gave via its relay.
    pub async fn dial(
        &self,
        t: DialTarget,
        expected: Option<DeviceId>,
    ) -> Result<Arc<dyn Connection>, NetError> {
        // a probe or direct dial would send from our IP, which RelayOnly hides
        if self.mode == NetMode::RelayOnly && !matches!(t, DialTarget::Short(_)) {
            return Err(NetError::NotSupported("RelayOnly connects by ID only"));
        }
        if self.mode == NetMode::TailnetOnly && !tailnet_target(&t) {
            return Err(NetError::NotSupported(
                "TailnetOnly dials tailnet addresses only",
            ));
        }
        let mut relay = None;
        let (id, addrs) = match t {
            DialTarget::Addr(a) => {
                let (port, id) = probe::query(a).await?;
                let mut a = a; // keeps an IPv6 scope id (fe80::1%2)
                a.set_port(port);
                (id, vec![a])
            }
            DialTarget::Host(h) => {
                let with_port = if h.rsplit_once(':').is_some() {
                    h
                } else {
                    format!("{h}:{DEFAULT_PROBE_PORT}")
                };
                let mut last = NetError::Dial("host did not resolve".into());
                let mut found = None;
                // shortcut: probes resolved addresses one by one (2 s each); probe in parallel if names with many dead addresses show up.
                for a in tokio::net::lookup_host(&with_port).await? {
                    match probe::query(a).await {
                        Ok((port, id)) => {
                            let mut a = a;
                            a.set_port(port);
                            found = Some((id, vec![a]));
                            break;
                        }
                        Err(e) => last = e,
                    }
                }
                found.ok_or(last)?
            }
            DialTarget::Device { id, addrs } => (id, addrs),
            DialTarget::Short(s) => {
                let (id, url) = directory::lookup(self.directory()?, s).await?;
                let url = url.parse::<RelayUrl>();
                let url = url.map_err(|_| NetError::Dial("directory: bad relay_url".into()))?;
                // the directory is not trusted: an unknown relay would learn our IP and the session timing
                if !self.relays.contains(&url) {
                    return Err(NetError::Dial(format!(
                        "directory: relay {url} is not configured"
                    )));
                }
                relay = Some(url);
                (id, vec![])
            }
        };
        if expected.is_some_and(|e| e != id) {
            return Err(NetError::HostKeyMismatch);
        }
        if addrs.is_empty() && relay.is_none() {
            return Err(NetError::Dial("no address".into()));
        }
        let pk = PublicKey::from_bytes(&id.0).map_err(|_| NetError::HostKeyMismatch)?;
        let target = addrs
            .iter()
            .fold(EndpointAddr::new(pk), |t, a| t.with_ip_addr(*a));
        let target = relay.into_iter().fold(target, EndpointAddr::with_relay_url);
        let c = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.ep.connect(target, rc_proto::ALPN))
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(dial_err)?;
        if c.remote_id() != pk {
            c.close(rc_proto::close_code::PROTOCOL.into(), b"");
            return Err(NetError::HostKeyMismatch);
        }
        Ok(Arc::new(conn::IrohConn::dialed(c, self.id)))
    }

    pub async fn accept(&self) -> Option<Arc<dyn Connection>> {
        let c = self.incoming.lock().await.recv().await?;
        Some(Arc::new(c))
    }

    pub async fn close(&self) {
        // release a held router mapping before the mapper task is aborted
        let held = matches!(
            *self.map_state.borrow(),
            PortMapState::Mapped(_) | PortMapState::Cgnat(_)
        );
        self.map_ctl.send_replace((false, false));
        if held {
            let mut st = self.map_state.clone();
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                st.wait_for(|s| *s == PortMapState::Off),
            )
            .await;
            // shortcut: the release request runs in the portmapper task with no done signal; a
            // short grace lets it reach the router. A lost release expires with the lease (UPnP 2 h).
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
        self.tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .abort_all();
        self.ep.close().await;
    }
}

/// Custom relay map for Full/RelayOnly. Minimal preset otherwise = relay disabled.
fn relay_mode(cfg: &TransportConfig) -> Result<Option<RelayMode>, NetError> {
    match cfg.mode {
        NetMode::DirectOnly => Ok(None),
        // no relay, and only tailnet sockets: the caller passes this device's tailnet IPs
        NetMode::TailnetOnly if cfg.bind_ips.is_empty() || !cfg.bind_ips.iter().all(tailnet_ip) => {
            Err(NetError::Bind(
                "TailnetOnly binds tailnet addresses only".into(),
            ))
        }
        NetMode::TailnetOnly => Ok(None),
        NetMode::Full | NetMode::RelayOnly if cfg.relay_urls.is_empty() => {
            Err(NetError::Bind("relay mode needs relay_urls".into()))
        }
        NetMode::Full | NetMode::RelayOnly => {
            let urls = cfg.relay_urls.iter().map(|u| u.parse::<RelayUrl>());
            let urls = urls
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| NetError::Bind(format!("relay url: {e}")))?;
            Ok(Some(RelayMode::custom(urls)))
        }
    }
}

/// Handshakes run in their own task, so a slow or failed one never blocks the next.
/// Failed `Incoming` are skipped: a cancelled dial elsewhere can leave a zombie handshake here (S1 pitfall 1).
async fn accept_loop(
    ep: iroh::Endpoint,
    local: DeviceId,
    tx: mpsc::Sender<conn::IrohConn>,
    incoming_on: Arc<AtomicBool>,
) {
    let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    let relay_slots = Arc::new(Semaphore::new(MAX_RELAYED_HANDSHAKES));
    let per_ip = ip_limit::IpLimiter::default();
    while let Some(inc) = ep.accept().await {
        if !incoming_on.load(Ordering::Relaxed) {
            inc.ignore(); // no reply at all: same as the silent probe
            continue;
        }
        let addr = match inc.remote_addr() {
            IncomingAddr::Ip(a) => Some(a),
            _ => None,
        };
        let local_ip = match inc.local_addr() {
            iroh::endpoint::LocalTransportAddr::Ip(ip) => ip,
            _ => None,
        };
        if local_ip.is_some_and(rc_core::is_tailnet_ip)
            && !addr.is_some_and(|a| rc_core::is_tailnet_ip(a.ip()))
        {
            inc.ignore();
            continue;
        }
        // Stateless Retry first: a spoofed source never gets a handshake slot.
        if !inc.remote_addr_validated() {
            let _ = inc.retry();
            continue;
        }
        // shortcut: devices behind one public IP share TLS limits before their keys are
        // authenticated. Separate their budgets when the transport supports a verified
        // pre-handshake device token without raising the unauthenticated cost.
        let ip_permit = match addr {
            Some(a) => match per_ip.try_acquire(a.ip(), std::time::Instant::now()) {
                Some(p) => Some(p),
                None => {
                    inc.refuse();
                    continue;
                }
            },
            None => None,
        };
        let Some(permit) = handshake_slot(&slots, addr.is_none().then_some(&relay_slots)) else {
            inc.refuse();
            continue;
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            let res = tokio::time::timeout(HANDSHAKE_TIMEOUT, inc.into_future()).await;
            // Both permits cover TLS only. The host checks IP and device quotas after TLS,
            // where remembered devices sharing a source with strangers have reserved slots.
            drop((permit, ip_permit));
            match res {
                Ok(Ok(c)) => {
                    // Full queue = nobody is accepting: drop the connection instead of waiting.
                    if let Err(
                        mpsc::error::TrySendError::Full(c) | mpsc::error::TrySendError::Closed(c),
                    ) = tx.try_send(conn::IrohConn::new(c, local, addr, local_ip))
                    {
                        c.close_busy();
                    }
                }
                Ok(Err(e)) => tracing::debug!("skipped failed incoming: {e}"),
                Err(_) => tracing::debug!("incoming handshake timed out"),
            }
        });
    }
}

/// A local TLS failure while dialing a pinned key means the far side holds a different key.
fn dial_err(e: ConnectError) -> NetError {
    match e {
        ConnectError::Connecting {
            source: ConnectingError::ConnectionError { source, .. },
            ..
        }
        | ConnectError::Connection { source, .. } => match source {
            ConnectionError::TransportError(t) if (0x100..0x200).contains(&u64::from(t.code)) => {
                NetError::HostKeyMismatch
            }
            ConnectionError::TimedOut => NetError::Timeout,
            other => NetError::Dial(other.to_string()),
        },
        other => NetError::Dial(other.to_string()),
    }
}
