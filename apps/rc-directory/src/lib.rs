//! rc-directory: ShortId -> {DeviceId, relay_url} (plan §5, schema docs/plan/M2-directory.md).
//! Holds only device_id, short_id, relay_url, last_seen. Never in the data path.

use ed25519_dalek::{Signature, VerifyingKey};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response};
use rc_core::directory::{
    ErrorResponse, LookupResponse, MAX_RELAY_URL, ONLINE_TTL, RegisterRequest, RegisterResponse,
    TS_WINDOW, from_hex, register_message, to_hex,
};
use rc_core::{DeviceId, ShortId};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// Requests per minute.
pub const REGISTER_PER_IP: u32 = 20;
pub const REGISTER_PER_DEVICE: u32 = 4;
pub const LOOKUP_PER_IP: u32 = 30;
/// Lookups that miss (404) per client and minute: slows ShortId enumeration without a per-ID
/// counter anyone could drain to lock a real device out.
pub const LOOKUP_MISSES_PER_IP: u32 = 10;
/// Loose miss ceiling per IPv6 /48, so rotating /64s cannot multiply the enumeration budget
/// (64 /64s' worth). One /64 uses at most 10 of it.
pub const LOOKUP_MISSES_PER_SITE: u32 = LOOKUP_MISSES_PER_IP * 64;
/// New ShortIds per minute per client IPv4 address or IPv6 /64. A batch of new PCs behind one
/// address still gets its IDs within minutes (hosts retry a failed register every 10 s).
pub const NEW_IDS_PER_NET: u32 = 5;
/// Loose ceiling on new ShortIds per minute per IPv6 /48 (one site, 65 536 /64s), so rotating
/// /64s cannot fill the ID space: 200/min for 90 days is ~26 M rows of 900 M. One /64 can use
/// at most 5 of it, so locking a shared /48 out needs 40 of its /64s.
pub const NEW_IDS_PER_SITE: u32 = 200;
/// Distinct /64s per IPv6 /48 and minute that may start a budget of each kind. Repeat requests
/// of one /64 never count here, so a single tenant of a shared /48 cannot use it up; it only
/// stops one /48 from taking more than ~4% of the key table (4 096 hosts heartbeating from one
/// /48 is beyond any expected site).
pub const NETS_PER_SITE: u32 = 4096;
/// Rows not seen for this long are deleted, so dead or junk DeviceIds do not fill the ID space.
pub const PRUNE_AFTER: Duration = Duration::from_secs(90 * 24 * 3600);
/// Distinct rate-limit keys per minute (see `Limiter::allow` for a full table).
const MAX_KEYS: usize = 100_000;
/// Keys one aggregate (IPv6 /48, IPv4 /16) may hold while the table is full. 1/64 of the table:
/// a full table then holds at least 64 aggregates, so filling it takes many networks, and
/// ~1 500 clients of one network keep their state through a flood.
const AGG_QUOTA: u32 = (MAX_KEYS / 64) as u32;
/// Keys freed per eviction pass: the O(n) pass runs at most once per this many new keys.
const EVICT_BATCH: usize = MAX_KEYS / 16;
const MAX_CONNS: usize = 256;
const MAX_BODY: usize = 1024;

pub struct Directory {
    // shortcut: one connection behind a mutex, queries run inline on the runtime; move to a blocking pool if load grows.
    db: Mutex<Connection>,
    limits: Mutex<Limiter>,
}

struct Entry {
    count: u32,
    max: u32,
    agg: String,
}

#[derive(Default)]
struct Limiter {
    minute: u64,
    counts: HashMap<String, Entry>,
    /// keys held per aggregate (`agg_key`)
    per_agg: HashMap<String, u32>,
}

impl Limiter {
    fn count(&self, now: u64, key: &str) -> u32 {
        if now / 60 != self.minute {
            0
        } else {
            self.counts.get(key).map_or(0, |e| e.count)
        }
    }

    /// Counts the request of client aggregate `agg`, true while within `max`. With the table
    /// full, a new key of an aggregate over `AGG_QUOTA` is refused (fail closed for that
    /// network only); any other new key gets a slot from the heaviest aggregates.
    fn allow(&mut self, now: u64, key: String, max: u32, agg: &str) -> bool {
        if now / 60 != self.minute {
            self.minute = now / 60;
            self.counts.clear();
            self.per_agg.clear();
        }
        if !self.counts.contains_key(&key) {
            if self.counts.len() >= MAX_KEYS {
                if self.per_agg.get(agg).copied().unwrap_or(0) >= AGG_QUOTA {
                    return false;
                }
                self.evict();
            }
            *self.per_agg.entry(agg.to_owned()).or_insert(0) += 1;
        }
        let e = self.counts.entry(key).or_insert_with(|| Entry {
            count: 0,
            max,
            agg: agg.to_owned(),
        });
        e.count = e.count.saturating_add(1);
        e.max = max;
        e.count <= max
    }

    /// Frees `EVICT_BATCH` keys: those of the aggregates holding the most keys first, and within
    /// that the furthest from their own limit (lowest count/max), so enforced limits of light
    /// networks are never reset to make room.
    fn evict(&mut self) {
        let mut rank: Vec<(std::cmp::Reverse<u32>, u64, &String)> = self
            .counts
            .iter()
            .map(|(k, e)| {
                let size = self.per_agg.get(&e.agg).copied().unwrap_or(0);
                let ratio = (u64::from(e.count) << 32) / u64::from(e.max.max(1));
                (std::cmp::Reverse(size), ratio, k)
            })
            .collect();
        let n = EVICT_BATCH.min(rank.len());
        if n < rank.len() {
            rank.select_nth_unstable(n);
        }
        let gone: Vec<String> = rank[..n].iter().map(|r| r.2.clone()).collect();
        for k in gone {
            if let Some(e) = self.counts.remove(&k)
                && let Some(c) = self.per_agg.get_mut(&e.agg)
            {
                *c -= 1;
                if *c == 0 {
                    self.per_agg.remove(&e.agg);
                }
            }
        }
    }
}

/// Aggregate a client's keys count against for `AGG_QUOTA`: IPv6 /48, IPv4 /16.
fn agg_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.0.0/16", o[0], o[1])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

/// IPv6 /48 (one site's allocation); None for IPv4.
fn site_key(ip: IpAddr) -> Option<String> {
    match ip.to_canonical() {
        IpAddr::V4(_) => None,
        IpAddr::V6(v6) => {
            let s = v6.segments();
            Some(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
        }
    }
}

/// IPv6 clients are limited per /64.
fn ip_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

type Reply = (u16, String);

fn err(status: u16, code: &str) -> Reply {
    let body = serde_json::to_string(&ErrorResponse { error: code.into() }).unwrap_or_default();
    (status, body)
}

fn ok(body: &impl serde::Serialize) -> Reply {
    match serde_json::to_string(body) {
        Ok(b) => (200, b),
        Err(_) => err(500, "internal"),
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn valid_relay_url(u: &str) -> bool {
    u.len() <= MAX_RELAY_URL
        && (u.starts_with("https://") || u.starts_with("http://"))
        && u.bytes().all(|b| b.is_ascii_graphic())
}

impl Directory {
    pub fn open(path: &Path) -> rusqlite::Result<Arc<Self>> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS devices (
                device_id BLOB PRIMARY KEY,
                short_id INTEGER NOT NULL UNIQUE,
                relay_url TEXT NOT NULL,
                last_seen INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS devices_last_seen ON devices (last_seen);",
        )?;
        Ok(Arc::new(Self {
            db: Mutex::new(db),
            limits: Mutex::default(),
        }))
    }

    /// `ip` = the client the key is counted for (its aggregate's quota).
    fn allow(&self, now: u64, key: String, max: u32, ip: IpAddr) -> bool {
        let mut l = self.limits.lock().unwrap_or_else(|e| e.into_inner());
        let allowed = l.allow(now, key.clone(), max, &agg_key(ip));
        if !allowed {
            eprintln!("rate limited: {key}");
        }
        allowed
    }

    /// Per IPv4 address or IPv6 /64. An IPv6 /64 not yet seen this minute must also fit in its
    /// /48's `NETS_PER_SITE` (distinct /64s, not requests), checked first so a refused /64 adds
    /// no key to the table.
    fn allow_ip(&self, now: u64, kind: &str, ip: IpAddr, max: u32) -> bool {
        let key = format!("{kind} {}", ip_key(ip));
        let known = || {
            let l = self.limits.lock().unwrap_or_else(|e| e.into_inner());
            l.count(now, &key) > 0
        };
        if let Some(site) = site_key(ip)
            && !known()
            && !self.allow(now, format!("{kind} {site}"), NETS_PER_SITE, ip)
        {
            return false;
        }
        self.allow(now, key, max, ip)
    }

    /// `POST /v1/register`. `now` = unix seconds.
    pub fn register(&self, ip: IpAddr, body: &[u8], now: u64) -> Reply {
        if !self.allow_ip(now, "reg-ip", ip, REGISTER_PER_IP) {
            return err(429, "rate_limited");
        }
        let Ok(req) = serde_json::from_slice::<RegisterRequest>(body) else {
            return err(400, "bad_request");
        };
        let (Some(id), Some(sig)) = (from_hex::<32>(&req.device_id), from_hex::<64>(&req.sig))
        else {
            return err(400, "bad_request");
        };
        if !valid_relay_url(&req.relay_url) {
            return err(400, "bad_request");
        }
        if now.abs_diff(req.ts) > TS_WINDOW.as_secs() {
            return err(401, "stale_ts");
        }
        let msg = register_message(&DeviceId(id), &req.relay_url, req.ts);
        let verified = VerifyingKey::from_bytes(&id)
            .and_then(|k| k.verify_strict(&msg, &Signature::from_bytes(&sig)));
        if verified.is_err() {
            return err(401, "bad_signature");
        }
        // after the signature: unsigned junk cannot spend a device's budget
        if !self.allow(
            now,
            format!("reg-id {}", to_hex(&id)),
            REGISTER_PER_DEVICE,
            ip,
        ) {
            return err(429, "rate_limited");
        }
        // per /64 first, so one /64 over its budget does not spend its /48's
        let new_ok = || {
            self.allow(now, format!("new-id {}", ip_key(ip)), NEW_IDS_PER_NET, ip)
                && site_key(ip).is_none_or(|site| {
                    self.allow(now, format!("new-id {site}"), NEW_IDS_PER_SITE, ip)
                })
        };
        match self.upsert(&id, &req.relay_url, now, new_ok) {
            Ok(None) => err(429, "rate_limited"),
            Ok(Some((short, new))) => {
                if new {
                    eprintln!("register: new short id {short}");
                }
                ok(&RegisterResponse { short_id: short })
            }
            Err(e) => {
                eprintln!("register: db error {e}");
                err(500, "internal")
            }
        }
    }

    /// Existing devices keep their ShortId; new ones get a random unused one if `new_ok()`
    /// (None otherwise), after rows older than `PRUNE_AFTER` are deleted.
    fn upsert(
        &self,
        id: &[u8; 32],
        relay: &str,
        now: u64,
        new_ok: impl FnOnce() -> bool,
    ) -> rusqlite::Result<Option<(u32, bool)>> {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let now = now as i64;
        let known: Option<u32> = db
            .query_row(
                "SELECT short_id FROM devices WHERE device_id = ?1",
                params![&id[..]],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(s) = known {
            db.execute(
                "UPDATE devices SET relay_url = ?2, last_seen = ?3 WHERE device_id = ?1",
                params![&id[..], relay, now],
            )?;
            return Ok(Some((s, false)));
        }
        if !new_ok() {
            return Ok(None);
        }
        db.execute(
            "DELETE FROM devices WHERE last_seen < ?1",
            params![now.saturating_sub(PRUNE_AFTER.as_secs() as i64)],
        )?;
        for _ in 0..16 {
            let Some(s) = random_short_id() else { break };
            let n = db.execute(
                "INSERT OR IGNORE INTO devices (device_id, short_id, relay_url, last_seen) VALUES (?1, ?2, ?3, ?4)",
                params![&id[..], s, relay, now],
            )?;
            if n == 1 {
                return Ok(Some((s, true)));
            }
        }
        Err(rusqlite::Error::QueryReturnedNoRows) // no RNG, or 16 collisions in a row
    }

    /// `GET /v1/lookup/{short_id}`. Unknown and offline give the same 404 through the same query.
    pub fn lookup(&self, ip: IpAddr, short: &str, now: u64) -> Reply {
        if !self.allow_ip(now, "look-ip", ip, LOOKUP_PER_IP) {
            return err(429, "rate_limited");
        }
        let Some(short) = ShortId::parse(short) else {
            return err(400, "bad_request");
        };
        // per /64 (or IPv4 address), and for IPv6 also the loose per-/48 ceiling
        let mut misses = vec![(format!("look-miss {}", ip_key(ip)), LOOKUP_MISSES_PER_IP)];
        if let Some(site) = site_key(ip) {
            misses.push((format!("look-miss {site}"), LOOKUP_MISSES_PER_SITE));
        }
        {
            let l = self.limits.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((key, _)) = misses.iter().find(|(k, max)| l.count(now, k) >= *max) {
                eprintln!("rate limited: {key}");
                return err(429, "rate_limited");
            }
        }
        let row = {
            let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
            db.query_row(
                "SELECT device_id, relay_url, last_seen FROM devices WHERE short_id = ?1",
                params![short.get()],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
        };
        let fresh = |seen: i64| seen.saturating_add(ONLINE_TTL.as_secs() as i64) >= now as i64;
        match row {
            Ok(Some((id, relay_url, seen))) if fresh(seen) => ok(&LookupResponse {
                device_id: to_hex(&id),
                relay_url,
            }),
            Ok(_) => {
                for (key, max) in misses {
                    self.allow(now, key, max, ip); // counted here, enforced above
                }
                err(404, "not_found")
            }
            Err(e) => {
                eprintln!("lookup: db error {e}");
                err(500, "internal")
            }
        }
    }
}

fn random_short_id() -> Option<u32> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).ok()?;
    let span = u64::from(ShortId::MAX - ShortId::MIN + 1);
    Some(ShortId::MIN + (u64::from_le_bytes(b) % span) as u32)
}

fn peer_conn_key(peer: SocketAddr) -> Option<String> {
    let ip = peer.ip().to_canonical();
    (!ip.is_loopback()).then(|| ip_key(ip))
}

#[test]
fn mapped_loopback_has_the_same_connection_quota_as_ipv4_loopback() {
    assert_eq!(peer_conn_key("[::ffff:127.0.0.1]:1".parse().unwrap()), None);
    assert_eq!(
        peer_conn_key("[::ffff:192.0.2.1]:1".parse().unwrap()),
        peer_conn_key("192.0.2.1:1".parse().unwrap())
    );
}

/// Client IP = TCP peer. Only with `trust_proxy` (`--trust-proxy`: a TLS proxy on the same
/// machine) and a loopback peer is the last `X-Forwarded-For` entry used instead: without the
/// opt-in, any local process could pick its own rate-limit key (SEC-NET-4).
fn client_ip(peer: SocketAddr, headers: &hyper::HeaderMap, trust_proxy: bool) -> IpAddr {
    let fwd = || {
        let v = headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()?
            .as_bytes();
        let last = v.rsplit(|&b| b == b',').next()?;
        std::str::from_utf8(last).ok()?.trim().parse().ok()
    };
    let ip = peer.ip().to_canonical();
    match trust_proxy && ip.is_loopback() {
        true => fwd().unwrap_or(ip).to_canonical(),
        false => ip,
    }
}

#[test]
fn trusted_proxy_hop_survives_an_opaque_forwarded_prefix() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        hyper::header::HeaderValue::from_bytes(b"\xff, 203.0.113.5").unwrap(),
    );
    let proxy: SocketAddr = "127.0.0.1:1234".parse().unwrap();
    let client: IpAddr = "203.0.113.5".parse().unwrap();
    assert_eq!(client_ip(proxy, &headers, true), client);
    assert_eq!(client_ip(proxy, &headers, false), proxy.ip());
}

async fn handle(
    dir: &Directory,
    peer: SocketAddr,
    trust_proxy: bool,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let ip = client_ip(peer, req.headers(), trust_proxy);
    let now = unix_now();
    let path = req.uri().path().to_owned();
    let (status, body) = match (req.method(), path.as_str()) {
        (&Method::POST, "/v1/register") => {
            match Limited::new(req.into_body(), MAX_BODY).collect().await {
                Ok(b) => dir.register(ip, &b.to_bytes(), now),
                Err(_) => err(400, "bad_request"),
            }
        }
        (&Method::GET, p) if p.starts_with("/v1/lookup/") => {
            dir.lookup(ip, &p["/v1/lookup/".len()..], now)
        }
        _ => err(404, "not_found"),
    };
    let mut res = Response::new(Full::new(Bytes::from(body)));
    *res.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    res.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    res
}

/// Plain HTTP/1.1, one request per connection. Production sits behind a TLS proxy (docs/plan/M2-directory.md).
/// `trust_proxy`: take the client IP from `X-Forwarded-For` of a loopback peer (see `client_ip`).
pub async fn serve(listener: TcpListener, dir: Arc<Directory>, trust_proxy: bool) {
    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    let per_peer = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // one direct client (per address, IPv6 per /64) cannot hold every slot with slow
        // requests; a loopback peer is the TLS proxy, carrying everyone (its own limits apply)
        // shortcut: behind the proxy one client can still fill the slots; cap per client there
        let key = peer_conn_key(peer);
        let Some(held) = PeerConn::take(&per_peer, key) else {
            continue; // this client holds its share: drop the connection
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue; // full: drop the connection
        };
        let dir = dir.clone();
        tokio::spawn(async move {
            let _held = held;
            let svc = hyper::service::service_fn(move |req| {
                let dir = dir.clone();
                async move { Ok::<_, Infallible>(handle(&dir, peer, trust_proxy, req).await) }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .keep_alive(false)
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc);
            let _ = tokio::time::timeout(Duration::from_secs(10), conn).await;
            drop(permit);
        });
    }
}

/// Connections one direct client may hold at once (of `MAX_CONNS`).
const MAX_CONNS_PER_PEER: usize = 16;

/// One of a client's connections, given back on drop.
struct PeerConn(Arc<Mutex<HashMap<String, usize>>>, Option<String>);

impl PeerConn {
    /// None = this client holds `MAX_CONNS_PER_PEER` already. `key` None = not counted.
    fn take(m: &Arc<Mutex<HashMap<String, usize>>>, key: Option<String>) -> Option<Self> {
        if let Some(k) = &key {
            let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
            let n = g.entry(k.clone()).or_insert(0);
            if *n >= MAX_CONNS_PER_PEER {
                return None;
            }
            *n += 1;
        }
        Some(Self(m.clone(), key))
    }
}

impl Drop for PeerConn {
    fn drop(&mut self) {
        let Some(k) = &self.1 else { return };
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = g.get_mut(k) {
            *n -= 1;
            if *n == 0 {
                g.remove(k);
            }
        }
    }
}

#[cfg(test)]
mod tests;
