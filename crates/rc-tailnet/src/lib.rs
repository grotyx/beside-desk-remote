//! Tailscale LocalAPI client (status, whois) over the local tailscaled socket, and the host-side
//! tailnet check of a connection (plan §5, decision #19). No Tailscale code is used: these are a
//! few HTTP/1.0 GETs on a local socket, read with size caps and a timeout, parsed strictly.

mod confirm;
#[cfg(all(test, unix))]
mod tests;

pub use confirm::{confirm, dial_path, is_tailnet_ip};

use rc_core::{TailnetIdentity, TailnetPeer, TailnetState, TailnetStatus};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Per LocalAPI call (connect + request + whole answer).
pub const TIMEOUT: Duration = Duration::from_secs(2);
/// ~2 KB per peer in `/status`: room for about 2000 peers.
const STATUS_MAX: usize = 4 << 20;
const WHOIS_MAX: usize = 256 << 10;
const HEAD_MAX: usize = 16 << 10;
const MAX_PEERS: usize = 1024;
const MAX_IPS: usize = 4;
const MAX_TAGS: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not installed, or tailscaled not running: nothing listens on the LocalAPI socket.
    #[error("Tailscale is not running on this computer ({0})")]
    Unavailable(String),
    #[error("Tailscale did not answer in time")]
    Timeout,
    #[error("Tailscale answer too large")]
    TooLarge,
    #[error("Tailscale LocalAPI: {0}")]
    Bad(String),
}

fn bad(s: &str) -> Error {
    Error::Bad(s.to_owned())
}

/// Where tailscaled's LocalAPI listens. No Debug: the macOS variant holds a local auth token.
enum Api {
    #[cfg(unix)]
    Unix(std::path::PathBuf),
    #[cfg(windows)]
    Pipe(String),
    /// macOS GUI builds (standalone and App Store): 127.0.0.1:port with a same-user token as
    /// Basic auth.
    #[cfg(target_os = "macos")]
    Tcp { port: u16, token: String },
}

pub struct Client {
    api: Api,
    timeout: Duration,
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

impl Client {
    /// Uses the OS's tailscaled LocalAPI. Debug builds allow a test socket via `TS_SOCKET`.
    pub fn system() -> Self {
        Self {
            api: system_api(cfg!(debug_assertions)),
            timeout: TIMEOUT,
        }
    }
}

fn system_api(allow_env: bool) -> Api {
    if !allow_env {
        return default_api();
    }
    match std::env::var_os("TS_SOCKET") {
        #[cfg(unix)]
        Some(s) => Api::Unix(s.into()),
        #[cfg(windows)]
        Some(s) => Api::Pipe(s.to_string_lossy().into_owned()),
        None => default_api(),
    }
}

impl Client {
    /// A LocalAPI on this unix socket (tests, custom installs).
    #[cfg(unix)]
    pub fn unix(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            api: Api::Unix(path.into()),
            timeout: TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, d: Duration) -> Self {
        self.timeout = d;
        self
    }

    /// This device, its state and the other devices of the tailnet.
    pub async fn status(&self) -> Result<TailnetStatus, Error> {
        parse_status(&self.get("/localapi/v0/status", STATUS_MAX).await?)
    }

    /// Who is at `addr` (the observed source of a connection, never something the peer claims).
    /// Err unless tailscaled names a node that holds `addr.ip()`.
    pub async fn whois(&self, addr: SocketAddr) -> Result<TailnetIdentity, Error> {
        self.whois_node(addr).await.map(|(id, _)| id)
    }

    async fn whois_node(&self, addr: SocketAddr) -> Result<(TailnetIdentity, Vec<IpAddr>), Error> {
        let a = addr.to_string();
        let mut q = String::from("/localapi/v0/whois?proto=udp&addr=");
        for c in a.chars() {
            match c {
                ':' => q.push_str("%3A"),
                '[' => q.push_str("%5B"),
                ']' => q.push_str("%5D"),
                '%' => q.push_str("%25"),
                c => q.push(c),
            }
        }
        parse_whois_node(&self.get(&q, WHOIS_MAX).await?, addr.ip())
    }

    async fn connect(&self) -> Result<Box<dyn Io>, Error> {
        let gone = |e: std::io::Error| Error::Unavailable(e.kind().to_string());
        match &self.api {
            #[cfg(unix)]
            Api::Unix(p) => Ok(Box::new(
                tokio::net::UnixStream::connect(p).await.map_err(gone)?,
            )),
            #[cfg(windows)]
            Api::Pipe(name) => loop {
                const ERROR_PIPE_BUSY: i32 = 231;
                match tokio::net::windows::named_pipe::ClientOptions::new().open(name) {
                    Ok(c) => return Ok(Box::new(c)),
                    // all pipe instances in use: try again (the caller's timeout bounds this)
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    Err(e) => return Err(gone(e)),
                }
            },
            #[cfg(target_os = "macos")]
            Api::Tcp { port, .. } => {
                let c = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, *port));
                Ok(Box::new(c.await.map_err(|e| {
                    // the app restarted on another port: look again on the next call
                    *APP_STORE.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    *MACSYS.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    gone(e)
                })?))
            }
        }
    }

    /// One GET; HTTP/1.0 so the answer is never chunked and ends at EOF.
    async fn get(&self, path: &str, max: usize) -> Result<Vec<u8>, Error> {
        let io = |e: std::io::Error| Error::Bad(e.to_string());
        let call = async {
            let mut s = self.connect().await?;
            #[cfg(target_os = "macos")]
            let auth = match &self.api {
                Api::Tcp { token, .. } => {
                    format!("Authorization: Basic {}\r\n", base64(&format!(":{token}")))
                }
                _ => String::new(),
            };
            #[cfg(not(target_os = "macos"))]
            let auth = "";
            let req = format!("GET {path} HTTP/1.0\r\nHost: local-tailscaled.sock\r\n{auth}\r\n");
            s.write_all(req.as_bytes()).await.map_err(io)?;
            let mut buf = Vec::new();
            s.take((HEAD_MAX + max + 1) as u64)
                .read_to_end(&mut buf)
                .await
                .map_err(io)?;
            Ok(buf)
        };
        let buf = tokio::time::timeout(self.timeout, call)
            .await
            .map_err(|_| Error::Timeout)??;
        body(buf, max)
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn default_api() -> Api {
    const PATHS: [&str; 2] = [
        "/var/run/tailscale/tailscaled.sock",
        "/run/tailscale/tailscaled.sock",
    ];
    let p = PATHS
        .iter()
        .find(|p| std::path::Path::new(p).exists())
        .unwrap_or(&PATHS[0]);
    Api::Unix(p.into())
}

/// The Mac App Store build's LocalAPI from its shared folder's file names,
/// `sameuserproof-<port>-<token>` (as tailscale's own safesocket_darwin.go reads them).
#[cfg(any(target_os = "macos", test))]
fn sameuserproof(name: &str) -> Option<(u16, String)> {
    let (port, token) = name.strip_prefix("sameuserproof-")?.split_once('-')?;
    let ok = !token.is_empty() && token.bytes().all(|b| b.is_ascii_alphanumeric());
    ok.then_some((port.parse().ok()?, token.to_owned())) // the token goes in a header
}

/// A user's Group Containers entry of the sandboxed Tailscale app (`<team>.io.tailscale.ipn.macos`
/// or `group.io.tailscale.ipn.macos`).
#[cfg(any(target_os = "macos", test))]
fn tailscale_group(name: &str) -> bool {
    name == "io.tailscale.ipn.macos" || name.ends_with(".io.tailscale.ipn.macos")
}

/// The port + token from `lsof -F n` output: a `sameuserproof-…` file that the running
/// IPNExtension holds open in a Tailscale group container under `home`.
#[cfg(any(target_os = "macos", test))]
fn lsof_proof(out: &str, home: &std::path::Path) -> Option<(u16, String)> {
    let groups = home.join("Library/Group Containers");
    out.lines().find_map(|l| {
        let f = std::path::Path::new(l.strip_prefix('n')?);
        let group = f.parent()?;
        let ok = group.parent()? == groups && tailscale_group(group.file_name()?.to_str()?);
        ok.then(|| sameuserproof(f.file_name()?.to_str()?))
            .flatten()
    })
}

/// The Mac App Store app's LocalAPI, read like tailscale's own safesocket_darwin.go: from the
/// files the running IPNExtension of this user has open. A file left behind by an older run
/// is never used, so a port another process took over later is never trusted.
/// `lsof` runs for at most 3 s (callers are on the async runtime); a port found is reused for
/// 30 s unless connecting to it fails, "none found" for 3 s.
#[cfg(target_os = "macos")]
fn app_store_api() -> Option<Api> {
    use std::os::unix::fs::MetadataExt;
    use std::time::{Duration, Instant};
    let mut last = APP_STORE.lock().unwrap_or_else(|e| e.into_inner());
    let fresh = |(at, found): &(Instant, Found)| {
        at.elapsed() < Duration::from_secs(if found.is_some() { 30 } else { 3 })
    };
    if let Some((_, found)) = last.as_ref().filter(|l| fresh(l)) {
        return found.clone().map(|(port, token)| Api::Tcp { port, token });
    }
    let home = std::path::PathBuf::from(std::env::var_os("HOME")?);
    let uid = std::fs::metadata(&home).ok()?.uid();
    let uid = uid.to_string();
    let args = ["-n", "-a", "-c", "IPNExtension", "-u", &uid, "-F", "n"];
    let deadline = Instant::now() + Duration::from_secs(3);
    let found = bounded("/usr/sbin/lsof", &args, deadline).and_then(|o| lsof_proof(&o, &home));
    *last = Some((Instant::now(), found.clone()));
    found.map(|(port, token)| Api::Tcp { port, token })
}

/// A command's stdout, or None if it does not finish by `deadline` (then it is killed).
#[cfg(target_os = "macos")]
fn bounded(cmd: &str, args: &[&str], deadline: std::time::Instant) -> Option<String> {
    let mut child = std::process::Command::new(cmd)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stdout, &mut out);
        let _ = tx.send(out);
    });
    let out = rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()));
    if out.is_err() {
        let _ = child.kill();
    }
    std::thread::spawn(move || child.wait()); // reap it
    String::from_utf8(out.ok()?).ok()
}

/// `lsof -F pu` lists a process this user can see holding the port.
#[cfg(any(target_os = "macos", test))]
fn visible_listener(out: &str) -> bool {
    out.lines().any(|l| {
        l.strip_prefix('p')
            .is_some_and(|p| p.parse::<u32>().is_ok())
    })
}

/// The standalone (macsys) app's LocalAPI port is refused while a process this user can see
/// listens on it: the daemon runs as root, and lsof without root never shows root's sockets,
/// so a visible holder took the port over (the token would go there). Checked on macOS 27:
/// netstat cannot be used, outside a login shell it lists no other process's sockets.
/// shortcut: another user's process on the port is not visible either, a multi-user Mac would
/// need a privileged helper to tell it from the daemon.
/// lsof runs for at most 3 s; a verdict is reused for 30 s (3 s if refused) while the port stays
/// the same, unless connecting to it fails.
#[cfg(target_os = "macos")]
fn macsys_daemon_on(port: u16) -> bool {
    use std::time::{Duration, Instant};
    let mut last = MACSYS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, p, ok)) = *last
        && p == port
        && at.elapsed() < Duration::from_secs(if ok { 30 } else { 3 })
    {
        return ok;
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let tcp = format!("-iTCP@127.0.0.1:{port}");
    // lsof exits 1 when it lists nothing: only its output counts; no answer in time refuses
    let ok = bounded(
        "/usr/sbin/lsof",
        &["-nP", &tcp, "-sTCP:LISTEN", "-F", "pu"],
        deadline,
    )
    .is_some_and(|o| !visible_listener(&o));
    *last = Some((Instant::now(), port, ok));
    ok
}

/// The macsys port last checked, when, and whether the root daemon held it.
#[cfg(target_os = "macos")]
static MACSYS: std::sync::Mutex<Option<(std::time::Instant, u16, bool)>> =
    std::sync::Mutex::new(None);

#[cfg(target_os = "macos")]
type Found = Option<(u16, String)>;

/// The App Store app's LocalAPI last found by `lsof`, and when.
#[cfg(target_os = "macos")]
static APP_STORE: std::sync::Mutex<Option<(std::time::Instant, Found)>> =
    std::sync::Mutex::new(None);

/// Open-source tailscaled socket, else the standalone GUI app's port + token files, else the Mac
/// App Store (sandboxed) app's.
#[cfg(target_os = "macos")]
fn default_api() -> Api {
    const SOCK: &str = "/var/run/tailscaled.socket";
    if std::path::Path::new(SOCK).exists() {
        return Api::Unix(SOCK.into());
    }
    let macsys = || {
        let dir = std::path::Path::new("/Library/Tailscale");
        let port = std::fs::read_link(dir.join("ipnport")).ok()?;
        let port = port.to_str()?.to_owned();
        let token = std::fs::read_to_string(dir.join(format!("sameuserproof-{port}"))).ok()?;
        let port = port.parse().ok()?;
        Some(Api::Tcp {
            port: macsys_daemon_on(port).then_some(port)?,
            token: token.trim().to_owned(),
        })
    };
    macsys()
        .or_else(app_store_api)
        .unwrap_or_else(|| Api::Unix(SOCK.into()))
}

#[cfg(windows)]
fn default_api() -> Api {
    Api::Pipe(r"\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled".into())
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn base64(s: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for ch in s.as_bytes().chunks(3) {
        let n = ch
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= ch.len() {
                T[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

/// Status line 200, Content-Length (if any) matches, body ≤ `max`.
#[doc(hidden)] // pub for fuzz/ (B8-FUZZ)
pub fn body(mut buf: Vec<u8>, max: usize) -> Result<Vec<u8>, Error> {
    let end = buf
        .windows(4)
        .take(HEAD_MAX)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| bad("no HTTP header"))?;
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| bad("header not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let code = status
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status.strip_prefix("HTTP/1.0 "))
        .and_then(|r| r.get(..3))
        .ok_or_else(|| bad("bad status line"))?
        .to_owned();
    let mut len = None;
    for l in lines {
        let (k, v) = l.split_once(':').ok_or_else(|| bad("bad header"))?;
        if k.eq_ignore_ascii_case("content-length") {
            len = Some(v.trim().parse::<usize>().map_err(|_| bad("bad length"))?);
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            return Err(bad("unexpected transfer-encoding"));
        }
    }
    let body = buf.split_off(end + 4);
    if body.len() > max || len.is_some_and(|n| n > max) {
        return Err(Error::TooLarge);
    }
    if len.is_some_and(|n| n != body.len()) {
        return Err(bad("truncated answer"));
    }
    if code != "200" {
        let msg = rc_proto::sanitize_label(&String::from_utf8_lossy(&body));
        return Err(Error::Bad(format!("HTTP {code}: {msg}")));
    }
    Ok(body)
}

// Go's encoding/json writes nil slices and maps as null, hence the Options.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawStatus {
    backend_state: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Option<Vec<IpAddr>>,
    #[serde(rename = "Self", default)]
    me: Option<RawPeer>,
    #[serde(default)]
    peer: Option<HashMap<String, RawPeer>>,
    /// B11-TAILACL: user ID (as a JSON object key) -> profile.
    #[serde(default)]
    user: Option<HashMap<String, RawUser>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawPeer {
    #[serde(default)]
    host_name: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Option<Vec<IpAddr>>,
    #[serde(default)]
    online: bool,
    #[serde(rename = "OS", default)]
    os: String,
    /// Stable node ID.
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(rename = "UserID", default)]
    user_id: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawWhois {
    node: RawNode,
    user_profile: RawUser,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawNode {
    name: String,
    #[serde(rename = "StableID", default)]
    stable_id: String,
    #[serde(default)]
    addresses: Option<Vec<String>>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawUser {
    login_name: String,
}

/// Tailnet-range addresses only, at most `MAX_IPS`.
fn tailnet_ips(v: Option<Vec<IpAddr>>) -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = v.unwrap_or_default();
    v.retain(|ip| is_tailnet_ip(*ip));
    v.truncate(MAX_IPS);
    v
}

/// A stable node ID as tailscaled writes it ("n…CNTRL"): short printable ASCII, else "" (a
/// device rule never matches an empty ID).
fn node_id(s: &str) -> String {
    let ok = (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric());
    if ok { s.to_owned() } else { String::new() }
}

/// A MagicDNS name usable as a dial target ("" if it is not a plain host name).
fn dns_name(s: &str) -> String {
    let s = s.strip_suffix('.').unwrap_or(s);
    let ok = s.len() <= 253
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        s.to_ascii_lowercase()
    } else {
        String::new()
    }
}

#[doc(hidden)] // pub for fuzz/
pub fn parse_status(b: &[u8]) -> Result<TailnetStatus, Error> {
    let raw: RawStatus = serde_json::from_slice(b).map_err(|e| Error::Bad(e.to_string()))?;
    let users = raw.user.unwrap_or_default();
    // matched against rules: a cut or cleaned login could equal another one, so it is dropped
    let login = |uid: Option<i64>| {
        uid.and_then(|u| users.get(&u.to_string()))
            .map(|u| u.login_name.clone())
            .filter(|l| *l == rc_proto::sanitize_label(l))
            .unwrap_or_default()
    };
    if raw.backend_state != "Running" {
        return Ok(TailnetStatus {
            state: TailnetState::NotConnected,
            ..Default::default()
        });
    }
    let mut peers: Vec<TailnetPeer> = raw
        .peer
        .unwrap_or_default()
        .into_values()
        .map(|p| TailnetPeer {
            name: rc_proto::sanitize_label(&p.host_name),
            dns_name: dns_name(&p.dns_name),
            ips: tailnet_ips(p.tailscale_ips),
            online: p.online,
            os: rc_proto::sanitize_label(&p.os),
            id: node_id(&p.id),
            login: login(p.user_id),
        })
        .filter(|p| !p.ips.is_empty())
        .collect();
    peers.sort_by(|a, b| {
        (!a.online, a.name.to_lowercase(), &a.dns_name).cmp(&(
            !b.online,
            b.name.to_lowercase(),
            &b.dns_name,
        ))
    });
    peers.truncate(MAX_PEERS);
    Ok(TailnetStatus {
        state: TailnetState::Running,
        self_login: login(raw.me.as_ref().and_then(|m| m.user_id)),
        self_name: raw.me.map(|m| dns_name(&m.dns_name)).unwrap_or_default(),
        self_ips: tailnet_ips(raw.tailscale_ips),
        peers,
    })
}

#[doc(hidden)] // pub for fuzz/
pub fn parse_whois(b: &[u8], ip: IpAddr) -> Result<TailnetIdentity, Error> {
    parse_whois_node(b, ip).map(|(id, _)| id)
}

fn parse_whois_node(b: &[u8], ip: IpAddr) -> Result<(TailnetIdentity, Vec<IpAddr>), Error> {
    let raw: RawWhois = serde_json::from_slice(b).map_err(|e| Error::Bad(e.to_string()))?;
    let ips: Vec<_> = raw
        .node
        .addresses
        .unwrap_or_default()
        .iter()
        .filter_map(|p| {
            let a = p.split_once('/').map_or(p.as_str(), |(a, _)| a);
            a.parse::<IpAddr>()
                .ok()
                .map(|a| a.to_canonical())
                .filter(|a| is_tailnet_ip(*a))
        })
        .collect();
    if !ips.contains(&ip.to_canonical()) {
        return Err(bad("whois: node does not hold this address"));
    }
    let name = raw.node.name.strip_suffix('.').unwrap_or(&raw.node.name);
    let node_name = rc_proto::sanitize_label(name.split('.').next().unwrap_or(""));
    let login_name = rc_proto::sanitize_label(&raw.user_profile.login_name);
    if node_name.is_empty() || login_name.is_empty() {
        return Err(bad("whois: empty node or user name"));
    }
    // login_name is matched against Tailscale rules: a cut or cleaned one could equal another user's
    if login_name != raw.user_profile.login_name {
        return Err(bad("whois: user name too long or not printable"));
    }
    let mut tags: Vec<String> = raw.node.tags.unwrap_or_default();
    tags.truncate(MAX_TAGS);
    Ok((
        TailnetIdentity {
            login_name,
            node_name,
            tags: tags.iter().map(|t| rc_proto::sanitize_label(t)).collect(),
            node_id: node_id(&raw.node.stable_id),
            host_login: None, // confirm() asks the status
        },
        ips,
    ))
}

#[cfg(test)]
#[test]
fn system_socket_override_is_debug_only() {
    const SOCKET: &str = r"\\host\pipe\test-socket";
    const CHILD: &str = "RC_TEST_SYSTEM_SOCKET_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let overridden = |api| match api {
            #[cfg(unix)]
            Api::Unix(p) => p == std::path::Path::new(SOCKET),
            #[cfg(windows)]
            Api::Pipe(p) => p == SOCKET,
            #[cfg(target_os = "macos")]
            Api::Tcp { .. } => false,
        };
        assert!(overridden(system_api(true)));
        assert!(!overridden(system_api(false)));
        assert_eq!(overridden(Client::system().api), cfg!(debug_assertions));
        return;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "system_socket_override_is_debug_only"])
        .env("TS_SOCKET", SOCKET)
        .env(CHILD, "1")
        .status()
        .unwrap();
    assert!(status.success());
}
