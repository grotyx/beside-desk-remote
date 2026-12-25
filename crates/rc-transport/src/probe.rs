//! UDP probe responder and query (plan §4.2 probe packet). No auth, no state beyond the rate window.
use rc_core::{DeviceId, NetError};
use rc_proto::probe::{REP_LEN, REQ_LEN, parse_reply, parse_request, reply, request};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const RATE_PER_IP: u32 = 10; // replies per IP per second (plan §4.2)
const MAX_TRACKED_IPS: usize = 1024; // spoofed sources cannot grow the map past this
pub(crate) const QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const RESEND: Duration = Duration::from_millis(500);

/// IPv6 sockets are v6-only so `0.0.0.0:p` and `[::]:p` can both bind (as iroh does).
pub(crate) fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    UdpSocket::from_std(s.into())
}

/// `on` = incoming enabled. Off: every request is dropped without a reply, so the DeviceId is not handed out.
pub(crate) async fn respond(
    sock: UdpSocket,
    quic_port: u16,
    id: DeviceId,
    on: Arc<AtomicBool>,
    tailnet_only: bool,
) {
    // one byte more than a request, so an oversized datagram is seen as too long (not as a valid truncated one)
    let mut buf = [0u8; REQ_LEN + 1];
    let mut window = Instant::now();
    let mut seen: HashMap<IpAddr, u32> = HashMap::new();
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let Some(nonce) = parse_request(&buf[..n]) else {
            continue;
        };
        if !on.load(Ordering::Relaxed) || (tailnet_only && !rc_core::is_tailnet_ip(from.ip())) {
            continue;
        }
        if window.elapsed() >= Duration::from_secs(1) {
            seen.clear();
            window = Instant::now();
        }
        if !admit(&mut seen, from.ip()) {
            continue;
        }
        let _ = sock.send_to(&reply(nonce, quic_port, &id), from).await;
    }
}

/// Reply budget per source and second. IPv6 counts per /64, so one host cycling its addresses
/// cannot fill the table and lock others out. A full table (many, maybe spoofed, sources) makes
/// room by dropping its least-used entry, so a new viewer is still answered: a reply is smaller
/// than its request (REP_LEN < REQ_LEN), so answering more sources amplifies nothing.
fn admit(seen: &mut HashMap<IpAddr, u32>, ip: IpAddr) -> bool {
    let src = crate::ip_limit::source(ip);
    if seen.len() >= MAX_TRACKED_IPS && !seen.contains_key(&src) {
        let least = seen.iter().min_by_key(|&(_, n)| *n).map(|(k, _)| *k);
        if let Some(k) = least {
            seen.remove(&k);
        }
    }
    let count = seen.entry(src).or_insert(0);
    *count += 1;
    *count <= RATE_PER_IP
}

/// -> (quic_port, device_id). Only a reply from `addr` that echoes our nonce counts; anything else is ignored.
pub(crate) async fn query(addr: SocketAddr) -> Result<(u16, DeviceId), NetError> {
    let local: SocketAddr = match addr {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    query_from(addr, local).await
}

pub(crate) async fn query_from(
    addr: SocketAddr,
    local: SocketAddr,
) -> Result<(u16, DeviceId), NetError> {
    let sock = UdpSocket::bind(local).await?;
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|e| NetError::Dial(format!("rng: {e}")))?;
    let req = request(nonce);
    let mut buf = [0u8; REP_LEN + 1];
    let exchange = async {
        loop {
            sock.send_to(&req, addr).await?;
            let resend = tokio::time::sleep(RESEND);
            tokio::pin!(resend);
            loop {
                tokio::select! {
                    _ = &mut resend => break,
                    r = sock.recv_from(&mut buf) => {
                        // errors (e.g. Windows ICMP reset) are not answers; keep waiting
                        let Ok((n, from)) = r else { continue };
                        if from.ip().to_canonical() != addr.ip().to_canonical() || from.port() != addr.port() {
                            continue;
                        }
                        // proto_version is not checked here: Hello negotiates it
                        if let Some((_ver, port, id)) = parse_reply(&buf[..n], &nonce) {
                            if port == 0 {
                                return Err(NetError::Dial("probe reply has port 0".into()));
                            }
                            return Ok((port, id));
                        }
                    }
                }
            }
        }
    };
    tokio::time::timeout(QUERY_TIMEOUT, exchange)
        .await
        .map_err(|_| NetError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_v6_host_cannot_fill_the_table() {
        let mut seen = HashMap::new();
        let v6 = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, n]);
        let ok = (0..2000).filter(|&n| admit(&mut seen, v6(n))).count();
        assert_eq!(ok, RATE_PER_IP as usize, "one /64 shares one budget");
        assert_eq!(seen.len(), 1);
        assert!(admit(&mut seen, IpAddr::from([192, 0, 2, 1])));
    }

    #[test]
    fn a_full_table_still_answers_a_new_viewer() {
        let mut seen = HashMap::new();
        let v4 = |n: u32| IpAddr::from((0x0a00_0000 + n).to_be_bytes());
        for n in 0..MAX_TRACKED_IPS as u32 {
            assert!(admit(&mut seen, v4(n)));
        }
        // a busy source keeps its count; spoofed one-shot sources make room
        for _ in 0..RATE_PER_IP {
            admit(&mut seen, v4(0));
        }
        assert!(admit(&mut seen, IpAddr::from([192, 0, 2, 1])));
        assert_eq!(seen.len(), MAX_TRACKED_IPS);
        assert!(!admit(&mut seen, v4(0)), "the busy source stays limited");
    }
}
