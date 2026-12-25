//! In-memory `Connection` pair with QUIC-like streams (FIN, RESET_STREAM, STOP_SENDING) and a network profile.

use bytes::Bytes;
use rc_core::{
    ConnStats, Connection, DeviceId, NetError, PathKind, PeerInfo, QuicRecv, QuicSend, RecvStream,
    SendStream,
};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, mpsc, watch};
use tokio::time::{Instant, Sleep};

/// `video_reset_prob` is rolled per write on uni streams only (the video path); bi streams are never reset by it.
#[derive(Clone, Copy, Debug, Default)]
pub struct NetProfile {
    pub delay: Duration,
    pub jitter: Duration,
    pub video_reset_prob: f32,
    pub bandwidth_bps: Option<u64>,
    pub stream_window: Option<usize>,
}

/// Bytes a stream buffers before `poll_write` pends (backpressure, so deadline logic can trigger).
const WINDOW: usize = 64 * 1024;
const RESET_BY_PROFILE: u32 = 0x7fff_0001;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Per-link xorshift; deterministic enough, no rand dependency.
fn next_rand(state: &AtomicU64) -> u64 {
    let mut x = state.load(Ordering::Relaxed);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    state.store(x, Ordering::Relaxed);
    x
}

#[derive(Default)]
struct Pipe {
    queue: VecDeque<(Instant, Bytes)>,
    buffered: usize,
    fin: bool,
    reset: Option<u32>,   // writer reset (or connection closed)
    stopped: Option<u32>, // reader stop
    prev_due: Option<Instant>,
    link_free: Option<Instant>,
    rd: Option<Waker>,
    wr: Option<Waker>,
}

type Shared = Arc<Mutex<Pipe>>;

struct Link {
    net: NetProfile,
    rng: AtomicU64,
    sent: AtomicU64,
    pipes: Mutex<Vec<Weak<Mutex<Pipe>>>>,
    closed: watch::Sender<Option<(u32, String)>>,
}

fn wake(w: Option<Waker>) {
    if let Some(w) = w {
        w.wake();
    }
}

struct PipeSend {
    p: Shared,
    link: Arc<Link>,
    uni: bool,
}
struct PipeRecv {
    p: Shared,
    sleep: Option<Pin<Box<Sleep>>>,
}

fn new_pipe(link: &Arc<Link>, uni: bool) -> (PipeSend, PipeRecv) {
    let p: Shared = Arc::default();
    lock(&link.pipes).push(Arc::downgrade(&p));
    (
        PipeSend {
            p: p.clone(),
            link: link.clone(),
            uni,
        },
        PipeRecv { p, sleep: None },
    )
}

fn broken(code: u32) -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        format!("stream stopped ({code})"),
    )
}

impl AsyncWrite for PipeSend {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let net = self.link.net;
        let mut p = lock(&self.p);
        if let Some(c) = p.stopped {
            return Poll::Ready(Err(broken(c)));
        }
        if p.reset.is_some() || p.fin {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream finished",
            )));
        }
        if self.uni && net.video_reset_prob > 0.0 {
            let r = (next_rand(&self.link.rng) >> 40) as f32 / (1u64 << 24) as f32;
            if r < net.video_reset_prob {
                p.reset = Some(RESET_BY_PROFILE);
                p.queue.clear();
                p.buffered = 0;
                wake(p.rd.take());
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "reset by NetProfile",
                )));
            }
        }
        let window = self.link.net.stream_window.unwrap_or(WINDOW);
        if p.buffered >= window {
            p.wr = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(window - p.buffered);
        let now = Instant::now();
        let mut due = now + net.delay;
        if !net.jitter.is_zero() {
            let j = next_rand(&self.link.rng) % (net.jitter.as_nanos() as u64 + 1);
            due += Duration::from_nanos(j);
        }
        if let Some(bps) = net.bandwidth_bps.filter(|b| *b > 0) {
            let start = p.link_free.map_or(now, |f| f.max(now));
            let free = start + Duration::from_secs_f64(n as f64 * 8.0 / bps as f64);
            p.link_free = Some(free);
            due = due.max(free + net.delay);
        }
        if let Some(prev) = p.prev_due {
            due = due.max(prev); // in-order stream
        }
        p.prev_due = Some(due);
        p.queue.push_back((due, Bytes::copy_from_slice(&buf[..n])));
        p.buffered += n;
        self.link.sent.fetch_add(n as u64, Ordering::Relaxed);
        wake(p.rd.take());
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut p = lock(&self.p);
        p.fin = true;
        wake(p.rd.take());
        Poll::Ready(Ok(()))
    }
}

impl QuicSend for PipeSend {
    fn reset(&mut self, code: u32) {
        let mut p = lock(&self.p);
        p.reset.get_or_insert(code);
        p.queue.clear();
        p.buffered = 0;
        wake(p.rd.take());
    }
    fn set_priority(&mut self, _priority: i32) {}
}

impl Drop for PipeSend {
    // Dropping without shutdown behaves like QUIC: the stream is reset, not cleanly ended.
    fn drop(&mut self) {
        let mut p = lock(&self.p);
        if !p.fin && p.reset.is_none() {
            p.reset = Some(0);
        }
        wake(p.rd.take());
    }
}

impl AsyncRead for PipeRecv {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let shared = self.p.clone();
        loop {
            let mut p = lock(&shared);
            if let Some(c) = p.reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("stream reset ({c})"),
                )));
            }
            let Some(&(due, _)) = p.queue.front() else {
                if p.fin {
                    return Poll::Ready(Ok(()));
                }
                p.rd = Some(cx.waker().clone());
                return Poll::Pending;
            };
            if due > Instant::now() {
                drop(p);
                let s = self
                    .sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(due)));
                s.as_mut().reset(due);
                if s.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                continue;
            }
            let (_, chunk) = p.queue.front_mut().expect("checked");
            let n = chunk.len().min(buf.remaining());
            buf.put_slice(&chunk[..n]);
            *chunk = chunk.slice(n..);
            if chunk.is_empty() {
                p.queue.pop_front();
            }
            p.buffered -= n;
            wake(p.wr.take());
            return Poll::Ready(Ok(()));
        }
    }
}

impl QuicRecv for PipeRecv {
    fn stop(&mut self, code: u32) {
        let mut p = lock(&self.p);
        p.stopped.get_or_insert(code);
        p.queue.clear();
        p.buffered = 0;
        wake(p.wr.take());
    }
}

type BiHalf = (SendStream, RecvStream);

struct MemConn {
    datagrams: DatagramEnds,
    peer: PeerInfo,
    local: DeviceId,
    exporter: [u8; 32],
    link: Arc<Link>,
    tx_bi: mpsc::UnboundedSender<BiHalf>,
    rx_bi: AsyncMutex<mpsc::UnboundedReceiver<BiHalf>>,
    tx_uni: mpsc::UnboundedSender<RecvStream>,
    rx_uni: AsyncMutex<mpsc::UnboundedReceiver<RecvStream>>,
}

type DatagramPipe = (Instant, Vec<u8>);

struct DatagramEnds {
    tx: mpsc::Sender<DatagramPipe>,
    rx: AsyncMutex<mpsc::Receiver<DatagramPipe>>,
}

fn closed_err(link: &Link) -> Option<NetError> {
    link.closed
        .borrow()
        .as_ref()
        .map(|(code, reason)| NetError::Closed {
            code: *code,
            reason: reason.clone(),
        })
}

#[async_trait::async_trait]
impl Connection for MemConn {
    fn peer(&self) -> &PeerInfo {
        &self.peer
    }
    fn local_id(&self) -> DeviceId {
        self.local
    }
    fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        out: &mut [u8; 32],
    ) -> Result<(), NetError> {
        let mut h = Sha256::new();
        h.update(self.exporter);
        for part in [label, context] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part);
        }
        out.copy_from_slice(&h.finalize());
        Ok(())
    }
    async fn open_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        if let Some(e) = closed_err(&self.link) {
            return Err(e);
        }
        let (s1, r1) = new_pipe(&self.link, false);
        let (s2, r2) = new_pipe(&self.link, false);
        let _ = self.tx_bi.send((Box::new(s2), Box::new(r1)));
        Ok((Box::new(s1), Box::new(r2)))
    }
    async fn accept_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        let mut rx = self.rx_bi.lock().await;
        let mut closed = self.link.closed.subscribe();
        tokio::select! {
            v = rx.recv() => v.ok_or(NetError::Closed { code: 0, reason: String::new() }),
            _ = closed.wait_for(Option::is_some) => Err(closed_err(&self.link).expect("closed")),
        }
    }
    async fn open_uni(&self) -> Result<SendStream, NetError> {
        if let Some(e) = closed_err(&self.link) {
            return Err(e);
        }
        let (s, r) = new_pipe(&self.link, true);
        let _ = self.tx_uni.send(Box::new(r));
        Ok(Box::new(s))
    }
    async fn accept_uni(&self) -> Result<RecvStream, NetError> {
        let mut rx = self.rx_uni.lock().await;
        let mut closed = self.link.closed.subscribe();
        tokio::select! {
            v = rx.recv() => v.ok_or(NetError::Closed { code: 0, reason: String::new() }),
            _ = closed.wait_for(Option::is_some) => Err(closed_err(&self.link).expect("closed")),
        }
    }
    fn max_datagram_size(&self) -> Option<usize> {
        Some(1200)
    }
    fn try_send_datagram(&self, packet: Vec<u8>) -> Result<bool, NetError> {
        if let Some(e) = closed_err(&self.link) {
            return Err(e);
        }
        if packet.len() > 1200 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "datagram too large").into());
        }
        let len = packet.len();
        if self
            .datagrams
            .tx
            .try_send((Instant::now() + self.link.net.delay, packet))
            .is_err()
        {
            return Ok(false);
        }
        self.link.sent.fetch_add(len as u64, Ordering::Relaxed);
        Ok(true)
    }
    async fn read_datagram(&self) -> Result<Vec<u8>, NetError> {
        let mut closed = self.link.closed.subscribe();
        let mut rx = self.datagrams.rx.lock().await;
        let packet = tokio::select! {
            biased;
            _ = closed.wait_for(Option::is_some) => return Err(closed_err(&self.link).expect("closed")),
            packet = rx.recv() => packet,
        };
        let (due, bytes) = packet.ok_or(NetError::Closed {
            code: 0,
            reason: String::new(),
        })?;
        // Cancelling this delayed receive drops a datagram, like packet loss.
        tokio::time::sleep_until(due).await;
        Ok(bytes)
    }
    fn stats(&self) -> ConnStats {
        ConnStats {
            rtt: self.link.net.delay * 2,
            path: PathKind::Memory,
            lost_packets: 0,
            sent_bytes: self.link.sent.load(Ordering::Relaxed),
        }
    }
    fn close(&self, code: u32, reason: &[u8]) {
        let reason = String::from_utf8_lossy(reason).into_owned();
        let first = self.link.closed.send_if_modified(|c| {
            let first = c.is_none();
            if first {
                *c = Some((code, reason));
            }
            first
        });
        if first {
            for w in lock(&self.link.pipes).iter().filter_map(Weak::upgrade) {
                let mut p = lock(&w);
                p.reset.get_or_insert(code);
                p.stopped.get_or_insert(code);
                wake(p.rd.take());
                wake(p.wr.take());
            }
        }
    }
    async fn closed(&self) -> NetError {
        let mut c = self.link.closed.subscribe();
        let _ = c.wait_for(Option::is_some).await;
        closed_err(&self.link).expect("closed")
    }
}

static PAIRS: AtomicU64 = AtomicU64::new(1);

fn secret(a: DeviceId, b: DeviceId, salt: u8) -> [u8; 32] {
    let n = PAIRS.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    Sha256::new()
        .chain_update(n.to_be_bytes())
        .chain_update(t.to_be_bytes())
        .chain_update([salt])
        .chain_update(a.0)
        .chain_update(b.0)
        .finalize()
        .into()
}

fn build(
    a: DeviceId,
    b: DeviceId,
    net: NetProfile,
    ea: [u8; 32],
    eb: [u8; 32],
) -> (Arc<dyn Connection>, Arc<dyn Connection>) {
    let link = Arc::new(Link {
        net,
        rng: AtomicU64::new(0x9e37_79b9_7f4a_7c15 ^ PAIRS.load(Ordering::Relaxed)),
        sent: AtomicU64::new(0),
        pipes: Mutex::default(),
        closed: watch::channel(None).0,
    });
    let (bi_ab, bi_ba) = (mpsc::unbounded_channel(), mpsc::unbounded_channel());
    let (uni_ab, uni_ba) = (mpsc::unbounded_channel(), mpsc::unbounded_channel());
    let (dgram_ab, dgram_ba) = (mpsc::channel(2), mpsc::channel(2));
    let mk =
        |local, remote, exporter, tx_bi, rx_bi, tx_uni, rx_uni, (tx, rx)| -> Arc<dyn Connection> {
            Arc::new(MemConn {
                datagrams: DatagramEnds {
                    tx,
                    rx: AsyncMutex::new(rx),
                },
                peer: PeerInfo {
                    device_id: remote,
                    remote_addr: None,
                    local_ip: None,
                    tailnet: None,
                },
                local,
                exporter,
                link: link.clone(),
                tx_bi,
                rx_bi: AsyncMutex::new(rx_bi),
                tx_uni,
                rx_uni: AsyncMutex::new(rx_uni),
            })
        };
    (
        mk(
            a,
            b,
            ea,
            bi_ab.0,
            bi_ba.1,
            uni_ab.0,
            uni_ba.1,
            (dgram_ab.0, dgram_ba.1),
        ),
        mk(
            b,
            a,
            eb,
            bi_ba.0,
            bi_ab.1,
            uni_ba.0,
            uni_ab.1,
            (dgram_ba.0, dgram_ab.1),
        ),
    )
}

/// `a` and `b` see each other as peer; the exporter is identical on both ends and differs between pairs.
pub fn mem_pair(
    a: DeviceId,
    b: DeviceId,
    net: NetProfile,
) -> (Arc<dyn Connection>, Arc<dyn Connection>) {
    let e = secret(a, b, 0);
    build(a, b, net, e, e)
}

/// Relay attack model: the two ends derive different exporters, so any transcript bound to it must fail.
pub fn mem_pair_split_exporter(
    a: DeviceId,
    b: DeviceId,
) -> (Arc<dyn Connection>, Arc<dyn Connection>) {
    build(
        a,
        b,
        NetProfile::default(),
        secret(a, b, 1),
        secret(a, b, 2),
    )
}

pub fn device(seed: u8) -> DeviceId {
    DeviceId([seed; 32])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn bi_stream_fin_and_peers() {
        let (a, b) = mem_pair(device(1), device(2), NetProfile::default());
        assert_eq!(a.peer().device_id, device(2));
        assert_eq!(b.local_id(), device(2));
        let (mut s, _r) = a.open_bi().await.unwrap();
        s.write_all(b"hello").await.unwrap();
        s.shutdown().await.unwrap();
        let (mut bs, mut br) = b.accept_bi().await.unwrap();
        let mut v = Vec::new();
        br.read_to_end(&mut v).await.unwrap();
        assert_eq!(v, b"hello");
        bs.write_all(b"x").await.unwrap();
    }

    #[tokio::test]
    async fn uni_reset_and_stop() {
        let (a, b) = mem_pair(device(1), device(2), NetProfile::default());
        let mut s = a.open_uni().await.unwrap();
        s.write_all(b"abc").await.unwrap();
        s.reset(7);
        let mut r = b.accept_uni().await.unwrap();
        let e = r.read_u8().await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
        let mut s2 = a.open_uni().await.unwrap();
        let mut r2 = b.accept_uni().await.unwrap();
        r2.stop(9);
        assert!(s2.write_all(b"z").await.is_err());
    }

    #[tokio::test]
    async fn exporter_equal_per_pair_distinct_across() {
        let (a, b) = mem_pair(device(1), device(2), NetProfile::default());
        let (c, _d) = mem_pair(device(1), device(2), NetProfile::default());
        let (mut x, mut y, mut z) = ([0; 32], [0; 32], [0; 32]);
        a.export_keying_material(b"l", b"c", &mut x).unwrap();
        b.export_keying_material(b"l", b"c", &mut y).unwrap();
        c.export_keying_material(b"l", b"c", &mut z).unwrap();
        assert_eq!(x, y);
        assert_ne!(x, z);
        b.export_keying_material(b"l2", b"c", &mut y).unwrap();
        assert_ne!(x, y);
        let (s, t) = mem_pair_split_exporter(device(1), device(2));
        s.export_keying_material(b"l", b"c", &mut x).unwrap();
        t.export_keying_material(b"l", b"c", &mut y).unwrap();
        assert_ne!(x, y);
    }

    #[tokio::test]
    async fn datagrams_are_bounded_and_unreliable() {
        let (a, b) = mem_pair(device(1), device(2), NetProfile::default());
        assert!(a.try_send_datagram(vec![1]).unwrap());
        assert!(a.try_send_datagram(vec![2]).unwrap());
        assert!(!a.try_send_datagram(vec![3]).unwrap());
        assert_eq!(b.read_datagram().await.unwrap(), [1]);
        assert_eq!(b.read_datagram().await.unwrap(), [2]);
        assert!(a.try_send_datagram(vec![4]).unwrap());
        a.close(7, b"closed");
        assert!(matches!(
            b.read_datagram().await,
            Err(NetError::Closed { code: 7, .. })
        ));
    }

    #[tokio::test]
    async fn close_wakes_everything() {
        let (a, b) = mem_pair(device(1), device(2), NetProfile::default());
        let (_s, _r) = a.open_bi().await.unwrap();
        let (_bs, mut br) = b.accept_bi().await.unwrap();
        a.close(5, b"bye");
        assert!(matches!(b.closed().await, NetError::Closed { code: 5, .. }));
        assert!(br.read_u8().await.is_err());
        assert!(b.open_uni().await.is_err());
        assert!(b.accept_bi().await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn delay_and_backpressure() {
        let net = NetProfile {
            delay: Duration::from_millis(50),
            bandwidth_bps: Some(80_000), // 10 kB/s
            ..Default::default()
        };
        let (a, b) = mem_pair(device(1), device(2), net);
        let mut s = a.open_uni().await.unwrap();
        let t0 = Instant::now();
        s.write_all(&[1u8; 1000]).await.unwrap();
        let mut r = b.accept_uni().await.unwrap();
        let mut buf = [0u8; 1000];
        r.read_exact(&mut buf).await.unwrap();
        assert!(
            t0.elapsed() >= Duration::from_millis(150),
            "{:?}",
            t0.elapsed()
        );
        // writer blocks once the window is full and nobody reads
        let w =
            tokio::time::timeout(Duration::from_secs(1), s.write_all(&vec![0u8; 4 * WINDOW])).await;
        assert!(w.is_err());
    }

    #[tokio::test]
    async fn video_reset_prob_one_resets_uni_only() {
        let net = NetProfile {
            video_reset_prob: 1.0,
            ..Default::default()
        };
        let (a, _b) = mem_pair(device(1), device(2), net);
        let mut u = a.open_uni().await.unwrap();
        assert!(u.write_all(b"x").await.is_err());
        let (mut s, _r) = a.open_bi().await.unwrap();
        assert!(s.write_all(b"x").await.is_ok());
    }
}
