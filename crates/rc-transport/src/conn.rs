//! iroh connection → `rc_core::Connection`.
use crate::classify_path;
use iroh::TransportAddr;
use iroh::endpoint::{self as ie, ConnectionError, LocalTransportAddr, VarInt};
use rc_core::{
    ConnStats, Connection, DeviceId, NetError, PathKind, PeerInfo, QuicRecv, QuicSend, RecvStream,
    SendStream,
};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) struct IrohConn {
    conn: ie::Connection,
    peer: PeerInfo,
    local: DeviceId,
}

impl IrohConn {
    /// Refuse a finished handshake when nobody is accepting (queue full).
    pub(crate) fn close_busy(&self) {
        self.conn
            .close(rc_proto::close_code::POLICY.into(), b"busy");
    }

    pub(crate) fn dialed(conn: ie::Connection, local: DeviceId) -> Self {
        let address = selected(&conn).and_then(|(_, a, _)| a);
        Self::new(conn, local, address, None)
    }

    /// `observed` = the address the handshake came from (None for an incoming relay).
    /// `local_ip` = the local IP it arrived on (accept side).
    pub(crate) fn new(
        conn: ie::Connection,
        local: DeviceId,
        observed: Option<SocketAddr>,
        local_ip: Option<std::net::IpAddr>,
    ) -> Self {
        let peer = PeerInfo {
            device_id: DeviceId(*conn.remote_id().as_bytes()),
            remote_addr: observed,
            local_ip,
            tailnet: None,
        };
        Self { conn, peer, local }
    }
}

/// The RTT and both IP endpoints from one selected path snapshot.
fn selected(c: &ie::Connection) -> Option<(Duration, Option<SocketAddr>, Option<IpAddr>)> {
    let paths = c.paths();
    let p = paths.iter().find(|p| p.is_selected())?;
    let ip = match p.remote_addr() {
        TransportAddr::Ip(a) => Some(*a),
        _ => None,
    };
    let local = match p.local_addr() {
        LocalTransportAddr::Ip(ip) => *ip,
        _ => None,
    };
    Some((p.rtt(), ip, local))
}

fn conn_err(e: ConnectionError) -> NetError {
    match e {
        ConnectionError::ApplicationClosed(c) => NetError::Closed {
            code: u32::try_from(c.error_code.into_inner()).unwrap_or(u32::MAX),
            reason: String::from_utf8_lossy(&c.reason).into_owned(),
        },
        ConnectionError::TimedOut => NetError::Timeout,
        e => NetError::Io(io::Error::other(e)),
    }
}

fn wrap(s: ie::SendStream, r: ie::RecvStream, conn: &ie::Connection) -> (SendStream, RecvStream) {
    (Box::new(IrohSend::new(s, conn)), Box::new(IrohRecv(r)))
}

#[async_trait::async_trait]
impl Connection for IrohConn {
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
        // iroh order is (out, label, context)
        self.conn
            .export_keying_material(out, label, context)
            .map_err(|_| NetError::NotSupported("tls exporter"))
    }
    async fn open_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        let (s, r) = self.conn.open_bi().await.map_err(conn_err)?;
        Ok(wrap(s, r, &self.conn))
    }
    async fn accept_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        let (s, r) = self.conn.accept_bi().await.map_err(conn_err)?;
        Ok(wrap(s, r, &self.conn))
    }
    async fn open_uni(&self) -> Result<SendStream, NetError> {
        Ok(Box::new(IrohSend::new(
            self.conn.open_uni().await.map_err(conn_err)?,
            &self.conn,
        )))
    }
    async fn accept_uni(&self) -> Result<RecvStream, NetError> {
        Ok(Box::new(IrohRecv(
            self.conn.accept_uni().await.map_err(conn_err)?,
        )))
    }
    fn max_datagram_size(&self) -> Option<usize> {
        self.conn.max_datagram_size()
    }
    fn try_send_datagram(&self, packet: Vec<u8>) -> Result<bool, NetError> {
        // Give control and video room to run when the audio queue fills.
        if self.conn.datagram_send_buffer_space() < packet.len() {
            return Ok(false);
        }
        self.conn
            .send_datagram(packet.into())
            .map_err(io::Error::other)?;
        Ok(true)
    }
    async fn read_datagram(&self) -> Result<Vec<u8>, NetError> {
        self.conn
            .read_datagram()
            .await
            .map(|p| p.to_vec())
            .map_err(conn_err)
    }
    fn selected_direct_path(&self) -> Option<(Option<IpAddr>, SocketAddr)> {
        let (_, remote, local) = selected(&self.conn)?;
        Some((local, remote?))
    }
    fn stats(&self) -> ConnStats {
        let s = self.conn.stats();
        let (rtt, path) = match selected(&self.conn) {
            Some((rtt, Some(a), _)) => (rtt, classify_path(&a)),
            Some((rtt, None, _)) => (rtt, PathKind::Relay),
            None => (
                Duration::ZERO,
                self.peer
                    .remote_addr
                    .map_or(PathKind::Relay, |a| classify_path(&a)),
            ),
        };
        ConnStats {
            rtt,
            path,
            lost_packets: s.lost_packets,
            sent_bytes: s.sent_bytes,
        }
    }
    fn close(&self, code: u32, reason: &[u8]) {
        self.conn.close(VarInt::from_u32(code), reason);
    }
    async fn closed(&self) -> NetError {
        conn_err(self.conn.closed().await)
    }
}

struct IrohSend {
    stream: ie::SendStream,
    conn: ie::Connection,
    fin: bool,
}

impl IrohSend {
    fn new(stream: ie::SendStream, conn: &ie::Connection) -> Self {
        Self {
            stream,
            conn: conn.clone(),
            fin: false,
        }
    }
}
struct IrohRecv(ie::RecvStream);

// ClosedStream errors below are ignored: the stream is already gone, which is what the caller wanted.
#[async_trait::async_trait]
impl QuicSend for IrohSend {
    fn reset(&mut self, code: u32) {
        self.fin = false;
        let _ = self.stream.reset(VarInt::from_u32(code));
    }
    fn set_priority(&mut self, priority: i32) {
        let _ = self.stream.set_priority(priority);
    }
    async fn wait_delivery(&mut self) -> io::Result<()> {
        if !self.fin {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        loop {
            if let Some(error) = self.conn.close_reason() {
                return Err(io::Error::other(error));
            }
            // noq 1.4 registers stopped() even after a terminal event and has no
            // unregister API. Probe with finish(): a repeated FIN fails, but
            // noq maps FinishError::Stopped to success. A missing finished
            // stream has been ACKed because the caller has not reset it.
            if self.stream.finish().is_ok() {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            if self.stream.priority().is_err() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}
impl QuicRecv for IrohRecv {
    fn stop(&mut self, code: u32) {
        let _ = self.0.stop(VarInt::from_u32(code));
    }
}

impl AsyncWrite for IrohSend {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.stream), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.stream), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = AsyncWrite::poll_shutdown(Pin::new(&mut self.stream), cx);
        self.fin |= matches!(result, Poll::Ready(Ok(())));
        result
    }
}
impl AsyncRead for IrohRecv {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.0), cx, buf)
    }
}
