use crate::{DeviceId, NetError};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PathKind {
    Lan,
    Direct,
    Relay,
    Tailnet,
    Memory,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TailnetIdentity {
    pub login_name: String,
    pub node_name: String,
    pub tags: Vec<String>,
    /// B11-TAILACL: the node's stable ID (whois `Node.StableID`; "" if tailscaled gave none).
    #[serde(default)]
    pub node_id: String,
    /// B11-TAILACL: this host's own login per its LocalAPI status at the same accept. None =
    /// unknown: the account rule never matches.
    #[serde(default)]
    pub host_login: Option<String>,
} // M4

#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub device_id: DeviceId, // TLS 가 인증한 원격 키. Hello 내용으로 채우지 않는다
    pub remote_addr: Option<SocketAddr>, // 실제 관측 주소 (whois 입력은 이것만)
    /// B11-TAILACL: accept side, the local IP the connection arrived on (None = unknown / dial
    /// side). A tailnet identity needs it to be one of this host's own tailnet IPs.
    pub local_ip: Option<std::net::IpAddr>,
    pub tailnet: Option<TailnetIdentity>,
}

#[derive(Clone, Copy, Debug)]
pub struct ConnStats {
    pub rtt: Duration,
    pub path: PathKind,
    pub lost_packets: u64,
    pub sent_bytes: u64,
}

/// AsyncWrite::shutdown queues FIN locally.
#[async_trait::async_trait]
pub trait QuicSend: AsyncWrite + Send + Unpin {
    fn reset(&mut self, code: u32); // RESET_STREAM (영상 deadline 초과, 권한 철회)
    fn set_priority(&mut self, priority: i32); // Control/Input 10, Video 0, File -10
    /// Wait for acknowledgment of a finished stream, when the transport supports it.
    async fn wait_delivery(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
pub trait QuicRecv: AsyncRead + Send + Unpin {
    fn stop(&mut self, code: u32);
}
pub type SendStream = Box<dyn QuicSend>;
pub type RecvStream = Box<dyn QuicRecv>;

#[async_trait::async_trait]
pub trait Connection: Send + Sync + 'static {
    fn peer(&self) -> &PeerInfo;
    fn local_id(&self) -> DeviceId;
    /// RFC 8446 exporter. v1 은 0-RTT 비활성.
    fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        out: &mut [u8; 32],
    ) -> Result<(), NetError>;
    async fn open_bi(&self) -> Result<(SendStream, RecvStream), NetError>;
    async fn accept_bi(&self) -> Result<(SendStream, RecvStream), NetError>;
    async fn open_uni(&self) -> Result<SendStream, NetError>;
    async fn accept_uni(&self) -> Result<RecvStream, NetError>;
    fn max_datagram_size(&self) -> Option<usize> {
        None
    }
    /// Returns false if the outgoing queue has no space.
    fn try_send_datagram(&self, _packet: Vec<u8>) -> Result<bool, NetError> {
        Err(NetError::NotSupported("datagrams"))
    }
    async fn read_datagram(&self) -> Result<Vec<u8>, NetError> {
        Err(NetError::NotSupported("datagrams"))
    }
    fn stats(&self) -> ConnStats;
    /// Local (if known) and remote IP addresses from the same selected path. None = no direct path.
    fn selected_direct_path(&self) -> Option<(Option<IpAddr>, SocketAddr)> {
        None
    }
    fn requires_tailnet(&self) -> bool {
        false
    }
    fn close(&self, code: u32, reason: &[u8]);
    async fn closed(&self) -> NetError;
}
