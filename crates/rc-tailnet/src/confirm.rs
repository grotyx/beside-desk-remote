//! Host side: is a connection really from the tailnet? The address range alone is not proof
//! (100.64.0.0/10 is also carrier-grade NAT space), so the local tailscaled must name the node.

use crate::Client;
pub use rc_core::is_tailnet_ip;
use rc_core::{
    ConnStats, Connection, DeviceId, NetError, PathKind, PeerInfo, RecvStream, SendStream,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Runs whois on the address the connection really came from (`PeerInfo.remote_addr`, the
/// observed QUIC source; never anything the peer sent).
/// - confirmed: `peer().tailnet` = the identity, the path stays `Tailnet`;
/// - tailnet range but not confirmed (whois error, unknown node): no identity, shown as `Direct`;
/// - any other address: no identity (wrapped all the same, so a later move into the tailnet
///   range is not shown as `Tailnet` without a whois).
///
/// B11-TAILACL: the host's own status is read first (never cached). No identity when the
/// source is one of this host's own tailnet IPs (another user or process on this computer
/// dialing it: whois would name this very node and login), or when the connection did not
/// arrive on one of this host's tailnet IPs (100.64.0.0/10 is also carrier-grade NAT space,
/// which a LAN can use too). Status unreadable = no identity.
///
/// `require` (TailnetOnly, fail closed): anything not confirmed comes back as `Err` for the caller
/// to close before authentication starts.
pub async fn confirm(
    conn: Arc<dyn Connection>,
    ts: &Client,
    require: bool,
) -> Result<Arc<dyn Connection>, Arc<dyn Connection>> {
    let addr = conn.peer().remote_addr.filter(|a| is_tailnet_ip(a.ip()));
    let id = match addr {
        Some(a) => identity(&conn, a, ts).await,
        None => None,
    };
    match id {
        None if require => Err(conn),
        matched => {
            let mut peer = conn.peer().clone();
            let mut ips = CheckedIps::default();
            if let Some((id, addresses)) = matched {
                peer.tailnet = Some(id);
                ips = addresses;
            } else {
                peer.tailnet = None;
            }
            Ok(Arc::new(Checked {
                inner: conn,
                peer,
                ips,
                require,
            }))
        }
    }
}

async fn identity(
    conn: &Arc<dyn Connection>,
    from: SocketAddr,
    ts: &Client,
) -> Option<(rc_core::TailnetIdentity, CheckedIps)> {
    let st = ts
        .status()
        .await
        .map_err(|e| tracing::debug!("tailnet status failed: {e}"))
        .ok()?;
    let own = |ip: IpAddr| st.self_ips.contains(&ip.to_canonical());
    if own(from.ip()) {
        tracing::debug!("tailnet source is this host's own address: a local process, no identity");
        return None;
    }
    if !conn.peer().local_ip.is_some_and(own) {
        tracing::debug!("not received on this host's tailnet address: no identity");
        return None;
    }
    let (mut id, mut ips) = ts
        .whois_node(from)
        .await
        .map_err(|e| tracing::debug!("tailnet whois failed: {e}"))
        .ok()?;
    // this host's own login, from the status read above (never from the peer)
    id.host_login = Some(st.self_login).filter(|l| !l.is_empty());
    ips.retain(|ip| !own(*ip));
    Some((
        id,
        CheckedIps {
            remote: ips,
            local: Some(st.self_ips),
        },
    ))
}

/// Labels only the dial addresses confirmed by the viewer's local tailscaled as Tailscale.
pub fn dial_path(conn: Arc<dyn Connection>, ips: Vec<IpAddr>) -> Arc<dyn Connection> {
    Arc::new(Checked {
        peer: conn.peer().clone(),
        inner: conn,
        ips: CheckedIps {
            remote: ips,
            local: None,
        },
        require: false,
    })
}

struct Checked {
    inner: Arc<dyn Connection>,
    peer: PeerInfo,
    ips: CheckedIps,
    require: bool,
}

#[derive(Default)]
struct CheckedIps {
    remote: Vec<IpAddr>,
    /// None on the dialling side: its sockets are bound to this host's tailnet addresses.
    local: Option<Vec<IpAddr>>,
}

#[async_trait::async_trait]
impl Connection for Checked {
    fn peer(&self) -> &PeerInfo {
        &self.peer
    }
    fn local_id(&self) -> DeviceId {
        self.inner.local_id()
    }
    fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        out: &mut [u8; 32],
    ) -> Result<(), NetError> {
        self.inner.export_keying_material(label, context, out)
    }
    async fn open_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.inner.open_bi().await
    }
    async fn accept_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.inner.accept_bi().await
    }
    async fn open_uni(&self) -> Result<SendStream, NetError> {
        self.inner.open_uni().await
    }
    async fn accept_uni(&self) -> Result<RecvStream, NetError> {
        self.inner.accept_uni().await
    }
    fn max_datagram_size(&self) -> Option<usize> {
        self.inner.max_datagram_size()
    }
    fn try_send_datagram(&self, packet: Vec<u8>) -> Result<bool, NetError> {
        self.inner.try_send_datagram(packet)
    }
    async fn read_datagram(&self) -> Result<Vec<u8>, NetError> {
        self.inner.read_datagram().await
    }
    /// An unconfirmed tailnet-range path is not called Tailscale.
    // shortcut: local and remote tailnet addresses are snapshots from accept, refresh them
    // if either node needs to change its Tailscale addresses during a session.
    fn stats(&self) -> ConnStats {
        let mut s = self.inner.stats();
        if s.path == PathKind::Tailnet
            && !self.selected_direct_path().is_some_and(|(local, remote)| {
                self.ips.remote.contains(&remote.ip().to_canonical())
                    && self
                        .ips
                        .local
                        .as_ref()
                        .is_none_or(|own| local.is_some_and(|ip| own.contains(&ip.to_canonical())))
            })
        {
            s.path = PathKind::Direct;
        }
        s
    }
    fn selected_direct_path(&self) -> Option<(Option<IpAddr>, SocketAddr)> {
        self.inner.selected_direct_path()
    }
    fn requires_tailnet(&self) -> bool {
        self.require
    }
    fn close(&self, code: u32, reason: &[u8]) {
        self.inner.close(code, reason)
    }
    async fn closed(&self) -> NetError {
        self.inner.closed().await
    }
}
