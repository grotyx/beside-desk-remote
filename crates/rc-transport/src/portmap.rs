//! M2.5 router port mapping (UPnP-IGD / NAT-PMP / PCP via the `portmapper` crate, which talks
//! only to the local gateway). Held only while the setting AND incoming are on.
//!
//! iroh's built-in portmapper is not used: iroh only asks for a mapping during a net report,
//! which it skips without a relay (DirectOnly, the default), and it exposes no failure reason.

use rc_core::PortMapState;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::num::NonZeroU16;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::watch;

/// No mapping this long after asking (and the probe found a protocol) = Failed.
const MAP_TIMEOUT: Duration = Duration::from_secs(15);

/// The router seam: real = [`Router`], tests use a fake so no test touches a real router.
#[async_trait::async_trait]
pub(crate) trait Gateway: Send + Sync + 'static {
    fn map(&self, local_port: NonZeroU16);
    fn unmap(&self);
    fn external(&self) -> watch::Receiver<Option<SocketAddrV4>>;
    /// Err = the state to show (no gateway / no protocol / error).
    async fn probe(&self) -> Result<(), PortMapState>;
}

/// The real gateway client, created on first use: a host that never turns the setting on never
/// sends a single SSDP / PCP / NAT-PMP packet.
#[derive(Default)]
pub(crate) struct Router(OnceLock<portmapper::Client>);

impl Router {
    fn client(&self) -> &portmapper::Client {
        self.0.get_or_init(portmapper::Client::default)
    }
}

#[async_trait::async_trait]
impl Gateway for Router {
    fn map(&self, local_port: NonZeroU16) {
        self.client().update_local_port(local_port);
    }
    fn unmap(&self) {
        if let Some(c) = self.0.get() {
            c.deactivate(); // releases a held mapping at the router
        }
    }
    fn external(&self) -> watch::Receiver<Option<SocketAddrV4>> {
        self.client().watch_external_address()
    }
    async fn probe(&self) -> Result<(), PortMapState> {
        match self.client().probe().await {
            Ok(Ok(o)) if o.upnp || o.pcp || o.nat_pmp => Ok(()),
            Ok(Ok(_)) | Ok(Err(portmapper::ProbeError::NoGateway { .. })) => {
                Err(PortMapState::NoGateway)
            }
            Ok(Err(e)) => Err(PortMapState::Failed(e.to_string())),
            Err(_) => Err(PortMapState::Failed("port mapping stopped".into())),
        }
    }
}

/// A router whose own outside address is not global sits behind another NAT (CGNAT or a second
/// router): the mapping exists but nobody on the internet can reach it.
pub fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && b & 0xc0 == 64) // 100.64/10 shared (CGNAT)
        || (a == 198 && b & 0xfe == 18) // 198.18/15 benchmarking
        || (a == 192 && b == 0 && ip.octets()[2] == 0)) // 192.0.0/24 IETF
}

fn from_external(a: SocketAddrV4) -> PortMapState {
    let a4 = *a.ip();
    let sa = SocketAddr::new(IpAddr::V4(a4), a.port());
    if is_global_v4(a4) {
        PortMapState::Mapped(sa)
    } else {
        PortMapState::Cgnat(sa)
    }
}

/// `ctl` = (setting on, incoming on). Maps `port` while both are on; any off releases it.
/// Ends (releasing the mapping) when `ctl`'s sender is dropped.
pub(crate) async fn run(
    gw: Arc<dyn Gateway>,
    port: NonZeroU16,
    mut ctl: watch::Receiver<(bool, bool)>,
    state: watch::Sender<PortMapState>,
) {
    let on = |c: &(bool, bool)| c.0 && c.1;
    loop {
        if ctl.wait_for(on).await.is_err() {
            break;
        }
        state.send_replace(PortMapState::Pending);
        gw.map(port);
        let mut ext = gw.external();
        let probe = gw.probe();
        tokio::pin!(probe);
        let mut probed = false;
        let timeout = tokio::time::sleep(MAP_TIMEOUT);
        tokio::pin!(timeout);
        let mut timed_out = false;
        let mut ext_dead = false;
        let closed = loop {
            let cur = *ext.borrow_and_update();
            if let Some(a) = cur {
                state.send_replace(from_external(a));
            } else if matches!(
                *state.borrow(),
                PortMapState::Mapped(_) | PortMapState::Cgnat(_)
            ) {
                state.send_replace(PortMapState::Pending); // lease lost: the service retries
            }
            let pending = *state.borrow() == PortMapState::Pending;
            tokio::select! {
                r = ctl.wait_for(|c| !on(c)) => break r.is_err(),
                r = ext.changed(), if !ext_dead => if r.is_err() {
                    ext_dead = true;
                    state.send_replace(PortMapState::Failed("port mapping stopped".into()));
                },
                r = &mut probe, if !probed => {
                    probed = true;
                    if let Err(s) = r && cur.is_none() {
                        state.send_replace(s);
                    }
                }
                () = &mut timeout, if !timed_out && pending => {
                    timed_out = true;
                    state.send_replace(PortMapState::Failed("the router did not open the port".into()));
                }
            }
        };
        gw.unmap();
        state.send_replace(PortMapState::Off);
        if closed {
            return;
        }
    }
    gw.unmap();
    state.send_replace(PortMapState::Off);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Records calls; the test plays the router through `ext`.
    pub(crate) struct Fake {
        pub calls: Mutex<Vec<&'static str>>,
        pub ext: watch::Sender<Option<SocketAddrV4>>,
        pub probe: Result<(), PortMapState>,
    }

    impl Fake {
        pub fn new(probe: Result<(), PortMapState>) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::default(),
                ext: watch::channel(None).0,
                probe,
            })
        }
        pub fn calls(&self) -> Vec<&'static str> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl Gateway for Fake {
        fn map(&self, _: NonZeroU16) {
            self.calls.lock().unwrap().push("map");
        }
        fn unmap(&self) {
            self.calls.lock().unwrap().push("unmap");
            self.ext.send_replace(None);
        }
        fn external(&self) -> watch::Receiver<Option<SocketAddrV4>> {
            self.ext.subscribe()
        }
        async fn probe(&self) -> Result<(), PortMapState> {
            self.probe.clone()
        }
    }

    async fn until(rx: &mut watch::Receiver<PortMapState>, want: PortMapState) {
        let ok = tokio::time::timeout(Duration::from_secs(60), rx.wait_for(|s| *s == want))
            .await
            .is_ok_and(|r| r.is_ok());
        assert!(ok, "state never became {want:?}, is {:?}", *rx.borrow());
    }

    #[test]
    fn cgnat_ranges() {
        for ip in [
            "203.0.113.9",
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
        ] {
            let ip: Ipv4Addr = ip.parse().unwrap();
            // 203.0.113/24 is documentation: not global
            assert_eq!(is_global_v4(ip), !ip.is_documentation(), "{ip}");
        }
        for ip in [
            "100.64.0.1",
            "100.127.255.254",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.1.1",
            "127.0.0.1",
            "0.0.0.0",
            "198.18.0.1",
            "192.0.0.8",
            "255.255.255.255",
        ] {
            assert!(!is_global_v4(ip.parse().unwrap()), "{ip}");
        }
        let ext = |s: &str| from_external(s.parse().unwrap());
        assert_eq!(
            ext("1.1.1.1:5000"),
            PortMapState::Mapped("1.1.1.1:5000".parse().unwrap())
        );
        assert_eq!(
            ext("100.72.1.2:5000"),
            PortMapState::Cgnat("100.72.1.2:5000".parse().unwrap())
        );
        assert_eq!(
            ext("192.168.0.1:5000"),
            PortMapState::Cgnat("192.168.0.1:5000".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn mapping_follows_setting_and_incoming() {
        let gw = Fake::new(Ok(()));
        let (ctl, rx) = watch::channel((false, true));
        let (st, mut srx) = watch::channel(PortMapState::Off);
        let port = NonZeroU16::new(47810).unwrap();
        let task = tokio::spawn(run(gw.clone(), port, rx, st));

        // setting off: nothing asked
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(gw.calls().is_empty());

        ctl.send_replace((true, true));
        until(&mut srx, PortMapState::Pending).await;
        gw.ext.send_replace(Some("1.1.1.1:40000".parse().unwrap()));
        until(
            &mut srx,
            PortMapState::Mapped("1.1.1.1:40000".parse().unwrap()),
        )
        .await;

        // incoming off = port closed
        ctl.send_replace((true, false));
        until(&mut srx, PortMapState::Off).await;
        assert_eq!(gw.calls(), ["map", "unmap"]);

        // back on, router is behind CGNAT
        ctl.send_replace((true, true));
        until(&mut srx, PortMapState::Pending).await;
        gw.ext
            .send_replace(Some("100.70.0.9:40000".parse().unwrap()));
        until(
            &mut srx,
            PortMapState::Cgnat("100.70.0.9:40000".parse().unwrap()),
        )
        .await;

        // setting off releases too; dropping the control ends the task
        ctl.send_replace((false, true));
        until(&mut srx, PortMapState::Off).await;
        drop(ctl);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(gw.calls(), ["map", "unmap", "map", "unmap", "unmap"]);
    }

    #[tokio::test]
    async fn no_gateway_and_timeout() {
        let gw = Fake::new(Err(PortMapState::NoGateway));
        let (_ctl, rx) = watch::channel((true, true));
        let (st, mut srx) = watch::channel(PortMapState::Off);
        tokio::spawn(run(gw, NonZeroU16::new(1).unwrap(), rx, st));
        until(&mut srx, PortMapState::NoGateway).await;

        tokio::time::pause();
        let gw = Fake::new(Ok(()));
        let (_ctl, rx) = watch::channel((true, true));
        let (st, mut srx) = watch::channel(PortMapState::Off);
        tokio::spawn(run(gw, NonZeroU16::new(1).unwrap(), rx, st));
        let want = PortMapState::Failed("the router did not open the port".into());
        until(&mut srx, want).await;
    }
}
