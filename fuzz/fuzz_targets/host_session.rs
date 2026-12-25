#![no_main]
//! A real host (rc-host) against a hostile viewer over rc-testkit's in-memory connection.
//! data[0] bit 0: 0 = hostile from the first byte (pre-auth), 1 = Pinned auth + grant first.
//! The rest is `common::session` ops. Panics anywhere (spawned tasks too) abort the fuzzer.
use libfuzzer_sys::fuzz_target;
use rc_auth::{OtpPolicy, RatePolicy};
use rc_core::*;
use rc_host::{HostDeps, HostPolicy, spawn_host};
use rc_proto::control::Body;
use rc_proto::{AuthMethod, StreamKind};
use rc_testkit::{AutoConsent, FakeClock, MemAudit, NetProfile, device, mem_pair};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

#[path = "common/session.rs"]
mod common;

#[derive(Default)]
struct Media(Mutex<Vec<mpsc::Sender<EncodedPacket>>>);

#[async_trait::async_trait]
impl MediaBackend for Media {
    async fn displays(&self) -> Result<Vec<DisplayInfo>, MediaError> {
        let d = |id, x| DisplayInfo {
            id,
            width: 1280,
            height: 720,
            x,
            y: 0,
            scale_milli: 1000,
            primary: id == 0,
        };
        Ok(vec![d(0, 0), d(1, 1280)])
    }
    async fn start_video(
        &self,
        _: VideoStart,
    ) -> Result<mpsc::Receiver<EncodedPacket>, MediaError> {
        let (tx, rx) = mpsc::channel(2);
        self.0.lock().unwrap().push(tx); // kept: a dropped sender would end the video
        Ok(rx)
    }
    async fn video_ctl(&self, _: VideoCtl) -> Result<(), MediaError> {
        Ok(())
    }
    async fn inject(&self, _: InputEvent) -> Result<(), InputError> {
        Ok(())
    }
    async fn release_all(&self) -> Result<(), InputError> {
        Ok(())
    }
    async fn secure_desktop(&self, follow: bool) -> bool {
        follow
    }
    async fn send_sas(&self) -> Result<(), InputError> {
        Ok(())
    }
}

/// The viewer (device 1) is pinned.
struct Pins;
impl PinLookup for Pins {
    fn is_pinned(&self, peer: &DeviceId) -> bool {
        *peer == device(1)
    }
}
impl PinStore for Pins {
    fn remember(&self, _: &DeviceId, _: &str) -> Result<(), String> {
        Ok(())
    }
}

async fn ctl_frame(r: &mut RecvStream) -> Option<Body> {
    loop {
        let b = rc_proto::read_frame(r, 64 * 1024).await.ok()??;
        match rc_proto::decode::<rc_proto::Control>(&b).ok()?.body? {
            Body::Ping(_) => continue,
            b => return Some(b),
        }
    }
}

async fn session(data: &[u8]) {
    let (conns, conns_rx) = mpsc::channel(1);
    let deps = HostDeps {
        device_id: device(2),
        conns: conns_rx,
        media: Arc::new(Media::default()),
        consent: Arc::new(AutoConsent(ConsentDecision::Grant {
            permissions: Permissions::all(),
            remember: false,
        })),
        audit: Arc::new(MemAudit::default()),
        pins: Arc::new(Pins),
        clock: FakeClock::new(),
        transfer: rc_transfer::TransferConfig {
            clipboard: Some(Arc::new(common::Clip::default())),
            receive_dir: Some(common::receive_dir()),
            ..Default::default()
        },
        unattended: Arc::new(NoUnattended),
        tailnet_rules: Arc::new(rc_core::NoTailnetRules),
    };
    let policy = HostPolicy {
        max_sessions: 1,
        otp: OtpPolicy {
            digits: 8,
            ttl: Duration::from_secs(300),
            max_failures: 3,
        },
        rate: RatePolicy {
            base: Duration::from_secs(1),
            max: Duration::from_secs(900),
        },
        video: VideoStart {
            display: 0,
            max_width: 1920,
            max_height: 1080,
            fps: 30,
            bitrate_bps: 4_000_000,
            codec: rc_core::Codec::Vp9,
        },
        codecs: vec![rc_core::Codec::Vp9],
        host_label: "fuzz host".into(),
        service_host: || None,
        listen_addrs: vec![],
    };
    let (_host, _task) = spawn_host(deps, policy);
    let (v, h) = mem_pair(device(1), device(2), NetProfile::default());
    conns.send(h).await.unwrap();
    let Some((&mode, ops)) = data.split_first() else {
        return;
    };
    let (mut tx, mut rx) = v.open_bi().await.unwrap();
    tx.write_all(&rc_proto::preface(StreamKind::Control))
        .await
        .unwrap();
    if mode & 1 == 1 {
        let hello = rc_proto::ClientHello {
            opus_v1: false,
            preferred_display: None,
            initial_quality: 0,
            version_min: 1,
            version_max: 1,
            nonce: vec![7; 32],
            methods: vec![AuthMethod::Pinned as i32],
            want_permissions: Permissions::all().bits(),
            viewer_label: "fuzz".into(),
            codecs: vec![rc_core::Codec::Vp9 as i32],
            clip_image: true,
            clip_files: true,
            transfer_limits_v2: false,
            screen_drop: false,
        };
        let b = rc_proto::encode(&rc_proto::Control {
            body: Some(Body::ClientHello(hello)),
        });
        rc_proto::write_frame(&mut tx, &b).await.unwrap();
        assert!(matches!(
            ctl_frame(&mut rx).await,
            Some(Body::ServerHello(_))
        ));
        assert!(matches!(ctl_frame(&mut rx).await, Some(Body::AuthResult(a)) if a.ok));
        assert!(matches!(
            ctl_frame(&mut rx).await,
            Some(Body::ConsentPending(_))
        ));
        assert!(matches!(
            ctl_frame(&mut rx).await,
            Some(Body::SessionGrant(_))
        ));
    }
    tokio::spawn(async move {
        let mut b = [0u8; 4096];
        while matches!(tokio::io::AsyncReadExt::read(&mut rx, &mut b).await, Ok(n) if n > 0) {}
    });
    common::drain(v.clone());
    common::run_ops(&v, &mut tx, ops).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
}

fuzz_target!(|data: &[u8]| {
    let rt = common::runtime();
    // virtual time: a peer that stalls the host is cut off by its own timeouts, or by this one
    let _ =
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(600), session(data)).await });
});
