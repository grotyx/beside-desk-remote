#![no_main]
//! A real viewer (rc-viewer) against a hostile host over rc-testkit's in-memory connection.
//! data[0] bit 0: 0 = hostile right after the ClientHello, 1 = a valid Pinned handshake and grant
//! first. The rest is `common::session` ops (control frames go to the viewer).
use libfuzzer_sys::fuzz_target;
use rc_core::*;
use rc_proto::control::Body;
use rc_proto::{AuthMethod, CodecId, Control};
use rc_testkit::{NetProfile, device, mem_pair};
use rc_viewer::{ViewerConfig, run_viewer};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use zeroize::Zeroizing;

#[path = "common/session.rs"]
mod common;

struct NullDecoder;
impl VideoDecoder for NullDecoder {
    fn decode(&mut self, p: &EncodedPacket) -> Result<Option<Frame>, MediaError> {
        if p.data.first() == Some(&0) {
            return Err(MediaError::Os("corrupt".into())); // exercise the NeedKey path too
        }
        Ok(None)
    }
}

async fn send(w: &mut SendStream, body: Body) {
    let b = rc_proto::encode(&Control { body: Some(body) });
    rc_proto::write_frame(w, &b).await.unwrap();
}

async fn session(data: &[u8]) {
    let Some((&mode, ops)) = data.split_first() else {
        return;
    };
    let (v, h) = mem_pair(device(1), device(2), NetProfile::default());
    // the handle lives in the drain task: dropping it would close the session
    let (mut handle, side) = viewer_channels();
    let cfg = ViewerConfig {
        preferences: Default::default(),
        preferences_key: None,
        want: Permissions::all(),
        label: "fuzz".into(),
        expected_host: Some(device(2)),
        transfer: rc_transfer::TransferConfig {
            clipboard: Some(Arc::new(common::Clip::default())),
            receive_dir: Some(common::receive_dir()),
            ..Default::default()
        },
        unattended: false,
        tailnet_checked: false,
    };
    // empty OTP + known host = Pinned
    let decoders: DecoderFactory = Box::new(|_| Ok(Box::new(NullDecoder)));
    tokio::spawn(run_viewer(
        v,
        Zeroizing::new(String::new()),
        cfg,
        decoders,
        side,
    ));
    tokio::spawn(async move { while handle.events.recv().await.is_some() {} });

    let (mut w, mut r) = h.accept_bi().await.unwrap();
    let mut pre = [0u8; 4];
    r.read_exact(&mut pre).await.unwrap();
    rc_proto::read_frame(&mut r, 64 * 1024)
        .await
        .unwrap()
        .unwrap(); // ClientHello
    if mode & 1 == 1 {
        let sh = rc_proto::ServerHello {
            opus_v1: false,
            version: 1,
            nonce: vec![3; 32],
            method: AuthMethod::Pinned as i32,
            retry_after_ms: 0,
        };
        send(&mut w, Body::ServerHello(sh)).await;
        send(&mut w, Body::AuthResult(rc_proto::AuthResult { ok: true })).await;
        let d = rc_proto::Display {
            id: 0,
            width: 1280,
            height: 720,
            x: 0,
            y: 0,
            scale_milli: 1000,
            primary: true,
        };
        let g = rc_proto::SessionGrant {
            capture_preferences: false,
            permissions: Permissions::all().bits(),
            session_id: vec![5; 16],
            host_label: "fuzz host".into(),
            displays: vec![d],
            active_display: 0,
            codecs: vec![CodecId::H264 as i32],
            clip_image: true,
            secure_desktop: true,
            service_host: vec![6; 32],
            clip_files: true,
            transfer_limits_v2: false,
            screen_drop: false,
            screen_drop_only: false,
        };
        send(&mut w, Body::SessionGrant(g)).await;
    }
    tokio::spawn(async move {
        let mut b = [0u8; 4096];
        while matches!(r.read(&mut b).await, Ok(n) if n > 0) {}
    });
    common::drain(h.clone());
    common::run_ops(&h, &mut w, ops).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
}

fuzz_target!(|data: &[u8]| {
    let rt = common::runtime();
    let _ =
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(600), session(data)).await });
});
