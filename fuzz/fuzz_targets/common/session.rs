//! Shared by host_session / viewer_session: a hostile peer driven by the fuzz input.
//! Ops: `[op][len][len bytes]`
//!   0 control frame, 1 input frame (own uni stream), 2 uni stream `kind | bytes | FIN`,
//!   3 raw control bytes (unframed), 4 sleep len×10 ms, 5 extra bi stream `bytes | FIN`.

use rc_core::{Clipboard, Connection, SendStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Default)]
pub struct Clip(Mutex<Option<String>>);

impl Clipboard for Clip {
    fn get_text(&self) -> Option<String> {
        self.0.lock().unwrap().clone()
    }
    fn set_text(&self, text: &str) -> bool {
        *self.0.lock().unwrap() = Some(text.into());
        true
    }
}

/// One folder per fuzz process (incoming files are tiny: they come from the fuzz input).
pub fn receive_dir() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("rc-fuzz-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&d);
    d
}

pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}

/// Reads and drops everything the other end sends on new streams (the session must not stall on us).
pub fn drain(conn: Arc<dyn Connection>) {
    let c = conn.clone();
    tokio::spawn(async move {
        while let Ok(mut s) = c.accept_uni().await {
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                while matches!(s.read(&mut b).await, Ok(n) if n > 0) {}
            });
        }
    });
    tokio::spawn(async move {
        while let Ok((_w, mut r)) = conn.accept_bi().await {
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                while matches!(r.read(&mut b).await, Ok(n) if n > 0) {}
            });
        }
    });
}

pub async fn run_ops(conn: &Arc<dyn Connection>, ctl: &mut SendStream, mut data: &[u8]) {
    let mut input: Option<SendStream> = None;
    while let [op, len, rest @ ..] = data {
        let n = usize::from(*len).min(rest.len());
        let (b, r) = rest.split_at(n);
        data = r;
        let ok = match op % 6 {
            0 => rc_proto::write_frame(ctl, b).await.is_ok(),
            1 => {
                if input.is_none() {
                    let Ok(mut s) = conn.open_uni().await else {
                        return;
                    };
                    let _ = s
                        .write_all(&rc_proto::preface(rc_proto::StreamKind::Input))
                        .await;
                    input = Some(s);
                }
                rc_proto::write_frame(input.as_mut().unwrap(), b)
                    .await
                    .is_ok()
            }
            2 => {
                let Ok(mut s) = conn.open_uni().await else {
                    return;
                };
                let kind = b.first().copied().unwrap_or(0);
                let _ = s.write_all(&[b'R', b'C', kind, 1]).await;
                let _ = s.write_all(b.get(1..).unwrap_or_default()).await;
                let _ = s.shutdown().await;
                true
            }
            3 => ctl.write_all(b).await.is_ok(),
            4 => {
                tokio::time::sleep(Duration::from_millis(10 * u64::from(*len))).await;
                true
            }
            _ => {
                if let Ok((mut w, _r)) = conn.open_bi().await {
                    let _ = w.write_all(b).await;
                    let _ = w.shutdown().await;
                }
                true
            }
        };
        if !ok {
            return; // the other end closed the stream: it noticed, which is the point
        }
    }
}
