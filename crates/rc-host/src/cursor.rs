//! Cursor stream (StreamKind 4, M3-IME): the latest host pointer state, one stream per video run.
//! Runs only inside the VideoSender pump, so it lives and dies with VIEW.

use rc_core::{Connection, CursorShape, CursorState};
use rc_proto::{StreamKind, preface};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;

/// Above video frames (0), below viewer input (10).
const PRIORITY: i32 = 5;

/// `secure` as for the video: any other session gets no pointer state while the host shows its
/// secure desktop.
pub(crate) async fn send(
    conn: Arc<dyn Connection>,
    mut rx: watch::Receiver<Option<CursorState>>,
    secure: bool,
) {
    let platform = rc_core::platform_status().subscribe();
    let Ok(mut s) = conn.open_uni().await else {
        return;
    };
    s.set_priority(PRIORITY);
    if s.write_all(&preface(StreamKind::Cursor)).await.is_err() {
        return;
    }
    let mut sent: Option<Arc<CursorShape>> = None;
    loop {
        // states that change while a write is blocked collapse into the latest one
        let cur = rx.borrow_and_update().clone();
        let hidden = !secure && platform.borrow().secure_desktop;
        if let Some(c) = cur.filter(|_| !hidden) {
            let new = match (&c.shape, &sent) {
                (Some(a), Some(b)) => !Arc::ptr_eq(a, b) && a != b,
                (Some(_), None) => true,
                (None, _) => false,
            };
            if new {
                sent.clone_from(&c.shape);
            }
            let m = rc_proto::encode(&rc_proto::cursor_from_core(&c, new));
            if rc_proto::write_frame(&mut s, &m).await.is_err() {
                return;
            }
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}
