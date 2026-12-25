//! rc-directory over real HTTP with the rc-transport client: both sides agree on the signed bytes.

use rc_core::{DeviceId, NetError, ShortId};
use rc_transport::directory::{lookup, register};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn server() -> (tempfile::TempDir, String) {
    let t = tempfile::tempdir().unwrap();
    let dir = rc_directory::Directory::open(&t.path().join("d.sqlite3")).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(rc_directory::serve(l, dir, false));
    (t, url)
}

/// Raw request, returns the status line + body.
async fn raw(url: &str, req: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(url.trim_start_matches("http://"))
        .await
        .unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out.lines().next().unwrap_or_default().to_owned();
    let body = out.split("\r\n\r\n").nth(1).unwrap_or_default();
    format!("{status} {body}")
}

#[tokio::test]
async fn register_then_lookup_over_http() {
    let (t, url) = server().await;
    let key = iroh::SecretKey::from_bytes(&[5; 32]);
    let id = DeviceId(*key.public().as_bytes());
    let short = register(&url, &key, "https://relay.example./")
        .await
        .unwrap();
    assert_eq!(
        register(&url, &key, "https://relay.example./")
            .await
            .unwrap(),
        short
    );
    let (got, relay) = lookup(&url, short).await.unwrap();
    assert_eq!(got, id);
    assert_eq!(relay, "https://relay.example./");

    // unknown and offline give the same answer
    let other = ShortId::new(if short.get() == 100_000_000 {
        100_000_001
    } else {
        100_000_000
    })
    .unwrap();
    let unknown = lookup(&url, other).await.unwrap_err();
    age_out(&t, short);
    let offline = lookup(&url, short).await.unwrap_err();
    assert_eq!(unknown.to_string(), offline.to_string());
    assert!(matches!(offline, NetError::Dial(_)));

    let r = raw(
        &url,
        &format!("GET /v1/lookup/{} HTTP/1.1\r\nHost: x\r\n\r\n", other.get()),
    )
    .await;
    assert_eq!(r, r#"HTTP/1.1 404 Not Found {"error":"not_found"}"#);
    let body = r#"{"device_id":"00","relay_url":"https://r","ts":1,"sig":"00"}"#;
    let r = raw(
        &url,
        &format!(
            "POST /v1/register HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert_eq!(r, r#"HTTP/1.1 400 Bad Request {"error":"bad_request"}"#);
}

/// Ages the row past ONLINE_TTL in the database file.
fn age_out(t: &tempfile::TempDir, short: ShortId) {
    let db = rusqlite::Connection::open(t.path().join("d.sqlite3")).unwrap();
    let n = db
        .execute(
            "UPDATE devices SET last_seen = 0 WHERE short_id = ?1",
            [short.get()],
        )
        .unwrap();
    assert_eq!(n, 1);
}
