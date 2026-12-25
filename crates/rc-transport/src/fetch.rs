//! B12-UPDATE: plain HTTPS GET for the update feed and its files. Same TLS roots and no-redirect
//! policy as the directory client; the caller verifies what it got (signature, SHA-256).

use std::io::Write;
use std::time::Duration;

/// Streams the body of `url` (https, status 200) into `out`. Err past `max` bytes.
pub async fn https_get(url: &str, max: u64, out: &mut (dyn Write + Send)) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err(format!("{url}: not https"));
    }
    let e = |e: reqwest::Error| format!("{url}: {e}");
    let client = crate::directory::https_builder()
        .map_err(|e| e.to_string())?
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(60))
        .build()
        .map_err(e)?;
    let mut res = client.get(url).send().await.map_err(e)?;
    if res.status() != reqwest::StatusCode::OK {
        return Err(format!("{url}: {}", res.status()));
    }
    let too_big = || format!("{url}: larger than {max} bytes");
    if res.content_length().is_some_and(|n| n > max) {
        return Err(too_big());
    }
    let mut n = 0u64;
    while let Some(c) = res.chunk().await.map_err(e)? {
        n += c.len() as u64;
        if n > max {
            return Err(too_big());
        }
        out.write_all(&c).map_err(|e| e.to_string())?;
    }
    Ok(())
}
