//! rc-directory client (schema docs/plan/M2-directory.md). The directory is not trusted, but
//! TLS alone does not catch a lie: its DeviceId becomes the `expected` key of the iroh dial, so a
//! lying directory's own key passes TLS on first use. The protection is the OTP binding to that
//! key (attended) and the pinned key (unattended / known devices).

use iroh::SecretKey;
use rc_core::directory::{
    ErrorResponse, LookupResponse, RegisterRequest, RegisterResponse, from_hex, register_message,
    to_hex,
};
use rc_core::{DeviceId, NetError, ShortId};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY: usize = 4096;

fn dir_err(e: impl std::fmt::Display) -> NetError {
    NetError::Dial(format!("directory: {e}"))
}

/// TLS roots = Mozilla's (webpki-roots), same as iroh's relay client. No redirects.
pub(crate) fn https_builder() -> Result<reqwest::ClientBuilder, NetError> {
    let tls = iroh::tls::CaTlsConfig::embedded()
        .client_config(iroh::tls::default_provider())
        .map_err(NetError::Io)?;
    Ok(reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none()))
}

fn client() -> Result<reqwest::Client, NetError> {
    https_builder()?.timeout(TIMEOUT).build().map_err(dir_err)
}

fn endpoint(base: &str, path: &str) -> String {
    format!("{}{path}", base.trim_end_matches('/'))
}

/// Body of a 200 reply, else the directory's error code.
async fn call(req: reqwest::RequestBuilder) -> Result<Vec<u8>, NetError> {
    let mut res = req.send().await.map_err(dir_err)?;
    let status = res.status();
    let mut body = vec![];
    while let Some(c) = res.chunk().await.map_err(dir_err)? {
        body.extend_from_slice(&c);
        if body.len() > MAX_BODY {
            return Err(dir_err("reply too large"));
        }
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(NetError::Dial("ID not found or host offline".into()));
    }
    if !status.is_success() {
        let code = serde_json::from_slice::<ErrorResponse>(&body)
            .map_or_else(|_| status.to_string(), |e| e.error);
        return Err(dir_err(code));
    }
    Ok(body)
}

/// `POST /v1/register`, signed with the device key. Returns this device's ShortId.
pub async fn register(base: &str, key: &SecretKey, relay_url: &str) -> Result<ShortId, NetError> {
    let id = DeviceId(*key.public().as_bytes());
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let sig = key.sign(&register_message(&id, relay_url, ts));
    let req = RegisterRequest {
        device_id: id.to_string(),
        relay_url: relay_url.into(),
        ts,
        sig: to_hex(&sig.to_bytes()),
    };
    let body = serde_json::to_vec(&req).map_err(dir_err)?;
    let r = client()?
        .post(endpoint(base, "/v1/register"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body);
    let r: RegisterResponse = serde_json::from_slice(&call(r).await?).map_err(dir_err)?;
    ShortId::new(r.short_id).ok_or_else(|| dir_err("bad short_id"))
}

/// `GET /v1/lookup/{id}` → (DeviceId, relay URL) of an online host.
pub async fn lookup(base: &str, id: ShortId) -> Result<(DeviceId, String), NetError> {
    let r = client()?.get(endpoint(base, &format!("/v1/lookup/{}", id.get())));
    let r: LookupResponse = serde_json::from_slice(&call(r).await?).map_err(dir_err)?;
    let dev = from_hex::<32>(&r.device_id).ok_or_else(|| dir_err("bad device_id"))?;
    Ok((DeviceId(dev), r.relay_url))
}
