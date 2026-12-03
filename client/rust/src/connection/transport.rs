use std::io::Read;
use std::time::Duration;

use spr_decryption_wire::error::{ErrorCode, TvcError};

use crate::ClientError;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// The policy document is at most 64 KiB on a static CDN; a slow fetch falls back to the cached policy.
const POLICY_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTP transport to the enclave and policy CDN. Mobile callers may supply their own.
pub trait Transport {
    fn get(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, ClientError>;
    fn post(&self, url: &str, body: &str, max_bytes: usize) -> Result<Vec<u8>, ClientError>;
    fn post_with_api_key(
        &self,
        url: &str,
        api_key: &str,
        body: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ClientError>;
}

pub struct ReqwestTransport {
    client: reqwest::blocking::Client,
}

impl ReqwestTransport {
    pub fn new() -> Result<Self, ClientError> {
        Self::with_timeout(REQUEST_TIMEOUT)
    }

    fn with_timeout(timeout: Duration) -> Result<Self, ClientError> {
        let client = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|_| ClientError::Transport)?;
        Ok(Self { client })
    }

    fn send(
        &self,
        url: &str,
        body: &str,
        api_key: Option<&str>,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ClientError> {
        let mut request = self
            .client
            .post(url)
            .header("content-type", "application/json")
            .body(body.to_owned());
        if let Some(api_key) = api_key {
            let mut header = reqwest::header::HeaderValue::from_str(api_key)
                .map_err(|_| ClientError::InvalidServiceConfig)?;
            header.set_sensitive(true);
            request = request.header("x-api-key", header);
        }
        read(
            request.send().map_err(|_| ClientError::Transport)?,
            max_bytes,
            ErrorCode::TurnkeyEvidenceInvalid,
        )
    }
}

impl Transport for ReqwestTransport {
    fn get(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, ClientError> {
        read(
            self.client
                .get(url)
                .timeout(POLICY_FETCH_TIMEOUT)
                .send()
                .map_err(|_| ClientError::Transport)?,
            max_bytes,
            ErrorCode::DiscoveryUntrusted,
        )
    }

    fn post(&self, url: &str, body: &str, max_bytes: usize) -> Result<Vec<u8>, ClientError> {
        self.send(url, body, None, max_bytes)
    }

    fn post_with_api_key(
        &self,
        url: &str,
        api_key: &str,
        body: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ClientError> {
        self.send(url, body, Some(api_key), max_bytes)
    }
}

fn read(
    response: reqwest::blocking::Response,
    max_bytes: usize,
    failure: ErrorCode,
) -> Result<Vec<u8>, ClientError> {
    if !response.status().is_success() {
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_after_secs = parse_retry_after_secs(response.headers());
            return Err(ClientError::RateLimited { retry_after_secs });
        }
        if response.status().is_server_error() {
            return Err(ClientError::Transport);
        }
        return Err(TvcError::new(failure).into());
    }
    let mut bytes = Vec::new();
    response
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| ClientError::Transport)?;
    if bytes.len() > max_bytes {
        return Err(ClientError::ResponseTooLarge);
    }
    Ok(bytes)
}

fn parse_retry_after_secs(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let value = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    let value = value.trim();
    // `u64::from_str` alone would accept a leading `+`.
    value
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| value.parse().ok())?
}

pub(crate) fn require_https_origin(endpoint: &str) -> Result<(), ClientError> {
    let url = reqwest::Url::parse(endpoint).map_err(|_| ClientError::InvalidServiceConfig)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (url.path() != "/" && !url.path().is_empty())
    {
        return Err(ClientError::InvalidServiceConfig);
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/transport.rs"]
mod tests;
