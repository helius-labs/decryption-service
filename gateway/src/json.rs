use std::borrow::Cow;

use axum::extract::{FromRequest, Request};
use axum::http::StatusCode;
use bytes::Bytes;
use serde::Deserialize;

use crate::error::ApiError;

/// Validated `EncryptedRequest` JSON body kept as raw bytes so the gateway
/// forwards the client ciphertext verbatim without hex-decoding and
/// re-encoding multi-megabyte payloads.
pub struct RawEncryptedRequest(pub Bytes);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeShape<'a> {
    #[allow(dead_code)]
    version: u8,
    #[allow(dead_code)]
    #[serde(borrow)]
    quorum_key_id: Cow<'a, str>,
    #[serde(borrow)]
    quorum_key_epoch: Cow<'a, str>,
    #[serde(borrow)]
    ciphertext: Cow<'a, str>,
}

impl<S: Send + Sync> FromRequest<S> for RawEncryptedRequest {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let body =
            Bytes::from_request(request, state)
                .await
                .map_err(|rejection| match rejection.status() {
                    StatusCode::PAYLOAD_TOO_LARGE => ApiError::RequestTooLarge,
                    _ => ApiError::InvalidJson,
                })?;
        let shape: EnvelopeShape<'_> =
            serde_json::from_slice(&body).map_err(|_| ApiError::InvalidJson)?;
        if !is_canonical_u64(&shape.quorum_key_epoch) || !is_lower_hex_bytes(&shape.ciphertext) {
            return Err(ApiError::InvalidJson);
        }
        Ok(Self(body))
    }
}

fn is_canonical_u64(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || (bytes.len() > 1 && bytes[0] == b'0') {
        return false;
    }
    bytes.iter().all(u8::is_ascii_digit) && value.parse::<u64>().is_ok()
}

fn is_lower_hex_bytes(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len().is_multiple_of(2)
        && bytes
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
