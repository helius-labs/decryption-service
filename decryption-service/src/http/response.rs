//! JSON response builders, Boot Proof response splicing, and HTTP error mapping.

use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{Response, StatusCode};
use axum::response::IntoResponse;

use crate::error::{OperationError, PublicError};

impl PublicError {
    fn status(self) -> StatusCode {
        match self {
            Self::RequestTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::InvalidRequest => StatusCode::BAD_REQUEST,
        }
    }
}

impl IntoResponse for PublicError {
    fn into_response(self) -> Response<Body> {
        let name: &'static str = self.into();
        let body = format!("{{\"error\":\"{name}\"}}");
        if self == Self::RateLimited {
            return (
                self.status(),
                [
                    (CONTENT_TYPE, "application/json"),
                    (RETRY_AFTER, "1"),
                    (CACHE_CONTROL, "no-store"),
                ],
                body,
            )
                .into_response();
        }
        json(self.status(), body)
    }
}

impl IntoResponse for OperationError {
    fn into_response(self) -> Response<Body> {
        PublicError::from(self).into_response()
    }
}

/// `200 OK` with `body`, already serialized JSON.
pub(crate) fn ok(body: impl Into<Body>) -> Response<Body> {
    json(StatusCode::OK, body)
}

/// `200 OK` with `body`, already serialized JSON, marked non-cacheable.
pub(crate) fn ok_no_store(body: impl Into<Body>) -> Response<Body> {
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "application/json"),
            (CACHE_CONTROL, "no-store"),
        ],
        body.into(),
    )
        .into_response()
}

/// Splices a pre-serialized `EncryptedResponse` and pre-serialized `BootProof`
/// into the `{"response":...,"bootProof":...}` payload without re-parsing either.
pub(crate) fn compose_operated(response_json: &str, boot_proof_json: &[u8]) -> Vec<u8> {
    const PREFIX: &[u8] = br#"{"response":"#;
    const MIDDLE: &[u8] = br#","bootProof":"#;
    let mut out = Vec::with_capacity(
        PREFIX.len() + response_json.len() + MIDDLE.len() + boot_proof_json.len() + 1,
    );
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(response_json.as_bytes());
    out.extend_from_slice(MIDDLE);
    out.extend_from_slice(boot_proof_json);
    out.push(b'}');
    out
}

fn json(status: StatusCode, body: impl Into<Body>) -> Response<Body> {
    (status, [(CONTENT_TYPE, "application/json")], body.into()).into_response()
}
