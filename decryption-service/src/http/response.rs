//! JSON response builders and HTTP error mapping.

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use http::{Response, StatusCode};
use http_body_util::Full;
use serde_json::value::RawValue;

use crate::error::{OperationError, PublicError};

pub(crate) type ResponseBody = Full<Bytes>;

fn status_code(error: PublicError) -> StatusCode {
    match error {
        PublicError::RequestTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        PublicError::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
        PublicError::NotFound => StatusCode::NOT_FOUND,
        PublicError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        PublicError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        PublicError::InvalidRequest => StatusCode::BAD_REQUEST,
    }
}

pub(crate) fn error(error: PublicError) -> Response<ResponseBody> {
    let body = Bytes::from_static(error.json_body());
    if error == PublicError::RateLimited {
        return Response::builder()
            .status(status_code(error))
            .header(CONTENT_TYPE, "application/json")
            .header(RETRY_AFTER, "1")
            .header(CACHE_CONTROL, "no-store")
            .body(Full::new(body))
            .expect("static rate-limited response headers");
    }
    json(status_code(error), body)
}

pub(crate) fn operation_error(err: OperationError) -> Response<ResponseBody> {
    error(PublicError::from(err))
}

/// `200 OK` with `body`, already serialized JSON.
pub(crate) fn ok(body: impl Into<Bytes>) -> Response<ResponseBody> {
    json(StatusCode::OK, body)
}

/// `200 OK` with `body`, already serialized JSON, marked non-cacheable.
pub(crate) fn ok_no_store(body: impl Into<Bytes>) -> Response<ResponseBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .body(Full::new(body.into()))
        .expect("static ok_no_store response headers")
}

/// Composes `{"response":<jcs EncryptedResponse>,"bootProof":<BootProof>}` directly
/// into one pre-sized buffer without re-parsing either pre-serialized JSON value.
pub(crate) fn compose_operated(response_json: &str, boot_proof: &RawValue) -> Vec<u8> {
    const PREFIX: &[u8] = br#"{"response":"#;
    const MID: &[u8] = br#","bootProof":"#;
    const SUFFIX: &[u8] = b"}";
    let boot = boot_proof.get().as_bytes();
    let mut out = Vec::with_capacity(
        PREFIX.len() + response_json.len() + MID.len() + boot.len() + SUFFIX.len(),
    );
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(response_json.as_bytes());
    out.extend_from_slice(MID);
    out.extend_from_slice(boot);
    out.extend_from_slice(SUFFIX);
    out
}

fn json(status: StatusCode, body: impl Into<Bytes>) -> Response<ResponseBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(body.into()))
        .expect("static json response headers")
}
