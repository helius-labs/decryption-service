//! JSON response builders, Boot Proof response splicing, and HTTP error mapping.

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use http::{Response, StatusCode};
use http_body_util::Full;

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
    let name: &'static str = error.into();
    let body = format!("{{\"error\":\"{name}\"}}");
    if error == PublicError::RateLimited {
        return Response::builder()
            .status(status_code(error))
            .header(CONTENT_TYPE, "application/json")
            .header(RETRY_AFTER, "1")
            .header(CACHE_CONTROL, "no-store")
            .body(Full::new(Bytes::from(body)))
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

fn json(status: StatusCode, body: impl Into<Bytes>) -> Response<ResponseBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(body.into()))
        .expect("static json response headers")
}
