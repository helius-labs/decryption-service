//! JSON response builders and HTTP error mapping.

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use http::{Response, StatusCode};
use http_body_util::Full;
use serde::Serialize;
use serde_json::value::RawValue;

use crate::error::{OperationError, PublicError};

pub(crate) type ResponseBody = Full<Bytes>;

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OperatedBody<'a> {
    response: &'a RawValue,
    boot_proof: &'a RawValue,
}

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
    let body = serde_json::to_vec(&ErrorBody {
        error: error.as_str(),
    })
    .expect("ErrorBody serialization");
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

/// Serializes `{"response":<jcs EncryptedResponse>,"bootProof":<BootProof>}`
/// without re-parsing either pre-serialized JSON value.
pub(crate) fn compose_operated(response_json: String, boot_proof: &RawValue) -> Vec<u8> {
    let response = RawValue::from_string(response_json).expect("valid JSON response");
    serde_json::to_vec(&OperatedBody {
        response: &response,
        boot_proof,
    })
    .expect("OperatedBody serialization")
}

fn json(status: StatusCode, body: impl Into<Bytes>) -> Response<ResponseBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(body.into()))
        .expect("static json response headers")
}
