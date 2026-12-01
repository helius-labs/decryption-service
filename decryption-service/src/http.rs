//! Plain JSON answers and the generic errors every route answers with.

use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{Response, StatusCode};
use axum::response::IntoResponse;

/// Unauthenticated public errors. These MUST NOT reveal wallet or key existence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::IntoStaticStr)]
pub enum PublicError {
    RequestTooLarge,
    MethodNotAllowed,
    NotFound,
    RateLimited,
    Unavailable,
    InvalidRequest,
}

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

/// `200 OK` with `body`, already serialized JSON.
pub fn ok(body: impl Into<Body>) -> Response<Body> {
    json(StatusCode::OK, body)
}

/// `200 OK` with `body`, already serialized JSON, marked non-cacheable.
pub fn ok_no_store(body: impl Into<Body>) -> Response<Body> {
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

fn json(status: StatusCode, body: impl Into<Body>) -> Response<Body> {
    (status, [(CONTENT_TYPE, "application/json")], body.into()).into_response()
}
