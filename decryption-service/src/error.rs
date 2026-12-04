//! Shared internal and HTTP-facing error types.
//!
//! Public errors are intentionally generic and MUST NOT reveal wallet or key
//! existence.

/// Why an enclave operation returned no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OperationError {
    /// Malformed input or failed authorization; maps to `400 InvalidRequest`.
    Invalid,
    /// Enclave cannot serve right now (stale NSM clock, oversized reply, crypto failure);
    /// maps to `503 Unavailable`.
    Unavailable,
}

/// Unauthenticated public HTTP errors serialized as `{"error":"<Variant>"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicError {
    RequestTooLarge,
    MethodNotAllowed,
    NotFound,
    RateLimited,
    Unavailable,
    InvalidRequest,
}

impl PublicError {
    pub(crate) const fn json_body(self) -> &'static [u8] {
        match self {
            Self::RequestTooLarge => br#"{"error":"RequestTooLarge"}"#,
            Self::MethodNotAllowed => br#"{"error":"MethodNotAllowed"}"#,
            Self::NotFound => br#"{"error":"NotFound"}"#,
            Self::RateLimited => br#"{"error":"RateLimited"}"#,
            Self::Unavailable => br#"{"error":"Unavailable"}"#,
            Self::InvalidRequest => br#"{"error":"InvalidRequest"}"#,
        }
    }
}

impl From<OperationError> for PublicError {
    fn from(error: OperationError) -> Self {
        match error {
            OperationError::Invalid => Self::InvalidRequest,
            OperationError::Unavailable => Self::Unavailable,
        }
    }
}
