//! Enclave session and bounded HTTPS transport.

pub(crate) mod session;
pub(crate) mod transport;

pub use transport::{ReqwestTransport, Transport};

#[cfg(any(feature = "operator", test))]
pub(crate) use session::verify_app_signature;
pub(crate) use session::{join, response_keypair, ConnectConfig, Session};
pub(crate) use transport::require_https_origin;
