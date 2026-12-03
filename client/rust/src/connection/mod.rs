//! Enclave session, Boot Proof verification cache, HTTP transport, and local-dev loopback connector.

mod boot_cache;
#[cfg(feature = "local-dev")]
pub(crate) mod local;
pub(crate) mod session;
pub(crate) mod transport;

pub use transport::{ReqwestTransport, Transport};

#[cfg(test)]
pub(crate) use session::verify_app_signature;
pub(crate) use session::{
    decrypt_response, ensure_operation, join, response_keypair, ConnectConfig, Session,
};
