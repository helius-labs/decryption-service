//! Enclave session, Boot Proof verification cache, HTTP transport, and local-dev loopback connector.

mod boot_cache;
#[cfg(feature = "local-dev")]
pub(crate) mod local;
pub(crate) mod session;
pub(crate) mod transport;

pub use session::BootProofs;
pub use transport::{ReqwestTransport, Transport};

pub(crate) use session::{
    decrypt_response, ensure_operation, join, response_keypair, verify_app_signature,
    ConnectConfig, Session,
};
