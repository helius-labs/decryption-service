//! Attested decryption for Solana Privacy Rings.

#![forbid(unsafe_code)]

mod enclave;
mod error;
mod http;
#[cfg(feature = "local-dev")]
mod local;
mod ops;

pub use enclave::release::Release;
pub use enclave::Service;
pub use http::limits::{
    ConcurrencyLimits, DEFAULT_MAX_IN_FLIGHT, DEFAULT_MAX_IN_FLIGHT_PER_PROJECT, PROJECT_ID_HEADER,
};
pub use http::serve;
#[cfg(feature = "local-dev")]
pub use local::service as local_unattested_service;

/// Local bind port when QOS did not supply launch arguments.
/// QOS launch arguments override it with port 3000.
pub const DEFAULT_BIND_PORT: u16 = 44030;

#[cfg(feature = "bench")]
#[path = "../benches/support/timing.rs"]
pub mod timing;

#[cfg(test)]
#[path = "../tests/unit/harness.rs"]
mod tests;
