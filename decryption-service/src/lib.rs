//! Attested decryption for Solana Privacy Rings.

#![forbid(unsafe_code)]

mod enclave;
mod error;
mod http;
mod ops;

pub use enclave::release::Release;
pub use enclave::Service;
pub use http::limits::{
    ConcurrencyLimits, DEFAULT_MAX_IN_FLIGHT, DEFAULT_MAX_IN_FLIGHT_PER_PROJECT, PROJECT_ID_HEADER,
};
pub use http::serve;

#[cfg(feature = "bench")]
#[path = "../benches/support/timing.rs"]
pub mod timing;

#[cfg(test)]
#[path = "../tests/unit/harness.rs"]
mod tests;
