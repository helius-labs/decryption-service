//! High-level client (`OperationsClient`), encrypted request/reply exchange,
//! and owner/grantee key handles (`ServiceKeys`, `Utxo`, `SignViewGrant`).

pub(crate) mod exchange;
mod keys;
mod operations;

pub use keys::{ServiceKeys, SignViewGrant, Utxo};
pub use operations::{OperationsClient, OperationsConfig};

#[cfg(test)]
#[path = "../../tests/unit/service.rs"]
mod tests;
