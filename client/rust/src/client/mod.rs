//! High-level clients (`DecryptionClient`, `OperationsClient`), encrypted request/reply
//! exchange, and owner/grantee key handles (`ServiceKeys`, `Utxo`, `SignViewGrant`).

mod direct;
mod exchange;
mod keys;
mod operations;

pub use direct::DecryptionClient;
pub use keys::{ServiceKeys, SignViewGrant, Utxo};
pub use operations::{OperationsClient, OperationsConfig};

#[cfg(test)]
#[path = "../../tests/unit/service.rs"]
mod tests;
