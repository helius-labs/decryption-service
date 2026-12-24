//! Wire types, strict encoding, pinned network trust, encrypted frames, UTXO keys, and crypto
//! primitives for the attested decryption service.

#![forbid(unsafe_code)]

pub mod constants;
pub mod crypto;
pub mod encoding;
pub mod error;
pub mod frame;
pub mod keys;
pub mod protocol;
pub mod trust;

#[cfg(test)]
#[path = "../tests/unit/harness.rs"]
mod unit_tests;
