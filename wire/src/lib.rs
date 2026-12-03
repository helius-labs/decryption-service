//! Wire types, strict encoding, policy verification, and crypto primitives
//! for the attested decryption service.

#![forbid(unsafe_code)]

pub mod constants;
pub mod crypto;
pub mod encoding;
pub mod error;
pub mod policy;
pub mod protocol;

#[cfg(test)]
#[path = "../tests/unit/harness.rs"]
mod unit_tests;
