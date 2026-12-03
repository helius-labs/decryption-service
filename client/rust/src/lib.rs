//! Attested client for the SPR decryption service.
//!
//! Callers use [`OperationsClient::address`] to fetch an unregistered owner's
//! shielded address, and `keys` / `keys_for` to open UTXOs via [`ServiceKeys`].
//! [`SignViewGrant`] creates an owner-signed view grant for up to 30 minutes.
//!
//! Every reply carries the replica's Boot Proof and is checked against the
//! signed release policy before opening: manifest approval under the pinned
//! manifest set, Nitro COSE_Sign1 and X.509 certificate chain, PCR0–3 and
//! PCR17, and the App Proof binding the request. A failed Boot Proof returns
//! `BootProofUnverified` with its stage name (`manifest`, `decode`, `shape`,
//! `timestamp`, `bindings`, or `aws-chain`).

#![forbid(unsafe_code)]

mod attestation;
mod client;
mod connection;
mod error;
#[cfg(feature = "operator")]
pub mod operator;

pub use attestation::{
    DynamicPolicyConfig, DEFAULT_POLICY_CACHE_TTL_MS, DEFAULT_POLICY_REFRESH_COOLDOWN_MS,
};
pub use client::{OperationsClient, OperationsConfig, ServiceKeys, SignViewGrant, Utxo};
pub use connection::{ReqwestTransport, Transport};
pub use error::{ClientError, OwnerSigner};
pub use spr_decryption_wire::constants::{
    default_policy_url, DEFAULT_DEVNET_POLICY_URL, DEFAULT_MAINNET_POLICY_URL,
    DEFAULT_POLICY_CDN_ORIGIN,
};
pub use spr_decryption_wire::protocol::ViewGrant;
