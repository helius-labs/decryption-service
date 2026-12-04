//! Attested client for the SPR decryption service.
//!
//! Callers use [`OperationsClient::address`] to fetch an unregistered owner's
//! shielded address, and `keys` / `keys_for` to open UTXOs via [`ServiceKeys`].
//! [`SignViewGrant`] creates an owner-signed view grant for up to 30 minutes.
//!
//! Every reply carries the replica's Boot Proof and is checked against the
//! [`NetworkTrust`] pinned for the network before it is opened: the QOS
//! manifest is approved by the pinned manifest set for the pinned namespace
//! and Quorum key, the AWS Nitro attestation carries that manifest's hash and
//! PCR0-3 and the replica's key, and that key signed an App Proof binding
//! this request. A failed Boot Proof returns `BootProofUnverified`.

#![forbid(unsafe_code)]

mod attestation;
mod client;
mod connection;
mod error;
#[cfg(feature = "operator")]
pub mod operator;

pub use client::{OperationsClient, ServiceKeys, SignViewGrant, Utxo};
pub use connection::{pinned_trust, ReqwestTransport, Transport};
pub use error::{ClientError, OwnerSigner};
pub use spr_decryption_wire::protocol::{Network, ViewGrant};
pub use spr_decryption_wire::trust::NetworkTrust;
