//! Attested client for the SPR decryption service.
//!
//! A sender calls [`OperationsClient::encryption_keys`] for the keys of one transaction. An
//! owner opens its UTXOs through `keys`, a grantee through `keys_for`, both via [`ServiceKeys`].
//! [`OperationsClient::export_user_seeds`] returns what an owner needs to do without the service:
//! one [`UserSeed`] per seed version. [`SignViewGrant`] creates an owner-signed view grant for up
//! to 30 minutes.
//!
//! Requests are encrypted to the request key pinned for the network, and replies to a fresh
//! ML-KEM-1024 key. Every reply carries the replica's Boot Proof and is checked against the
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

pub use client::{OperationsClient, Recipient, ServiceKeys, SignViewGrant, Utxo};
pub use connection::{pinned_trust, ReqwestTransport, Transport};
pub use error::{ClientError, OwnerSigner};
pub use spr_decryption_wire::keys::{NullifierSecret, UserSeed, UtxoKey};
pub use spr_decryption_wire::protocol::{EncryptionKeys, Network, RecipientKeys, ViewGrant};
pub use spr_decryption_wire::trust::NetworkTrust;
