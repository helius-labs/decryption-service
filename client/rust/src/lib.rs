//! Attested client for the SPR decryption service.
//!
//! The phone, or any other Rust caller, uses [`DecryptionClient::address`] to
//! pay an unregistered owner and [`DecryptionClient::keys`] to open those notes.
//! [`SignViewGrant`] lets that owner name a grantee for at most 30 minutes.
//! [`DecryptionClient`] builds each request from the signed release pin. It
//! checks that the pinned manifest set approved the manifest in the reply,
//! then the Nitro document, PCR0–3, and PCR17, and opens the reply only after
//! the App Proof names the request. A failed Boot Proof is
//! `BootProofUnverified` and names the stage: `manifest`, `decode`, `shape`,
//! `timestamp`, `bindings`, or `aws-chain`. The reply stays sealed.
//! [`OperationsClient`] posts `keys` and `decrypt` to
//! `/v1/decryption/operations` and checks the Boot Proof bundled in that reply
//! the same way.

#![forbid(unsafe_code)]

mod attestation;
mod cbor;
#[cfg(feature = "local-dev")]
mod local;
mod operations;
mod policy;
mod service;
mod session;
mod transport;

pub use attestation::{BootProof, IdentityPcrs};
pub use operations::{OperationsClient, OperationsConfig};
pub use policy::{
    DynamicPolicyConfig, DEFAULT_POLICY_CACHE_TTL_MS, DEFAULT_POLICY_REFRESH_COOLDOWN_MS,
};
pub use service::{DecryptionClient, Note, ServiceKeys, SignViewGrant};
pub use spr_decryption_wire::constants::{
    default_policy_url, DEFAULT_DEVNET_POLICY_URL, DEFAULT_MAINNET_POLICY_URL,
    DEFAULT_POLICY_CDN_ORIGIN,
};
pub use spr_decryption_wire::decryption_service::ViewGrant;
pub use transport::{ReqwestTransport, Transport};

use std::fmt::{Display, Formatter, Result as FmtResult};

use spr_decryption_wire::decryption_service::{ADDRESS_LEN, ED25519_SIGNATURE_LEN};
use spr_decryption_wire::error::TvcError;
use spr_decryption_wire::release::PinnedReleaseAuthorities;
use spr_decryption_wire::Network;
use spr_decryption_wire::SignedReleasePolicy;

use crate::session::ConnectConfig;

pub use crate::session::BootProofs;

/// Signs the Solana off-chain message for one `Decrypt`.
pub trait OwnerSigner {
    fn pubkey(&self) -> [u8; ADDRESS_LEN];
    fn sign_offchain(&self, message: &[u8]) -> Result<[u8; ED25519_SIGNATURE_LEN], ClientError>;
}

/// Failure without response bytes or key material in the display.
#[derive(Debug)]
pub enum ClientError {
    Protocol(TvcError),
    Transport,
    /// The server rate-limited the request (`HTTP 429`).
    RateLimited {
        /// Parsed numeric `Retry-After` delay in seconds, when present and valid.
        retry_after_secs: Option<u64>,
    },
    ResponseTooLarge,
    Entropy,
    /// The response key could not open the ciphertext.
    InvalidEnvelope,
    /// The HTTPS origin or API key cannot be used.
    InvalidServiceConfig,
}

impl Display for ClientError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::Protocol(error) => match error.detail {
                Some(detail) => write!(f, "{error}: {detail}"),
                None => Display::fmt(error, f),
            },
            Self::Transport => f.write_str("Transport"),
            Self::RateLimited { .. } => f.write_str("RateLimited"),
            Self::ResponseTooLarge => f.write_str("ResponseTooLarge"),
            Self::Entropy => f.write_str("Entropy"),
            Self::InvalidEnvelope => f.write_str("InvalidEncryptedEnvelope"),
            Self::InvalidServiceConfig => f.write_str("InvalidServiceConfig"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<TvcError> for ClientError {
    fn from(error: TvcError) -> Self {
        Self::Protocol(error)
    }
}

impl<T: Transport, B: BootProofs> DecryptionClient<T, B> {
    pub fn connect(
        network: Network,
        endpoint: impl Into<String>,
        release: SignedReleasePolicy,
        authorities: PinnedReleaseAuthorities,
        transport: T,
        boot_proofs: B,
    ) -> Result<Self, ClientError> {
        let (session, transport) = session::Session::connect(ConnectConfig {
            network,
            endpoint: endpoint.into(),
            release: Some(release),
            authorities,
            dynamic_policy: None,
            transport,
            boot_proofs,
            now_ms: None,
        })?;
        Ok(Self::new(session, transport))
    }

    pub fn connect_dynamic(
        network: Network,
        endpoint: impl Into<String>,
        dynamic_policy: DynamicPolicyConfig,
        fallback_release: Option<SignedReleasePolicy>,
        authorities: PinnedReleaseAuthorities,
        transport: T,
        boot_proofs: B,
    ) -> Result<Self, ClientError> {
        let (session, transport) = session::Session::connect(ConnectConfig {
            network,
            endpoint: endpoint.into(),
            release: fallback_release,
            authorities,
            dynamic_policy: Some(dynamic_policy),
            transport,
            boot_proofs,
            now_ms: None,
        })?;
        Ok(Self::new(session, transport))
    }
}

#[cfg(feature = "local-dev")]
impl<T: Transport> DecryptionClient<T, ()> {
    /// Connects to the unattested loopback testkit. The endpoint must be loopback HTTP.
    pub fn connect_local(endpoint: impl Into<String>, transport: T) -> Result<Self, ClientError> {
        let (session, transport) = local::connect(endpoint.into(), transport)?;
        Ok(Self::new(session, transport))
    }
}
