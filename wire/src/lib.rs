//! Wire types and cryptographic primitives for the attested decryption service.

#![forbid(unsafe_code)]

pub mod body_limit;
pub mod constants;
pub mod crypto;
pub mod decryption_service;
pub mod digest;
pub mod encoding;
pub mod error;
pub mod release;
pub mod types;

pub use constants::{
    default_policy_url, DEFAULT_DEVNET_POLICY_URL, DEFAULT_MAINNET_POLICY_URL,
    DEFAULT_POLICY_CDN_ORIGIN,
};
pub use error::{ErrorCode, TvcError};
pub use release::{
    check_policy_monotonicity, policy_signing_digest, sign_release_policy,
    verify_signed_release_policy, verify_signed_release_policy_ignoring_expiry, IdentityPcrs,
    MainnetTrust, PinnedReleaseAuthorities, ReleaseAuthorityKey,
};
pub use types::{
    AppProof, DecryptItem, DecryptLabel, EncryptedRequest, EncryptedResponse, HealthResponse,
    HealthStatus, KdfMode, ManifestSetMember, ManifestSetPolicy, Network, OperationKind,
    OperationProofPayload, QosPingChallenge, QosPingRequest, QosPingResponse,
    ReleaseAuthoritySignature, ReleasePolicy, ServiceInfo, SignedReleasePolicy,
};

#[cfg(test)]
#[path = "../tests/unit/harness.rs"]
mod unit_tests;
