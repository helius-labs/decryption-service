//! Wire types, strict encoding, policy verification, and crypto primitives
//! for the attested decryption service.

#![forbid(unsafe_code)]

pub mod constants;
pub mod crypto;
pub mod encoding;
pub mod error;
pub mod policy;
pub mod protocol;

pub use constants::{
    default_policy_url, DEFAULT_DEVNET_POLICY_URL, DEFAULT_MAINNET_POLICY_URL,
    DEFAULT_POLICY_CDN_ORIGIN,
};
pub use error::{ErrorCode, TvcError};
pub use policy::{
    check_policy_monotonicity, policy_signing_digest, sign_release_policy,
    verify_signed_release_policy, verify_signed_release_policy_ignoring_expiry, IdentityPcrs,
    MainnetTrust, ManifestSetMember, ManifestSetPolicy, PinnedReleaseAuthorities,
    ReleaseAuthorityKey, ReleaseAuthoritySignature, ReleasePolicy, SignedReleasePolicy,
};
pub use protocol::{
    AppProof, DecryptItem, DecryptLabel, DecryptedOutputs, EncryptedRequest, EncryptedResponse,
    KdfMode, Network, OperationKind, OperationProofPayload, ServiceOperation, ServiceRequest,
    ServiceResult, ViewGrant,
};

#[cfg(test)]
#[path = "../tests/unit/harness.rs"]
mod unit_tests;
