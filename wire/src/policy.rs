//! Release-policy wire types, pinned mainnet trust anchors, threshold
//! signature verification, and monotonicity checks.
//!
//! Signatures cover `RELEASE_POLICY_DOMAIN || 0x00 || JCS(policy)` with
//! 64-byte raw low-S P-256. Empty signatures fail closed. Duplicate and
//! unknown key IDs do not count toward the threshold. A policy verifies only
//! for the network its verifier expects.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::constants::{
    API_VERSION, EXPECTED_TURNKEY_TRUST_ROOT_ID, MAX_ALLOWED_QOS_IDENTITY_PCRS, MAX_IDENTIFIER_LEN,
    MAX_SAFE_INTEGER, MIN_MAINNET_THRESHOLD, QOS_P256_PUBLIC_LEN, RAW_P256_SIGNATURE_LEN,
    SEC1_UNCOMPRESSED_LEN, SHA256_LEN, SHA384_LEN,
};
use crate::crypto::{
    parse_uncompressed_sec1, release_policy_digest, sign_p256_prehash, verify_p256_prehash,
};
use crate::encoding::{decimal_u64, hex, jcs_serialize};
use crate::error::{ErrorCode, TvcError};
use crate::protocol::{Network, OperationKind};

/// Pinned Nitro PCR0–PCR3 values identifying a QOS enclave image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityPcrs {
    #[serde(rename = "0", with = "hex")]
    pub pcr0: [u8; SHA384_LEN],
    #[serde(rename = "1", with = "hex")]
    pub pcr1: [u8; SHA384_LEN],
    #[serde(rename = "2", with = "hex")]
    pub pcr2: [u8; SHA384_LEN],
    #[serde(rename = "3", with = "hex")]
    pub pcr3: [u8; SHA384_LEN],
}

/// One manifest-set member: alias and QOS public key (`encrypt || sign`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestSetMember {
    pub alias: String,
    #[serde(with = "hex")]
    pub public_key: Vec<u8>,
}

/// The operators who may approve a manifest. The client pins this set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestSetPolicy {
    pub threshold: u32,
    pub members: Vec<ManifestSetMember>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleasePolicy {
    pub version: u8,
    pub network: Network,
    #[serde(with = "hex")]
    pub security_domain_id: [u8; SHA256_LEN],
    /// QOS namespace name. A manifest for any other namespace is rejected.
    pub namespace: String,
    pub manifest_set: ManifestSetPolicy,
    /// Manifests below this nonce are rejected. The floor starts at zero.
    #[serde(with = "decimal_u64")]
    pub minimum_manifest_nonce: u64,
    /// Allowed QOS Nitro identity PCR0–3 tuples (`1..=2`, distinct).
    pub allowed_qos_identity_pcrs: Vec<IdentityPcrs>,
    pub quorum_key_id: String,
    #[serde(with = "decimal_u64")]
    pub quorum_key_epoch: u64,
    #[serde(with = "hex")]
    pub quorum_public_key: Vec<u8>,
    pub allowed_operations: Vec<OperationKind>,
    pub max_encrypted_request_bytes: u32,
    pub max_encrypted_response_bytes: u32,
    pub turnkey_trust_root_id: String,
    #[serde(with = "decimal_u64")]
    pub valid_from_ms: u64,
    #[serde(with = "decimal_u64")]
    pub expires_at_ms: u64,
    #[serde(with = "decimal_u64")]
    pub revocation_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseAuthoritySignature {
    pub key_id: String,
    #[serde(with = "hex")]
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedReleasePolicy {
    pub policy: ReleasePolicy,
    pub authority_set_id: String,
    pub signatures: Vec<ReleaseAuthoritySignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseAuthorityKey {
    pub key_id: String,
    #[serde(with = "hex")]
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PinnedReleaseAuthorities {
    pub authority_set_id: String,
    pub threshold: u8,
    pub keys: Vec<ReleaseAuthorityKey>,
    /// Policies below the epoch are revoked.
    #[serde(with = "decimal_u64")]
    pub minimum_revocation_epoch: u64,
}

/// Pinned mainnet trust root shared by client verification and release tooling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MainnetTrust {
    pub release_authorities: PinnedReleaseAuthorities,
    #[serde(with = "hex")]
    pub security_domain_id: [u8; SHA256_LEN],
    #[serde(with = "hex")]
    pub quorum_public_key: Vec<u8>,
    pub maximum_policy_lifetime_ms: u64,
}

impl MainnetTrust {
    /// Validate that the trust root itself is well-formed (quorum threshold >= 2,
    /// distinct valid P-256 authority keys, valid Quorum public key, bounded lifetime).
    pub fn validate(&self) -> Result<(), TvcError> {
        let authorities = &self.release_authorities;
        if authorities.authority_set_id.is_empty()
            || authorities.threshold < MIN_MAINNET_THRESHOLD
            || usize::from(authorities.threshold) > authorities.keys.len()
        {
            return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
        }
        let mut ids = HashSet::new();
        let mut keys = HashSet::new();
        for key in &authorities.keys {
            if key.key_id.is_empty()
                || parse_uncompressed_sec1(&key.public_key).is_err()
                || !ids.insert(key.key_id.as_str())
                || !keys.insert(key.public_key.as_slice())
            {
                return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
            }
        }
        if !is_valid_quorum_public_key(&self.quorum_public_key)
            || self.maximum_policy_lifetime_ms == 0
            || self.maximum_policy_lifetime_ms > MAX_SAFE_INTEGER
        {
            return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
        }
        Ok(())
    }

    /// Verify that a mainnet release policy matches this trust root's network,
    /// security domain, Quorum public key, PCR bounds, and lifetime bounds.
    pub fn check_policy_bounds(&self, policy: &ReleasePolicy) -> Result<(), TvcError> {
        self.validate()?;
        if policy.network != Network::Mainnet {
            return Err(TvcError::new(ErrorCode::NetworkMismatch));
        }
        if policy.security_domain_id != self.security_domain_id
            || policy.quorum_public_key != self.quorum_public_key
            || !allowed_pcrs_are_valid(&policy.allowed_qos_identity_pcrs)
            || policy.valid_from_ms == 0
            || policy.expires_at_ms > MAX_SAFE_INTEGER
        {
            return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
        }
        let lifetime = policy
            .expires_at_ms
            .checked_sub(policy.valid_from_ms)
            .ok_or_else(|| TvcError::new(ErrorCode::ReleasePolicyInvalid))?;
        if lifetime == 0 || lifetime > self.maximum_policy_lifetime_ms {
            return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
        }
        Ok(())
    }

    /// Verify that caller-supplied authorities and signed release policy
    /// match this pinned mainnet trust root.
    pub fn bind_release(
        &self,
        signed: &SignedReleasePolicy,
        authorities: &PinnedReleaseAuthorities,
    ) -> Result<(), TvcError> {
        self.check_policy_bounds(&signed.policy)?;
        if authorities != &self.release_authorities {
            return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
        }
        Ok(())
    }
}

pub fn policy_signing_digest(policy: &ReleasePolicy) -> Result<[u8; SHA256_LEN], TvcError> {
    let canonical = jcs_serialize(policy)?;
    Ok(release_policy_digest(canonical.as_bytes()))
}

pub fn sign_release_policy(
    policy: &ReleasePolicy,
    secret: &[u8; SHA256_LEN],
) -> Result<[u8; RAW_P256_SIGNATURE_LEN], TvcError> {
    sign_p256_prehash(secret, &policy_signing_digest(policy)?)
}

pub fn verify_signed_release_policy(
    signed: &SignedReleasePolicy,
    authorities: &PinnedReleaseAuthorities,
    network: Network,
    now_ms: u64,
) -> Result<(), TvcError> {
    verify_signed_release_policy_inner(signed, authorities, network, Some(now_ms))
}

/// Verifies every structural, trust, and threshold-signature invariant on `signed`
/// without checking `now_ms` against `[valid_from_ms, expires_at_ms]`.
///
/// Used only to authenticate a bundled fallback policy as a monotonicity baseline
/// when a dynamic `policy_url` is configured to fetch a fresh replacement.
pub fn verify_signed_release_policy_ignoring_expiry(
    signed: &SignedReleasePolicy,
    authorities: &PinnedReleaseAuthorities,
    network: Network,
) -> Result<(), TvcError> {
    verify_signed_release_policy_inner(signed, authorities, network, None)
}

fn verify_signed_release_policy_inner(
    signed: &SignedReleasePolicy,
    authorities: &PinnedReleaseAuthorities,
    network: Network,
    now_ms: Option<u64>,
) -> Result<(), TvcError> {
    if signed.policy.version != API_VERSION {
        return Err(TvcError::new(ErrorCode::UnsupportedVersion));
    }
    if signed.policy.network != network {
        return Err(TvcError::new(ErrorCode::NetworkMismatch));
    }
    if authorities.threshold == 0 || usize::from(authorities.threshold) > authorities.keys.len() {
        return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
    }
    if signed.authority_set_id != authorities.authority_set_id {
        return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
    }
    if signed.policy.turnkey_trust_root_id != EXPECTED_TURNKEY_TRUST_ROOT_ID
        || !manifest_set_is_pinned(&signed.policy.manifest_set, &signed.policy.namespace)
        || !allowed_pcrs_are_valid(&signed.policy.allowed_qos_identity_pcrs)
        || signed.policy.valid_from_ms > signed.policy.expires_at_ms
    {
        return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
    }
    if signed.policy.revocation_epoch < authorities.minimum_revocation_epoch {
        return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
    }
    if let Some(now_ms) = now_ms {
        if now_ms < signed.policy.valid_from_ms || now_ms > signed.policy.expires_at_ms {
            return Err(TvcError::new(ErrorCode::ExpiredRequest));
        }
    }
    if signed.signatures.is_empty() {
        return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
    }

    let mut by_id = HashMap::new();
    let mut public_keys = HashSet::new();
    for key in &authorities.keys {
        if !public_keys.insert(key.public_key.as_slice())
            || by_id
                .insert(key.key_id.as_str(), key.public_key.as_slice())
                .is_some()
        {
            return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
        }
    }

    let mut seen = HashSet::new();
    let mut duplicates = HashSet::new();
    for signature in &signed.signatures {
        if !seen.insert(signature.key_id.as_str()) {
            duplicates.insert(signature.key_id.as_str());
        }
    }

    let digest = policy_signing_digest(&signed.policy)?;
    let mut accepted = 0u8;
    for signature in &signed.signatures {
        if duplicates.contains(signature.key_id.as_str()) {
            continue;
        }
        let Some(public) = by_id.get(signature.key_id.as_str()) else {
            continue;
        };
        verify_p256_prehash(public, &digest, &signature.signature)?;
        accepted = accepted
            .checked_add(1)
            .ok_or_else(|| TvcError::new(ErrorCode::ReleasePolicyInvalid))?;
    }
    if accepted < authorities.threshold {
        return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
    }
    Ok(())
}

/// Rejects any candidate policy that changes network/domain/Quorum key or rolls back
/// `revocation_epoch`, `minimum_manifest_nonce`, or (within the same epoch and nonce)
/// `valid_from_ms` / `expires_at_ms`.
pub fn check_policy_monotonicity(
    current: &ReleasePolicy,
    candidate: &ReleasePolicy,
) -> Result<(), TvcError> {
    if candidate.network != current.network {
        return Err(TvcError::new(ErrorCode::NetworkMismatch));
    }
    if candidate.security_domain_id != current.security_domain_id
        || candidate.quorum_public_key != current.quorum_public_key
        || candidate.revocation_epoch < current.revocation_epoch
        || candidate.minimum_manifest_nonce < current.minimum_manifest_nonce
    {
        return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
    }
    if candidate.revocation_epoch == current.revocation_epoch
        && candidate.minimum_manifest_nonce == current.minimum_manifest_nonce
        && (candidate.valid_from_ms < current.valid_from_ms
            || (candidate.valid_from_ms == current.valid_from_ms
                && candidate.expires_at_ms < current.expires_at_ms))
    {
        return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid));
    }
    Ok(())
}

fn allowed_pcrs_are_valid(pcrs: &[IdentityPcrs]) -> bool {
    if pcrs.is_empty() || pcrs.len() > MAX_ALLOWED_QOS_IDENTITY_PCRS {
        return false;
    }
    let mut seen = HashSet::new();
    pcrs.iter().all(|entry| seen.insert(entry))
}

fn is_valid_quorum_public_key(bytes: &[u8]) -> bool {
    if bytes.len() != QOS_P256_PUBLIC_LEN {
        return false;
    }
    let (encryption, signing) = bytes.split_at(SEC1_UNCOMPRESSED_LEN);
    parse_uncompressed_sec1(encryption).is_ok() && parse_uncompressed_sec1(signing).is_ok()
}

/// The pinned set is the one the client trusts. It is not read from a Boot Proof.
fn manifest_set_is_pinned(set: &ManifestSetPolicy, namespace: &str) -> bool {
    if namespace.is_empty()
        || namespace.len() > MAX_IDENTIFIER_LEN
        || set.threshold == 0
        || set.members.is_empty()
        || set.threshold as usize > set.members.len()
    {
        return false;
    }
    let mut aliases = HashSet::new();
    let mut keys = HashSet::new();
    for member in &set.members {
        if member.alias.is_empty()
            || member.alias.len() > MAX_IDENTIFIER_LEN
            || !is_valid_quorum_public_key(&member.public_key)
            || !aliases.insert(member.alias.as_str())
            || !keys.insert(member.public_key.as_slice())
        {
            return false;
        }
    }
    true
}
