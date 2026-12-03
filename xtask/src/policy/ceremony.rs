//! Offline release-policy proposal building, threshold P-256 signing,
//! assembly, monotonicity verification, and expiry-tier assessment.

use std::collections::HashSet;

use anyhow::{ensure, Context, Result};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use spr_decryption_wire::constants::{
    API_VERSION, EXPECTED_TURNKEY_TRUST_ROOT_ID, MAX_ALLOWED_QOS_IDENTITY_PCRS,
    MAX_ENCRYPTED_POLICY_BYTES, MAX_SAFE_INTEGER,
};
use spr_decryption_wire::crypto::{public_key_uncompressed, verify_p256_prehash};
use spr_decryption_wire::encoding::{decode_lower_hex, encode_lower_hex, hex as wire_hex};
use spr_decryption_wire::policy::{
    check_policy_monotonicity, policy_signing_digest, sign_release_policy,
    verify_signed_release_policy, IdentityPcrs, MainnetTrust, PinnedReleaseAuthorities,
    ReleaseAuthorityKey, ReleaseAuthoritySignature, ReleasePolicy, SignedReleasePolicy,
};
use spr_decryption_wire::protocol::Network;
use zeroize::Zeroizing;

use crate::deploy::{Approved, OPERATIONS};

pub(crate) const DAY_MS: u64 = 24 * 60 * 60 * 1_000;
const EXPIRY_WARN_MS: u64 = 14 * DAY_MS;
const EXPIRY_CRITICAL_MS: u64 = 7 * DAY_MS;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PolicyProposal {
    pub(crate) digest: String,
    pub(crate) authority_set_id: String,
    pub(crate) policy: ReleasePolicy,
}

/// Detached signature fragment produced by `cargo xtask policy sign` or an external HSM/KMS signer.
/// `authoritySetId` and `digest` are optional to allow minimal `{ keyId, signature }` fragments,
/// and verified against the proposal whenever present.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PolicySignatureFragment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) authority_set_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) digest: Option<String>,
    pub(crate) key_id: String,
    #[serde(with = "wire_hex")]
    pub(crate) signature: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpiryTier {
    Healthy,
    WarningUnder14Days,
    CriticalUnder7Days,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExpiryAssessment {
    pub(crate) remaining_ms: u64,
    pub(crate) tier: ExpiryTier,
}

pub(crate) struct PolicyProposalInput<'a> {
    pub(crate) network: Network,
    pub(crate) security_domain_id: [u8; 32],
    pub(crate) quorum_key_id: &'a str,
    pub(crate) quorum_key_epoch: u64,
    pub(crate) turnkey_trust_root_id: &'a str,
    pub(crate) default_validity_days: u64,
    pub(crate) current_qos_pcrs: IdentityPcrs,
    pub(crate) extra_qos_pcrs: Option<IdentityPcrs>,
    pub(crate) approved: &'a Approved,
    pub(crate) trust: Option<&'a MainnetTrust>,
    pub(crate) previous: Option<&'a ReleasePolicy>,
    pub(crate) minimum_manifest_nonce: Option<u32>,
    pub(crate) revocation_epoch: Option<u64>,
    pub(crate) valid_days: Option<u64>,
    pub(crate) valid_from_ms: u64,
}

pub(crate) struct AssembleInput<'a> {
    pub(crate) proposal: &'a PolicyProposal,
    pub(crate) fragments: &'a [PolicySignatureFragment],
    pub(crate) authorities: &'a PinnedReleaseAuthorities,
    pub(crate) trust: Option<&'a MainnetTrust>,
    pub(crate) previous: Option<&'a ReleasePolicy>,
    pub(crate) now_ms: u64,
}

pub(crate) struct VerifyPolicyInput<'a> {
    pub(crate) signed: &'a SignedReleasePolicy,
    pub(crate) network: Network,
    pub(crate) authorities: &'a PinnedReleaseAuthorities,
    pub(crate) trust: Option<&'a MainnetTrust>,
    pub(crate) previous: Option<&'a ReleasePolicy>,
    pub(crate) now_ms: u64,
}

pub(crate) fn build_policy_proposal(input: PolicyProposalInput<'_>) -> Result<PolicyProposal> {
    ensure!(
        input.turnkey_trust_root_id == EXPECTED_TURNKEY_TRUST_ROOT_ID,
        "unexpected Turnkey trust root"
    );
    let mut allowed_qos_identity_pcrs = vec![input.current_qos_pcrs];
    if let Some(extra) = input.extra_qos_pcrs {
        ensure!(
            extra != input.current_qos_pcrs,
            "--extra-qos-pcrs duplicates the current QOS identity PCR tuple"
        );
        allowed_qos_identity_pcrs.push(extra);
    }
    ensure!(
        (1..=MAX_ALLOWED_QOS_IDENTITY_PCRS).contains(&allowed_qos_identity_pcrs.len()),
        "allowed_qos_identity_pcrs must contain 1 or 2 tuples"
    );

    let (max_lifetime_ms, authority_set_id, min_epoch) = match input.trust {
        Some(trust) => {
            ensure!(
                input.network == Network::Mainnet,
                "MainnetTrust only applies to mainnet policies"
            );
            ensure!(
                input.security_domain_id == trust.security_domain_id
                    && input.approved.quorum_public_key == trust.quorum_public_key,
                "candidate must match independently pinned mainnet trust"
            );
            (
                trust.maximum_policy_lifetime_ms,
                trust.release_authorities.authority_set_id.clone(),
                trust.release_authorities.minimum_revocation_epoch,
            )
        }
        None => {
            ensure!(
                input.network == Network::Devnet,
                "mainnet policy proposals require MainnetTrust"
            );
            let default_ms = input
                .default_validity_days
                .checked_mul(DAY_MS)
                .context("invalid policy validity days")?;
            (
                default_ms,
                format!("{}-{}", input.quorum_key_id, input.valid_from_ms),
                0,
            )
        }
    };

    let lifetime_ms = match input.valid_days {
        Some(days) => {
            ensure!(days > 0, "policy validity days must be positive");
            let requested = days
                .checked_mul(DAY_MS)
                .context("policy validity days overflow")?;
            if input.trust.is_some() {
                ensure!(
                    requested <= max_lifetime_ms,
                    "requested --valid-days ({days}d) exceeds MainnetTrust maximumPolicyLifetimeMs"
                );
            }
            requested
        }
        None => max_lifetime_ms,
    };

    let expires_at_ms = input
        .valid_from_ms
        .checked_add(lifetime_ms)
        .context("policy expiry overflow")?;
    ensure!(
        input.valid_from_ms > 0
            && expires_at_ms > input.valid_from_ms
            && expires_at_ms <= MAX_SAFE_INTEGER,
        "invalid policy lifetime"
    );

    let prev_epoch = input.previous.map_or(0, |p| p.revocation_epoch);
    let revocation_epoch = input
        .revocation_epoch
        .unwrap_or_else(|| min_epoch.max(prev_epoch));
    ensure!(
        revocation_epoch >= min_epoch,
        "revocationEpoch {revocation_epoch} is below pinned minimumRevocationEpoch {min_epoch}"
    );

    let prev_nonce = input.previous.map_or(0, |p| p.minimum_manifest_nonce);
    let minimum_manifest_nonce = input
        .minimum_manifest_nonce
        .map(u64::from)
        .unwrap_or(prev_nonce);
    ensure!(
        u64::from(input.approved.manifest_nonce) >= minimum_manifest_nonce,
        "approved manifest nonce {} is below minimumManifestNonce {minimum_manifest_nonce}",
        input.approved.manifest_nonce
    );

    let policy = ReleasePolicy {
        version: API_VERSION,
        network: input.network,
        security_domain_id: input.security_domain_id,
        namespace: input.approved.namespace.clone(),
        manifest_set: input.approved.manifest_set.clone(),
        minimum_manifest_nonce,
        allowed_qos_identity_pcrs,
        quorum_key_id: input.quorum_key_id.to_owned(),
        quorum_key_epoch: input.quorum_key_epoch,
        quorum_public_key: input.approved.quorum_public_key.clone(),
        allowed_operations: OPERATIONS.to_vec(),
        max_encrypted_request_bytes: MAX_ENCRYPTED_POLICY_BYTES,
        max_encrypted_response_bytes: MAX_ENCRYPTED_POLICY_BYTES,
        turnkey_trust_root_id: input.turnkey_trust_root_id.to_owned(),
        valid_from_ms: input.valid_from_ms,
        expires_at_ms,
        revocation_epoch,
    };

    if let Some(trust) = input.trust {
        trust.check_policy_bounds(&policy)?;
    }
    if let Some(previous) = input.previous {
        check_policy_monotonicity(previous, &policy)
            .context("proposed policy violates monotonicity against previous policy")?;
    }

    let digest = encode_lower_hex(&policy_signing_digest(&policy)?);
    Ok(PolicyProposal {
        digest,
        authority_set_id,
        policy,
    })
}

pub(crate) fn sign_policy_proposal(
    proposal: &PolicyProposal,
    key_id: &str,
    secret_key_hex: &str,
) -> Result<PolicySignatureFragment> {
    let expected_digest = policy_signing_digest(&proposal.policy)?;
    let expected_hex = encode_lower_hex(&expected_digest);
    ensure!(
        proposal.digest == expected_hex,
        "proposal digest mismatch: expected {expected_hex}, got {}",
        proposal.digest
    );
    let raw = Zeroizing::new(
        decode_lower_hex(&secret_key_hex.trim().to_ascii_lowercase())
            .context("decode 32-byte hex P-256 secret key")?,
    );
    ensure!(
        raw.len() == 32,
        "P-256 secret key must be exactly 32 bytes (64 hex characters)"
    );
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&raw);
    let signing_key = SigningKey::from_slice(secret.as_ref())
        .map_err(|_| anyhow::anyhow!("invalid P-256 private scalar"))?;
    let public = p256::PublicKey::from(signing_key.verifying_key());
    let signature = sign_release_policy(&proposal.policy, &secret)?.to_vec();
    verify_p256_prehash(
        &public_key_uncompressed(&public),
        &expected_digest,
        &signature,
    )
    .context("self-check generated P-256 signature")?;
    Ok(PolicySignatureFragment {
        authority_set_id: Some(proposal.authority_set_id.clone()),
        digest: Some(expected_hex),
        key_id: key_id.to_owned(),
        signature,
    })
}

pub(crate) fn assemble_signed_policy(input: AssembleInput<'_>) -> Result<SignedReleasePolicy> {
    let expected_hex = encode_lower_hex(&policy_signing_digest(&input.proposal.policy)?);
    ensure!(
        input.proposal.digest == expected_hex,
        "proposal digest mismatch: expected {expected_hex}, got {}",
        input.proposal.digest
    );
    ensure!(
        !input.fragments.is_empty(),
        "at least one signature fragment is required"
    );

    let mut seen_keys = HashSet::new();
    let mut signatures = Vec::with_capacity(input.fragments.len());
    for fragment in input.fragments {
        if let Some(set_id) = &fragment.authority_set_id {
            ensure!(
                set_id == &input.proposal.authority_set_id,
                "signature fragment for '{}' targets authoritySetId '{set_id}', expected '{}'",
                fragment.key_id,
                input.proposal.authority_set_id
            );
        }
        if let Some(digest) = &fragment.digest {
            ensure!(
                digest == &expected_hex,
                "signature fragment for '{}' signed digest '{digest}', expected '{expected_hex}'",
                fragment.key_id
            );
        }
        ensure!(
            seen_keys.insert(fragment.key_id.clone()),
            "duplicate signature fragment for authority keyId '{}'",
            fragment.key_id
        );
        signatures.push(ReleaseAuthoritySignature {
            key_id: fragment.key_id.clone(),
            signature: fragment.signature.clone(),
        });
    }

    let signed = SignedReleasePolicy {
        policy: input.proposal.policy.clone(),
        authority_set_id: input.proposal.authority_set_id.clone(),
        signatures,
    };

    verify_policy_document(VerifyPolicyInput {
        signed: &signed,
        network: input.proposal.policy.network,
        authorities: input.authorities,
        trust: input.trust,
        previous: input.previous,
        now_ms: input.now_ms,
    })?;
    Ok(signed)
}

pub(crate) fn verify_policy_document(input: VerifyPolicyInput<'_>) -> Result<ExpiryAssessment> {
    if input.network == Network::Mainnet {
        let trust = input
            .trust
            .context("mainnet verification requires MainnetTrust")?;
        trust.bind_release(input.signed, input.authorities)?;
        trust.check_policy_bounds(&input.signed.policy)?;
    }
    verify_signed_release_policy(input.signed, input.authorities, input.network, input.now_ms)?;
    if let Some(previous) = input.previous {
        check_policy_monotonicity(previous, &input.signed.policy)
            .context("candidate policy violates monotonicity against previous policy")?;
    }
    let remaining_ms = input
        .signed
        .policy
        .expires_at_ms
        .saturating_sub(input.now_ms);
    let tier = if remaining_ms < EXPIRY_CRITICAL_MS {
        ExpiryTier::CriticalUnder7Days
    } else if remaining_ms < EXPIRY_WARN_MS {
        ExpiryTier::WarningUnder14Days
    } else {
        ExpiryTier::Healthy
    };
    Ok(ExpiryAssessment { remaining_ms, tier })
}

pub(crate) fn devnet_sign(
    policy: ReleasePolicy,
) -> Result<(SignedReleasePolicy, PinnedReleaseAuthorities)> {
    ensure!(
        policy.network == Network::Devnet,
        "mainnet requires independent release authorities"
    );
    let (secret, signing_key) = loop {
        let candidate = qos_p256::bytes_os_rng::<32>();
        if let Ok(key) = SigningKey::from_slice(candidate.as_ref()) {
            break (candidate, key);
        }
    };
    let public = p256::PublicKey::from(signing_key.verifying_key());
    let authority_set_id = format!("{}-{}", policy.quorum_key_id, policy.valid_from_ms);
    let key_id = format!("{}-authority-1", policy.quorum_key_id);
    let signature = sign_release_policy(&policy, &secret)?.to_vec();
    let authorities = PinnedReleaseAuthorities {
        authority_set_id: authority_set_id.clone(),
        threshold: 1,
        minimum_revocation_epoch: 0,
        keys: vec![ReleaseAuthorityKey {
            key_id: key_id.clone(),
            public_key: public_key_uncompressed(&public).to_vec(),
        }],
    };
    let now = policy.valid_from_ms;
    let signed = SignedReleasePolicy {
        policy,
        authority_set_id,
        signatures: vec![ReleaseAuthoritySignature { key_id, signature }],
    };
    verify_signed_release_policy(&signed, &authorities, Network::Devnet, now)?;
    Ok((signed, authorities))
}
