//! Enclave session: holds the signed release policy store and verifies each reply's
//! replica ephemeral key and Boot Proof (with caching and reactive policy refresh).

use qos_p256::encrypt::P256EncryptPair;
use spr_decryption_wire::constants::{
    QOS_P256_PUBLIC_LEN, SEC1_UNCOMPRESSED_LEN, TVC_APP_PROOF_SCHEME,
};
use spr_decryption_wire::crypto::verify_p256_message;
use spr_decryption_wire::encoding::{is_rfc8785, parse_strict_json};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::release::{policy_signing_digest, MainnetTrust, PinnedReleaseAuthorities};
use spr_decryption_wire::types::{
    AppProof, Network, OperationKind, ReleasePolicy, SignedReleasePolicy,
};
use zeroize::Zeroizing;

#[cfg(test)]
use super::boot_cache::MAX_VERIFIED_BOOT_CACHE_ENTRIES;
use super::boot_cache::{boot_proof_digest, VerifiedBootCache, VerifiedBootKey};
use super::transport::Transport;
use crate::attestation::policy::{DynamicPolicyConfig, PolicyStore};
use crate::attestation::{
    approved_manifest_digest, now_ms, verify_boot_proof, BootProof, VerifiedBootBounds,
};
use crate::ClientError;

const MAINNET_TRUST_JSON: &str = include_str!("../../../sdk/trust/mainnet.json");

pub(crate) fn pinned_mainnet_trust() -> Result<Option<MainnetTrust>, TvcError> {
    parse_strict_json(MAINNET_TRUST_JSON)
}

#[cfg(test)]
pub(crate) fn bind_mainnet_release(
    release: &SignedReleasePolicy,
    authorities: &PinnedReleaseAuthorities,
    trust: Option<&MainnetTrust>,
) -> Result<(), TvcError> {
    let trust = trust.ok_or_else(|| TvcError::new(ErrorCode::ReleaseNotPinned))?;
    trust.bind_release(release, authorities)
}

pub(crate) struct ConnectConfig<T> {
    pub(crate) network: Network,
    pub(crate) endpoint: String,
    pub(crate) release: Option<SignedReleasePolicy>,
    pub(crate) authorities: PinnedReleaseAuthorities,
    pub(crate) dynamic_policy: Option<DynamicPolicyConfig>,
    pub(crate) transport: T,
    pub(crate) now_ms: Option<fn() -> u64>,
}

pub(crate) struct Session {
    endpoint: String,
    policies: PolicyStore,
    boot_cache: VerifiedBootCache,
    /// Set only by the loopback testkit (`local-dev`). A reply must come from this key.
    #[cfg(feature = "local-dev")]
    expected_ephemeral: Option<[u8; QOS_P256_PUBLIC_LEN]>,
}

impl Session {
    pub(crate) fn connect<T: Transport>(
        config: ConnectConfig<T>,
    ) -> Result<(Self, T), ClientError> {
        let now = if config.network == Network::Mainnet {
            now_ms
        } else {
            config.now_ms.unwrap_or(now_ms)
        };
        let mainnet_trust = if config.network == Network::Mainnet {
            pinned_mainnet_trust()?
        } else {
            None
        };
        let policies = PolicyStore::new(
            config.network,
            config.release,
            config.authorities,
            mainnet_trust,
            config.dynamic_policy,
            now,
        )?;
        Ok((
            Self {
                endpoint: config.endpoint,
                policies,
                boot_cache: VerifiedBootCache::new(),
                #[cfg(feature = "local-dev")]
                expected_ephemeral: None,
            },
            config.transport,
        ))
    }

    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.policies.now_ms()
    }

    pub(crate) fn is_local_unattested(&self) -> bool {
        #[cfg(feature = "local-dev")]
        {
            self.expected_ephemeral.is_some()
        }
        #[cfg(not(feature = "local-dev"))]
        {
            false
        }
    }

    pub(crate) fn current_policy<T: Transport>(
        &self,
        transport: &T,
    ) -> Result<ReleasePolicy, ClientError> {
        Ok(self.policies.current_policy(transport)?.policy)
    }

    pub(crate) fn require_current(&self) -> Result<SignedReleasePolicy, ClientError> {
        self.policies.require_current()
    }

    pub(crate) fn verify_reply_boot_cached<T: Transport>(
        &self,
        proof: &AppProof,
        boot: Option<&BootProof>,
        transport: &T,
    ) -> Result<(), ClientError> {
        verify_app_signature(proof)?;
        let key = ephemeral_key(&proof.public_key)?;
        #[cfg(feature = "local-dev")]
        if let Some(expected) = self.expected_ephemeral {
            return if key == expected {
                Ok(())
            } else {
                Err(TvcError::new(ErrorCode::TurnkeyEvidenceInvalid).into())
            };
        }
        let boot = boot.ok_or_else(|| TvcError::boot("decode"))?;
        let (release, policy_digest) = self.policies.require_current_with_digest()?;
        let boot_digest = boot_proof_digest(boot);
        let now = self.now_ms();
        let cache_key = VerifiedBootKey {
            policy_digest,
            ephemeral_key: key,
            boot_digest,
        };
        if self.boot_cache.is_verified(&cache_key, now) {
            return Ok(());
        }
        match verify_boot_against_policy(&key, boot, &release.policy, now) {
            Ok(bounds) => {
                self.boot_cache.insert(cache_key, bounds);
                Ok(())
            }
            Err(error) if is_policy_mismatch_boot_error(&error) => {
                let Some(updated) = self.policies.try_reactive_refresh(transport)? else {
                    return Err(error);
                };
                let updated_key = VerifiedBootKey {
                    policy_digest: policy_signing_digest(&updated.policy)?,
                    ephemeral_key: key,
                    boot_digest,
                };
                let refresh_now = self.now_ms();
                if self.boot_cache.is_verified(&updated_key, refresh_now) {
                    return Ok(());
                }
                let bounds = verify_boot_against_policy(&key, boot, &updated.policy, refresh_now)?;
                self.boot_cache.insert(updated_key, bounds);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(feature = "local-dev")]
    pub(crate) fn verified_local(
        endpoint: String,
        release: SignedReleasePolicy,
        expected_ephemeral: [u8; QOS_P256_PUBLIC_LEN],
        now_ms: fn() -> u64,
    ) -> Self {
        let network = release.policy.network;
        Self {
            endpoint,
            policies: PolicyStore::static_verified(network, release, now_ms),
            boot_cache: VerifiedBootCache::new(),
            expected_ephemeral: Some(expected_ephemeral),
        }
    }
}

fn verify_boot_against_policy(
    key: &[u8; QOS_P256_PUBLIC_LEN],
    boot: &BootProof,
    policy: &ReleasePolicy,
    now: u64,
) -> Result<VerifiedBootBounds, ClientError> {
    let (digest, matched_pcrs) = approved_manifest_digest(&boot.manifest_envelope, policy)?;
    Ok(verify_boot_proof(key, boot, &digest, &matched_pcrs, now)?)
}

fn is_policy_mismatch_boot_error(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Protocol(TvcError {
            code: ErrorCode::BootProofUnverified,
            detail: Some("manifest" | "bindings"),
        })
    )
}

#[cfg(test)]
pub(crate) fn verify_reply_boot(
    release: &SignedReleasePolicy,
    proof: &AppProof,
    boot: &BootProof,
    now: u64,
) -> Result<(), ClientError> {
    verify_app_signature(proof)?;
    let key = ephemeral_key(&proof.public_key)?;
    verify_boot_against_policy(&key, boot, &release.policy, now)?;
    Ok(())
}

pub(crate) fn verify_app_signature(proof: &AppProof) -> Result<(), TvcError> {
    if proof.scheme != TVC_APP_PROOF_SCHEME || !is_rfc8785(&proof.proof_payload) {
        return Err(TvcError::new(ErrorCode::TurnkeyEvidenceInvalid));
    }
    let key = ephemeral_key(&proof.public_key)?;
    verify_p256_message(
        &key[SEC1_UNCOMPRESSED_LEN..],
        proof.proof_payload.as_bytes(),
        &proof.signature,
    )
}

pub(super) fn ephemeral_key(bytes: &[u8]) -> Result<[u8; QOS_P256_PUBLIC_LEN], TvcError> {
    bytes
        .try_into()
        .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))
}

pub(crate) fn response_keypair() -> (P256EncryptPair, Vec<u8>) {
    let pair = P256EncryptPair::generate();
    let public = pair.public_key().to_bytes().into_vec();
    (pair, public)
}

pub(crate) fn decrypt_response(
    pair: &P256EncryptPair,
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    pair.decrypt(envelope)
        .map_err(|_| ClientError::InvalidEnvelope)
}

pub(crate) fn join(endpoint: &str, path: &str) -> String {
    format!("{}{}", endpoint.trim_end_matches('/'), path)
}

pub(crate) fn ensure_operation(
    policy: &ReleasePolicy,
    kind: OperationKind,
) -> Result<(), TvcError> {
    if policy.allowed_operations.contains(&kind) {
        Ok(())
    } else {
        Err(TvcError::new(ErrorCode::ReleaseBindingMismatch))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/session.rs"]
mod tests;
