//! Enclave session: holds the signed release policy store and verifies each reply's
//! replica ephemeral key and Boot Proof (with bounded caching and reactive policy refresh).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use qos_p256::encrypt::P256EncryptPair;
use sha2::{Digest, Sha256};
use spr_decryption_wire::constants::{
    QOS_P256_PUBLIC_LEN, SEC1_UNCOMPRESSED_LEN, SHA256_LEN, TVC_APP_PROOF_SCHEME,
};
use spr_decryption_wire::crypto::verify_p256_message;
use spr_decryption_wire::encoding::{is_rfc8785, parse_strict_json};
use spr_decryption_wire::error::{ErrorCode, TvcError};
#[cfg(test)]
use spr_decryption_wire::policy::policy_signing_digest;
use spr_decryption_wire::policy::{
    MainnetTrust, PinnedReleaseAuthorities, ReleasePolicy, SignedReleasePolicy,
};
use spr_decryption_wire::protocol::{AppProof, Network};

use super::transport::Transport;
use crate::attestation::policy::{DynamicPolicyConfig, PolicyStore};
use crate::attestation::{
    approved_manifest_digest, now_ms, verify_boot_proof, BootProof, VerifiedBootBounds,
};
use crate::ClientError;

const MAINNET_TRUST_JSON: &str = include_str!("../../../sdk/trust/mainnet.json");
const MAX_VERIFIED_BOOT_CACHE_ENTRIES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct VerifiedBootKey {
    policy_digest: [u8; SHA256_LEN],
    ephemeral_key: [u8; QOS_P256_PUBLIC_LEN],
    boot_digest: [u8; SHA256_LEN],
}

struct BootCacheState {
    entries: HashMap<VerifiedBootKey, VerifiedBootBounds>,
    order: VecDeque<VerifiedBootKey>,
}

struct VerifiedBootCache {
    state: Mutex<BootCacheState>,
}

impl VerifiedBootCache {
    fn new() -> Self {
        Self {
            state: Mutex::new(BootCacheState {
                entries: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    fn is_verified(&self, key: &VerifiedBootKey, now_ms: u64) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .get(key)
            .is_some_and(|bounds| bounds.is_valid_at(now_ms))
    }

    fn insert(&self, key: VerifiedBootKey, bounds: VerifiedBootBounds) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = state.entries.get_mut(&key) {
            *existing = bounds;
            return;
        }
        if state.entries.len() >= MAX_VERIFIED_BOOT_CACHE_ENTRIES {
            if let Some(oldest) = state.order.pop_front() {
                state.entries.remove(&oldest);
            }
        }
        state.order.push_back(key.clone());
        state.entries.insert(key, bounds);
    }
}

fn boot_proof_digest(boot: &BootProof) -> [u8; SHA256_LEN] {
    let mut hasher = Sha256::new();
    hasher.update((boot.attestation.len() as u64).to_be_bytes());
    hasher.update(&boot.attestation);
    hasher.update(boot.ephemeral_public_key);
    hasher.update((boot.manifest_envelope.len() as u64).to_be_bytes());
    hasher.update(&boot.manifest_envelope);
    hasher.finalize().into()
}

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
    policies: Box<PolicyStore>,
    boot_cache: VerifiedBootCache,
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
                policies: Box::new(policies),
                boot_cache: VerifiedBootCache::new(),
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

    pub(crate) fn current_policy(
        &self,
        transport: &dyn Transport,
    ) -> Result<ReleasePolicy, ClientError> {
        Ok(self.policies.current_policy(transport)?.policy)
    }

    pub(crate) fn require_current(&self) -> Result<SignedReleasePolicy, ClientError> {
        self.policies
            .require_current_with_digest()
            .map(|(signed, _)| signed)
    }

    #[cfg(test)]
    pub(crate) fn seed_verified_boot(
        &self,
        policy: &ReleasePolicy,
        ephemeral_key: [u8; QOS_P256_PUBLIC_LEN],
        boot: &BootProof,
    ) {
        self.boot_cache.insert(
            VerifiedBootKey {
                policy_digest: policy_signing_digest(policy).expect("policy digest"),
                ephemeral_key,
                boot_digest: boot_proof_digest(boot),
            },
            VerifiedBootBounds {
                attestation_ms: self.now_ms(),
                root_not_before_ms: 0,
                root_not_after_ms: u64::MAX,
            },
        );
    }

    pub(crate) fn verify_reply_boot_cached(
        &self,
        proof: &AppProof,
        boot: &BootProof,
        transport: &dyn Transport,
    ) -> Result<(), ClientError> {
        verify_app_signature(proof)?;
        let key = ephemeral_key(&proof.public_key)?;
        let (release, policy_digest) = self.policies.require_current_with_digest()?;
        let boot_digest = boot_proof_digest(boot);
        let now = self.policies.now_ms();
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
                let Some((updated, updated_digest)) =
                    self.policies.try_reactive_refresh(transport)?
                else {
                    return Err(error);
                };
                let updated_key = VerifiedBootKey {
                    policy_digest: updated_digest,
                    ephemeral_key: key,
                    boot_digest,
                };
                let refresh_now = self.policies.now_ms();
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

fn ephemeral_key(bytes: &[u8]) -> Result<[u8; QOS_P256_PUBLIC_LEN], TvcError> {
    bytes
        .try_into()
        .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))
}

pub(crate) fn response_keypair() -> (P256EncryptPair, Vec<u8>) {
    let pair = P256EncryptPair::generate();
    let public = pair.public_key().to_bytes().into_vec();
    (pair, public)
}

pub(crate) fn join(endpoint: &str, path: &str) -> String {
    format!("{}{}", endpoint.trim_end_matches('/'), path)
}

#[cfg(test)]
#[path = "../../tests/unit/session.rs"]
mod tests;
