//! Bounded cache of cryptographically verified Boot Proofs keyed by policy,
//! replica ephemeral key, and (for bundled replies) exact Boot Proof digest.

use std::collections::HashMap;
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use spr_decryption_wire::constants::{QOS_P256_PUBLIC_LEN, SHA256_LEN};

use crate::attestation::{BootProof, VerifiedBootBounds};

pub(super) const MAX_VERIFIED_BOOT_CACHE_ENTRIES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum VerifiedBootKey {
    /// Direct enclave mode: `BootProofs::boot_proof(&ephemeral_key)` verified for `(policy_digest, ephemeral_key)`.
    Direct {
        policy_digest: [u8; SHA256_LEN],
        ephemeral_key: [u8; QOS_P256_PUBLIC_LEN],
    },
    /// Reply-carried Boot Proof mode: binds the exact Boot Proof payload alongside policy and key.
    Bundled {
        policy_digest: [u8; SHA256_LEN],
        ephemeral_key: [u8; QOS_P256_PUBLIC_LEN],
        boot_digest: [u8; SHA256_LEN],
    },
}

pub(super) struct VerifiedBootCache {
    pub(super) entries: Mutex<HashMap<VerifiedBootKey, VerifiedBootBounds>>,
}

impl VerifiedBootCache {
    pub(super) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn is_verified(&self, key: &VerifiedBootKey, now_ms: u64) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .is_some_and(|bounds| bounds.is_valid_at(now_ms))
    }

    pub(super) fn insert(&self, key: VerifiedBootKey, bounds: VerifiedBootBounds) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if !entries.contains_key(&key) && entries.len() >= MAX_VERIFIED_BOOT_CACHE_ENTRIES {
            entries.clear();
        }
        entries.insert(key, bounds);
    }
}

pub(super) fn boot_proof_digest(boot: &BootProof) -> [u8; SHA256_LEN] {
    let mut hasher = Sha256::new();
    hasher.update((boot.attestation.len() as u64).to_be_bytes());
    hasher.update(&boot.attestation);
    hasher.update(boot.ephemeral_public_key);
    hasher.update((boot.manifest_envelope.len() as u64).to_be_bytes());
    hasher.update(&boot.manifest_envelope);
    hasher.finalize().into()
}
