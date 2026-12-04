use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use qos_p256::encrypt::P256EncryptPair;
use sha2::{Digest, Sha256};
use spr_decryption_wire::constants::{
    QOS_P256_PUBLIC_LEN, SEC1_UNCOMPRESSED_LEN, SHA256_LEN, TVC_APP_PROOF_SCHEME,
};
use spr_decryption_wire::crypto::verify_p256_message;
use spr_decryption_wire::encoding::parse_strict_json;
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::protocol::{AppProof, Network};
use spr_decryption_wire::trust::NetworkTrust;

use crate::attestation::{
    aws_root_der, is_from_the_future, now_ms, verify_boot_proof, BootProof, VerifiedBoot,
};
use crate::ClientError;

const DEVNET_TRUST_JSON: &str = include_str!("../../../../wire/trust/devnet.json");
const MAINNET_TRUST_JSON: &str = include_str!("../../../../wire/trust/mainnet.json");
const MAX_VERIFIED_BOOTS: usize = 64;

/// The trust compiled in for `network`: its namespace, manifest set, and Quorum key.
/// [`ErrorCode::TrustNotPinned`] while the network has none.
pub fn pinned_trust(network: Network) -> Result<NetworkTrust, ClientError> {
    let json = match network {
        Network::Devnet => DEVNET_TRUST_JSON,
        Network::Mainnet => MAINNET_TRUST_JSON,
    };
    parse_pinned_trust(json, network)
}

fn parse_pinned_trust(json: &str, network: Network) -> Result<NetworkTrust, ClientError> {
    let trust = parse_strict_json::<Option<NetworkTrust>>(json)?
        .ok_or(TvcError::new(ErrorCode::TrustNotPinned))?;
    if trust.network != network {
        return Err(TvcError::new(ErrorCode::NetworkMismatch).into());
    }
    trust.validate()?;
    Ok(trust)
}

/// Boot Proofs this session has verified, by [`verified_boot_key`], oldest first.
///
/// A proof's verdict depends on its bytes, the App Proof key, the session's trust, and one
/// clock check: the attestation timestamp is not in the future. A hit repeats that check, so
/// it answers exactly as verifying again would.
#[derive(Default)]
struct VerifiedBoots {
    entries: HashMap<[u8; SHA256_LEN], VerifiedBoot>,
    order: VecDeque<[u8; SHA256_LEN]>,
}

impl VerifiedBoots {
    fn insert(&mut self, key: [u8; SHA256_LEN], verified: VerifiedBoot) {
        if self.entries.insert(key, verified).is_some() {
            return;
        }
        self.order.push_back(key);
        if self.order.len() > MAX_VERIFIED_BOOTS {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
    }
}

fn verified_boot_key(
    app_proof_key: &[u8; QOS_P256_PUBLIC_LEN],
    boot: &BootProof,
) -> [u8; SHA256_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(app_proof_key);
    hasher.update(boot.ephemeral_public_key);
    hasher.update((boot.attestation.len() as u64).to_be_bytes());
    hasher.update(&boot.attestation);
    hasher.update(&boot.manifest_envelope);
    hasher.finalize().into()
}

pub(crate) struct Session {
    endpoint: String,
    trust: NetworkTrust,
    /// The certificate every attestation must chain to: the AWS Nitro root.
    pub(crate) root_der: Vec<u8>,
    pub(crate) now_ms: fn() -> u64,
    verified_boots: Mutex<VerifiedBoots>,
}

impl Session {
    pub(crate) fn new(trust: NetworkTrust, endpoint: String) -> Result<Self, ClientError> {
        trust.validate()?;
        Ok(Self {
            endpoint,
            trust,
            root_der: aws_root_der()?,
            now_ms,
            verified_boots: Mutex::default(),
        })
    }

    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub(crate) fn trust(&self) -> &NetworkTrust {
        &self.trust
    }

    pub(crate) fn now_ms(&self) -> u64 {
        (self.now_ms)()
    }

    /// Checks the App Proof signature, then the Boot Proof for the key that made it.
    pub(crate) fn verify_reply_boot(
        &self,
        proof: &AppProof,
        boot: &BootProof,
    ) -> Result<VerifiedBoot, ClientError> {
        let app_proof_key = verify_app_signature(proof)?;
        let key = verified_boot_key(&app_proof_key, boot);
        let now = self.now_ms();
        let cached = self.verified_boots().entries.get(&key).copied();
        if let Some(verified) = cached.filter(|boot| !is_from_the_future(boot.attestation_ms, now))
        {
            return Ok(verified);
        }
        let verified = verify_boot_proof(&self.root_der, &app_proof_key, boot, &self.trust, now)?;
        self.verified_boots().insert(key, verified);
        Ok(verified)
    }

    fn verified_boots(&self) -> std::sync::MutexGuard<'_, VerifiedBoots> {
        self.verified_boots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Checks the App Proof signature over the raw payload bytes and returns the replica key that
/// made it. `bind_operation_proof` then requires the payload to be canonical.
fn verify_app_signature(proof: &AppProof) -> Result<[u8; QOS_P256_PUBLIC_LEN], TvcError> {
    if proof.scheme != TVC_APP_PROOF_SCHEME {
        return Err(TvcError::new(ErrorCode::TurnkeyEvidenceInvalid));
    }
    let key: [u8; QOS_P256_PUBLIC_LEN] = proof
        .public_key
        .as_slice()
        .try_into()
        .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))?;
    verify_p256_message(
        &key[SEC1_UNCOMPRESSED_LEN..],
        proof.proof_payload.as_bytes(),
        &proof.signature,
    )?;
    Ok(key)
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
