//! The signed pin is the request target. Each reply is checked on its own.

use qos_p256::encrypt::P256EncryptPair;
#[cfg(feature = "local-dev")]
use qos_p256::encrypt::P256EncryptPublic;
#[cfg(feature = "local-dev")]
use spr_tvc_wire::constants::{API_VERSION, SHA256_LEN, TVC_QOS_PING_PROOF_TYPE};
use spr_tvc_wire::constants::{QOS_P256_PUBLIC_LEN, SEC1_UNCOMPRESSED_LEN, TVC_APP_PROOF_SCHEME};
use spr_tvc_wire::crypto::verify_p256_message;
#[cfg(feature = "local-dev")]
use spr_tvc_wire::decryption_service::SERVICE_PROOF_TYPE;
#[cfg(feature = "local-dev")]
use spr_tvc_wire::encoding::jcs_serialize;
use spr_tvc_wire::encoding::{is_rfc8785, parse_strict_json};
use spr_tvc_wire::error::{ErrorCode, TvcError};
use spr_tvc_wire::release::{MainnetTrust, PinnedReleaseAuthorities};
use spr_tvc_wire::types::{AppProof, Network, OperationKind, ReleasePolicy, SignedReleasePolicy};
#[cfg(feature = "local-dev")]
use spr_tvc_wire::types::{QosPingChallenge, QosPingRequest, QosPingResponse, ServiceInfo};
use zeroize::Zeroizing;

const MAINNET_TRUST_JSON: &str = include_str!("../../sdk/trust/mainnet.json");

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

use crate::attestation::{approved_manifest_digest, now_ms, verify_boot_proof, BootProof};
use crate::policy::{DynamicPolicyConfig, PolicyStore};
use crate::transport::Transport;
use crate::ClientError;

/// Fetches the Boot Proof for the replica ephemeral key that signed a reply.
pub trait BootProofs {
    fn boot_proof(
        &self,
        ephemeral_public_key: &[u8; QOS_P256_PUBLIC_LEN],
    ) -> Result<BootProof, ClientError>;
}

impl BootProofs for () {
    fn boot_proof(&self, _: &[u8; QOS_P256_PUBLIC_LEN]) -> Result<BootProof, ClientError> {
        Err(TvcError::boot("decode").into())
    }
}

pub struct ConnectConfig<T, B> {
    pub network: Network,
    pub endpoint: String,
    pub release: Option<SignedReleasePolicy>,
    pub authorities: PinnedReleaseAuthorities,
    pub dynamic_policy: Option<DynamicPolicyConfig>,
    pub transport: T,
    pub boot_proofs: B,
    pub now_ms: Option<fn() -> u64>,
}

pub(crate) struct Session<B> {
    endpoint: String,
    policies: PolicyStore,
    boot_proofs: B,
    /// Set only by the loopback testkit. A reply must come from this key.
    expected_ephemeral: Option<[u8; QOS_P256_PUBLIC_LEN]>,
}

impl<B: BootProofs> Session<B> {
    pub(crate) fn connect<T: Transport>(
        config: ConnectConfig<T, B>,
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
                boot_proofs: config.boot_proofs,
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

    pub(crate) fn current_policy<T: Transport>(
        &self,
        transport: &T,
    ) -> Result<ReleasePolicy, ClientError> {
        Ok(self.policies.current_policy(transport)?.policy)
    }

    pub(crate) fn require_current(&self) -> Result<SignedReleasePolicy, ClientError> {
        self.policies.require_current()
    }

    pub(crate) fn try_reactive_refresh<T: Transport>(
        &self,
        transport: &T,
    ) -> Result<Option<SignedReleasePolicy>, ClientError> {
        self.policies.try_reactive_refresh(transport)
    }

    pub(crate) fn verify_operation_key<T: Transport>(
        &self,
        proof: &AppProof,
        transport: &T,
    ) -> Result<(), ClientError> {
        let release = self.require_current()?;
        if let Some(expected) = self.expected_ephemeral {
            let key = ephemeral_key(&proof.public_key)?;
            if key != expected {
                return Err(TvcError::new(ErrorCode::TurnkeyEvidenceInvalid).into());
            }
            return Ok(());
        }
        let key = ephemeral_key(&proof.public_key)?;
        let boot = self.boot_proofs.boot_proof(&key)?;
        let now = self.now_ms();
        match verify_boot_against_policy(&key, &boot, &release.policy, now) {
            Ok(()) => Ok(()),
            Err(error) if is_policy_mismatch_boot_error(&error) => {
                if let Some(updated) = self.try_reactive_refresh(transport)? {
                    verify_boot_against_policy(&key, &boot, &updated.policy, self.now_ms())
                } else {
                    Err(error)
                }
            }
            Err(error) => Err(error),
        }
    }
}

impl Session<()> {
    pub(crate) fn from_policy_store(endpoint: String, policies: PolicyStore) -> Self {
        Self {
            endpoint,
            policies,
            boot_proofs: (),
            expected_ephemeral: None,
        }
    }

    #[cfg(feature = "local-dev")]
    pub(crate) fn verified_local(
        endpoint: String,
        release: SignedReleasePolicy,
        now_ms: fn() -> u64,
    ) -> Self {
        let network = release.policy.network;
        Self::from_policy_store(
            endpoint,
            PolicyStore::static_verified(network, release, now_ms),
        )
    }

    #[cfg(feature = "local-dev")]
    pub(crate) fn with_loopback_key(mut self, key: [u8; QOS_P256_PUBLIC_LEN]) -> Self {
        self.expected_ephemeral = Some(key);
        self
    }
}

fn verify_boot_against_policy(
    key: &[u8; QOS_P256_PUBLIC_LEN],
    boot: &BootProof,
    policy: &ReleasePolicy,
    now: u64,
) -> Result<(), ClientError> {
    let (digest, matched_pcrs) = approved_manifest_digest(&boot.manifest_envelope, policy)?;
    verify_boot_proof(key, boot, &digest, &matched_pcrs, now)?;
    Ok(())
}

pub(crate) fn is_policy_mismatch_boot_error(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Protocol(TvcError {
            code: ErrorCode::BootProofUnverified,
            detail: Some("manifest" | "bindings"),
        })
    )
}

pub(crate) fn verify_reply_boot(
    release: &SignedReleasePolicy,
    proof: &AppProof,
    boot: &BootProof,
    now: u64,
) -> Result<(), ClientError> {
    verify_app_signature(proof)?;
    let key = ephemeral_key(&proof.public_key)?;
    verify_boot_against_policy(&key, boot, &release.policy, now)
}

#[cfg(feature = "local-dev")]
pub(crate) fn bind_discovery(
    info: &ServiceInfo,
    signed: &SignedReleasePolicy,
) -> Result<(), TvcError> {
    let policy = &signed.policy;
    if info.network != policy.network {
        return Err(TvcError::new(ErrorCode::NetworkMismatch));
    }
    if info.version != API_VERSION {
        return Err(TvcError::new(ErrorCode::UnsupportedVersion));
    }
    if info.proof_type != SERVICE_PROOF_TYPE {
        return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch));
    }
    if info.security_domain_id != policy.security_domain_id
        || info.quorum_key_id != policy.quorum_key_id
        || info.quorum_public_key != policy.quorum_public_key
        || info.supported_operations != policy.allowed_operations
        || info.max_encrypted_request_bytes != u64::from(policy.max_encrypted_request_bytes)
        || info.max_encrypted_response_bytes != u64::from(policy.max_encrypted_response_bytes)
    {
        return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch));
    }
    if info.quorum_key_epoch != policy.quorum_key_epoch {
        return Err(TvcError::new(ErrorCode::QuorumKeyEpochMismatch));
    }
    Ok(())
}

#[cfg(feature = "local-dev")]
pub(crate) fn ping_challenge(quorum_public_key: &[u8]) -> Result<(String, String), ClientError> {
    if quorum_public_key.len() != QOS_P256_PUBLIC_LEN {
        return Err(TvcError::new(ErrorCode::InvalidPublicKey).into());
    }
    let encryption = P256EncryptPublic::from_bytes(&quorum_public_key[..SEC1_UNCOMPRESSED_LEN])
        .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))?;
    let mut challenge = [0u8; SHA256_LEN];
    getrandom::getrandom(&mut challenge).map_err(|_| ClientError::Entropy)?;
    let payload = jcs_serialize(&QosPingChallenge {
        r#type: TVC_QOS_PING_PROOF_TYPE.into(),
        version: API_VERSION,
        challenge,
    })?;
    let encrypted = encryption
        .encrypt(payload.as_bytes())
        .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))?;
    let body = jcs_serialize(&QosPingRequest {
        version: API_VERSION,
        encrypted_challenge: encrypted,
    })?;
    Ok((body, payload))
}

#[cfg(feature = "local-dev")]
pub(crate) fn verify_ping(text: &str, payload: &str) -> Result<AppProof, TvcError> {
    if !is_rfc8785(text) {
        return Err(TvcError::new(ErrorCode::InvalidCanonicalJson));
    }
    let parsed: QosPingResponse = parse_qos_ping_response(text)?;
    if parsed.version != API_VERSION
        || parsed.tvc_app_proof.scheme != TVC_APP_PROOF_SCHEME
        || parsed.tvc_app_proof.proof_payload != payload
    {
        return Err(TvcError::new(ErrorCode::TurnkeyEvidenceInvalid));
    }
    verify_app_signature(&parsed.tvc_app_proof)?;
    Ok(parsed.tvc_app_proof)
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

#[cfg(feature = "local-dev")]
fn parse_qos_ping_response(text: &str) -> Result<QosPingResponse, TvcError> {
    spr_tvc_wire::encoding::parse_strict_json(text)
}

pub(crate) fn response_keypair() -> (P256EncryptPair, Vec<u8>) {
    let pair = P256EncryptPair::generate();
    let public = pair.public_key().to_bytes().into_vec();
    (pair, public)
}

pub(crate) fn decrypt_response(
    pair: &P256EncryptPair,
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, crate::ClientError> {
    pair.decrypt(envelope)
        .map_err(|_| crate::ClientError::InvalidEnvelope)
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
#[path = "../tests/unit/session.rs"]
mod tests;
