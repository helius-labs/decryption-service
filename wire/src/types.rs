//! Discovery, encrypted operations, and signed release policies.

use std::fmt::{Display, Formatter, Result as FmtResult};

use serde::{Deserialize, Serialize};

use crate::constants::SHA256_LEN;
use crate::encoding::{self, decimal_u64, hex};
use crate::error::TvcError;
use crate::release::IdentityPcrs;

/// The Solana network the release serves.
/// Every check is equality with the network the checker expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Network {
    Devnet,
    Mainnet,
}

impl Network {
    /// The wire name, which is also the Zolana network name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Devnet => "devnet",
            Self::Mainnet => "mainnet",
        }
    }
}

impl Display for Network {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(self.as_str())
    }
}

/// What a request asks for, as advertised by `/v1/info` and named in the App
/// Proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum OperationKind {
    ServicePublicKeys,
    ServiceDecrypt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum HealthStatus {
    Healthy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthResponse {
    pub status: HealthStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceInfo {
    pub version: u8,
    pub network: Network,
    #[serde(with = "hex")]
    pub security_domain_id: [u8; SHA256_LEN],
    pub release_id: String,
    #[serde(with = "hex")]
    pub manifest_digest: [u8; SHA256_LEN],
    #[serde(with = "hex")]
    pub executable_digest: [u8; SHA256_LEN],
    #[serde(with = "hex")]
    pub quorum_public_key: Vec<u8>,
    pub quorum_key_id: String,
    #[serde(with = "decimal_u64")]
    pub quorum_key_epoch: u64,
    pub supported_operations: Vec<OperationKind>,
    #[serde(with = "decimal_u64")]
    pub max_encrypted_request_bytes: u64,
    #[serde(with = "decimal_u64")]
    pub max_encrypted_response_bytes: u64,
    pub proof_type: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DecryptLabel {
    Transfer,
    RingDeposit,
}

/// Key schedule for one recipient ciphertext. The ciphertext bytes do not carry it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum KdfMode {
    /// HKDF-SHA256 and AES-256-CTR. This schedule is outside the proof.
    HkdfSha256Ctr,
}

/// One ciphertext to open with a viewing key the enclave holds. The client decodes the output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecryptItem {
    #[serde(with = "hex")]
    pub ciphertext: Vec<u8>,
    /// The sender's ephemeral X25519 viewing key from the transaction or deposit.
    #[serde(with = "hex")]
    pub ephemeral_viewing_public_key: Vec<u8>,
    #[serde(with = "hex")]
    pub salt: Vec<u8>,
    /// Zero for a ring deposit, which carries one envelope.
    #[serde(with = "decimal_u64")]
    pub slot_index: u64,
    pub label: DecryptLabel,
    pub kdf: KdfMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedRequest {
    pub version: u8,
    pub quorum_key_id: String,
    #[serde(with = "decimal_u64")]
    pub quorum_key_epoch: u64,
    #[serde(with = "hex")]
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppProof {
    pub scheme: String,
    #[serde(with = "hex")]
    pub public_key: Vec<u8>,
    pub proof_payload: String,
    #[serde(with = "hex")]
    pub signature: Vec<u8>,
}

/// Connection challenge encrypted to the QOS Quorum encryption subkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosPingChallenge {
    pub r#type: String,
    pub version: u8,
    #[serde(with = "hex")]
    pub challenge: [u8; SHA256_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosPingRequest {
    pub version: u8,
    #[serde(with = "hex")]
    pub encrypted_challenge: Vec<u8>,
}

/// Proof that the running enclave decrypted with the Quorum key and signed the
/// exact challenge bytes with its Ephemeral signing subkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosPingResponse {
    pub version: u8,
    pub tvc_app_proof: AppProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedResponse {
    pub version: u8,
    #[serde(with = "hex")]
    pub request_id: [u8; SHA256_LEN],
    #[serde(with = "hex")]
    pub encrypted_result: Vec<u8>,
    pub tvc_app_proof: AppProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationProofPayload {
    pub r#type: String,
    pub version: u8,
    #[serde(with = "hex")]
    pub request_id: [u8; SHA256_LEN],
    #[serde(with = "hex")]
    pub request_digest: [u8; SHA256_LEN],
    #[serde(with = "hex")]
    pub result_digest: [u8; SHA256_LEN],
    pub operation: OperationKind,
}

/// One manifest-set member, the alias and the QOS public key (`encrypt || sign`).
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

pub fn parse_encrypted_request(json: &str) -> Result<EncryptedRequest, TvcError> {
    encoding::parse_strict_json(json)
}

pub fn parse_qos_ping_request(json: &str) -> Result<QosPingRequest, TvcError> {
    encoding::parse_strict_json(json)
}

pub fn parse_qos_ping_challenge(json: &str) -> Result<QosPingChallenge, TvcError> {
    encoding::parse_strict_json(json)
}

/// Serialize an [`EncryptedResponse`] directly into RFC 8785 canonical JSON without
/// constructing an intermediate `serde_json::Value` DOM tree.
pub fn jcs_serialize_encrypted_response(response: &EncryptedResponse) -> Result<String, TvcError> {
    use std::io::Write;
    fn push_hex(out: &mut Vec<u8>, bytes: &[u8]) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        }
    }

    let proof = &response.tvc_app_proof;
    let capacity = 256
        + response.encrypted_result.len() * 2
        + proof.proof_payload.len() * 2
        + proof.public_key.len() * 2
        + proof.signature.len() * 2
        + proof.scheme.len();
    let mut out = Vec::with_capacity(capacity);
    // Alphabetical keys: encrypted_result, request_id, tvc_app_proof, version
    out.extend_from_slice(b"{\"encrypted_result\":\"");
    push_hex(&mut out, &response.encrypted_result);
    out.extend_from_slice(b"\",\"request_id\":\"");
    push_hex(&mut out, &response.request_id);
    // AppProof alphabetical keys: proof_payload, public_key, scheme, signature
    out.extend_from_slice(b"\",\"tvc_app_proof\":{\"proof_payload\":");
    serde_json::to_writer(&mut out, &proof.proof_payload)
        .map_err(|_| TvcError::new(crate::error::ErrorCode::InvalidCanonicalJson))?;
    out.extend_from_slice(b",\"public_key\":\"");
    push_hex(&mut out, &proof.public_key);
    out.extend_from_slice(b"\",\"scheme\":");
    serde_json::to_writer(&mut out, &proof.scheme)
        .map_err(|_| TvcError::new(crate::error::ErrorCode::InvalidCanonicalJson))?;
    out.extend_from_slice(b",\"signature\":\"");
    push_hex(&mut out, &proof.signature);
    out.extend_from_slice(b"\"},\"version\":");
    write!(&mut out, "{}", response.version)
        .map_err(|_| TvcError::new(crate::error::ErrorCode::InvalidCanonicalJson))?;
    out.push(b'}');
    String::from_utf8(out).map_err(|_| TvcError::new(crate::error::ErrorCode::InvalidCanonicalJson))
}
