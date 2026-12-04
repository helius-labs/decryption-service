//! Encrypted operations, decryption requests and results, and view grants.

use std::fmt::{Display, Formatter, Result as FmtResult};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::SHA256_LEN;
use crate::encoding::{decimal_u64, hex};

pub const SERVICE_PROOF_TYPE: &str = "spr.decryption_service.v1";
pub const SERVICE_REQUEST_DIGEST_DOMAIN: &[u8] = b"SPR_DECRYPTION_SERVICE_REQUEST_V1";

/// Label of the message that authorizes a `Decrypt`.
pub const DECRYPT_LABEL: &str = "TSPP/decryption-service/decrypt/v1";
/// Label of the message that authorizes a view grant.
pub const VIEW_GRANT_LABEL: &str = "TSPP/decryption-service/view-grant/v1";
pub const VIEW_GRANT_DIGEST_DOMAIN: &[u8] = b"SPR_DECRYPTION_SERVICE_VIEW_GRANT_V1";
/// Longest accepted view-grant window. The enclave stores nothing, so expiry is the only revocation.
pub const MAX_VIEW_GRANT_MS: u64 = 30 * 60 * 1000;

pub const ADDRESS_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// `spr_keypair::constants::BLINDING_LEN`. `key_lengths_match_spr_keypair` pins this.
pub const NULLIFIER_SECRET_LEN: usize = 31;
/// `spr_keypair::x25519::X25519_PUBKEY_LEN`. `key_lengths_match_spr_keypair` pins this.
pub const X25519_PUBLIC_KEY_LEN: usize = 33;

/// The Solana network the release serves.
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

impl std::str::FromStr for Network {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "devnet" => Ok(Self::Devnet),
            "mainnet" => Ok(Self::Mainnet),
            _ => Err("must be devnet or mainnet"),
        }
    }
}

/// Operation named in the App Proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum OperationKind {
    ServicePublicKeys,
    ServiceDecrypt,
}

impl OperationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServicePublicKeys => "ServicePublicKeys",
            Self::ServiceDecrypt => "ServiceDecrypt",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DecryptLabel {
    Transfer,
    RingDeposit,
}

impl DecryptLabel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Transfer => "Transfer",
            Self::RingDeposit => "RingDeposit",
        }
    }
}

/// Key schedule for one recipient ciphertext. The ciphertext bytes do not carry it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum KdfMode {
    /// HKDF-SHA256 and AES-256-CTR. This schedule is outside the proof.
    HkdfSha256Ctr,
}

impl KdfMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HkdfSha256Ctr => "HkdfSha256Ctr",
        }
    }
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
    /// The enclave's Boot Proof attestation timestamp.
    #[serde(rename = "timestampMs", with = "decimal_u64")]
    pub timestamp_ms: u64,
}

/// The plaintext of an `EncryptedRequest` to the decryption service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRequest {
    pub version: u8,
    #[serde(with = "hex")]
    pub request_id: [u8; SHA256_LEN],
    pub quorum_key_id: String,
    #[serde(with = "decimal_u64")]
    pub quorum_key_epoch: u64,
    #[serde(with = "hex")]
    pub client_response_public_key: Vec<u8>,
    pub operation: ServiceOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ServiceOperation {
    /// The service public keys of a base58 address.
    PublicKeys { address: String },
    /// Opens `items`; `signature` is the base58 `signer`'s, over [`decrypt_message`].
    ///
    /// Without `grant`, `signer` is the owner. With `grant`, `signer` is the
    /// grantee and the UTXOs opened are the grant owner's.
    Decrypt {
        signer: String,
        #[serde(with = "hex")]
        signature: [u8; ED25519_SIGNATURE_LEN],
        items: Vec<DecryptItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant: Option<Box<ViewGrant>>,
    },
}

/// A capability the owner signs locally. The grantee attaches it to `Decrypt`.
///
/// The enclave stores nothing. It accepts the grant while `now` is inside
/// `[not_before_ms, expiry_ms)` and that span is at most [`MAX_VIEW_GRANT_MS`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewGrant {
    pub owner: String,
    pub grantee: String,
    pub network: Network,
    pub quorum_key_id: String,
    #[serde(with = "decimal_u64")]
    pub quorum_key_epoch: u64,
    #[serde(with = "decimal_u64")]
    pub not_before_ms: u64,
    #[serde(with = "decimal_u64")]
    pub expiry_ms: u64,
    #[serde(with = "hex")]
    pub signature: [u8; ED25519_SIGNATURE_LEN],
}

impl ServiceOperation {
    pub fn kind(&self) -> OperationKind {
        match self {
            Self::PublicKeys { .. } => OperationKind::ServicePublicKeys,
            Self::Decrypt { .. } => OperationKind::ServiceDecrypt,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ServiceResult {
    PublicKeys {
        #[serde(with = "hex")]
        viewing_public_key: [u8; X25519_PUBLIC_KEY_LEN],
        #[serde(with = "hex")]
        nullifier_public_key: [u8; SHA256_LEN],
    },
    Decrypt(DecryptedOutputs),
}

/// Ordered plaintexts and the recipient's service nullifier secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct DecryptedOutputs {
    #[serde(with = "hex")]
    pub nullifier_secret: [u8; NULLIFIER_SECRET_LEN],
    #[serde(with = "hex")]
    pub plaintexts: Vec<Vec<u8>>,
}

impl std::fmt::Debug for DecryptedOutputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str("DecryptedOutputs(..)")
    }
}

mod canonical;

pub use canonical::*;
