//! Encrypted operations, decryption requests and results, and view grants.

use std::fmt::{Display, Formatter, Result as FmtResult};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::SHA256_LEN;
use crate::encoding::{decimal_u64, hex};
use crate::error::{ErrorCode, TvcError};
use crate::keys::{USER_SEED_LEN, UTXO_KEY_LEN};

pub const SERVICE_PROOF_TYPE: &str = "spr.decryption_service.v1";
pub const REQUEST_KEY_PROOF_TYPE: &str = "spr.decryption_service.request_key.v1";
pub const SERVICE_REQUEST_DIGEST_DOMAIN: &[u8] = b"SPR_DECRYPTION_SERVICE_REQUEST_V1";

/// Label of the message that authorizes a `Decrypt`.
pub const DECRYPT_LABEL: &str = "TSPP/decryption-service/decrypt/v1";
/// Label of the message that authorizes an `Export`.
pub const EXPORT_LABEL: &str = "TSPP/decryption-service/export/v1";
/// Label of the message that authorizes a view grant.
pub const VIEW_GRANT_LABEL: &str = "TSPP/decryption-service/view-grant/v1";
pub const VIEW_GRANT_DIGEST_DOMAIN: &[u8] = b"SPR_DECRYPTION_SERVICE_VIEW_GRANT_V1";
/// Longest accepted view-grant window. The enclave stores nothing, so expiry is the only revocation.
pub const MAX_VIEW_GRANT_MS: u64 = 30 * 60 * 1000;

pub const ADDRESS_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// The scheme byte in front of an Ed25519 signature, numbered as in SIMD-0759.
pub const ED25519_SCHEME: u8 = 0x00;
/// A scheme byte and the signature. Ed25519 is the only scheme the enclave accepts.
pub const OWNER_SIGNATURE_LEN: usize = 1 + ED25519_SIGNATURE_LEN;
/// `spr_keypair::constants::BLINDING_LEN`. `key_lengths_match_spr_keypair` pins this.
pub const NULLIFIER_SECRET_LEN: usize = 31;
/// `spr_keypair::constants::SALT_LEN`. `key_lengths_match_spr_keypair` pins this.
pub const SALT_LEN: usize = 16;
/// The sender's owner tag, or an anonymous output's view tag.
pub const TAG_LEN: usize = 32;
/// Most recipients of one `EncryptionKeys`.
pub const MAX_KEY_RECIPIENTS: usize = 16;

/// `ED25519_SCHEME || signature`, as `Decrypt`, `Export` and [`ViewGrant`] carry it.
pub fn encode_ed25519_signature(signature: &[u8; ED25519_SIGNATURE_LEN]) -> Vec<u8> {
    [&[ED25519_SCHEME], signature.as_slice()].concat()
}

/// The Ed25519 signature of a scheme-prefixed one. Any other scheme or length is refused.
pub fn decode_ed25519_signature(
    signature: &[u8],
) -> Result<&[u8; ED25519_SIGNATURE_LEN], TvcError> {
    match signature.split_first() {
        Some((&ED25519_SCHEME, rest)) => rest.try_into().ok(),
        _ => None,
    }
    .ok_or(TvcError::new(ErrorCode::InvalidSignature))
}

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
    ServiceEncryptionKeys,
    ServiceDecrypt,
    ServiceExport,
}

impl OperationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServiceEncryptionKeys => "ServiceEncryptionKeys",
            Self::ServiceDecrypt => "ServiceDecrypt",
            Self::ServiceExport => "ServiceExport",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DecryptLabel {
    Transfer,
}

impl DecryptLabel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Transfer => "Transfer",
        }
    }
}

/// One ciphertext to open with the key the enclave issued for it. The client decodes the output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecryptItem {
    /// Without the tag that precedes it in a confidential output.
    #[serde(with = "hex")]
    pub ciphertext: Vec<u8>,
    /// The tag the UTXO key was requested with.
    #[serde(with = "hex")]
    pub tag: [u8; TAG_LEN],
    /// The transaction's salt.
    #[serde(with = "hex")]
    pub salt: Vec<u8>,
    #[serde(with = "decimal_u64")]
    pub slot_index: u64,
    pub label: DecryptLabel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedRequest {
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
    #[serde(with = "hex")]
    pub encrypted_result: Vec<u8>,
    pub tvc_app_proof: AppProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationProofPayload {
    pub r#type: String,
    #[serde(with = "hex")]
    pub request_digest: [u8; SHA256_LEN],
    #[serde(with = "hex")]
    pub result_digest: [u8; SHA256_LEN],
    pub operation: OperationKind,
    /// The enclave's Boot Proof attestation timestamp.
    #[serde(rename = "timestampMs", with = "decimal_u64")]
    pub timestamp_ms: u64,
}

/// What a replica signs once at boot, so an operator can pin the request key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestKeyProofPayload {
    pub r#type: String,
    #[serde(with = "hex")]
    pub request_public_key: Vec<u8>,
    /// The enclave's Boot Proof attestation timestamp.
    #[serde(rename = "timestampMs", with = "decimal_u64")]
    pub timestamp_ms: u64,
}

/// The plaintext of an `EncryptedRequest` to the decryption service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRequest {
    pub version: u8,
    /// ML-KEM-1024 encapsulation key, fresh for each request.
    #[serde(with = "hex")]
    pub client_response_public_key: Vec<u8>,
    pub operation: ServiceOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ServiceOperation {
    /// One UTXO key per recipient, under a salt the enclave draws for this request.
    EncryptionKeys { recipients: Vec<KeyRecipient> },
    /// Opens `items`; `signature` is the base58 `signer`'s, over [`decrypt_message`].
    ///
    /// Without `grant`, `signer` is the owner. With `grant`, `signer` is the
    /// grantee and the UTXOs opened are the grant owner's.
    Decrypt {
        signer: String,
        #[serde(with = "hex")]
        signature: Vec<u8>,
        items: Vec<DecryptItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant: Option<Box<ViewGrant>>,
    },
    /// The user seed of the base58 `owner`; `signature` is the owner's, over [`export_message`].
    Export {
        owner: String,
        #[serde(with = "hex")]
        signature: Vec<u8>,
    },
}

/// A base58 address to send to, and the tag the sender publishes with the output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRecipient {
    pub address: String,
    #[serde(with = "hex")]
    pub tag: [u8; TAG_LEN],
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
    #[serde(with = "decimal_u64")]
    pub not_before_ms: u64,
    #[serde(with = "decimal_u64")]
    pub expiry_ms: u64,
    #[serde(with = "hex")]
    pub signature: Vec<u8>,
}

impl ServiceOperation {
    pub fn kind(&self) -> OperationKind {
        match self {
            Self::EncryptionKeys { .. } => OperationKind::ServiceEncryptionKeys,
            Self::Decrypt { .. } => OperationKind::ServiceDecrypt,
            Self::Export { .. } => OperationKind::ServiceExport,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ServiceResult {
    EncryptionKeys(IssuedKeys),
    Decrypt(DecryptedOutputs),
    Export(ExportedSeed),
}

/// The keys of one send. `keys` is in the order of the request's recipients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedKeys {
    /// Published as the transaction's salt.
    #[serde(with = "hex")]
    pub salt: [u8; SALT_LEN],
    pub keys: Vec<RecipientKeys>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct RecipientKeys {
    #[serde(with = "hex")]
    pub utxo_key: [u8; UTXO_KEY_LEN],
    #[serde(with = "hex")]
    pub nullifier_public_key: [u8; SHA256_LEN],
}

impl std::fmt::Debug for RecipientKeys {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str("RecipientKeys(..)")
    }
}

/// The owner's user seed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ExportedSeed {
    #[serde(with = "hex")]
    pub user_seed: [u8; USER_SEED_LEN],
}

impl std::fmt::Debug for ExportedSeed {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str("ExportedSeed(..)")
    }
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
