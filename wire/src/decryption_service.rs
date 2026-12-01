//! The decryption service: requests, results and the messages an owner signs.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::body_limit::{ensure_within_body, ensure_within_body_len};
use crate::constants::SHA256_LEN;
use crate::digest::domain_separated_hash;
use crate::encoding::{
    self, canonicalize_json_value, canonicalize_json_value_with_capacity, decimal_u64,
    encode_lower_hex, hex,
};
use crate::error::{ErrorCode, TvcError};
use crate::types::{DecryptItem, Network, OperationKind};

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

const OFFCHAIN_MESSAGE_MAGIC: &[u8; 16] = b"\xffsolana offchain";
const OFFCHAIN_VERSION_V0: u8 = 0;
const OFFCHAIN_FORMAT_UTF8: u8 = 0;
const OFFCHAIN_SIGNER_COUNT: u8 = 1;
/// Solana off-chain message v0 prefix: magic, version, domain, format, signer count, signer, length.
const OFFCHAIN_HEADER_LEN: usize =
    OFFCHAIN_MESSAGE_MAGIC.len() + 1 + SHA256_LEN + 1 + 1 + ADDRESS_LEN + size_of::<u16>();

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
    /// grantee and the notes opened are the grant owner's.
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
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DecryptedOutputs(..)")
    }
}

pub fn parse_service_request(json: &str) -> Result<ServiceRequest, TvcError> {
    ensure_within_body(json)?;
    encoding::parse_strict_json(json)
}

/// Parse a `ServiceRequest` and compute [`service_request_digest`] from an already
/// RFC-8785-validated JSON `Value` in a single pass, avoiding re-parsing and re-building
/// an intermediate `Value` tree.
pub fn parse_service_request_and_digest_from_canonical(
    mut value: serde_json::Value,
    plaintext_len: usize,
) -> Result<(ServiceRequest, [u8; SHA256_LEN]), TvcError> {
    ensure_within_body_len(plaintext_len)?;

    let digest = if let Some(operation) = value
        .get_mut("operation")
        .and_then(|operation| operation.as_object_mut())
    {
        let removed_sig = operation.remove("signature");
        let removed_null_grant = match operation.get("grant") {
            Some(serde_json::Value::Null) => operation.remove("grant"),
            _ => None,
        };
        let canonical = canonicalize_json_value_with_capacity(&value, plaintext_len)?;
        let digest = domain_separated_hash(SERVICE_REQUEST_DIGEST_DOMAIN, canonical.as_bytes());
        if let Some(operation) = value
            .get_mut("operation")
            .and_then(|operation| operation.as_object_mut())
        {
            if let Some(sig) = removed_sig {
                operation.insert("signature".to_owned(), sig);
            }
            if let Some(grant) = removed_null_grant {
                operation.insert("grant".to_owned(), grant);
            }
        }
        Some(digest)
    } else {
        None
    };

    let request: ServiceRequest = encoding::from_strict_value(value)?;
    let digest = match digest {
        Some(digest) => digest,
        None => service_request_digest(&request)?,
    };
    Ok((request, digest))
}

/// Serialize a [`ServiceResult`] directly into RFC 8785 canonical JSON without
/// constructing an intermediate `serde_json::Value` DOM tree.
pub fn jcs_serialize_service_result(result: &ServiceResult) -> String {
    fn push_hex(out: &mut String, bytes: &[u8]) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }

    match result {
        ServiceResult::PublicKeys {
            viewing_public_key,
            nullifier_public_key,
        } => {
            // Alphabetical keys: nullifier_public_key, type, viewing_public_key
            let mut out = String::with_capacity(200);
            out.push_str("{\"nullifier_public_key\":\"");
            push_hex(&mut out, nullifier_public_key);
            out.push_str("\",\"type\":\"PublicKeys\",\"viewing_public_key\":\"");
            push_hex(&mut out, viewing_public_key);
            out.push_str("\"}");
            out
        }
        ServiceResult::Decrypt(outputs) => {
            // Alphabetical keys: nullifier_secret, plaintexts, type
            let hex_bytes: usize = outputs.plaintexts.iter().map(|v| v.len() * 2 + 3).sum();
            let mut out = String::with_capacity(128 + hex_bytes);
            out.push_str("{\"nullifier_secret\":\"");
            push_hex(&mut out, &outputs.nullifier_secret);
            out.push_str("\",\"plaintexts\":[");
            for (i, item) in outputs.plaintexts.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                push_hex(&mut out, item);
                out.push('"');
            }
            out.push_str("],\"type\":\"Decrypt\"}");
            out
        }
    }
}

/// `H(SERVICE_REQUEST_DIGEST_DOMAIN, JCS(request))`, without a `Decrypt`'s signature.
pub fn service_request_digest(request: &ServiceRequest) -> Result<[u8; SHA256_LEN], TvcError> {
    let mut value = encoding::to_canonical_value(request)?;
    value
        .get_mut("operation")
        .and_then(|operation| operation.as_object_mut())
        .ok_or_else(|| TvcError::new(ErrorCode::InvalidCanonicalJson))?
        .remove("signature");
    let canonical = canonicalize_json_value(&value)?;
    Ok(domain_separated_hash(
        SERVICE_REQUEST_DIGEST_DOMAIN,
        canonical.as_bytes(),
    ))
}

/// What an owner signs for one `Decrypt`: a Solana off-chain message v0 with one signer.
pub fn decrypt_message(
    signer: &[u8; ADDRESS_LEN],
    network: Network,
    request_digest: &[u8; SHA256_LEN],
) -> Vec<u8> {
    let payload = format!(
        "{DECRYPT_LABEL}/{network}/{}",
        encode_lower_hex(request_digest)
    );
    offchain_message(DECRYPT_LABEL, signer, &payload)
}

/// `H(VIEW_GRANT_DIGEST_DOMAIN, JCS(grant))`, without the owner's signature.
pub fn view_grant_digest(grant: &ViewGrant) -> Result<[u8; SHA256_LEN], TvcError> {
    let mut value = encoding::to_canonical_value(grant)?;
    value
        .as_object_mut()
        .ok_or_else(|| TvcError::new(ErrorCode::InvalidCanonicalJson))?
        .remove("signature");
    let canonical = canonicalize_json_value(&value)?;
    Ok(domain_separated_hash(
        VIEW_GRANT_DIGEST_DOMAIN,
        canonical.as_bytes(),
    ))
}

/// What the owner signs for a view grant: a Solana off-chain message v0 with one signer.
pub fn view_grant_message(owner: &[u8; ADDRESS_LEN], grant_digest: &[u8; SHA256_LEN]) -> Vec<u8> {
    let payload = format!("{VIEW_GRANT_LABEL}/{}", encode_lower_hex(grant_digest));
    offchain_message(VIEW_GRANT_LABEL, owner, &payload)
}

/// Accept `now_ms` inside `[not_before_ms, expiry_ms)` when the span is at most [`MAX_VIEW_GRANT_MS`].
pub fn accept_view_grant_window(
    not_before_ms: u64,
    expiry_ms: u64,
    now_ms: u64,
) -> Result<(), TvcError> {
    let Some(span) = expiry_ms.checked_sub(not_before_ms) else {
        return Err(TvcError::new(ErrorCode::ExpiredRequest));
    };
    if span == 0 || span > MAX_VIEW_GRANT_MS || now_ms < not_before_ms || now_ms >= expiry_ms {
        return Err(TvcError::new(ErrorCode::ExpiredRequest));
    }
    Ok(())
}

fn offchain_message(label: &str, signer: &[u8; ADDRESS_LEN], payload: &str) -> Vec<u8> {
    let length = u16::try_from(payload.len()).expect("the payload is short");
    let mut message = Vec::with_capacity(OFFCHAIN_HEADER_LEN + payload.len());
    message.extend_from_slice(OFFCHAIN_MESSAGE_MAGIC);
    message.push(OFFCHAIN_VERSION_V0);
    message.extend_from_slice(&Sha256::digest(label.as_bytes()));
    message.push(OFFCHAIN_FORMAT_UTF8);
    message.push(OFFCHAIN_SIGNER_COUNT);
    message.extend_from_slice(signer);
    message.extend_from_slice(&length.to_le_bytes());
    message.extend_from_slice(payload.as_bytes());
    message
}

#[cfg(test)]
mod single_pass_tests {
    use super::*;
    use crate::encoding::{jcs_serialize, parse_strict_canonical_value};
    use crate::types::{
        jcs_serialize_encrypted_response, AppProof, DecryptLabel, EncryptedResponse, KdfMode,
    };

    fn sample_item(slot: u64) -> DecryptItem {
        DecryptItem {
            ciphertext: vec![0xab, 0xcd, 0x01],
            ephemeral_viewing_public_key: vec![0x11; 32],
            salt: vec![0x22; 16],
            slot_index: slot,
            label: DecryptLabel::Transfer,
            kdf: KdfMode::HkdfSha256Ctr,
        }
    }

    fn assert_single_pass_matches(json: &str) {
        let value = parse_strict_canonical_value(json).expect("valid canonical JSON");
        let (fast_req, fast_digest) =
            parse_service_request_and_digest_from_canonical(value, json.len())
                .expect("single-pass parse");
        let ref_req = parse_service_request(json).expect("reference parse");
        let ref_digest = service_request_digest(&ref_req).expect("reference digest");
        assert_eq!(fast_req, ref_req);
        assert_eq!(fast_digest, ref_digest);
    }

    #[test]
    fn single_pass_request_and_digest_match_reference() {
        let pk_req = ServiceRequest {
            version: 1,
            request_id: [0x01; 32],
            quorum_key_id: "key-1".to_owned(),
            quorum_key_epoch: 1,
            client_response_public_key: vec![0x02; 33],
            operation: ServiceOperation::PublicKeys {
                address: "11111111111111111111111111111111".to_owned(),
            },
        };
        assert_single_pass_matches(&jcs_serialize(&pk_req).unwrap());

        let decrypt_no_grant = ServiceRequest {
            version: 1,
            request_id: [0x03; 32],
            quorum_key_id: "key-1".to_owned(),
            quorum_key_epoch: 1,
            client_response_public_key: vec![0x04; 33],
            operation: ServiceOperation::Decrypt {
                signer: "11111111111111111111111111111111".to_owned(),
                signature: [0x55; 64],
                items: vec![sample_item(0), sample_item(1)],
                grant: None,
            },
        };
        assert_single_pass_matches(&jcs_serialize(&decrypt_no_grant).unwrap());

        // Explicit `"grant":null` must also hash identically to `service_request_digest`.
        let mut with_null_grant = encoding::to_canonical_value(&decrypt_no_grant).unwrap();
        with_null_grant["operation"]
            .as_object_mut()
            .unwrap()
            .insert("grant".to_owned(), serde_json::Value::Null);
        let null_grant_json = canonicalize_json_value(&with_null_grant).unwrap();
        assert_single_pass_matches(&null_grant_json);

        let decrypt_with_grant = ServiceRequest {
            version: 1,
            request_id: [0x05; 32],
            quorum_key_id: "key-1".to_owned(),
            quorum_key_epoch: 2,
            client_response_public_key: vec![0x06; 33],
            operation: ServiceOperation::Decrypt {
                signer: "11111111111111111111111111111111".to_owned(),
                signature: [0x77; 64],
                items: vec![sample_item(0)],
                grant: Some(Box::new(ViewGrant {
                    owner: "11111111111111111111111111111111".to_owned(),
                    grantee: "11111111111111111111111111111111".to_owned(),
                    network: Network::Devnet,
                    quorum_key_id: "key-1".to_owned(),
                    quorum_key_epoch: 2,
                    not_before_ms: 1_000,
                    expiry_ms: 2_000,
                    signature: [0x88; 64],
                })),
            },
        };
        assert_single_pass_matches(&jcs_serialize(&decrypt_with_grant).unwrap());
    }

    #[test]
    fn direct_jcs_serializers_match_reference() {
        let pk_res = ServiceResult::PublicKeys {
            viewing_public_key: [0xaa; 33],
            nullifier_public_key: [0xbb; 32],
        };
        assert_eq!(
            jcs_serialize_service_result(&pk_res),
            jcs_serialize(&pk_res).unwrap()
        );

        let dec_res = ServiceResult::Decrypt(DecryptedOutputs {
            nullifier_secret: [0xcc; 31],
            plaintexts: vec![vec![], vec![0x00, 0x0f, 0xff]],
        });
        assert_eq!(
            jcs_serialize_service_result(&dec_res),
            jcs_serialize(&dec_res).unwrap()
        );

        let enc_resp = EncryptedResponse {
            version: 1,
            request_id: [0xdd; 32],
            encrypted_result: vec![0x01, 0x23, 0x45, 0xef],
            tvc_app_proof: AppProof {
                scheme: "spr.decryption_service.app_proof.v1".to_owned(),
                public_key: vec![0x02; 33],
                proof_payload: "{\"a\":\"b\",\"c\":1}".to_owned(),
                signature: vec![0x99; 64],
            },
        };
        assert_eq!(
            jcs_serialize_encrypted_response(&enc_resp).unwrap(),
            jcs_serialize(&enc_resp).unwrap()
        );
    }
}
