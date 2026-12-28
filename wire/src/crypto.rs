//! Domain-separated SHA3-256 digests, SEC1 keys, and low-S P-256 signatures.

use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::PublicKey;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

use crate::constants::{
    RAW_P256_SIGNATURE_LEN, RESULT_DIGEST_DOMAIN, SEC1_COMPRESSED_LEN, SEC1_UNCOMPRESSED_LEN,
    SHA256_LEN, SHA3_256_LEN,
};
use crate::error::{ErrorCode, TvcError};

pub fn domain_separated_hash(domain: &[u8], payload: &[u8]) -> [u8; SHA3_256_LEN] {
    let mut hasher = Sha3_256::new();
    hasher.update(domain);
    hasher.update([0u8]);
    hasher.update(payload);
    hasher.finalize().into()
}

/// Digest of the encrypted result signed in the operation proof.
pub fn result_digest(encrypted_result: &[u8]) -> [u8; SHA3_256_LEN] {
    domain_separated_hash(RESULT_DIGEST_DOMAIN, encrypted_result)
}

/// What the launch argument `--request-key-hash` pins a release to.
pub fn request_key_hash(request_public_key: &[u8]) -> [u8; SHA3_256_LEN] {
    Sha3_256::digest(request_public_key).into()
}

pub fn parse_uncompressed_sec1(bytes: &[u8]) -> Result<PublicKey, TvcError> {
    if bytes.len() == SEC1_COMPRESSED_LEN && matches!(bytes[0], 0x02 | 0x03) {
        return Err(TvcError::new(ErrorCode::CompressedKeyRejected));
    }
    if bytes.len() != SEC1_UNCOMPRESSED_LEN || bytes[0] != 0x04 {
        return Err(TvcError::new(ErrorCode::InvalidPublicKey));
    }
    PublicKey::from_sec1_bytes(bytes).map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))
}

pub fn public_key_uncompressed(public: &PublicKey) -> [u8; SEC1_UNCOMPRESSED_LEN] {
    let point = public.to_encoded_point(false);
    let mut out = [0u8; SEC1_UNCOMPRESSED_LEN];
    out.copy_from_slice(point.as_bytes());
    out
}

/// Normalizes a 64-byte raw P-256 ECDSA signature `(r || s)` to low-S.
pub fn normalize_p256_low_s(raw: &[u8]) -> Result<[u8; RAW_P256_SIGNATURE_LEN], TvcError> {
    let signature =
        Signature::from_slice(raw).map_err(|_| TvcError::new(ErrorCode::InvalidSignature))?;
    Ok(signature
        .normalize_s()
        .unwrap_or(signature)
        .to_bytes()
        .into())
}

/// Sign `digest` with a prehash API. The digest MUST already be SHA-256(message).
pub fn sign_p256_prehash(
    secret: &[u8; SHA256_LEN],
    digest: &[u8; SHA256_LEN],
) -> Result<[u8; RAW_P256_SIGNATURE_LEN], TvcError> {
    let signing_key =
        SigningKey::from_slice(secret).map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))?;
    let signature: Signature = signing_key
        .sign_prehash(digest)
        .map_err(|_| TvcError::new(ErrorCode::InvalidSignature))?;
    Ok(signature
        .normalize_s()
        .unwrap_or(signature)
        .to_bytes()
        .into())
}

/// Verify a 64-byte raw low-S signature over an already hashed digest.
pub fn verify_p256_prehash(
    public_sec1: &[u8],
    digest: &[u8; SHA256_LEN],
    signature: &[u8],
) -> Result<(), TvcError> {
    let public = parse_uncompressed_sec1(public_sec1)?;
    if signature.len() != RAW_P256_SIGNATURE_LEN {
        let code = if signature.first() == Some(&0x30) {
            ErrorCode::DerSignatureRejected
        } else {
            ErrorCode::InvalidSignature
        };
        return Err(TvcError::new(code));
    }
    let signature =
        Signature::from_slice(signature).map_err(|_| TvcError::new(ErrorCode::InvalidSignature))?;
    if signature.normalize_s().is_some() {
        return Err(TvcError::new(ErrorCode::HighSSignature));
    }
    VerifyingKey::from(public)
        .verify_prehash(digest, &signature)
        .map_err(|_| TvcError::new(ErrorCode::InvalidSignature))
}

/// Hash-internally APIs receive the raw domain-separated message, not a digest.
pub fn sign_p256_message(
    secret: &[u8; SHA256_LEN],
    message: &[u8],
) -> Result<[u8; RAW_P256_SIGNATURE_LEN], TvcError> {
    let digest: [u8; SHA256_LEN] = Sha256::digest(message).into();
    sign_p256_prehash(secret, &digest)
}

pub fn verify_p256_message(
    public_sec1: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), TvcError> {
    let digest: [u8; SHA256_LEN] = Sha256::digest(message).into();
    verify_p256_prehash(public_sec1, &digest, signature)
}
