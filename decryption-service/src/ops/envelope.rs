//! Request opening, response sealing, and low-S ephemeral App Proof signing.

use bytes::Bytes;
use qos_p256::P256Pair;
use serde_json::value::RawValue;
use spr_decryption_wire::constants::{
    MAX_ENCRYPTED_RESPONSE_BYTES, SHA256_LEN, TVC_APP_PROOF_SCHEME,
};
use spr_decryption_wire::crypto::{normalize_p256_low_s, result_digest};
use spr_decryption_wire::encoding::parse_strict_struct;
use spr_decryption_wire::frame::{frame_len, FrameDomain, FramePublicKey, FrameSecretKey};
use spr_decryption_wire::protocol::{
    parse_canonical_service_request, write_app_proof_jcs, write_encrypted_response_jcs,
    write_operation_proof_payload_jcs, write_request_key_proof_payload_jcs,
    write_service_result_jcs, AppProof, EncryptedRequest, EncryptedResponse, OperationProofPayload,
    RequestKeyProofPayload, ServiceRequest, ServiceResult, REQUEST_KEY_PROOF_TYPE,
    SERVICE_PROOF_TYPE,
};
use zeroize::Zeroizing;

use crate::error::OperationError;

/// Opens a request's encrypted frame, verifies its plaintext is RFC 8785 canonical JSON,
/// and returns the inner [`ServiceRequest`] alongside its canonical request digest.
pub(crate) fn open_envelope(
    request_key: &FrameSecretKey,
    body: &[u8],
) -> Result<(ServiceRequest, [u8; SHA256_LEN]), OperationError> {
    let body = std::str::from_utf8(body).map_err(|_| OperationError::Invalid)?;
    let encrypted: EncryptedRequest =
        parse_strict_struct(body).map_err(|_| OperationError::Invalid)?;
    let plaintext = request_key
        .open(FrameDomain::Request, &encrypted.ciphertext)
        .ok_or(OperationError::Invalid)?;
    let plaintext = std::str::from_utf8(&plaintext).map_err(|_| OperationError::Invalid)?;
    parse_canonical_service_request(plaintext).map_err(|_| OperationError::Invalid)
}

/// Seals `result` to the client's response key and signs the App Proof with the
/// replica's ephemeral key (normalized to low-S P-256). The proof repeats the Boot
/// Proof's `attestation_timestamp_ms`.
pub(crate) fn seal_response(
    ephemeral: &P256Pair,
    attestation_timestamp_ms: u64,
    request: &ServiceRequest,
    request_digest: [u8; SHA256_LEN],
    response_key: &FramePublicKey,
    result: &ServiceResult,
) -> Result<String, OperationError> {
    let result_capacity = match result {
        ServiceResult::EncryptionKeys(issued) => 128 + issued.keys.len() * 176,
        ServiceResult::Export(_) => 128,
        ServiceResult::Decrypt(outputs) => {
            128 + outputs
                .plaintexts
                .iter()
                .map(|p| p.len() * 2 + 3)
                .sum::<usize>()
        }
    };
    // Large enough that the buffer never grows, which would leave an unwiped copy behind.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(result_capacity));
    write_service_result_jcs(&mut *plaintext, result).map_err(|_| OperationError::Unavailable)?;
    if frame_len(plaintext.len()) as u64 > MAX_ENCRYPTED_RESPONSE_BYTES {
        return Err(OperationError::Unavailable);
    }
    let encrypted_result = response_key
        .seal(FrameDomain::Response, &plaintext)
        .map_err(|_| OperationError::Unavailable)?;

    let proof_payload_struct = OperationProofPayload {
        r#type: SERVICE_PROOF_TYPE.to_owned(),
        request_digest,
        result_digest: result_digest(&encrypted_result),
        operation: request.operation.kind(),
        timestamp_ms: attestation_timestamp_ms,
    };
    let mut proof_payload_buf = Vec::with_capacity(352);
    write_operation_proof_payload_jcs(&mut proof_payload_buf, &proof_payload_struct)
        .map_err(|_| OperationError::Unavailable)?;
    let response = EncryptedResponse {
        encrypted_result,
        tvc_app_proof: app_proof(ephemeral, proof_payload_buf)?,
    };
    let mut out = Vec::with_capacity(
        response.encrypted_result.len() * 2 + response.tvc_app_proof.proof_payload.len() + 448,
    );
    write_encrypted_response_jcs(&mut out, &response).map_err(|_| OperationError::Unavailable)?;
    String::from_utf8(out).map_err(|_| OperationError::Unavailable)
}

/// The whole answer of the request-key route: the request public key under an App Proof, beside
/// the Boot Proof. Signed once at boot, so asking for it costs the replica nothing.
pub(crate) fn request_key_answer(
    ephemeral: &P256Pair,
    attestation_timestamp_ms: u64,
    request_key: &FramePublicKey,
    boot_proof: &RawValue,
) -> Result<Bytes, OperationError> {
    let payload = RequestKeyProofPayload {
        r#type: REQUEST_KEY_PROOF_TYPE.to_owned(),
        request_public_key: request_key.to_bytes(),
        timestamp_ms: attestation_timestamp_ms,
    };
    let mut payload_json = Vec::new();
    write_request_key_proof_payload_jcs(&mut payload_json, &payload)
        .map_err(|_| OperationError::Unavailable)?;
    let mut out = br#"{"appProof":"#.to_vec();
    write_app_proof_jcs(&mut out, &app_proof(ephemeral, payload_json)?)
        .map_err(|_| OperationError::Unavailable)?;
    out.extend_from_slice(br#","bootProof":"#);
    out.extend_from_slice(boot_proof.get().as_bytes());
    out.push(b'}');
    Ok(out.into())
}

fn app_proof(ephemeral: &P256Pair, payload_json: Vec<u8>) -> Result<AppProof, OperationError> {
    let signature = sign_ephemeral_low_s(ephemeral, &payload_json)?;
    Ok(AppProof {
        scheme: TVC_APP_PROOF_SCHEME.to_owned(),
        public_key: ephemeral.public_key().to_bytes(),
        proof_payload: String::from_utf8(payload_json).map_err(|_| OperationError::Unavailable)?,
        signature,
    })
}

/// Signs `message` with `ephemeral` and normalizes the ECDSA `s` value to low-S.
pub(crate) fn sign_ephemeral_low_s(
    ephemeral: &P256Pair,
    message: &[u8],
) -> Result<Vec<u8>, OperationError> {
    let raw = ephemeral
        .sign(message)
        .map_err(|_| OperationError::Unavailable)?;
    normalize_p256_low_s(&raw)
        .map(|sig| sig.to_vec())
        .map_err(|_| OperationError::Unavailable)
}
