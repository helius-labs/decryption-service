//! QOS P-256 request opening, response sealing, and low-S ephemeral App Proof signing.

use p256::ecdsa::Signature;
use qos_p256::encrypt::P256EncryptPublic;
use qos_p256::P256Pair;
use spr_decryption_wire::constants::{
    API_VERSION, MAX_ENCRYPTED_RESPONSE_BYTES, SHA256_LEN, TVC_APP_PROOF_SCHEME,
};
use spr_decryption_wire::decryption_service::{
    jcs_serialize_service_result, ServiceRequest, ServiceResult, SERVICE_PROOF_TYPE,
};
use spr_decryption_wire::digest::result_digest;
use spr_decryption_wire::encoding::{jcs_serialize, parse_strict_canonical_value};
use spr_decryption_wire::types::{
    jcs_serialize_encrypted_response, parse_encrypted_request, AppProof, EncryptedResponse,
    OperationProofPayload, ServiceInfo,
};
use zeroize::Zeroizing;

use crate::error::OperationError;

/// Opens a request's QOS envelope, validates RFC 8785 canonical JSON in one pass,
/// and returns the parsed JSON value along with the canonical plaintext byte length.
pub(crate) fn open_envelope_canonical(
    info: &ServiceInfo,
    quorum: &P256Pair,
    body: &[u8],
) -> Result<(serde_json::Value, usize), OperationError> {
    let body = std::str::from_utf8(body).map_err(|_| OperationError::Invalid)?;
    let encrypted = parse_encrypted_request(body).map_err(|_| OperationError::Invalid)?;
    if encrypted.version != API_VERSION
        || encrypted.quorum_key_id != info.quorum_key_id
        || encrypted.quorum_key_epoch != info.quorum_key_epoch
    {
        return Err(OperationError::Invalid);
    }
    let plaintext = Zeroizing::new(
        quorum
            .decrypt(&encrypted.ciphertext)
            .map_err(|_| OperationError::Invalid)?,
    );
    let plaintext = std::str::from_utf8(&plaintext).map_err(|_| OperationError::Invalid)?;
    let plaintext_len = plaintext.len();
    let value = parse_strict_canonical_value(plaintext).map_err(|_| OperationError::Invalid)?;
    Ok((value, plaintext_len))
}

/// Seals `result` to the client's response key and signs the App Proof with the
/// replica's ephemeral key (normalized to low-S P-256).
pub(crate) fn seal_response(
    ephemeral: &P256Pair,
    request: &ServiceRequest,
    request_digest: [u8; SHA256_LEN],
    response_key: &P256EncryptPublic,
    result: &ServiceResult,
) -> Result<String, OperationError> {
    let plaintext = Zeroizing::new(jcs_serialize_service_result(result));
    let encrypted_result = response_key
        .encrypt(plaintext.as_bytes())
        .map_err(|_| OperationError::Unavailable)?;
    if encrypted_result.len() as u64 > MAX_ENCRYPTED_RESPONSE_BYTES {
        return Err(OperationError::Unavailable);
    }

    let proof_payload = jcs_serialize(&OperationProofPayload {
        r#type: SERVICE_PROOF_TYPE.to_owned(),
        version: API_VERSION,
        request_id: request.request_id,
        request_digest,
        result_digest: result_digest(&encrypted_result),
        operation: request.operation.kind(),
    })
    .map_err(|_| OperationError::Unavailable)?;
    let signature = sign_ephemeral_low_s(ephemeral, proof_payload.as_bytes())?;
    jcs_serialize_encrypted_response(&EncryptedResponse {
        version: API_VERSION,
        request_id: request.request_id,
        encrypted_result,
        tvc_app_proof: AppProof {
            scheme: TVC_APP_PROOF_SCHEME.to_owned(),
            public_key: ephemeral.public_key().to_bytes(),
            proof_payload,
            signature,
        },
    })
    .map_err(|_| OperationError::Unavailable)
}

/// Signs `message` with `ephemeral` and normalizes the ECDSA `s` value to low-S.
pub(crate) fn sign_ephemeral_low_s(
    ephemeral: &P256Pair,
    message: &[u8],
) -> Result<Vec<u8>, OperationError> {
    let raw = ephemeral
        .sign(message)
        .map_err(|_| OperationError::Unavailable)?;
    let signature = Signature::from_slice(&raw).map_err(|_| OperationError::Unavailable)?;
    Ok(signature.normalize_s().to_bytes().to_vec())
}
