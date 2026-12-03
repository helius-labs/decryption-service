//! QOS P-256 request opening, response sealing, and low-S ephemeral App Proof signing.

use qos_p256::encrypt::P256EncryptPublic;
use qos_p256::P256Pair;
use spr_decryption_wire::constants::{
    API_VERSION, MAX_ENCRYPTED_RESPONSE_BYTES, SHA256_LEN, TVC_APP_PROOF_SCHEME,
};
use spr_decryption_wire::crypto::{normalize_p256_low_s, result_digest};
use spr_decryption_wire::encoding::{is_rfc8785, jcs_serialize, parse_strict_json};
use spr_decryption_wire::protocol::{
    parse_service_request, AppProof, EncryptedRequest, EncryptedResponse, OperationProofPayload,
    ServiceRequest, ServiceResult, SERVICE_PROOF_TYPE,
};
use zeroize::Zeroizing;

use crate::enclave::release::Release;
use crate::error::OperationError;

/// Opens a request's QOS envelope, verifies its plaintext is RFC 8785 canonical JSON,
/// and parses the inner [`ServiceRequest`].
pub(crate) fn open_envelope(
    release: &Release,
    quorum: &P256Pair,
    body: &[u8],
) -> Result<ServiceRequest, OperationError> {
    let body = std::str::from_utf8(body).map_err(|_| OperationError::Invalid)?;
    let encrypted: EncryptedRequest =
        parse_strict_json(body).map_err(|_| OperationError::Invalid)?;
    if encrypted.version != API_VERSION
        || encrypted.quorum_key_id != release.quorum_key_id
        || encrypted.quorum_key_epoch != release.quorum_key_epoch
    {
        return Err(OperationError::Invalid);
    }
    let plaintext = Zeroizing::new(
        quorum
            .decrypt(&encrypted.ciphertext)
            .map_err(|_| OperationError::Invalid)?,
    );
    let plaintext = std::str::from_utf8(&plaintext).map_err(|_| OperationError::Invalid)?;
    if !is_rfc8785(plaintext) {
        return Err(OperationError::Invalid);
    }
    parse_service_request(plaintext).map_err(|_| OperationError::Invalid)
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
    let plaintext = Zeroizing::new(jcs_serialize(result).map_err(|_| OperationError::Unavailable)?);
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
    jcs_serialize(&EncryptedResponse {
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
    normalize_p256_low_s(&raw)
        .map(|sig| sig.to_vec())
        .map_err(|_| OperationError::Unavailable)
}
