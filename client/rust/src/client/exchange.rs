use base64::Engine;
use serde::Deserialize;
use spr_decryption_wire::constants::{
    API_VERSION, MAX_ENCRYPTED_REQUEST_BYTES, MAX_ENCRYPTED_RESPONSE_BYTES, SHA256_LEN,
};
use spr_decryption_wire::crypto::result_digest;
use spr_decryption_wire::encoding::{decode_lower_hex_array, parse_strict_struct};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::frame::{FrameDomain, FramePublicKey, FrameSecretKey};
use spr_decryption_wire::protocol::{
    decrypt_message, encode_ed25519_signature, encrypted_request_http_len, export_message,
    parse_canonical_operation_proof_payload, parse_canonical_service_result,
    service_request_ref_digest_and_signed_len, write_encrypted_request_jcs,
    write_service_request_ref_jcs, AppProof, DecryptItem, DecryptedOutputs, EncryptedRequest,
    EncryptedResponse, IssuedKeys, KeyRecipient, Network, OperationKind, ServiceOperationRef,
    ServiceRequestRef, ServiceResult, ViewGrant, ADDRESS_LEN, SERVICE_PROOF_TYPE,
};

use super::keys::grant_owner;
use crate::attestation::BootProof;
use crate::connection::{join, Session, Transport};
use crate::{ClientError, OwnerSigner, UserSeed};

/// Builds what an owner signs for one operation.
type Message = fn(&[u8; ADDRESS_LEN], Network, &[u8; SHA256_LEN]) -> Vec<u8>;

/// The encrypted result in hex, with room for the proofs around it.
const RESPONSE_HTTP_LIMIT: usize = MAX_ENCRYPTED_RESPONSE_BYTES as usize * 2 + 65_536 + 512 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct ExchangeClient<'a> {
    pub(crate) session: &'a Session,
    pub(crate) transport: &'a dyn Transport,
    /// Sent as `x-api-key`. `None` posts straight to an enclave, which takes none.
    pub(crate) api_key: Option<&'a str>,
}

/// One key per recipient, under the salt the enclave drew for this request.
pub(crate) fn fetch_encryption_keys(
    client: ExchangeClient<'_>,
    recipients: &[KeyRecipient],
) -> Result<(IssuedKeys, [u8; SHA256_LEN]), ClientError> {
    let operation = ServiceOperationRef::EncryptionKeys { recipients };
    match exchange(client, operation, None)? {
        (ServiceResult::EncryptionKeys(issued), manifest_hash)
            if issued.keys.len() == recipients.len() =>
        {
            Ok((issued, manifest_hash))
        }
        _ => Err(TvcError::new(ErrorCode::ReplyBindingMismatch).into()),
    }
}

pub(super) fn export_user_seed(
    client: ExchangeClient<'_>,
    owner: &dyn OwnerSigner,
) -> Result<UserSeed, ClientError> {
    let address = bs58::encode(owner.pubkey()).into_string();
    let operation = ServiceOperationRef::Export {
        owner: &address,
        signature: None,
    };
    match exchange(client, operation, Some(owner))?.0 {
        ServiceResult::Export(exported) => Ok(UserSeed::from_bytes(&exported.user_seed)),
        _ => Err(TvcError::new(ErrorCode::ReplyBindingMismatch).into()),
    }
}

pub(super) fn decrypt_items_with(
    client: ExchangeClient<'_>,
    signer: &dyn OwnerSigner,
    items: &[DecryptItem],
    grant: Option<&ViewGrant>,
) -> Result<DecryptedOutputs, ClientError> {
    if let Some(grant) = grant {
        grant_owner(
            signer,
            grant,
            client.session.trust(),
            client.session.now_ms(),
        )?;
    }
    let signer_address = bs58::encode(signer.pubkey()).into_string();
    let operation = ServiceOperationRef::Decrypt {
        signer: &signer_address,
        signature: None,
        items,
        grant,
    };
    match exchange(client, operation, Some(signer))?.0 {
        ServiceResult::Decrypt(outputs) => Ok(outputs),
        _ => Err(TvcError::new(ErrorCode::ReplyBindingMismatch).into()),
    }
}

fn seal_request(inner: &[u8], request_public_key: &[u8]) -> Result<String, ClientError> {
    let ciphertext =
        FramePublicKey::from_bytes(request_public_key)?.seal(FrameDomain::Request, inner)?;
    let encrypted = EncryptedRequest { ciphertext };
    let mut out = Vec::with_capacity(encrypted.ciphertext.len() * 2 + 32);
    write_encrypted_request_jcs(&mut out, &encrypted)?;
    String::from_utf8(out).map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson).into())
}

fn open_service_result(
    response_key: &FrameSecretKey,
    encrypted_result: &[u8],
) -> Result<ServiceResult, ClientError> {
    let plaintext = response_key
        .open(FrameDomain::Response, encrypted_result)
        .ok_or(ClientError::InvalidEnvelope)?;
    let plaintext = std::str::from_utf8(&plaintext)
        .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
    Ok(parse_canonical_service_result(plaintext)?)
}

fn bind_operation_proof(
    proof: &AppProof,
    request_digest: &[u8; SHA256_LEN],
    encrypted_result: &[u8],
    operation: OperationKind,
) -> Result<(), ClientError> {
    let payload = parse_canonical_operation_proof_payload(&proof.proof_payload).map_err(|err| {
        if err.code == ErrorCode::InvalidCanonicalJson {
            TvcError::new(ErrorCode::TurnkeyEvidenceInvalid)
        } else {
            err
        }
    })?;
    if payload.r#type != SERVICE_PROOF_TYPE
        || payload.request_digest != *request_digest
        || payload.result_digest != result_digest(encrypted_result)
        || payload.operation != operation
    {
        return Err(TvcError::new(ErrorCode::ReplyBindingMismatch).into());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct WireBootProof {
    aws_attestation_doc_b64: String,
    ephemeral_public_key_hex: String,
    qos_manifest_envelope_b64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OperationAnswer {
    response: EncryptedResponse,
    boot_proof: Option<WireBootProof>,
}

/// An absent, null or undecodable Boot Proof is [`ErrorCode::BootProofUnverified`].
pub(crate) fn decode_boot_proof(wire: Option<&WireBootProof>) -> Result<BootProof, TvcError> {
    wire.and_then(decode_boot_proof_fields)
        .ok_or(TvcError::new(ErrorCode::BootProofUnverified))
}

fn decode_boot_proof_fields(wire: &WireBootProof) -> Option<BootProof> {
    let base64 = base64::engine::general_purpose::STANDARD;
    Some(BootProof {
        attestation: base64.decode(&wire.aws_attestation_doc_b64).ok()?,
        ephemeral_public_key: decode_lower_hex_array(&wire.ephemeral_public_key_hex).ok()?,
        manifest_envelope: base64.decode(&wire.qos_manifest_envelope_b64).ok()?,
    })
}

pub(crate) fn parse_operation_answer(
    body: &[u8],
) -> Result<(EncryptedResponse, BootProof), ClientError> {
    let text =
        std::str::from_utf8(body).map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
    let answer: OperationAnswer = parse_strict_struct(text)?;
    let boot = decode_boot_proof(answer.boot_proof.as_ref())?;
    Ok((answer.response, boot))
}

/// Sends one operation and returns its result, with the hash of the manifest the replica runs,
/// once the reply's App Proof and Boot Proof bind it to this request. The caller matches the
/// result variant.
pub(crate) fn exchange(
    client: ExchangeClient<'_>,
    operation: ServiceOperationRef<'_>,
    signer: Option<&dyn OwnerSigner>,
) -> Result<(ServiceResult, [u8; SHA256_LEN]), ClientError> {
    let trust = client.session.trust();
    let op_kind = operation.kind();
    // A fresh response key for every request: it is what makes `request_digest` unique.
    let response_key = FrameSecretKey::generate();
    let public = response_key.public_key().to_bytes();

    let signature_bytes;
    let mut request = ServiceRequestRef {
        version: API_VERSION,
        client_response_public_key: &public,
        operation,
    };
    // The digest covers the request without its signature, which is still unset here.
    let (digest, inner_len) = service_request_ref_digest_and_signed_len(&request)?;
    let http_len = encrypted_request_http_len(inner_len)?;
    if http_len as u64 > MAX_ENCRYPTED_REQUEST_BYTES {
        return Err(TvcError::new(ErrorCode::RequestTooLarge).into());
    }

    if let Some(signer) = signer {
        let (message, slot) = match &mut request.operation {
            ServiceOperationRef::Decrypt { signature, .. } => {
                (decrypt_message as Message, signature)
            }
            ServiceOperationRef::Export { signature, .. } => (export_message as Message, signature),
            ServiceOperationRef::EncryptionKeys { .. } => {
                return Err(ClientError::InvalidServiceConfig);
            }
        };
        let message = message(&signer.pubkey(), trust.network, &digest);
        signature_bytes = encode_ed25519_signature(&signer.sign_offchain(&message)?);
        *slot = Some(&signature_bytes);
    }

    let mut inner = Vec::with_capacity(inner_len);
    write_service_request_ref_jcs(&mut inner, &request)?;
    let wire = seal_request(&inner, &trust.request_public_key)?;
    if wire.len() as u64 > MAX_ENCRYPTED_REQUEST_BYTES {
        return Err(TvcError::new(ErrorCode::RequestTooLarge).into());
    }
    let url = join(client.session.endpoint(), "/v1/decryption/operations");
    let body = match client.api_key {
        Some(api_key) => {
            client
                .transport
                .post_with_api_key(&url, api_key, &wire, RESPONSE_HTTP_LIMIT)?
        }
        None => client.transport.post(&url, &wire, RESPONSE_HTTP_LIMIT)?,
    };
    let (response, boot) = parse_operation_answer(&body)?;
    if response.encrypted_result.len() as u64 > MAX_ENCRYPTED_RESPONSE_BYTES {
        return Err(ClientError::ResponseTooLarge);
    }
    let verified = client
        .session
        .verify_reply_boot(&response.tvc_app_proof, &boot)?;
    bind_operation_proof(
        &response.tvc_app_proof,
        &digest,
        &response.encrypted_result,
        op_kind,
    )?;
    let result = open_service_result(&response_key, &response.encrypted_result)?;
    Ok((result, verified.manifest_hash))
}
