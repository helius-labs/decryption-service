use base64::Engine;
use qos_p256::encrypt::{P256EncryptPair, P256EncryptPublic};
use serde::Deserialize;
use spr_decryption_wire::constants::{
    API_VERSION, MAX_ENCRYPTED_REQUEST_BYTES, MAX_ENCRYPTED_RESPONSE_BYTES, QOS_P256_PUBLIC_LEN,
    SEC1_UNCOMPRESSED_LEN, SHA256_LEN,
};
use spr_decryption_wire::crypto::result_digest;
use spr_decryption_wire::encoding::{decode_lower_hex_array, parse_strict_struct};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::protocol::{
    decrypt_message, encrypted_request_http_len, parse_canonical_operation_proof_payload,
    parse_canonical_service_result, service_request_ref_digest_and_signed_len,
    write_encrypted_request_jcs, write_service_request_ref_jcs, AppProof, DecryptItem,
    DecryptedOutputs, EncryptedRequest, EncryptedResponse, OperationKind, ServiceOperationRef,
    ServiceRequestRef, ServiceResult, ViewGrant, ADDRESS_LEN, SERVICE_PROOF_TYPE,
};
use spr_keypair::pubkey::PublicKey;
use spr_keypair::x25519::X25519Pubkey;
use spr_keypair::ShieldedAddress;

use super::keys::grant_owner;
use crate::attestation::BootProof;
use crate::connection::{join, response_keypair, Session, Transport};
use crate::{ClientError, OwnerSigner};

/// The encrypted result in hex, with room for the proofs around it.
const RESPONSE_HTTP_LIMIT: usize = MAX_ENCRYPTED_RESPONSE_BYTES as usize * 2 + 65_536 + 512 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct ExchangeClient<'a> {
    pub(crate) session: &'a Session,
    pub(crate) transport: &'a dyn Transport,
    /// Sent as `x-api-key`. `None` posts straight to an enclave, which takes none.
    pub(crate) api_key: Option<&'a str>,
}

pub(super) fn fetch_address(
    client: ExchangeClient<'_>,
    owner: &[u8; ADDRESS_LEN],
) -> Result<ShieldedAddress, ClientError> {
    let address = bs58::encode(owner).into_string();
    let operation = ServiceOperationRef::PublicKeys { address: &address };
    let ServiceResult::PublicKeys {
        viewing_public_key,
        nullifier_public_key,
    } = exchange(client, operation, None)?.0
    else {
        return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into());
    };
    Ok(ShieldedAddress {
        signing_pubkey: PublicKey::from_ed25519(owner),
        nullifier_pubkey: nullifier_public_key,
        viewing_pubkey: X25519Pubkey::from_bytes(viewing_public_key)
            .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))?,
    })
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
        ServiceResult::PublicKeys { .. } => {
            Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into())
        }
    }
}

fn seal_request(
    inner: &[u8],
    quorum_key_id: &str,
    quorum_key_epoch: u64,
    quorum_public_key: &[u8],
) -> Result<String, ClientError> {
    if quorum_public_key.len() != QOS_P256_PUBLIC_LEN {
        return Err(TvcError::new(ErrorCode::InvalidPublicKey).into());
    }
    let quorum = P256EncryptPublic::from_bytes(&quorum_public_key[..SEC1_UNCOMPRESSED_LEN])
        .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))?;
    let ciphertext = quorum
        .encrypt(inner)
        .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))?;
    let encrypted = EncryptedRequest {
        version: API_VERSION,
        quorum_key_id: quorum_key_id.to_owned(),
        quorum_key_epoch,
        ciphertext,
    };
    let mut out = Vec::with_capacity(encrypted.ciphertext.len() * 2 + quorum_key_id.len() + 96);
    write_encrypted_request_jcs(&mut out, &encrypted)?;
    String::from_utf8(out).map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson).into())
}

fn open_service_result(
    pair: &P256EncryptPair,
    encrypted_result: &[u8],
) -> Result<ServiceResult, ClientError> {
    let plaintext = pair
        .decrypt(encrypted_result)
        .map_err(|_| ClientError::InvalidEnvelope)?;
    let plaintext = std::str::from_utf8(&plaintext)
        .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
    Ok(parse_canonical_service_result(plaintext)?)
}

fn bind_operation_proof(
    proof: &AppProof,
    request_digest: &[u8; SHA256_LEN],
    encrypted_result: &[u8],
    request_id: &[u8; SHA256_LEN],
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
        || payload.version != API_VERSION
        || payload.request_id != *request_id
        || payload.request_digest != *request_digest
        || payload.result_digest != result_digest(encrypted_result)
        || payload.operation != operation
    {
        return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireBootProof {
    aws_attestation_doc_b64: String,
    ephemeral_public_key_hex: String,
    #[serde(default)]
    qos_manifest_envelope_b64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OperationAnswer {
    response: EncryptedResponse,
    boot_proof: Option<WireBootProof>,
}

fn decode_boot_proof(wire: &WireBootProof) -> Option<BootProof> {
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
    let boot = answer
        .boot_proof
        .as_ref()
        .and_then(decode_boot_proof)
        .ok_or(TvcError::new(ErrorCode::BootProofUnverified))?;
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
    let (pair, public) = response_keypair();
    let request_id = random_32()?;

    let signature_bytes;
    let mut request = ServiceRequestRef {
        version: API_VERSION,
        request_id: &request_id,
        quorum_key_id: &trust.quorum_key_id,
        quorum_key_epoch: trust.quorum_key_epoch,
        client_response_public_key: &public,
        operation,
    };
    // The digest covers the request without its signature, which is still unset here.
    let (digest, inner_len) = service_request_ref_digest_and_signed_len(&request)?;
    let http_len =
        encrypted_request_http_len(inner_len, &trust.quorum_key_id, trust.quorum_key_epoch)?;
    if http_len as u64 > MAX_ENCRYPTED_REQUEST_BYTES {
        return Err(TvcError::new(ErrorCode::RequestTooLarge).into());
    }

    if let Some(signer) = signer {
        let message = decrypt_message(&signer.pubkey(), trust.network, &digest);
        signature_bytes = signer.sign_offchain(&message)?;
        if let ServiceOperationRef::Decrypt {
            signature: slot, ..
        } = &mut request.operation
        {
            *slot = Some(&signature_bytes);
        }
    }

    let mut inner = Vec::with_capacity(inner_len);
    write_service_request_ref_jcs(&mut inner, &request)?;
    let wire = seal_request(
        &inner,
        &trust.quorum_key_id,
        trust.quorum_key_epoch,
        &trust.quorum_public_key,
    )?;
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
    if response.version != API_VERSION || response.request_id != request_id {
        return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into());
    }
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
        &request_id,
        op_kind,
    )?;
    let result = open_service_result(&pair, &response.encrypted_result)?;
    Ok((result, verified.manifest_hash))
}

fn random_32() -> Result<[u8; SHA256_LEN], ClientError> {
    let mut bytes = [0u8; SHA256_LEN];
    getrandom::getrandom(&mut bytes).map_err(|_| ClientError::Entropy)?;
    Ok(bytes)
}
