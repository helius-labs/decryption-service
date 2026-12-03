//! Encrypted request/reply exchange and App Proof binding for [`super::OperationsClient`].

use base64::Engine;
use qos_p256::encrypt::P256EncryptPublic;
use serde::Deserialize;
use spr_decryption_wire::constants::{
    API_VERSION, QOS_P256_PUBLIC_LEN, SEC1_UNCOMPRESSED_LEN, SHA256_LEN,
};
use spr_decryption_wire::crypto::result_digest;
use spr_decryption_wire::encoding::{
    decode_lower_hex, is_rfc8785, jcs_serialize, parse_strict_json,
};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::policy::ReleasePolicy;
use spr_decryption_wire::protocol::{
    decrypt_message, encrypted_request_http_len, service_request_digest, AppProof, DecryptItem,
    DecryptedOutputs, EncryptedRequest, EncryptedResponse, OperationKind, OperationProofPayload,
    ServiceOperation, ServiceRequest, ServiceResult, ViewGrant, ADDRESS_LEN, ED25519_SIGNATURE_LEN,
    SERVICE_PROOF_TYPE,
};
use spr_keypair::pubkey::PublicKey;
use spr_keypair::x25519::X25519Pubkey;
use spr_keypair::ShieldedAddress;

use super::keys::{grant_owner, ServiceKeys};
use crate::attestation::BootProof;
use crate::connection::{decrypt_response, join, response_keypair, Session, Transport};
use crate::{ClientError, OwnerSigner};

pub(crate) const RESPONSE_ENVELOPE_OVERHEAD: u64 = 65_536 + 512 * 1024;

#[derive(Clone, Copy)]
pub(super) struct ExchangeClient<'a> {
    pub(super) session: &'a Session,
    pub(super) transport: &'a dyn Transport,
    pub(super) api_key: &'a str,
}

fn ensure_operation(policy: &ReleasePolicy, kind: OperationKind) -> Result<(), TvcError> {
    if policy.allowed_operations.contains(&kind) {
        Ok(())
    } else {
        Err(TvcError::new(ErrorCode::ReleaseBindingMismatch))
    }
}

pub(super) fn fetch_address(
    client: ExchangeClient<'_>,
    owner: &[u8; ADDRESS_LEN],
) -> Result<ShieldedAddress, ClientError> {
    let policy = client.session.current_policy(client.transport)?;
    ensure_operation(&policy, OperationKind::ServicePublicKeys)?;
    let result = Exchange {
        policy: &policy,
        operation: ServiceOperation::PublicKeys {
            address: bs58::encode(owner).into_string(),
        },
        signer: None,
        owner,
        client,
    }
    .run()?;
    shielded_address(owner, result)
}

pub(super) fn open_keys<'a>(
    client: ExchangeClient<'a>,
    signer: &'a dyn OwnerSigner,
) -> Result<ServiceKeys<'a>, ClientError> {
    let owner = signer.pubkey();
    let address = fetch_address(client, &owner)?;
    Ok(ServiceKeys::new(client, signer, address, None))
}

pub(super) fn open_keys_for<'a>(
    client: ExchangeClient<'a>,
    grantee: &'a dyn OwnerSigner,
    grant: &'a ViewGrant,
) -> Result<ServiceKeys<'a>, ClientError> {
    let policy = client.session.current_policy(client.transport)?;
    let owner = grant_owner(grantee, grant, &policy, client.session.now_ms())?;
    let address = fetch_address(client, &owner)?;
    Ok(ServiceKeys::new(client, grantee, address, Some(grant)))
}

pub(super) fn decrypt_items_with(
    client: ExchangeClient<'_>,
    signer: &dyn OwnerSigner,
    items: Vec<DecryptItem>,
    grant: Option<&ViewGrant>,
) -> Result<DecryptedOutputs, ClientError> {
    let policy = client.session.current_policy(client.transport)?;
    ensure_operation(&policy, OperationKind::ServiceDecrypt)?;
    let owner = signer.pubkey();
    let operation = decrypt_operation(signer, items, grant, &policy, client.session.now_ms())?;
    let result = Exchange {
        policy: &policy,
        operation,
        signer: Some(signer),
        owner: &owner,
        client,
    }
    .run()?;
    match result {
        ServiceResult::Decrypt(outputs) => Ok(outputs),
        ServiceResult::PublicKeys { .. } => {
            Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into())
        }
    }
}

pub(super) fn decrypt_operation(
    signer: &dyn OwnerSigner,
    items: Vec<DecryptItem>,
    grant: Option<&ViewGrant>,
    policy: &ReleasePolicy,
    now_ms: u64,
) -> Result<ServiceOperation, ClientError> {
    if let Some(grant) = grant {
        grant_owner(signer, grant, policy, now_ms)?;
    }
    Ok(ServiceOperation::Decrypt {
        signer: bs58::encode(signer.pubkey()).into_string(),
        signature: [0; ED25519_SIGNATURE_LEN],
        items,
        grant: grant.cloned().map(Box::new),
    })
}

pub(crate) fn bind_operation_proof(
    proof: &AppProof,
    request_digest: &[u8; SHA256_LEN],
    encrypted_result: &[u8],
    request: &ServiceRequest,
) -> Result<(), ClientError> {
    if !is_rfc8785(&proof.proof_payload) {
        return Err(TvcError::new(ErrorCode::TurnkeyEvidenceInvalid).into());
    }
    let payload: OperationProofPayload = parse_strict_json(&proof.proof_payload)?;
    if payload.r#type != SERVICE_PROOF_TYPE
        || payload.version != API_VERSION
        || payload.request_id != request.request_id
        || payload.request_digest != *request_digest
        || payload.result_digest != result_digest(encrypted_result)
        || payload.operation != request.operation.kind()
    {
        return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WireBootProof {
    aws_attestation_doc_b64: String,
    ephemeral_public_key_hex: String,
    #[serde(default)]
    qos_manifest_envelope_b64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct OperationAnswer {
    pub(crate) response: EncryptedResponse,
    pub(crate) boot_proof: Option<WireBootProof>,
}

pub(crate) fn decode_boot_proof(wire: &WireBootProof) -> Result<BootProof, TvcError> {
    let attestation = base64::engine::general_purpose::STANDARD
        .decode(wire.aws_attestation_doc_b64.as_bytes())
        .map_err(|_| TvcError::boot("decode"))?;
    let key =
        decode_lower_hex(&wire.ephemeral_public_key_hex).map_err(|_| TvcError::boot("decode"))?;
    let ephemeral_public_key: [u8; QOS_P256_PUBLIC_LEN] =
        key.try_into().map_err(|_| TvcError::boot("decode"))?;
    let manifest_envelope = base64::engine::general_purpose::STANDARD
        .decode(wire.qos_manifest_envelope_b64.as_bytes())
        .map_err(|_| TvcError::boot("decode"))?;
    Ok(BootProof {
        attestation,
        ephemeral_public_key,
        manifest_envelope,
    })
}

pub(crate) fn parse_operation_answer(
    body: &[u8],
) -> Result<(EncryptedResponse, BootProof), ClientError> {
    let text =
        std::str::from_utf8(body).map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
    let answer: OperationAnswer = parse_strict_json(text)?;
    let wire = answer.boot_proof.ok_or_else(|| TvcError::boot("decode"))?;
    Ok((answer.response, decode_boot_proof(&wire)?))
}

struct Exchange<'a> {
    policy: &'a ReleasePolicy,
    operation: ServiceOperation,
    signer: Option<&'a dyn OwnerSigner>,
    owner: &'a [u8; ADDRESS_LEN],
    client: ExchangeClient<'a>,
}

impl Exchange<'_> {
    fn run(self) -> Result<ServiceResult, ClientError> {
        let Exchange {
            policy,
            operation,
            signer,
            owner,
            client,
        } = self;
        client.session.require_current()?;
        let max_request = u64::from(policy.max_encrypted_request_bytes);
        let max_response_bytes = u64::from(policy.max_encrypted_response_bytes);
        let (pair, public) = response_keypair();
        let mut request = ServiceRequest {
            version: API_VERSION,
            request_id: random_32()?,
            quorum_key_id: policy.quorum_key_id.clone(),
            quorum_key_epoch: policy.quorum_key_epoch,
            client_response_public_key: public,
            operation,
        };
        let digest = service_request_digest(&request)?;
        // A Decrypt signature is fixed at 64 bytes, so this length is the signed length.
        let inner_len = jcs_serialize(&request)?.len();
        let http_len = encrypted_request_http_len(
            inner_len,
            &request.quorum_key_id,
            request.quorum_key_epoch,
        )?;
        if http_len as u64 > max_request {
            return Err(TvcError::new(ErrorCode::RequestTooLarge).into());
        }
        if let Some(signer) = signer {
            if signer.pubkey() != *owner {
                return Err(TvcError::new(ErrorCode::InvalidSignature).into());
            }
            let message = decrypt_message(owner, policy.network, &digest);
            let signature = signer.sign_offchain(&message)?;
            if let ServiceOperation::Decrypt {
                signature: slot, ..
            } = &mut request.operation
            {
                *slot = signature;
            }
        }
        let inner = jcs_serialize(&request)?;
        client.session.require_current()?;
        let quorum = quorum_encryption_key(&policy.quorum_public_key)?;
        let ciphertext = quorum
            .encrypt(inner.as_bytes())
            .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))?;
        let wire = jcs_serialize(&EncryptedRequest {
            version: API_VERSION,
            quorum_key_id: request.quorum_key_id.clone(),
            quorum_key_epoch: request.quorum_key_epoch,
            ciphertext,
        })?;
        if wire.len() as u64 > max_request {
            return Err(TvcError::new(ErrorCode::RequestTooLarge).into());
        }
        let max_response = max_response_bytes
            .saturating_mul(2)
            .saturating_add(RESPONSE_ENVELOPE_OVERHEAD);
        let limit = usize::try_from(max_response).map_err(|_| ClientError::ResponseTooLarge)?;
        let url = join(client.session.endpoint(), "/v1/decryption/operations");
        let body = client
            .transport
            .post_with_api_key(&url, client.api_key, &wire, limit)?;
        let (response, boot) = parse_operation_answer(&body)?;
        if response.version != API_VERSION || response.request_id != request.request_id {
            return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into());
        }
        if response.encrypted_result.len() as u64 > max_response_bytes {
            return Err(ClientError::ResponseTooLarge);
        }
        client.session.verify_reply_boot_cached(
            &response.tvc_app_proof,
            &boot,
            client.transport,
        )?;
        bind_operation_proof(
            &response.tvc_app_proof,
            &digest,
            &response.encrypted_result,
            &request,
        )?;
        let plaintext = decrypt_response(&pair, &response.encrypted_result)?;
        let plaintext = std::str::from_utf8(&plaintext)
            .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
        if !is_rfc8785(plaintext) {
            return Err(TvcError::new(ErrorCode::InvalidCanonicalJson).into());
        }
        let result: ServiceResult = parse_strict_json(plaintext)?;
        match (&request.operation, &result) {
            (ServiceOperation::PublicKeys { .. }, ServiceResult::PublicKeys { .. })
            | (ServiceOperation::Decrypt { .. }, ServiceResult::Decrypt(_)) => Ok(result),
            _ => Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into()),
        }
    }
}

fn shielded_address(
    owner: &[u8; ADDRESS_LEN],
    result: ServiceResult,
) -> Result<ShieldedAddress, ClientError> {
    let ServiceResult::PublicKeys {
        viewing_public_key,
        nullifier_public_key,
    } = result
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

pub(crate) fn quorum_encryption_key(public_key: &[u8]) -> Result<P256EncryptPublic, TvcError> {
    if public_key.len() != QOS_P256_PUBLIC_LEN {
        return Err(TvcError::new(ErrorCode::InvalidPublicKey));
    }
    P256EncryptPublic::from_bytes(&public_key[..SEC1_UNCOMPRESSED_LEN])
        .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))
}

pub(crate) fn random_32() -> Result<[u8; SHA256_LEN], ClientError> {
    let mut bytes = [0u8; SHA256_LEN];
    getrandom::getrandom(&mut bytes).map_err(|_| ClientError::Entropy)?;
    Ok(bytes)
}
