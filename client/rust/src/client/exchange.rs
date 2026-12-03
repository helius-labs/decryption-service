//! Encrypted request/reply exchange and App Proof binding for [`super::OperationsClient`].

use base64::Engine;
use qos_p256::encrypt::{P256EncryptPair, P256EncryptPublic};
use serde::Deserialize;
use spr_decryption_wire::constants::{
    API_VERSION, QOS_P256_PUBLIC_LEN, SEC1_UNCOMPRESSED_LEN, SHA256_LEN,
};
use spr_decryption_wire::crypto::result_digest;
use spr_decryption_wire::encoding::{decode_lower_hex_array, parse_strict_struct};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::policy::ReleasePolicy;
use spr_decryption_wire::protocol::{
    decrypt_message, encrypted_request_http_len, parse_canonical_operation_proof_payload,
    parse_canonical_service_result, service_request_ref_digest_and_signed_len,
    write_encrypted_request_jcs, write_service_request_ref_jcs, AppProof, DecryptItem,
    DecryptedOutputs, EncryptedRequest, EncryptedResponse, OperationKind, ServiceOperationRef,
    ServiceRequestRef, ServiceResult, ViewGrant, ADDRESS_LEN, SERVICE_PROOF_TYPE,
};
#[cfg(feature = "operator")]
use spr_decryption_wire::protocol::{write_service_request_jcs, ServiceRequest};
use spr_keypair::pubkey::PublicKey;
use spr_keypair::x25519::X25519Pubkey;
use spr_keypair::ShieldedAddress;

use super::keys::grant_owner;
use crate::attestation::BootProof;
use crate::connection::{join, response_keypair, Session, Transport};
use crate::{ClientError, OwnerSigner};

const RESPONSE_ENVELOPE_OVERHEAD: u64 = 65_536 + 512 * 1024;

#[derive(Clone, Copy)]
pub(super) struct ExchangeClient<'a> {
    pub(super) session: &'a Session,
    pub(super) transport: &'a dyn Transport,
    pub(super) api_key: &'a str,
}

pub(super) fn fetch_address(
    client: ExchangeClient<'_>,
    owner: &[u8; ADDRESS_LEN],
) -> Result<ShieldedAddress, ClientError> {
    let policy = client.session.current_policy(client.transport)?;
    if !policy
        .allowed_operations
        .contains(&OperationKind::ServicePublicKeys)
    {
        return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into());
    }
    let address = bs58::encode(owner).into_string();
    let result = Exchange {
        policy: &policy,
        operation: ServiceOperationRef::PublicKeys { address: &address },
        signer: None,
        owner,
        client,
    }
    .run()?;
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

pub(super) fn decrypt_items_with(
    client: ExchangeClient<'_>,
    signer: &dyn OwnerSigner,
    items: &[DecryptItem],
    grant: Option<&ViewGrant>,
) -> Result<DecryptedOutputs, ClientError> {
    let policy = client.session.current_policy(client.transport)?;
    if !policy
        .allowed_operations
        .contains(&OperationKind::ServiceDecrypt)
    {
        return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into());
    }
    if let Some(grant) = grant {
        grant_owner(signer, grant, &policy, client.session.now_ms())?;
    }
    let owner = signer.pubkey();
    let signer_address = bs58::encode(owner).into_string();
    let result = Exchange {
        policy: &policy,
        operation: ServiceOperationRef::Decrypt {
            signer: &signer_address,
            signature: None,
            items,
            grant,
        },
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

#[cfg(feature = "operator")]
pub(crate) fn seal_request(
    request: &ServiceRequest,
    quorum_public_key: &[u8],
) -> Result<String, ClientError> {
    let mut inner = Vec::with_capacity(512);
    write_service_request_jcs(&mut inner, request, true)?;
    seal_request_inner(
        &inner,
        &request.quorum_key_id,
        request.quorum_key_epoch,
        quorum_public_key,
    )
}

fn seal_request_inner(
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

pub(crate) fn response_http_limit(max_response_bytes: u64) -> Result<usize, ClientError> {
    usize::try_from(
        max_response_bytes
            .saturating_mul(2)
            .saturating_add(RESPONSE_ENVELOPE_OVERHEAD),
    )
    .map_err(|_| ClientError::ResponseTooLarge)
}

pub(crate) fn open_service_result(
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

pub(crate) fn bind_operation_proof(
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
    let ephemeral_public_key =
        decode_lower_hex_array::<QOS_P256_PUBLIC_LEN>(&wire.ephemeral_public_key_hex)
            .map_err(|_| TvcError::boot("decode"))?;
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
    let answer: OperationAnswer = parse_strict_struct(text)?;
    let wire = answer.boot_proof.ok_or_else(|| TvcError::boot("decode"))?;
    Ok((answer.response, decode_boot_proof(&wire)?))
}

struct Exchange<'a> {
    policy: &'a ReleasePolicy,
    operation: ServiceOperationRef<'a>,
    signer: Option<&'a dyn OwnerSigner>,
    owner: &'a [u8; ADDRESS_LEN],
    client: ExchangeClient<'a>,
}

impl Exchange<'_> {
    fn run(self) -> Result<ServiceResult, ClientError> {
        let Exchange {
            policy,
            mut operation,
            signer,
            owner,
            client,
        } = self;
        client.session.require_current()?;
        let max_request = u64::from(policy.max_encrypted_request_bytes);
        let max_response_bytes = u64::from(policy.max_encrypted_response_bytes);
        let (pair, public) = response_keypair();
        let request_id = random_32()?;
        let op_kind = operation.kind();

        let unsigned_ref = ServiceRequestRef {
            version: API_VERSION,
            request_id: &request_id,
            quorum_key_id: &policy.quorum_key_id,
            quorum_key_epoch: policy.quorum_key_epoch,
            client_response_public_key: &public,
            operation: match operation {
                ServiceOperationRef::PublicKeys { address } => {
                    ServiceOperationRef::PublicKeys { address }
                }
                ServiceOperationRef::Decrypt {
                    signer,
                    items,
                    grant,
                    ..
                } => ServiceOperationRef::Decrypt {
                    signer,
                    signature: None,
                    items,
                    grant,
                },
            },
        };
        let (digest, inner_len) = service_request_ref_digest_and_signed_len(&unsigned_ref)?;
        let http_len =
            encrypted_request_http_len(inner_len, &policy.quorum_key_id, policy.quorum_key_epoch)?;
        if http_len as u64 > max_request {
            return Err(TvcError::new(ErrorCode::RequestTooLarge).into());
        }

        let signature_bytes;
        if let Some(signer) = signer {
            if signer.pubkey() != *owner {
                return Err(TvcError::new(ErrorCode::InvalidSignature).into());
            }
            let message = decrypt_message(owner, policy.network, &digest);
            signature_bytes = signer.sign_offchain(&message)?;
            if let ServiceOperationRef::Decrypt {
                signature: slot, ..
            } = &mut operation
            {
                *slot = Some(&signature_bytes);
            }
        }
        client.session.require_current()?;

        let signed_ref = ServiceRequestRef {
            version: API_VERSION,
            request_id: &request_id,
            quorum_key_id: &policy.quorum_key_id,
            quorum_key_epoch: policy.quorum_key_epoch,
            client_response_public_key: &public,
            operation,
        };
        let mut inner = Vec::with_capacity(inner_len);
        write_service_request_ref_jcs(&mut inner, &signed_ref)?;
        let wire = seal_request_inner(
            &inner,
            &policy.quorum_key_id,
            policy.quorum_key_epoch,
            &policy.quorum_public_key,
        )?;
        if wire.len() as u64 > max_request {
            return Err(TvcError::new(ErrorCode::RequestTooLarge).into());
        }
        let limit = response_http_limit(max_response_bytes)?;
        let url = join(client.session.endpoint(), "/v1/decryption/operations");
        let body = client
            .transport
            .post_with_api_key(&url, client.api_key, &wire, limit)?;
        let (response, boot) = parse_operation_answer(&body)?;
        if response.version != API_VERSION || response.request_id != request_id {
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
            &request_id,
            op_kind,
        )?;
        let result = open_service_result(&pair, &response.encrypted_result)?;
        match (op_kind, &result) {
            (OperationKind::ServicePublicKeys, ServiceResult::PublicKeys { .. })
            | (OperationKind::ServiceDecrypt, ServiceResult::Decrypt(_)) => Ok(result),
            _ => Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into()),
        }
    }
}

pub(crate) fn random_32() -> Result<[u8; SHA256_LEN], ClientError> {
    let mut bytes = [0u8; SHA256_LEN];
    getrandom::getrandom(&mut bytes).map_err(|_| ClientError::Entropy)?;
    Ok(bytes)
}
