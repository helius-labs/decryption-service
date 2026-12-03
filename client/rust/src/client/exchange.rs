//! Encrypted request/reply exchange and App Proof binding shared by direct and hosted clients.

use qos_p256::encrypt::P256EncryptPublic;
use spr_decryption_wire::body_limit::encrypted_request_http_len;
use spr_decryption_wire::constants::{
    API_VERSION, QOS_P256_PUBLIC_LEN, SEC1_UNCOMPRESSED_LEN, SHA256_LEN,
};
use spr_decryption_wire::decryption_service::{
    decrypt_message, service_request_digest, DecryptedOutputs, ServiceOperation, ServiceRequest,
    ServiceResult, ViewGrant, ADDRESS_LEN, ED25519_SIGNATURE_LEN, SERVICE_PROOF_TYPE,
};
use spr_decryption_wire::digest::result_digest;
use spr_decryption_wire::encoding::{is_rfc8785, jcs_serialize, parse_strict_json};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::types::{
    AppProof, DecryptItem, EncryptedRequest, EncryptedResponse, Network, OperationKind,
    OperationProofPayload, ReleasePolicy,
};
use spr_keypair::pubkey::PublicKey;
use spr_keypair::x25519::X25519Pubkey;
use spr_keypair::ShieldedAddress;

use super::keys::{grant_owner, ServiceKeys};
use crate::attestation::BootProof;
use crate::connection::{decrypt_response, ensure_operation, response_keypair};
use crate::{ClientError, OwnerSigner};

pub(super) const RESPONSE_ENVELOPE_SLACK: u64 = 65_536;

/// Client transport and reply-verification hooks shared by [`super::DecryptionClient`]
/// and [`super::OperationsClient`].
pub(super) trait ExchangeBackend {
    fn policy(&self) -> Result<ReleasePolicy, ClientError>;
    fn now_ms(&self) -> u64;
    fn gate(&self) -> Result<(), ClientError>;
    fn response_overhead(&self) -> u64 {
        RESPONSE_ENVELOPE_SLACK
    }
    fn post_operation(&self, body: &str, limit: usize) -> Result<Vec<u8>, ClientError>;
    fn open_http(&self, body: &[u8])
        -> Result<(EncryptedResponse, Option<BootProof>), ClientError>;
    fn check_reply(
        &self,
        proof: &AppProof,
        request_digest: &[u8; SHA256_LEN],
        encrypted_result: &[u8],
        request: &ServiceRequest,
        boot: Option<&BootProof>,
    ) -> Result<(), ClientError>;
}

pub(super) fn fetch_address(
    backend: &dyn ExchangeBackend,
    owner: &[u8; ADDRESS_LEN],
) -> Result<ShieldedAddress, ClientError> {
    let policy = backend.policy()?;
    ensure_operation(&policy, OperationKind::ServicePublicKeys)?;
    let result = Exchange {
        target: Target::from_policy(&policy),
        operation: ServiceOperation::PublicKeys {
            address: bs58::encode(owner).into_string(),
        },
        signer: None,
        owner,
        backend,
    }
    .run()?;
    shielded_address(owner, result)
}

pub(super) fn open_keys<'a>(
    backend: &'a dyn ExchangeBackend,
    signer: &'a dyn OwnerSigner,
) -> Result<ServiceKeys<'a>, ClientError> {
    let owner = signer.pubkey();
    let address = fetch_address(backend, &owner)?;
    Ok(ServiceKeys::new(backend, signer, address, None))
}

pub(super) fn open_keys_for<'a>(
    backend: &'a dyn ExchangeBackend,
    grantee: &'a dyn OwnerSigner,
    grant: &'a ViewGrant,
) -> Result<ServiceKeys<'a>, ClientError> {
    let policy = backend.policy()?;
    let owner = grant_owner(grantee, grant, &policy, backend.now_ms())?;
    let address = fetch_address(backend, &owner)?;
    Ok(ServiceKeys::new(backend, grantee, address, Some(grant)))
}

pub(super) fn decrypt_items_with(
    backend: &dyn ExchangeBackend,
    signer: &dyn OwnerSigner,
    items: Vec<DecryptItem>,
    grant: Option<&ViewGrant>,
) -> Result<DecryptedOutputs, ClientError> {
    let policy = backend.policy()?;
    ensure_operation(&policy, OperationKind::ServiceDecrypt)?;
    let owner = signer.pubkey();
    let operation = decrypt_operation(signer, items, grant, &policy, backend.now_ms())?;
    let result = Exchange {
        target: Target::from_policy(&policy),
        operation,
        signer: Some(signer),
        owner: &owner,
        backend,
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

pub(super) fn bind_operation_proof(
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

struct Target<'a> {
    network: Network,
    quorum_key_id: &'a str,
    quorum_key_epoch: u64,
    quorum_public_key: &'a [u8],
    max_request: u64,
    max_response: u64,
}

impl<'a> Target<'a> {
    fn from_policy(policy: &'a ReleasePolicy) -> Self {
        Self {
            network: policy.network,
            quorum_key_id: &policy.quorum_key_id,
            quorum_key_epoch: policy.quorum_key_epoch,
            quorum_public_key: &policy.quorum_public_key,
            max_request: u64::from(policy.max_encrypted_request_bytes),
            max_response: u64::from(policy.max_encrypted_response_bytes),
        }
    }
}

struct Exchange<'a> {
    target: Target<'a>,
    operation: ServiceOperation,
    signer: Option<&'a dyn OwnerSigner>,
    owner: &'a [u8; ADDRESS_LEN],
    backend: &'a dyn ExchangeBackend,
}

impl Exchange<'_> {
    fn run(self) -> Result<ServiceResult, ClientError> {
        let Exchange {
            target,
            operation,
            signer,
            owner,
            backend,
        } = self;
        backend.gate()?;
        let (pair, public) = response_keypair();
        let mut request = ServiceRequest {
            version: API_VERSION,
            request_id: random_32()?,
            quorum_key_id: target.quorum_key_id.to_owned(),
            quorum_key_epoch: target.quorum_key_epoch,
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
        if http_len as u64 > target.max_request {
            return Err(TvcError::new(ErrorCode::RequestTooLarge).into());
        }
        if let Some(signer) = signer {
            if signer.pubkey() != *owner {
                return Err(TvcError::new(ErrorCode::InvalidSignature).into());
            }
            let message = decrypt_message(owner, target.network, &digest);
            let signature = signer.sign_offchain(&message)?;
            if let ServiceOperation::Decrypt {
                signature: slot, ..
            } = &mut request.operation
            {
                *slot = signature;
            }
        }
        let inner = jcs_serialize(&request)?;
        backend.gate()?;
        let quorum = quorum_encryption_key(target.quorum_public_key)?;
        let ciphertext = quorum
            .encrypt(inner.as_bytes())
            .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))?;
        let wire = jcs_serialize(&EncryptedRequest {
            version: API_VERSION,
            quorum_key_id: request.quorum_key_id.clone(),
            quorum_key_epoch: request.quorum_key_epoch,
            ciphertext,
        })?;
        if wire.len() as u64 > target.max_request {
            return Err(TvcError::new(ErrorCode::RequestTooLarge).into());
        }
        let max_response = target
            .max_response
            .saturating_mul(2)
            .saturating_add(backend.response_overhead());
        let limit = usize::try_from(max_response).map_err(|_| ClientError::ResponseTooLarge)?;
        let body = backend.post_operation(&wire, limit)?;
        let (response, boot) = backend.open_http(&body)?;
        if response.version != API_VERSION || response.request_id != request.request_id {
            return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into());
        }
        if response.encrypted_result.len() as u64 > target.max_response {
            return Err(ClientError::ResponseTooLarge);
        }
        backend.check_reply(
            &response.tvc_app_proof,
            &digest,
            &response.encrypted_result,
            &request,
            boot.as_ref(),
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

fn quorum_encryption_key(public_key: &[u8]) -> Result<P256EncryptPublic, TvcError> {
    if public_key.len() != QOS_P256_PUBLIC_LEN {
        return Err(TvcError::new(ErrorCode::InvalidPublicKey));
    }
    P256EncryptPublic::from_bytes(&public_key[..SEC1_UNCOMPRESSED_LEN])
        .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))
}

fn random_32() -> Result<[u8; SHA256_LEN], ClientError> {
    let mut bytes = [0u8; SHA256_LEN];
    getrandom::getrandom(&mut bytes).map_err(|_| ClientError::Entropy)?;
    Ok(bytes)
}
