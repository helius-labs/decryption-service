//! The encrypted operation endpoints (`/v1/operations` and `/v1/decryption/operations`).

use axum::body::Body;
use axum::http::Response;
use axum::response::IntoResponse;
use qos_p256::encrypt::P256EncryptPublic;
use spr_decryption_wire::constants::API_VERSION;
use spr_decryption_wire::decryption_service::{
    parse_service_request_and_digest_from_canonical, DecryptedOutputs, ServiceOperation,
    ServiceRequest, ServiceResult,
};
use spr_decryption_wire::types::ServiceInfo;

use crate::attestation::compose_operated;
use crate::cipher::open_ciphertexts;
use crate::http::{self, PublicError};
use crate::request::{open_envelope_canonical, respond, Failure};
use crate::{keys, owner, Service};

pub(crate) fn handle(service: &Service, body: &[u8]) -> Response<Body> {
    match execute(service, body) {
        Ok(response) => http::ok_no_store(response),
        Err(failure) => failure.into_response(),
    }
}

pub(crate) fn handle_with_boot_proof(service: &Service, body: &[u8]) -> Response<Body> {
    let Some(boot_proof) = service.boot_proof.as_deref() else {
        return PublicError::Unavailable.into_response();
    };
    match execute(service, body) {
        Ok(response) => http::ok_no_store(compose_operated(&response, boot_proof)),
        Err(failure) => failure.into_response(),
    }
}

pub(crate) fn execute(service: &Service, body: &[u8]) -> Result<String, Failure> {
    let (canonical_value, plaintext_len) =
        open_envelope_canonical(&service.info, &service.quorum, body)?;
    let (request, request_digest) =
        parse_service_request_and_digest_from_canonical(canonical_value, plaintext_len)
            .map_err(|_| Failure::Invalid)?;
    if !targets_release(&request, &service.info) {
        return Err(Failure::Invalid);
    }
    let response_key = P256EncryptPublic::from_bytes(&request.client_response_public_key)
        .map_err(|_| Failure::Invalid)?;

    let result = match &request.operation {
        ServiceOperation::PublicKeys { address } => {
            let address = owner::address_key(address)?.to_bytes();
            let keys = keys::derive(&service.master_seed, &address);
            ServiceResult::PublicKeys {
                viewing_public_key: *keys.viewing.pubkey().as_bytes(),
                nullifier_public_key: keys.nullifier.pubkey().map_err(|_| Failure::Unavailable)?,
            }
        }
        ServiceOperation::Decrypt {
            signer,
            signature,
            items,
            grant,
        } => {
            let now_ms = match grant {
                Some(_) => service.clock.now_ms()?,
                None => 0,
            };
            let address = owner::DecryptAuthorization {
                signer,
                signature,
                request_digest: &request_digest,
                grant: grant.as_ref().map(Box::as_ref),
                now_ms,
            }
            .address(&service.info)?;
            let keys = keys::derive(&service.master_seed, &address);
            let plaintexts = open_ciphertexts(&keys.viewing, items)?;
            ServiceResult::Decrypt(DecryptedOutputs {
                nullifier_secret: *keys.nullifier.secret(),
                plaintexts,
            })
        }
    };
    respond(
        &service.ephemeral,
        &request,
        request_digest,
        &response_key,
        &result,
    )
}

fn targets_release(request: &ServiceRequest, info: &ServiceInfo) -> bool {
    request.version == API_VERSION
        && request.quorum_key_id == info.quorum_key_id
        && request.quorum_key_epoch == info.quorum_key_epoch
}
