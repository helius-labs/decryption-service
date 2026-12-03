//! Pure, transport-agnostic enclave operations (`PublicKeys` and `Decrypt`).

pub(crate) mod auth;
pub(crate) mod cipher;
pub(crate) mod envelope;
pub(crate) mod keys;

use qos_p256::encrypt::P256EncryptPublic;
use spr_decryption_wire::constants::API_VERSION;
use spr_decryption_wire::decryption_service::{
    parse_service_request_and_digest_from_canonical, DecryptedOutputs, ServiceOperation,
    ServiceRequest, ServiceResult,
};
use spr_decryption_wire::types::ServiceInfo;

use crate::enclave::Service;
use crate::error::OperationError;
use crate::ops::cipher::open_ciphertexts;
use crate::ops::envelope::{open_envelope_canonical, seal_response};

/// Opens an encrypted `ServiceRequest`, executes `PublicKeys` or `Decrypt`,
/// and returns the JCS-serialized `EncryptedResponse` signed with the replica's
/// ephemeral P-256 key.
pub(crate) fn execute(service: &Service, body: &[u8]) -> Result<String, OperationError> {
    let (canonical_value, plaintext_len) =
        open_envelope_canonical(&service.info, &service.quorum, body)?;
    let (request, request_digest) =
        parse_service_request_and_digest_from_canonical(canonical_value, plaintext_len)
            .map_err(|_| OperationError::Invalid)?;
    if !targets_release(&request, &service.info) {
        return Err(OperationError::Invalid);
    }
    let response_key = P256EncryptPublic::from_bytes(&request.client_response_public_key)
        .map_err(|_| OperationError::Invalid)?;

    let result = match &request.operation {
        ServiceOperation::PublicKeys { address } => {
            let address = auth::address_key(address)?.to_bytes();
            let keys = keys::derive(&service.master_seed, &address);
            ServiceResult::PublicKeys {
                viewing_public_key: *keys.viewing.pubkey().as_bytes(),
                nullifier_public_key: keys
                    .nullifier
                    .pubkey()
                    .map_err(|_| OperationError::Unavailable)?,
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
            let address = auth::DecryptAuthorization {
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
    seal_response(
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
