//! Pure, transport-agnostic enclave operations (`EncryptionKeys`, `Decrypt` and `Export`).

pub(crate) mod auth;
pub(crate) mod cipher;
pub(crate) mod envelope;
pub(crate) mod keys;

use std::collections::HashSet;

use spr_decryption_wire::constants::API_VERSION;
use spr_decryption_wire::frame::FramePublicKey;
use spr_decryption_wire::protocol::{
    DecryptedOutputs, ExportedSeed, IssuedKeys, KeyRecipient, RecipientKeys, ServiceOperation,
    ServiceResult, MAX_KEY_RECIPIENTS, SALT_LEN,
};

use crate::enclave::Service;
use crate::error::OperationError;
use crate::ops::cipher::open_ciphertexts;
use crate::ops::envelope::{open_envelope, seal_response};

/// Opens an encrypted `ServiceRequest`, executes its operation, and returns the JCS-serialized
/// `EncryptedResponse` signed with the replica's ephemeral P-256 key.
pub(crate) fn execute(service: &Service, body: &[u8]) -> Result<String, OperationError> {
    let (request, request_digest) = open_envelope(&service.request_key, body)?;
    if request.version != API_VERSION {
        return Err(OperationError::Invalid);
    }
    let response_key = FramePublicKey::from_bytes(&request.client_response_public_key)
        .map_err(|_| OperationError::Invalid)?;

    let result = match &request.operation {
        ServiceOperation::EncryptionKeys { recipients } => {
            // The salt is drawn here and never taken from a request, so no request can ask for
            // the key of a UTXO that already exists.
            let salt = *qos_p256::bytes_os_rng::<SALT_LEN>();
            ServiceResult::EncryptionKeys(issue_keys(service, recipients, salt)?)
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
            .address(&service.release)?;
            let user_seed = keys::user_seed(&service.service_seed, &address);
            let plaintexts = open_ciphertexts(&user_seed, items)?;
            ServiceResult::Decrypt(DecryptedOutputs {
                nullifier_secret: *user_seed.nullifier_secret(),
                plaintexts,
            })
        }
        ServiceOperation::Export { owner, signature } => {
            let address =
                auth::verify_export(owner, signature, service.release.network, &request_digest)?;
            ServiceResult::Export(ExportedSeed {
                user_seed: *keys::user_seed(&service.service_seed, &address).as_bytes(),
            })
        }
    };
    seal_response(
        &service.ephemeral,
        service.attestation_timestamp_ms,
        &request,
        request_digest,
        &response_key,
        &result,
    )
}

fn issue_keys(
    service: &Service,
    recipients: &[KeyRecipient],
    salt: [u8; SALT_LEN],
) -> Result<IssuedKeys, OperationError> {
    let mut seen = HashSet::new();
    if recipients.is_empty()
        || recipients.len() > MAX_KEY_RECIPIENTS
        || !recipients
            .iter()
            .all(|recipient| seen.insert((&recipient.address, &recipient.tag)))
    {
        return Err(OperationError::Invalid);
    }
    let keys = recipients
        .iter()
        .map(|recipient| {
            let address = auth::address_key(&recipient.address)?.to_bytes();
            let user_seed = keys::user_seed(&service.service_seed, &address);
            Ok(RecipientKeys {
                utxo_key: *user_seed.utxo_key(&recipient.tag, &salt).as_bytes(),
                nullifier_public_key: keys::nullifier_public_key(&user_seed)?,
            })
        })
        .collect::<Result<_, OperationError>>()?;
    Ok(IssuedKeys { salt, keys })
}
