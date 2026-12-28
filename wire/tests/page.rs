//! Indexer page sizing against the 10 MiB body cap (INV-07).

use spr_decryption_wire::constants::{
    API_VERSION, EMPTY_RECIPIENT_CIPHERTEXT_LEN, QOS_P256_PUBLIC_LEN, RAW_P256_SIGNATURE_LEN,
    TVC_APP_PROOF_SCHEME, UTXOS_PER_SIGNATURE,
};
use spr_decryption_wire::encoding::jcs_serialize;
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::frame::{FRAME_OVERHEAD, FRAME_PUBLIC_KEY_LEN};
use spr_decryption_wire::keys::{NullifierSecret, SEED_VERSION};
use spr_decryption_wire::protocol::{
    encrypted_request_http_len, max_inner_len, parse_canonical_service_request, AppProof,
    DecryptItem, DecryptLabel, DecryptedOutputs, EncryptedResponse, KeyRecipient, OperationKind,
    OperationProofPayload, ServiceOperation, ServiceRequest, ServiceResult, NULLIFIER_SECRET_LEN,
    OWNER_SIGNATURE_LEN, SALT_LEN, SERVICE_PROOF_TYPE, TAG_LEN,
};
use spr_keypair::constants::{BLINDING_LEN, SALT_LEN as SPR_SALT_LEN};

#[test]
fn key_lengths_match_spr_keypair() {
    assert_eq!(NULLIFIER_SECRET_LEN, BLINDING_LEN);
    assert_eq!(SALT_LEN, SPR_SALT_LEN);
}

/// Longest base58 encoding of a 32-byte Solana address.
const MAX_BASE58_ADDRESS_LEN: usize = 44;

/// Canonical `Decrypt` of [`UTXOS_PER_SIGNATURE`] empty recipient UTXOs.
///
/// Slots use `u64::MAX` (20 decimal digits) so every slot fits.
pub fn page_decrypt_request() -> ServiceRequest {
    let item = DecryptItem {
        ciphertext: vec![0; EMPTY_RECIPIENT_CIPHERTEXT_LEN],
        tag: [0; TAG_LEN],
        salt: [0; SALT_LEN],
        slot_index: u64::MAX,
        label: DecryptLabel::Transfer,
    };
    ServiceRequest {
        version: API_VERSION,
        client_response_public_key: vec![0x04; FRAME_PUBLIC_KEY_LEN],
        operation: ServiceOperation::Decrypt {
            signer: "1".repeat(MAX_BASE58_ADDRESS_LEN),
            signature: vec![0; OWNER_SIGNATURE_LEN],
            items: vec![item; UTXOS_PER_SIGNATURE],
            grant: None,
        },
    }
}

/// Canonical result for the same page: 50-byte plaintexts and the nullifier secret.
fn page_decrypt_result() -> ServiceResult {
    ServiceResult::Decrypt(DecryptedOutputs {
        nullifier_secrets: vec![NullifierSecret {
            seed_version: SEED_VERSION,
            nullifier_secret: [0; NULLIFIER_SECRET_LEN],
        }],
        plaintexts: vec![vec![0; EMPTY_RECIPIENT_CIPHERTEXT_LEN]; UTXOS_PER_SIGNATURE],
    })
}

pub fn page_inner_json() -> Result<String, TvcError> {
    jcs_serialize(&page_decrypt_request())
}

pub fn page_encrypted_request_len() -> Result<usize, TvcError> {
    let inner = page_inner_json()?;
    encrypted_request_http_len(inner.len())
}

fn page_encrypted_response_len() -> Result<usize, TvcError> {
    let result = jcs_serialize(&page_decrypt_result())?;
    let proof_payload = jcs_serialize(&OperationProofPayload {
        r#type: SERVICE_PROOF_TYPE.to_owned(),
        request_digest: [0; 32],
        result_digest: [0; 32],
        operation: OperationKind::ServiceDecrypt,
        timestamp_ms: u64::MAX,
    })?;
    let response = EncryptedResponse {
        encrypted_result: vec![0; result.len() + FRAME_OVERHEAD],
        tvc_app_proof: AppProof {
            scheme: TVC_APP_PROOF_SCHEME.to_owned(),
            public_key: vec![0x04; QOS_P256_PUBLIC_LEN],
            proof_payload,
            signature: vec![0; RAW_P256_SIGNATURE_LEN],
        },
    };
    Ok(jcs_serialize(&response)?.len())
}

#[test]
fn an_empty_page_fits_under_the_cap_and_the_reply_is_smaller() {
    use spr_decryption_wire::constants::{
        MAX_ENCRYPTED_REQUEST_BYTES, MAX_ENCRYPTED_RESPONSE_BYTES,
    };

    let request = page_encrypted_request_len().unwrap();
    let response = page_encrypted_response_len().unwrap();
    let reply = jcs_serialize(&page_decrypt_result()).unwrap();
    assert_eq!(request, 586_031, "the empty-page measurement moved");
    assert!(request < MAX_ENCRYPTED_REQUEST_BYTES as usize);
    assert!(
        response <= request,
        "page reply {response} exceeds the request body {request}"
    );
    assert!((reply.len() + FRAME_OVERHEAD) as u64 <= MAX_ENCRYPTED_RESPONSE_BYTES);
}

#[test]
fn utxos_larger_than_the_empty_page_fit_until_the_cap() {
    let page = page_inner_json().unwrap();
    parse_canonical_service_request(&page).unwrap();

    let mut room = page_decrypt_request();
    let ServiceOperation::Decrypt { items, .. } = &mut room.operation else {
        unreachable!("page request is a Decrypt");
    };
    items[0].ciphertext.extend(std::iter::repeat_n(0, 64));
    let room = jcs_serialize(&room).unwrap();
    assert!(room.len() > page.len());
    assert!(room.len() <= max_inner_len().unwrap());
    parse_canonical_service_request(&room).unwrap();

    let mut over = page_decrypt_request();
    let ServiceOperation::Decrypt { items, .. } = &mut over.operation else {
        unreachable!("page request is a Decrypt");
    };
    let excess = (max_inner_len().unwrap() - page.len()) / 2 + 1;
    items[0].ciphertext.extend(std::iter::repeat_n(0, excess));
    let over = jcs_serialize(&over).unwrap();
    assert!(over.len() > max_inner_len().unwrap());
    assert_eq!(
        parse_canonical_service_request(&over).unwrap_err().code,
        ErrorCode::RequestTooLarge
    );
}

/// The inner ceiling is the body cap seen through the wrapper, so it never refuses a request
/// whose HTTP body fits, and the first inner length it refuses cannot fit the body.
#[test]
fn the_inner_cap_admits_every_request_whose_body_fits() {
    use spr_decryption_wire::constants::MAX_ENCRYPTED_REQUEST_BYTES;

    let cap = MAX_ENCRYPTED_REQUEST_BYTES as usize;
    let padded = |address_len| ServiceOperation::EncryptionKeys {
        recipients: vec![KeyRecipient {
            address: "1".repeat(address_len),
            tag: [0; TAG_LEN],
        }],
    };
    let request = |inner_len: usize| {
        let mut request = ServiceRequest {
            version: API_VERSION,
            client_response_public_key: vec![0x04; FRAME_PUBLIC_KEY_LEN],
            operation: padded(0),
        };
        let padding = inner_len - jcs_serialize(&request).unwrap().len();
        request.operation = padded(padding);
        let inner = jcs_serialize(&request).unwrap();
        assert_eq!(inner.len(), inner_len);
        inner
    };

    let ceiling = max_inner_len().unwrap();
    assert!(encrypted_request_http_len(ceiling).unwrap() <= cap);
    assert!(encrypted_request_http_len(ceiling + 1).unwrap() > cap);
    parse_canonical_service_request(&request(ceiling)).unwrap();
    assert_eq!(
        parse_canonical_service_request(&request(ceiling + 1))
            .unwrap_err()
            .code,
        ErrorCode::RequestTooLarge
    );
}
