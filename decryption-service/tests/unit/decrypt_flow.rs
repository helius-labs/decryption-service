use ed25519_dalek::SigningKey;
use http::header::CONTENT_TYPE;
use http::{Request, StatusCode};
use qos_p256::P256Pair;
use spr_decryption_wire::constants::API_VERSION;
use spr_decryption_wire::encoding::{jcs_serialize, parse_strict_json};
use spr_decryption_wire::keys::{UserSeed, UtxoKey};
use spr_decryption_wire::protocol::{
    decrypt_message, export_message, service_request_digest, DecryptItem, DecryptLabel,
    DecryptedOutputs, EncryptedRequest, IssuedKeys, KeyRecipient, Network, ServiceOperation,
    ServiceRequest, ServiceResult, SERVICE_PROOF_TYPE,
};
use spr_keypair::NullifierKey;
use zeroize::Zeroizing;

use crate::enclave::Service;
use crate::error::OperationError;
use crate::ops::execute;
use crate::tests::testing;

const NETWORK: Network = Network::Devnet;
const RESPONSE_SECRET: [u8; 32] = [0x42; 32];
/// The sender's owner tag in these tests.
const TAG: [u8; 32] = [0x7a; 32];

fn recipient_signer() -> SigningKey {
    SigningKey::from_bytes(&[5; 32])
}

fn response_public_key_bytes(secret: &[u8; 32]) -> Vec<u8> {
    testing::response_key(secret).public_key().to_bytes()
}

fn other(network: Network) -> Network {
    match network {
        Network::Devnet => Network::Mainnet,
        Network::Mainnet => Network::Devnet,
    }
}

fn service_with_quorum_seed_and_network(quorum_seed: u8, network: Network) -> Service {
    let quorum = P256Pair::from_master_seed(&Zeroizing::new([quorum_seed; 32])).unwrap();
    let ephemeral = P256Pair::generate().unwrap();
    let mut release = testing::release();
    release.network = network;
    testing::unattested_service(release, ephemeral, quorum)
}

fn service_with_quorum_seed(quorum_seed: u8) -> Service {
    service_with_quorum_seed_and_network(quorum_seed, NETWORK)
}

fn service() -> Service {
    service_with_quorum_seed(1)
}

fn request(_service: &Service, operation: ServiceOperation) -> ServiceRequest {
    ServiceRequest {
        version: API_VERSION,
        client_response_public_key: response_public_key_bytes(&RESPONSE_SECRET),
        operation,
    }
}

fn envelope(service: &Service, request: &ServiceRequest) -> EncryptedRequest {
    testing::encrypt_request(service, &jcs_serialize(request).unwrap())
}

/// Opens an answer as a client does.
fn open(service: &Service, request: &ServiceRequest, response: &str) -> ServiceResult {
    let (payload, plaintext) = testing::open_response(
        &service.ephemeral.public_key().to_bytes(),
        response,
        &RESPONSE_SECRET,
    );
    assert_eq!(payload.r#type, SERVICE_PROOF_TYPE);
    assert_eq!(
        payload.request_digest,
        service_request_digest(request).unwrap()
    );
    assert_eq!(payload.operation, request.operation.kind());
    parse_strict_json(std::str::from_utf8(&plaintext).unwrap()).unwrap()
}

fn call(service: &Service, request: &ServiceRequest) -> Result<ServiceResult, OperationError> {
    let response = encrypted_response(service, request)?;
    Ok(open(service, request, &response))
}

fn decrypted(service: &Service, request: &ServiceRequest) -> DecryptedOutputs {
    match call(service, request).unwrap() {
        ServiceResult::Decrypt(outputs) => outputs,
        other => panic!("expected a Decrypt result, got {other:?}"),
    }
}

fn encrypted_response(
    service: &Service,
    request: &ServiceRequest,
) -> Result<String, OperationError> {
    let body = jcs_serialize(&envelope(service, request)).unwrap();
    execute(service, body.as_bytes())
}

fn refused(service: &Service, request: &ServiceRequest) {
    assert_eq!(
        encrypted_response(service, request).unwrap_err(),
        OperationError::Invalid
    );
}

fn recipient(owner: &SigningKey, tag: [u8; 32]) -> KeyRecipient {
    KeyRecipient {
        address: base58(owner),
        tag,
    }
}

fn encryption_keys(service: &Service, recipients: Vec<KeyRecipient>) -> ServiceRequest {
    request(service, ServiceOperation::EncryptionKeys { recipients })
}

fn issued(service: &Service, recipients: Vec<KeyRecipient>) -> IssuedKeys {
    match call(service, &encryption_keys(service, recipients)).unwrap() {
        ServiceResult::EncryptionKeys(issued) => issued,
        other => panic!("expected an EncryptionKeys result, got {other:?}"),
    }
}

fn base58(owner: &SigningKey) -> String {
    bs58::encode(owner.verifying_key().to_bytes()).into_string()
}

/// The nullifier public key a sender is given for `owner`.
fn nullifier_public_key(service: &Service, owner: &SigningKey) -> [u8; 32] {
    issued(service, vec![recipient(owner, TAG)]).keys[0].nullifier_public_key
}

/// An `Export` that `owner` signed for `network`.
fn export(service: &Service, owner: &SigningKey, network: Network) -> ServiceRequest {
    let mut request = request(
        service,
        ServiceOperation::Export {
            owner: base58(owner),
            signature: Vec::new(),
        },
    );
    let message = export_message(
        &owner.verifying_key().to_bytes(),
        network,
        &service_request_digest(&request).unwrap(),
    );
    let ServiceOperation::Export { signature, .. } = &mut request.operation else {
        unreachable!()
    };
    *signature = testing::sign(owner, &message);
    request
}

/// A `Decrypt` request for `items` that `owner` signed for `network`.
fn decrypt(
    service: &Service,
    owner: &SigningKey,
    network: Network,
    items: Vec<DecryptItem>,
) -> ServiceRequest {
    let mut request = request(
        service,
        ServiceOperation::Decrypt {
            signer: base58(owner),
            signature: Vec::new(),
            items,
            grant: None,
        },
    );
    let message = decrypt_message(
        &owner.verifying_key().to_bytes(),
        network,
        &service_request_digest(&request).unwrap(),
    );
    let ServiceOperation::Decrypt { signature, .. } = &mut request.operation else {
        unreachable!()
    };
    *signature = testing::sign(owner, &message);
    request
}

/// What a sender does: asks the service for `owner`'s key and encrypts `plaintext` with it.
fn transfer_output(
    service: &Service,
    owner: &SigningKey,
    plaintext: &[u8],
    slot: u32,
) -> DecryptItem {
    let issued = issued(service, vec![recipient(owner, TAG)]);
    DecryptItem {
        ciphertext: UtxoKey::from_bytes(&issued.keys[0].utxo_key).encrypt(
            plaintext,
            &issued.salt,
            slot,
        ),
        tag: TAG,
        salt: issued.salt.to_vec(),
        slot_index: slot.into(),
        label: DecryptLabel::Transfer,
    }
}

#[path = "encryption_keys.rs"]
mod encryption_keys;

#[path = "export.rs"]
mod export;

#[path = "owner_authorization.rs"]
mod owner_authorization;

#[path = "view_grant.rs"]
mod view_grant;

#[path = "output_handling.rs"]
mod output_handling;

#[path = "release_binding.rs"]
mod release_binding;

#[path = "response_privacy.rs"]
mod response_privacy;
