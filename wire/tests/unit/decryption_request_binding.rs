//! Decryption request digest, Solana off-chain message, strict parsing, and view-grant window tests (INV-04, INV-09).

use sha2::{Digest, Sha256};

use crate::encoding::{encode_lower_hex, jcs_serialize};
use crate::protocol::{
    accept_view_grant_window, decrypt_message, parse_canonical_service_request,
    service_request_digest, DecryptItem, DecryptLabel, KdfMode, Network, ServiceOperation,
    ServiceRequest, MAX_VIEW_GRANT_MS,
};

fn request(operation: ServiceOperation) -> ServiceRequest {
    ServiceRequest {
        version: 1,
        request_id: [1; 32],
        quorum_key_id: "quorum".to_owned(),
        quorum_key_epoch: 1,
        client_response_public_key: vec![4; 65],
        operation,
    }
}

fn decrypt(signature: [u8; 64], slot_index: u64) -> ServiceOperation {
    ServiceOperation::Decrypt {
        signer: "11111111111111111111111111111111".to_owned(),
        signature,
        grant: None,
        items: vec![DecryptItem {
            ciphertext: vec![1, 2, 3],
            ephemeral_viewing_public_key: vec![4; 33],
            salt: vec![0; 16],
            slot_index,
            label: DecryptLabel::Transfer,
            kdf: KdfMode::HkdfSha256Ctr,
        }],
    }
}

#[test]
fn the_decrypt_message_is_a_solana_offchain_message() {
    let message = decrypt_message(&[7; 32], Network::Mainnet, &[9; 32]);
    let payload = format!(
        "TSPP/decryption-service/decrypt/v1/mainnet/{}",
        "09".repeat(32)
    );
    let mut expected = b"\xffsolana offchain\0".to_vec();
    expected.extend_from_slice(&Sha256::digest(b"TSPP/decryption-service/decrypt/v1"));
    expected.extend_from_slice(&[0, 1]);
    expected.extend_from_slice(&[7; 32]);
    expected.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    expected.extend_from_slice(payload.as_bytes());
    assert_eq!(message, expected);
    // The TypeScript client checks the same vector.
    assert_eq!(
        encode_lower_hex(&message),
        concat!(
            "ff736f6c616e61206f6666636861696e005be1ef179167714826436f2f8f69579bd2bd3f7b3ad3cf18e4a0b6a1a0700e",
            "27000107070707070707070707070707070707070707070707070707070707070707076b00545350502f646563727970",
            "74696f6e2d736572766963652f646563727970742f76312f6d61696e6e65742f30393039303930393039303930393039",
            "303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039"
        )
    );
    assert_ne!(
        message,
        decrypt_message(&[7; 32], Network::Devnet, &[9; 32]),
        "a message names its network"
    );
}

#[test]
fn the_request_digest_covers_everything_but_the_signature() {
    let digest = service_request_digest(&request(decrypt([0; 64], 0))).unwrap();
    // The TypeScript client checks the same vector.
    assert_eq!(
        encode_lower_hex(&digest),
        "faf444007002b7bd31641484f9b07ebc4447d7f78e9e6c5a2f8e5f4f5a033225"
    );
    assert_eq!(
        digest,
        service_request_digest(&request(decrypt([1; 64], 0))).unwrap()
    );
    assert_ne!(
        digest,
        service_request_digest(&request(decrypt([0; 64], 1))).unwrap()
    );
    let mut other_key = request(decrypt([0; 64], 0));
    other_key.client_response_public_key = vec![5; 65];
    assert_ne!(digest, service_request_digest(&other_key).unwrap());
    let mut other_quorum = request(decrypt([0; 64], 0));
    other_quorum.quorum_key_id = "quorum-2".to_owned();
    assert_ne!(digest, service_request_digest(&other_quorum).unwrap());
    let mut other_epoch = request(decrypt([0; 64], 0));
    other_epoch.quorum_key_epoch = 2;
    assert_ne!(digest, service_request_digest(&other_epoch).unwrap());
    let mut other_version = request(decrypt([0; 64], 0));
    other_version.version = 2;
    assert_ne!(digest, service_request_digest(&other_version).unwrap());
}

#[test]
fn a_request_parses_strictly() {
    let request = request(ServiceOperation::PublicKeys {
        address: "11111111111111111111111111111111".to_owned(),
    });
    let json = jcs_serialize(&request).unwrap();
    assert_eq!(parse_canonical_service_request(&json).unwrap().0, request);
    assert!(parse_canonical_service_request(&json.replacen('{', r#"{"extra":1,"#, 1)).is_err());
}

#[test]
fn the_view_grant_window_is_half_open_and_at_most_thirty_minutes() {
    let now = 1_000_000;
    assert!(accept_view_grant_window(now, now + MAX_VIEW_GRANT_MS, now).is_ok());
    assert!(accept_view_grant_window(now, now + MAX_VIEW_GRANT_MS, now + 1).is_ok());
    assert!(
        accept_view_grant_window(now, now + MAX_VIEW_GRANT_MS, now + MAX_VIEW_GRANT_MS).is_err()
    );
    assert!(accept_view_grant_window(now, now, now).is_err());
    assert!(accept_view_grant_window(now, now + MAX_VIEW_GRANT_MS + 1, now).is_err());
    assert!(accept_view_grant_window(now + 1, now + 2, now).is_err());
}

#[test]
fn decrypt_items_reject_prerelease_fields() {
    let request = request(decrypt([0; 64], 0));
    let mut wire = serde_json::to_value(&request).unwrap();
    wire["operation"]["items"][0]["viewing_public_key"] = serde_json::json!("04".repeat(33));
    assert!(parse_canonical_service_request(&wire.to_string()).is_err());
}

#[test]
fn a_decrypt_item_names_its_kdf() {
    let request = request(decrypt([0; 64], 0));
    let mut missing = serde_json::to_value(&request).unwrap();
    missing["operation"]["items"][0]
        .as_object_mut()
        .unwrap()
        .remove("kdf");
    assert!(parse_canonical_service_request(&missing.to_string()).is_err());
    let mut unknown = serde_json::to_value(&request).unwrap();
    unknown["operation"]["items"][0]["kdf"] = serde_json::json!("PoseidonCtr");
    assert!(parse_canonical_service_request(&unknown.to_string()).is_err());
}
