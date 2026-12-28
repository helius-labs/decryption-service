//! Decryption request digest, Solana off-chain message, strict parsing, and view-grant window tests (INV-04, INV-09).

use sha3::{Digest, Sha3_256};

use crate::encoding::{encode_lower_hex, jcs_serialize};
use crate::protocol::{
    accept_view_grant_window, decode_ed25519_signature, decrypt_message, encode_ed25519_signature,
    export_message, parse_canonical_service_request, service_request_digest,
    service_request_ref_digest_and_signed_len, DecryptItem, DecryptLabel, KeyRecipient, Network,
    ServiceOperation, ServiceOperationRef, ServiceRequest, ServiceRequestRef, MAX_VIEW_GRANT_MS,
};

fn request(operation: ServiceOperation) -> ServiceRequest {
    ServiceRequest {
        version: 1,
        client_response_public_key: vec![4; 1568],
        operation,
    }
}

fn decrypt(signature: Vec<u8>, slot_index: u64) -> ServiceOperation {
    ServiceOperation::Decrypt {
        signer: "11111111111111111111111111111111".to_owned(),
        signature,
        grant: None,
        items: vec![DecryptItem {
            ciphertext: vec![1, 2, 3],
            tag: [4; 32],
            salt: [0; 16],
            slot_index,
            label: DecryptLabel::Transfer,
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
    expected.extend_from_slice(&Sha3_256::digest(b"TSPP/decryption-service/decrypt/v1"));
    expected.extend_from_slice(&[0, 1]);
    expected.extend_from_slice(&[7; 32]);
    expected.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    expected.extend_from_slice(payload.as_bytes());
    assert_eq!(message, expected);
    // The TypeScript client checks the same vector.
    assert_eq!(
        encode_lower_hex(&message),
        concat!(
            "ff736f6c616e61206f6666636861696e009d7cd441e90dce0682bf6bc34361e970abdaecb3abf11d05c17262163d87d5",
            "d3000107070707070707070707070707070707070707070707070707070707070707076b00545350502f646563727970",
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
    let digest = service_request_digest(&request(decrypt(vec![0; 65], 0))).unwrap();
    // The TypeScript client checks the same vector.
    assert_eq!(
        encode_lower_hex(&digest),
        "6ae76ddbe19cd745b4a56ba27a4969d8fd807c18e6d070aac832b84d456d0564"
    );
    assert_eq!(
        digest,
        service_request_digest(&request(decrypt(vec![1; 65], 0))).unwrap()
    );
    assert_ne!(
        digest,
        service_request_digest(&request(decrypt(vec![0; 65], 1))).unwrap()
    );
    let mut other_key = request(decrypt(vec![0; 65], 0));
    other_key.client_response_public_key = vec![5; 1568];
    assert_ne!(digest, service_request_digest(&other_key).unwrap());
    let mut other_version = request(decrypt(vec![0; 65], 0));
    other_version.version = 2;
    assert_ne!(digest, service_request_digest(&other_version).unwrap());
}

#[test]
fn a_request_parses_strictly() {
    let request = request(ServiceOperation::EncryptionKeys {
        recipients: vec![KeyRecipient {
            address: "11111111111111111111111111111111".to_owned(),
            tag: [4; 32],
        }],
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
fn a_salt_is_16_bytes() {
    let request = request(decrypt(vec![0; 65], 0));
    for len in [0, 15, 17] {
        let mut wire = serde_json::to_value(&request).unwrap();
        wire["operation"]["items"][0]["salt"] = serde_json::json!("01".repeat(len));
        assert!(
            parse_canonical_service_request(&jcs_serialize(&wire).unwrap()).is_err(),
            "{len}"
        );
    }
}

#[test]
fn decrypt_items_reject_prerelease_fields() {
    let request = request(decrypt(vec![0; 65], 0));
    let mut wire = serde_json::to_value(&request).unwrap();
    for field in ["viewing_public_key", "ephemeral_viewing_public_key"] {
        let mut wire = wire.clone();
        wire["operation"]["items"][0][field] = serde_json::json!("04".repeat(33));
        assert!(parse_canonical_service_request(&jcs_serialize(&wire).unwrap()).is_err());
    }
    wire["operation"]["items"][0]["label"] = serde_json::json!("RingDeposit");
    assert!(parse_canonical_service_request(&jcs_serialize(&wire).unwrap()).is_err());
}

#[test]
fn a_request_refuses_the_fields_removed_from_the_wire() {
    let request = request(decrypt(vec![0; 65], 0));
    let mut with_kdf = serde_json::to_value(&request).unwrap();
    with_kdf["operation"]["items"][0]["kdf"] = serde_json::json!("HkdfSha256Ctr");
    assert!(parse_canonical_service_request(&jcs_serialize(&with_kdf).unwrap()).is_err());
    for (field, value) in [
        ("request_id", serde_json::json!("01".repeat(32))),
        ("quorum_key_id", serde_json::json!("quorum")),
        ("quorum_key_epoch", serde_json::json!("1")),
    ] {
        let mut wire = serde_json::to_value(&request).unwrap();
        wire[field] = value;
        assert!(
            parse_canonical_service_request(&jcs_serialize(&wire).unwrap()).is_err(),
            "{field}"
        );
    }
}

/// Each owner message has its own application domain, so no signature carries over.
#[test]
fn the_export_message_warns_and_names_its_own_domain_and_network() {
    let message = export_message(&[7; 32], Network::Devnet, &[9; 32]);
    let payload = format!(
        "WARNING: this exports the key to all past and future private payments to this address. \
         Whoever receives it can read them, and this cannot be undone. \
         TSPP/decryption-service/export/v1/devnet/{}",
        "09".repeat(32)
    );
    let mut expected = b"\xffsolana offchain\0".to_vec();
    expected.extend_from_slice(&Sha3_256::digest(b"TSPP/decryption-service/export/v1"));
    expected.extend_from_slice(&[0, 1]);
    expected.extend_from_slice(&[7; 32]);
    expected.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    expected.extend_from_slice(payload.as_bytes());
    assert_eq!(message, expected);
    assert_ne!(
        message,
        export_message(&[7; 32], Network::Mainnet, &[9; 32])
    );
    assert_ne!(
        message,
        decrypt_message(&[7; 32], Network::Devnet, &[9; 32])
    );
}

#[test]
fn an_export_digest_leaves_out_the_signature_and_covers_the_owner() {
    let export = |owner: &str, signature: u8| {
        request(ServiceOperation::Export {
            owner: owner.to_owned(),
            signature: vec![signature; 65],
        })
    };
    let digest = service_request_digest(&export("owner", 0)).unwrap();
    // The TypeScript client checks the same vector.
    assert_eq!(
        encode_lower_hex(&digest),
        "23c34891b6498c8b29e045aaec722f2ab21d9736cdea6fc4f9aabe860d831bfc"
    );
    assert_eq!(digest, service_request_digest(&export("owner", 1)).unwrap());
    assert_ne!(digest, service_request_digest(&export("other", 0)).unwrap());

    // What the enclave hashes from the bytes it parsed, and what the client sizes before signing.
    let signed = export("owner", 1);
    let json = jcs_serialize(&signed).unwrap();
    assert_eq!(parse_canonical_service_request(&json).unwrap().1, digest);
    let unsigned = ServiceRequestRef {
        version: 1,
        client_response_public_key: &signed.client_response_public_key,
        operation: ServiceOperationRef::Export {
            owner: "owner",
            signature: None,
        },
    };
    assert_eq!(
        service_request_ref_digest_and_signed_len(&unsigned).unwrap(),
        (digest, json.len())
    );
}

#[test]
fn an_owner_signature_is_the_ed25519_scheme_byte_and_64_bytes() {
    let signature = [7; 64];
    let encoded = encode_ed25519_signature(&signature);
    assert_eq!(encoded.len(), 65);
    assert_eq!(encoded[0], 0);
    assert_eq!(decode_ed25519_signature(&encoded).unwrap(), &signature);

    let mut other_scheme = encoded.clone();
    other_scheme[0] = 1;
    for refused in [&[][..], &[0], &signature, &encoded[..64], &other_scheme] {
        assert!(decode_ed25519_signature(refused).is_err());
    }
    assert!(decode_ed25519_signature(&[encoded.as_slice(), &[0]].concat()).is_err());
}
