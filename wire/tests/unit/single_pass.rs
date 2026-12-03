//! Equivalence tests for single-pass request parsing and direct JCS serializers.

use crate::decryption_service::{
    jcs_serialize_service_result, parse_service_request,
    parse_service_request_and_digest_from_canonical, service_request_digest, DecryptedOutputs,
    ServiceOperation, ServiceRequest, ServiceResult, ViewGrant,
};
use crate::encoding::{
    canonicalize_json_value, jcs_serialize, parse_strict_canonical_value, to_canonical_value,
};
use crate::types::{
    jcs_serialize_encrypted_response, AppProof, DecryptItem, DecryptLabel, EncryptedResponse,
    KdfMode, Network,
};

fn sample_item(slot: u64) -> DecryptItem {
    DecryptItem {
        ciphertext: vec![0xab, 0xcd, 0x01],
        ephemeral_viewing_public_key: vec![0x11; 32],
        salt: vec![0x22; 16],
        slot_index: slot,
        label: DecryptLabel::Transfer,
        kdf: KdfMode::HkdfSha256Ctr,
    }
}

fn assert_single_pass_matches(json: &str) {
    let value = parse_strict_canonical_value(json).expect("valid canonical JSON");
    let (fast_req, fast_digest) =
        parse_service_request_and_digest_from_canonical(value, json.len())
            .expect("single-pass parse");
    let ref_req = parse_service_request(json).expect("reference parse");
    let ref_digest = service_request_digest(&ref_req).expect("reference digest");
    assert_eq!(fast_req, ref_req);
    assert_eq!(fast_digest, ref_digest);
}

#[test]
fn single_pass_request_and_digest_match_reference() {
    let pk_req = ServiceRequest {
        version: 1,
        request_id: [0x01; 32],
        quorum_key_id: "key-1".to_owned(),
        quorum_key_epoch: 1,
        client_response_public_key: vec![0x02; 33],
        operation: ServiceOperation::PublicKeys {
            address: "11111111111111111111111111111111".to_owned(),
        },
    };
    assert_single_pass_matches(&jcs_serialize(&pk_req).unwrap());

    let decrypt_no_grant = ServiceRequest {
        version: 1,
        request_id: [0x03; 32],
        quorum_key_id: "key-1".to_owned(),
        quorum_key_epoch: 1,
        client_response_public_key: vec![0x04; 33],
        operation: ServiceOperation::Decrypt {
            signer: "11111111111111111111111111111111".to_owned(),
            signature: [0x55; 64],
            items: vec![sample_item(0), sample_item(1)],
            grant: None,
        },
    };
    assert_single_pass_matches(&jcs_serialize(&decrypt_no_grant).unwrap());

    // Explicit `"grant":null` must also hash identically to `service_request_digest`.
    let mut with_null_grant = to_canonical_value(&decrypt_no_grant).unwrap();
    with_null_grant["operation"]
        .as_object_mut()
        .unwrap()
        .insert("grant".to_owned(), serde_json::Value::Null);
    let null_grant_json = canonicalize_json_value(&with_null_grant).unwrap();
    assert_single_pass_matches(&null_grant_json);

    let decrypt_with_grant = ServiceRequest {
        version: 1,
        request_id: [0x05; 32],
        quorum_key_id: "key-1".to_owned(),
        quorum_key_epoch: 2,
        client_response_public_key: vec![0x06; 33],
        operation: ServiceOperation::Decrypt {
            signer: "11111111111111111111111111111111".to_owned(),
            signature: [0x77; 64],
            items: vec![sample_item(0)],
            grant: Some(Box::new(ViewGrant {
                owner: "11111111111111111111111111111111".to_owned(),
                grantee: "11111111111111111111111111111111".to_owned(),
                network: Network::Devnet,
                quorum_key_id: "key-1".to_owned(),
                quorum_key_epoch: 2,
                not_before_ms: 1_000,
                expiry_ms: 2_000,
                signature: [0x88; 64],
            })),
        },
    };
    assert_single_pass_matches(&jcs_serialize(&decrypt_with_grant).unwrap());
}

#[test]
fn direct_jcs_serializers_match_reference() {
    let pk_res = ServiceResult::PublicKeys {
        viewing_public_key: [0xaa; 33],
        nullifier_public_key: [0xbb; 32],
    };
    assert_eq!(
        jcs_serialize_service_result(&pk_res),
        jcs_serialize(&pk_res).unwrap()
    );

    let dec_res = ServiceResult::Decrypt(DecryptedOutputs {
        nullifier_secret: [0xcc; 31],
        plaintexts: vec![vec![], vec![0x00, 0x0f, 0xff]],
    });
    assert_eq!(
        jcs_serialize_service_result(&dec_res),
        jcs_serialize(&dec_res).unwrap()
    );

    let enc_resp = EncryptedResponse {
        version: 1,
        request_id: [0xdd; 32],
        encrypted_result: vec![0x01, 0x23, 0x45, 0xef],
        tvc_app_proof: AppProof {
            scheme: "spr.decryption_service.app_proof.v1".to_owned(),
            public_key: vec![0x02; 33],
            proof_payload: "{\"a\":\"b\",\"c\":1}".to_owned(),
            signature: vec![0x99; 64],
        },
    };
    assert_eq!(
        jcs_serialize_encrypted_response(&enc_resp).unwrap(),
        jcs_serialize(&enc_resp).unwrap()
    );
}
