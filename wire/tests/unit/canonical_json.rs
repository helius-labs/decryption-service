//! Canonical hex JSON encoding tests for wire requests and decrypted results (INV-11).

use crate::encoding::{jcs_serialize, parse_strict_json, parse_strict_struct};
use crate::error::ErrorCode;
use crate::keys::{NullifierSecret, UserSeed, UtxoKey};
use crate::protocol::{
    parse_canonical_operation_proof_payload, parse_canonical_request_key_proof_payload,
    parse_canonical_service_request, parse_canonical_service_result, write_encrypted_request_jcs,
    write_encrypted_response_jcs, write_operation_proof_payload_jcs, write_service_request_jcs,
    write_service_result_jcs, write_view_grant_jcs, AppProof, DecryptItem, DecryptLabel,
    DecryptedOutputs, EncryptedRequest, EncryptedResponse, EncryptionKeys, KeyRecipient, Network,
    OperationKind, OperationProofPayload, RecipientKeys, RequestKeyProofPayload, ServiceOperation,
    ServiceRequest, ServiceResult, ViewGrant,
};

#[test]
fn results_encode_plaintexts_as_lowercase_hex_strings() {
    let decrypt = ServiceResult::Decrypt(DecryptedOutputs {
        nullifier_secrets: vec![NullifierSecret {
            seed_version: 1,
            nullifier_secret: [0xab; 31],
        }],
        plaintexts: vec![vec![1, 2], Vec::new()],
    });
    let json = serde_json::to_string(&decrypt).unwrap();
    assert_eq!(
        json,
        format!(
            concat!(
                r#"{{"type":"Decrypt","#,
                r#""nullifier_secrets":[{{"seed_version":1,"nullifier_secret":"{}"}}],"#,
                r#""plaintexts":["0102",""]}}"#
            ),
            "ab".repeat(31)
        )
    );
    assert_eq!(parse_strict_json::<ServiceResult>(&json).unwrap(), decrypt);
    for invalid in [json.replace("0102", "0x01"), json.replace("0102", "AB")] {
        assert_eq!(
            parse_strict_json::<ServiceResult>(&invalid)
                .unwrap_err()
                .code,
            ErrorCode::InvalidHex,
            "{invalid}"
        );
    }
    assert_eq!(
        parse_strict_json::<ServiceResult>(&json.replace(r#"["0102",""]"#, r#""01""#))
            .unwrap_err()
            .code,
        ErrorCode::InvalidCanonicalJson
    );
}

#[test]
fn request_ciphertext_is_a_hex_string() {
    let request = r#"{"ciphertext":"ff"}"#;
    let parsed = parse_strict_struct::<EncryptedRequest>(request).unwrap();
    assert_eq!(parsed.ciphertext, [0xff]);
    assert_eq!(serde_json::to_string(&parsed).unwrap(), request);
}

#[test]
fn streaming_jcs_writers_match_general_jcs_for_all_wire_structs() {
    let req = EncryptedRequest {
        ciphertext: vec![0xde, 0xad],
    };
    let mut enc_req_buf = Vec::new();
    write_encrypted_request_jcs(&mut enc_req_buf, &req).unwrap();
    assert_eq!(
        String::from_utf8(enc_req_buf).unwrap(),
        jcs_serialize(&req).unwrap()
    );

    let payload = OperationProofPayload {
        r#type: "spr.decryption_service.v1".into(),
        request_digest: [2; 32],
        result_digest: [3; 32],
        operation: OperationKind::ServiceDecrypt,
        timestamp_ms: 1_700_000_000_000,
    };
    let mut payload_buf = Vec::new();
    write_operation_proof_payload_jcs(&mut payload_buf, &payload).unwrap();
    let payload_jcs = String::from_utf8(payload_buf).unwrap();
    assert_eq!(payload_jcs, jcs_serialize(&payload).unwrap());
    assert_eq!(
        parse_canonical_operation_proof_payload(&payload_jcs).unwrap(),
        payload
    );

    let response = EncryptedResponse {
        encrypted_result: vec![0xbe, 0xef],
        tvc_app_proof: AppProof {
            scheme: "SCHEME".into(),
            public_key: vec![0x04; 65],
            proof_payload: payload_jcs,
            signature: vec![0x55; 64],
        },
    };
    let mut enc_res_buf = Vec::new();
    write_encrypted_response_jcs(&mut enc_res_buf, &response).unwrap();
    assert_eq!(
        String::from_utf8(enc_res_buf).unwrap(),
        jcs_serialize(&response).unwrap()
    );

    let item = DecryptItem {
        ciphertext: vec![1, 2, 3],
        tag: [4; 32],
        salt: [5; 16],
        slot_index: 9,
        label: DecryptLabel::Transfer,
    };

    let grant = ViewGrant {
        owner: "owner".into(),
        grantee: "grantee".into(),
        network: Network::Mainnet,
        not_before_ms: 100,
        expiry_ms: 200,
        signature: vec![0xaa; 65],
    };
    let mut grant_buf = Vec::new();
    write_view_grant_jcs(&mut grant_buf, &grant, true).unwrap();
    assert_eq!(
        String::from_utf8(grant_buf).unwrap(),
        jcs_serialize(&grant).unwrap()
    );

    for op in [
        ServiceOperation::EncryptionKeys {
            recipients: vec![
                KeyRecipient {
                    address: "addr".into(),
                    tag: [6; 32],
                },
                KeyRecipient {
                    address: "other".into(),
                    tag: [7; 32],
                },
            ],
        },
        ServiceOperation::Export {
            owner: "owner".into(),
            signature: vec![0xdd; 65],
        },
        ServiceOperation::Decrypt {
            signer: "signer".into(),
            signature: vec![0xbb; 65],
            items: vec![item.clone()],
            grant: None,
        },
        ServiceOperation::Decrypt {
            signer: "grantee".into(),
            signature: vec![0xcc; 65],
            items: vec![item],
            grant: Some(Box::new(grant)),
        },
    ] {
        let srv_req = ServiceRequest {
            version: 1,
            client_response_public_key: vec![0x04; 65],
            operation: op,
        };
        let mut req_buf = Vec::new();
        write_service_request_jcs(&mut req_buf, &srv_req, true).unwrap();
        let streamed = String::from_utf8(req_buf).unwrap();
        assert_eq!(streamed, jcs_serialize(&srv_req).unwrap());
        let (parsed, digest) = parse_canonical_service_request(&streamed).unwrap();
        assert_eq!(parsed, srv_req);
        assert_eq!(
            digest,
            crate::protocol::service_request_digest(&srv_req).unwrap()
        );
    }

    for result in [
        ServiceResult::EncryptionKeys(EncryptionKeys {
            salt: [0x11; 16],
            keys: vec![
                RecipientKeys {
                    utxo_key: UtxoKey::from_bytes(&[0x12; 32]),
                    nullifier_public_key: [0x22; 32],
                },
                RecipientKeys {
                    utxo_key: UtxoKey::from_bytes(&[0x13; 32]),
                    nullifier_public_key: [0x23; 32],
                },
            ],
        }),
        ServiceResult::Export {
            user_seeds: [1, 2]
                .map(|seed_version| UserSeed {
                    seed_version,
                    user_seed: [0x44; 32],
                })
                .to_vec(),
        },
        ServiceResult::Decrypt(DecryptedOutputs {
            nullifier_secrets: [1, 2]
                .map(|seed_version| NullifierSecret {
                    seed_version,
                    nullifier_secret: [0x33; 31],
                })
                .to_vec(),
            plaintexts: vec![vec![0x01, 0x02], Vec::new(), vec![0xff]],
        }),
    ] {
        let mut buf = Vec::new();
        write_service_result_jcs(&mut buf, &result).unwrap();
        let streamed = String::from_utf8(buf).unwrap();
        assert_eq!(streamed, jcs_serialize(&result).unwrap());
        assert_eq!(parse_canonical_service_result(&streamed).unwrap(), result);
    }
}

#[test]
fn parse_strict_struct_rejects_duplicate_and_unknown_fields() {
    assert_eq!(
        parse_strict_struct::<EncryptedRequest>(r#"{"ciphertext":"ff","ciphertext":"ff"}"#)
            .unwrap_err()
            .code,
        ErrorCode::DuplicateJsonField
    );
    assert_eq!(
        parse_strict_struct::<EncryptedRequest>(r#"{"ciphertext":"ff","extra":1}"#)
            .unwrap_err()
            .code,
        ErrorCode::UnknownJsonField
    );
}

/// The App Proof payload carries `timestampMs` as a canonical decimal string between
/// `result_digest` and `type`, and the parser accepts no other form of it.
#[test]
fn the_proof_payload_carries_timestamp_ms_as_a_decimal_string_in_jcs_order() {
    let canonical = concat!(
        r#"{"operation":"ServiceEncryptionKeys","#,
        r#""request_digest":"0202020202020202020202020202020202020202020202020202020202020202","#,
        r#""result_digest":"0303030303030303030303030303030303030303030303030303030303030303","#,
        r#""timestampMs":"18446744073709551615","type":"spr.decryption_service.v1"}"#,
    );
    let payload = OperationProofPayload {
        r#type: "spr.decryption_service.v1".into(),
        request_digest: [2; 32],
        result_digest: [3; 32],
        operation: OperationKind::ServiceEncryptionKeys,
        timestamp_ms: u64::MAX,
    };
    let mut written = Vec::new();
    write_operation_proof_payload_jcs(&mut written, &payload).unwrap();
    assert_eq!(String::from_utf8(written).unwrap(), canonical);
    assert_eq!(
        parse_canonical_operation_proof_payload(canonical).unwrap(),
        payload
    );

    let field = r#""timestampMs":"18446744073709551615","#;
    let refused = |json: String, code: ErrorCode| {
        assert_eq!(
            parse_canonical_operation_proof_payload(&json)
                .unwrap_err()
                .code,
            code,
            "{json}"
        );
    };
    refused(
        canonical.replace(field, ""),
        ErrorCode::InvalidCanonicalJson,
    );
    refused(
        canonical.replace(field, r#""timestampMs":1700000000000,"#),
        ErrorCode::InvalidCanonicalJson,
    );
    refused(
        canonical.replace(field, r#""timestampMs":"01","#),
        ErrorCode::InvalidDecimal,
    );
    refused(
        canonical.replace(field, r#""timestamp_ms":"1","#),
        ErrorCode::UnknownJsonField,
    );
    // Valid fields in serde order rather than JCS order.
    refused(
        canonical
            .replace(field, "")
            .replace(r#"v1"}"#, r#"v1","timestampMs":"1"}"#),
        ErrorCode::InvalidCanonicalJson,
    );
}

#[test]
fn the_request_key_payload_is_canonical_and_strict() {
    let payload = RequestKeyProofPayload {
        r#type: "spr.decryption_service.request_key.v1".into(),
        request_public_key: vec![0xab; 3],
        timestamp_ms: 7,
    };
    let canonical = concat!(
        r#"{"request_public_key":"ababab","timestampMs":"7","#,
        r#""type":"spr.decryption_service.request_key.v1"}"#,
    );
    assert_eq!(jcs_serialize(&payload).unwrap(), canonical);
    assert_eq!(
        parse_canonical_request_key_proof_payload(canonical).unwrap(),
        payload
    );
    for refused in [
        format!(" {canonical}"),
        canonical.replace(r#""timestampMs":"7","#, ""),
        canonical.replace(r#""7""#, "7"),
        canonical.replace(r#""type""#, r#""extra":1,"type""#),
    ] {
        assert!(
            parse_canonical_request_key_proof_payload(&refused).is_err(),
            "{refused}"
        );
    }
}

/// Debug output of a result reaches logs, so no key or plaintext may be in it.
#[test]
fn results_do_not_print_secrets() {
    for result in [
        ServiceResult::EncryptionKeys(EncryptionKeys {
            salt: [0; 16],
            keys: vec![RecipientKeys {
                utxo_key: UtxoKey::from_bytes(&[77; 32]),
                nullifier_public_key: [0; 32],
            }],
        }),
        ServiceResult::Decrypt(DecryptedOutputs {
            nullifier_secrets: vec![NullifierSecret {
                seed_version: 1,
                nullifier_secret: [77; 31],
            }],
            plaintexts: vec![vec![77]],
        }),
        ServiceResult::Export {
            user_seeds: vec![UserSeed {
                seed_version: 1,
                user_seed: [77; 32],
            }],
        },
    ] {
        assert!(!format!("{result:?}").contains("77"));
    }
}
