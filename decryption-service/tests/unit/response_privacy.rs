//! Enclave response-key privacy and replay binding tests (INV-05).

use spr_decryption_wire::frame::FrameDomain;
use spr_decryption_wire::protocol::EncryptedResponse;

use super::*;
use crate::tests::testing::response_key;

#[test]
fn replay_keeps_the_signed_response_key_and_cannot_retarget_the_result() {
    let service = service();
    let owner = recipient_signer();
    let request = decrypt(
        &service,
        &owner,
        NETWORK,
        vec![transfer_output(&service, &owner, b"ten usdc", 0)],
    );
    let other_secret = [0x43; 32];
    let body = jcs_serialize(&envelope(&service, &request)).unwrap();

    for _ in 0..2 {
        let response = execute(&service, body.as_bytes()).unwrap();
        let envelope: EncryptedResponse = parse_strict_json(&response).unwrap();
        assert!(response_key(&other_secret)
            .open(FrameDomain::Response, &envelope.encrypted_result)
            .is_none());
        let ServiceResult::Decrypt(result) = open(&service, &request, &response) else {
            panic!("expected a Decrypt result");
        };
        assert_eq!(result.plaintexts, [b"ten usdc".to_vec()]);
    }

    let mut retargeted = request;
    retargeted.client_response_public_key = response_public_key_bytes(&other_secret);
    refused(&service, &retargeted);
}

#[test]
fn a_response_key_must_pass_the_fips_203_check() {
    let service = service();
    let mut request = encryption_keys(&service, vec![recipient(&recipient_signer(), TAG)]);
    assert!(call(&service, &request).is_ok());
    let valid = response_public_key_bytes(&RESPONSE_SECRET);
    let mut above_the_modulus = valid.clone();
    above_the_modulus[..2].fill(0xff);
    for key in [above_the_modulus, valid[..1567].to_vec(), Vec::new()] {
        request.client_response_public_key = key;
        refused(&service, &request);
    }
}
