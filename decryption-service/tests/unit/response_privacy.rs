//! Enclave response-key privacy and replay binding tests (INV-05).

use spr_decryption_wire::protocol::EncryptedResponse;

use super::*;
use crate::tests::testing::response_key;

#[test]
fn replay_keeps_the_signed_response_key_and_cannot_retarget_the_result() {
    let service = service();
    let owner = recipient_signer();
    let (viewing, _) = service_keys(&service, &owner);
    let request = decrypt(
        &service,
        &owner,
        NETWORK,
        vec![transfer_output(viewing, b"ten usdc", 0)],
    );
    let other_secret = [0x43; 32];
    let body = jcs_serialize(&envelope(&service, &request)).unwrap();

    for _ in 0..2 {
        let response = execute(&service, body.as_bytes()).unwrap();
        let envelope: EncryptedResponse = parse_strict_json(&response).unwrap();
        assert!(response_key(&other_secret)
            .decrypt(&envelope.encrypted_result)
            .is_err());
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
fn rejects_invalid_and_compressed_response_keys() {
    let service = service();
    let mut request = public_keys(&service, &recipient_signer());
    let uncompressed = response_public_key_bytes(&RESPONSE_SECRET);
    let mut compressed = vec![0x02 | (uncompressed[64] & 1)];
    compressed.extend_from_slice(&uncompressed[1..33]);
    for key in [compressed, vec![0; 65]] {
        request.client_response_public_key = key;
        refused(&service, &request);
    }
}
