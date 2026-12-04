//! Shared QOS envelope vector and frame sizing against Turnkey's qos_p256 crate (INV-07, INV-12).

use qos_p256::encrypt::P256EncryptPair;
use serde_json::Value;
use sha2::{Digest, Sha256};
use spr_decryption_wire::constants::{API_VERSION, QOS_ENVELOPE_OVERHEAD};
use spr_decryption_wire::encoding::{decode_lower_hex, jcs_serialize};
use spr_decryption_wire::protocol::{encrypted_request_http_len, qos_frame_len, EncryptedRequest};
use zeroize::Zeroizing;

fn bytes(value: &Value) -> Vec<u8> {
    decode_lower_hex(value.as_str().unwrap()).unwrap()
}

/// The committed envelope is the vector the TypeScript QOS implementation reproduces byte for
/// byte. Opening it with the reference crate is what makes that vector an interop check and not
/// only a self-consistency check.
#[test]
fn qos_crate_authenticates_the_shared_envelope() {
    let positive: Value =
        serde_json::from_str(include_str!("../fixtures/qos-borsh-envelope.json")).unwrap();
    let negative: Value =
        serde_json::from_str(include_str!("../fixtures/qos-negative.json")).unwrap();
    let envelope = bytes(&positive["envelope"]);
    let plaintext = bytes(&positive["plaintext"]);
    let secret = Zeroizing::new(Sha256::digest(b"decryption-service-test-encryption-sk").to_vec());
    let receiver = P256EncryptPair::from_bytes(&secret).unwrap();
    let wrong_receiver =
        P256EncryptPair::from_bytes(&Zeroizing::new(bytes(&negative["wrong_receiver_secret"])))
            .unwrap();

    assert_eq!(receiver.decrypt(&envelope).unwrap().as_slice(), plaintext);
    assert_eq!(envelope.len(), qos_frame_len(plaintext.len()));
    assert!(wrong_receiver.decrypt(&envelope).is_err());
    assert!(receiver
        .decrypt(&bytes(&negative["truncated_envelope"]))
        .is_err());
}

/// `QOS_ENVELOPE_OVERHEAD` and the body sizing built on it are measured against envelopes the
/// reference crate seals, since the pre-signing size checks never see a real one.
#[test]
fn frame_and_body_sizing_match_envelopes_the_qos_crate_seals() {
    let receiver = P256EncryptPair::generate();
    for plaintext_len in [0usize, 1, 31, 4_096] {
        let ciphertext = receiver
            .public_key()
            .encrypt(&vec![0x5a; plaintext_len])
            .unwrap();
        assert_eq!(ciphertext.len(), plaintext_len + QOS_ENVELOPE_OVERHEAD);
        assert_eq!(ciphertext.len(), qos_frame_len(plaintext_len));
        let body = jcs_serialize(&EncryptedRequest {
            version: API_VERSION,
            quorum_key_id: "quorum-dev-1".to_owned(),
            quorum_key_epoch: 7,
            ciphertext,
        })
        .unwrap();
        assert_eq!(
            body.len(),
            encrypted_request_http_len(plaintext_len, "quorum-dev-1", 7).unwrap()
        );
    }
}
