//! The ML-KEM-1024 frame and the user keys against committed vectors (INV-07, INV-12). The
//! TypeScript client checks the same files.

use serde_json::Value;
use spr_decryption_wire::encoding::{decode_lower_hex, jcs_serialize};
use spr_decryption_wire::error::ErrorCode;
use spr_decryption_wire::frame::{
    FrameDomain, FramePublicKey, FrameSecretKey, FRAME_OVERHEAD, FRAME_PUBLIC_KEY_LEN,
    KEM_CIPHERTEXT_LEN,
};
use spr_decryption_wire::keys::{NullifierSecret, UserSeed, UtxoKey, SEED_VERSION};
use spr_decryption_wire::protocol::{encrypted_request_http_len, EncryptedRequest};

fn bytes(value: &Value) -> Vec<u8> {
    decode_lower_hex(value.as_str().unwrap()).unwrap()
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    bytes(value).try_into().unwrap()
}

fn fixture() -> Value {
    serde_json::from_str(include_str!("../fixtures/mlkem-frame.json")).unwrap()
}

/// `fixtures/mod.rs` builds the committed frames from the primitives, not from `seal`.
#[test]
fn the_committed_frames_open_with_their_key_and_domain_only() {
    let fixture = fixture();
    let receiver = FrameSecretKey::from_seed(&array(&fixture["receiver_seed"]));
    let wrong_receiver = FrameSecretKey::from_seed(&array(&fixture["wrong_receiver_seed"]));
    let plaintext = bytes(&fixture["plaintext"]);
    let request = bytes(&fixture["request_frame"]);
    let response = bytes(&fixture["response_frame"]);
    assert_eq!(
        receiver.public_key().to_bytes(),
        bytes(&fixture["receiver_public_key"])
    );
    assert_eq!(request.len(), plaintext.len() + FRAME_OVERHEAD);

    for (domain, own, other) in [
        (FrameDomain::Request, &request, &response),
        (FrameDomain::Response, &response, &request),
    ] {
        assert_eq!(*receiver.open(domain, own).unwrap(), plaintext);
        assert!(receiver.open(domain, other).is_none());
        assert!(wrong_receiver.open(domain, own).is_none());
    }
}

#[test]
fn an_altered_or_truncated_frame_does_not_open() {
    let receiver = FrameSecretKey::generate();
    let frame = receiver
        .public_key()
        .seal(FrameDomain::Request, b"plaintext")
        .unwrap();
    assert_eq!(
        **receiver.open(FrameDomain::Request, &frame).unwrap(),
        *b"plaintext"
    );
    for index in [
        0,
        KEM_CIPHERTEXT_LEN - 1,
        KEM_CIPHERTEXT_LEN,
        frame.len() - 1,
    ] {
        let mut altered = frame.clone();
        altered[index] ^= 1;
        assert!(
            receiver.open(FrameDomain::Request, &altered).is_none(),
            "{index}"
        );
    }
    for len in [
        0,
        KEM_CIPHERTEXT_LEN,
        FRAME_OVERHEAD - 1,
        FRAME_OVERHEAD,
        frame.len() - 1,
    ] {
        assert!(
            receiver.open(FrameDomain::Request, &frame[..len]).is_none(),
            "{len}"
        );
    }
}

/// The body sizing runs before an owner is asked to sign, so it never sees a real frame.
#[test]
fn frame_and_body_sizing_match_sealed_frames() {
    let receiver = FrameSecretKey::generate();
    for plaintext_len in [0usize, 1, 31, 4_096] {
        let seal = || {
            receiver
                .public_key()
                .seal(FrameDomain::Request, &vec![0x5a; plaintext_len])
                .unwrap()
        };
        let ciphertext = seal();
        assert_ne!(ciphertext, seal(), "each frame has its own shared secret");
        assert_eq!(ciphertext.len(), plaintext_len + FRAME_OVERHEAD);
        assert_eq!(
            receiver
                .open(FrameDomain::Request, &ciphertext)
                .unwrap()
                .len(),
            plaintext_len
        );
        let body = jcs_serialize(&EncryptedRequest { ciphertext }).unwrap();
        assert_eq!(
            body.len(),
            encrypted_request_http_len(plaintext_len).unwrap()
        );
    }
}

/// The FIPS 203 encapsulation key check: the length, and every coefficient below the modulus.
#[test]
fn an_encapsulation_key_outside_fips_203_is_refused() {
    const MODULUS: u16 = 3329;
    let valid = FrameSecretKey::generate().public_key().to_bytes();
    assert_eq!(valid.len(), FRAME_PUBLIC_KEY_LEN);
    FramePublicKey::from_bytes(&valid).unwrap();

    // Two 12-bit coefficients per three bytes; the last 32 bytes are the matrix seed.
    let with_coefficient = |offset: usize, value: u16| {
        let mut key = valid.clone();
        key[offset] = value as u8;
        key[offset + 1] = (key[offset + 1] & 0xf0) | (value >> 8) as u8;
        key
    };
    let last = FRAME_PUBLIC_KEY_LEN - 32 - 3;
    let mut refused = vec![
        Vec::new(),
        valid[1..].to_vec(),
        [valid.as_slice(), &[0]].concat(),
    ];
    for offset in [0, last] {
        FramePublicKey::from_bytes(&with_coefficient(offset, MODULUS - 1)).unwrap();
        refused.push(with_coefficient(offset, MODULUS));
        refused.push(with_coefficient(offset, 4095));
    }
    for key in refused {
        assert_eq!(
            FramePublicKey::from_bytes(&key).unwrap_err().code,
            ErrorCode::InvalidPublicKey
        );
    }
}

/// Computed with Python's `hmac` and `hashlib.sha3_512`, and OpenSSL's `aes-256-ctr`.
#[test]
fn user_keys_and_the_utxo_cipher_match_an_independent_implementation() {
    let fixture: Value = serde_json::from_str(include_str!("../fixtures/user-keys.json")).unwrap();
    let pinned = [
        (
            "nullifier_secret",
            "3dd209f5946bb796c8a9a1577d9de9733a00159fffb10cef7552bcea7cac49",
        ),
        (
            "utxo_key",
            "0b6e74de19703650c81a3587ecd384cca343988227150ea88600004d141c8e9a",
        ),
        (
            "ciphertext",
            concat!(
                "1bc28e3df0a0fa61ff40066820496094a0ecc582b5d1875790427d6545c7a600",
                "fb0dd930de51b2abe80e7505236c15fe12"
            ),
        ),
    ];
    for (field, value) in pinned {
        assert_eq!(fixture[field], value, "{field}");
    }

    let seed = UserSeed {
        seed_version: SEED_VERSION,
        user_seed: array(&fixture["user_seed"]),
    };
    let (tag, salt) = (array(&fixture["tag"]), array(&fixture["salt"]));
    let slot = fixture["slot_index"].as_str().unwrap().parse().unwrap();
    let plaintext = bytes(&fixture["plaintext"]);
    let ciphertext = bytes(&fixture["ciphertext"]);
    assert_eq!(
        seed.nullifier_secret(),
        NullifierSecret {
            seed_version: SEED_VERSION,
            nullifier_secret: array(&fixture["nullifier_secret"]),
        }
    );
    let key = seed.utxo_key(&tag, &salt);
    assert_eq!(key, UtxoKey::from_bytes(&array(&fixture["utxo_key"])));
    assert_eq!(key.encrypt(&plaintext, &salt, slot), ciphertext);
    assert_eq!(key.decrypt(&ciphertext, &salt, slot), plaintext);

    // Every input separates the output.
    assert_ne!(seed.utxo_key(&[9; 32], &salt), key);
    assert_ne!(seed.utxo_key(&tag, &[9; 16]), key);
    assert_ne!(key.decrypt(&ciphertext, &[9; 16], slot), plaintext);
    assert_ne!(key.decrypt(&ciphertext, &salt, slot + 1), plaintext);
}
