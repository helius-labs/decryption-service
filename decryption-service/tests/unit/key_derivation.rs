//! Enclave deterministic key derivation and domain separation tests (INV-03).

use qos_p256::P256Pair;
use spr_decryption_wire::encoding::{decode_lower_hex_array, encode_lower_hex};
use spr_decryption_wire::frame::FrameSecretKey;
use zeroize::Zeroizing;

use crate::ops::keys::{nullifier_public_key, request_key, service_seed, user_seed};

#[test]
fn seeds_separate_addresses_and_quorum_keys() {
    let seed = user_seed(&Zeroizing::new([7; 32]), &[1; 32]);
    let other_address = user_seed(&Zeroizing::new([7; 32]), &[2; 32]);
    let other_service = user_seed(&Zeroizing::new([8; 32]), &[1; 32]);
    let key = seed.utxo_key(&[3; 32], &[4; 16]);
    for other in [other_address, other_service] {
        assert_ne!(seed, other);
        assert_ne!(seed.nullifier_secret(), other.nullifier_secret());
        assert_ne!(key, other.utxo_key(&[3; 32], &[4; 16]));
    }
    assert_ne!(
        request_key(&Zeroizing::new([7; 32])).public_key(),
        request_key(&Zeroizing::new([8; 32])).public_key()
    );
}

/// Pins the derivation; checked against an independent HKDF-SHA3-512 in Python. Changing any of
/// these values loses every UTXO already encrypted to an address.
#[test]
fn derivation_vectors() {
    let quorum = P256Pair::from_master_seed(&Zeroizing::new([0x11; 32])).unwrap();
    let seed = service_seed(&quorum);
    assert_eq!(
        encode_lower_hex(seed.as_slice()),
        "77a8cc0588d7dedd9195238129214ac0f3a204d6b7618acc048077cb152247ab"
    );
    assert_eq!(
        encode_lower_hex(&user_seed(&seed, &[7; 32]).user_seed),
        "c989e9eac27a426776143d1a83b4a2f0d68f61d8c7a43c786d1c0cded0173432"
    );
    let key_generation_seed = decode_lower_hex_array(concat!(
        "c6f0a0eedf5bec750da0677a2f9dbd91fb45969820c2507e7018ce38967e30df",
        "f418c17503bc1fabebe0062b8c2773d8d5925e54b0a4216ce0a651203146189f",
    ))
    .unwrap();
    assert_eq!(
        request_key(&seed).public_key(),
        FrameSecretKey::from_seed(&key_generation_seed).public_key()
    );
}

#[test]
fn the_nullifier_public_key_is_the_one_of_the_secret() {
    let seed = user_seed(&Zeroizing::new([7; 32]), &[1; 32]);
    let key = spr_keypair::NullifierKey::from_secret(seed.nullifier_secret().nullifier_secret);
    assert_eq!(nullifier_public_key(&seed).unwrap(), key.pubkey().unwrap());
}
