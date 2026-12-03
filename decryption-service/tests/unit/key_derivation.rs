//! Enclave deterministic key derivation and domain separation tests (INV-03).

use qos_p256::P256Pair;
use spr_decryption_wire::encoding::encode_lower_hex;
use spr_decryption_wire::protocol::Network;
use zeroize::Zeroizing;

use crate::ops::keys::{derive, master_seed};

#[test]
fn keys_separate_addresses_and_seeds() {
    let keys = derive(&[7; 32], &[1; 32]);
    let other_address = derive(&[7; 32], &[2; 32]);
    let other_seed = derive(&[8; 32], &[1; 32]);
    for other in [other_address, other_seed] {
        assert_ne!(keys.viewing.secret_bytes(), other.viewing.secret_bytes());
        assert_ne!(keys.nullifier.secret(), other.nullifier.secret());
    }
}

/// Pins the derivation; checked against an independent HKDF and X25519.
#[test]
fn derivation_vectors() {
    let keys = derive(&[0x5a; 32], &[0x11; 32]);
    assert_eq!(
        [
            encode_lower_hex(keys.viewing.secret_bytes().as_slice()),
            encode_lower_hex(keys.viewing.pubkey().as_bytes()),
            encode_lower_hex(keys.nullifier.secret().as_slice()),
            encode_lower_hex(&keys.nullifier.pubkey().unwrap()),
        ],
        [
            "705f5cdb4710d0ec61f3c31de8ab02aca7e7ed958fec7eb07fe99b4e67c7c24e",
            "0402822462ef6f30c21475fb5ad701e4de02c6ab4074065947e28573b5746a5578",
            "35236554a7963d61dcccaa23074d5f27e5e0e2295f055c54fcc8f66b767e4d",
            "0cc1419c0a0cad87eae0f0708e01227c8ae90c43581c4965f40cab6157fcce8a",
        ]
    );
    let quorum = P256Pair::from_master_seed(&Zeroizing::new([0x5a; 32])).unwrap();
    assert_eq!(
        encode_lower_hex(master_seed(&quorum).as_slice()),
        "324d90caf8a817fc7860be3d9e975f9fe977764a751f612d3195b5370a87bbc4"
    );
}

#[test]
fn service_precomputes_quorum_master_seed() {
    let ephemeral = P256Pair::from_master_seed(&Zeroizing::new([0x11; 32])).unwrap();
    let quorum = P256Pair::from_master_seed(&Zeroizing::new([0x5a; 32])).unwrap();
    let expected = master_seed(&quorum);
    let release = crate::Release {
        network: Network::Devnet,
        security_domain_id: [0; 32],
        release_id: "test".to_owned(),
        quorum_key_id: "quorum-1".to_owned(),
        quorum_key_epoch: 1,
    };
    let service = crate::Service::new(release, ephemeral, quorum);
    assert_eq!(service.master_seed.as_slice(), expected.as_slice());
}
