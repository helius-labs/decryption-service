//! Enclave output decryption and atomic batch rejection tests (INV-02, INV-06).

use super::*;

#[test]
fn the_owner_decrypts_what_a_sender_encrypted_with_an_issued_key() {
    let service = service();
    let owner = recipient_signer();
    let nullifier = nullifier_public_key(&service, &owner);
    let stranger = SigningKey::from_bytes(&[9; 32]);

    let foreign = transfer_output(&service, &stranger, b"not ours", 4);
    let items = vec![transfer_output(&service, &owner, b"ten usdc", 3), foreign];
    let request = decrypt(&service, &owner, NETWORK, items);
    let outputs = decrypted(&service, &request);

    assert_eq!(outputs.plaintexts[0], b"ten usdc");
    assert_eq!(outputs.plaintexts[1].len(), b"not ours".len());
    assert_ne!(outputs.plaintexts[1], b"not ours");
    assert_eq!(
        NullifierKey::from_secret(outputs.nullifier_secret)
            .pubkey()
            .unwrap(),
        nullifier
    );
}

#[test]
fn a_bad_output_rejects_the_entire_signed_batch() {
    let service = service();
    let owner = recipient_signer();
    let valid = transfer_output(&service, &owner, b"ten usdc", 0);
    let invalid = [
        (
            "longer salt",
            DecryptItem {
                salt: vec![0; 17],
                ..valid.clone()
            },
        ),
        (
            "shorter salt",
            DecryptItem {
                salt: vec![0; 15],
                ..valid.clone()
            },
        ),
        (
            "transfer slot overflow",
            DecryptItem {
                slot_index: u64::from(u32::MAX) + 1,
                ..valid.clone()
            },
        ),
    ];
    for (case, bad) in invalid {
        let request = decrypt(&service, &owner, NETWORK, vec![valid.clone(), bad]);
        assert_eq!(
            encrypted_response(&service, &request).unwrap_err(),
            OperationError::Invalid,
            "{case}",
        );
    }
}

#[test]
fn a_signed_empty_batch_returns_the_nullifier_secret() {
    let service = service();
    let owner = recipient_signer();
    let nullifier = nullifier_public_key(&service, &owner);
    let request = decrypt(&service, &owner, NETWORK, Vec::new());
    let outputs = decrypted(&service, &request);
    assert!(outputs.plaintexts.is_empty());
    assert_eq!(
        NullifierKey::from_secret(outputs.nullifier_secret)
            .pubkey()
            .unwrap(),
        nullifier
    );
}

#[test]
fn a_batch_of_300_items_opens() {
    let service = service();
    let owner = recipient_signer();
    let output = transfer_output(&service, &owner, b"amount", 0);
    let batch = decrypt(&service, &owner, NETWORK, vec![output; 300]);
    let result = decrypted(&service, &batch);
    assert_eq!(result.plaintexts, vec![b"amount".to_vec(); 300]);
}
