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
    let request = decrypt(&owner, NETWORK, items);
    let outputs = decrypted(&service, &request);

    assert_eq!(outputs.plaintexts[0], b"ten usdc");
    assert_eq!(outputs.plaintexts[1].len(), b"not ours".len());
    assert_ne!(outputs.plaintexts[1], b"not ours");
    assert_eq!(
        NullifierKey::from_secret(outputs.nullifier_secrets[0].nullifier_secret)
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
    let slot_overflow = DecryptItem {
        slot_index: u64::from(u32::MAX) + 1,
        ..valid.clone()
    };
    refused(
        &service,
        &decrypt(&owner, NETWORK, vec![valid, slot_overflow]),
    );
}

#[test]
fn an_output_of_an_unknown_seed_version_opens_to_nothing() {
    let service = service();
    let owner = recipient_signer();
    let known = transfer_output(&service, &owner, b"ten usdc", 0);
    let mut items = vec![known; 3];
    items[0].salt[0] = 0;
    items[2].salt[0] = SEED_VERSION + 1;
    let outputs = decrypted(&service, &decrypt(&owner, NETWORK, items));
    assert_eq!(outputs.plaintexts, [&b""[..], b"ten usdc", b""]);
}

#[test]
fn a_signed_empty_batch_returns_the_nullifier_secret() {
    let service = service();
    let owner = recipient_signer();
    let nullifier = nullifier_public_key(&service, &owner);
    let request = decrypt(&owner, NETWORK, Vec::new());
    let outputs = decrypted(&service, &request);
    assert!(outputs.plaintexts.is_empty());
    assert_eq!(
        NullifierKey::from_secret(outputs.nullifier_secrets[0].nullifier_secret)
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
    let batch = decrypt(&owner, NETWORK, vec![output; 300]);
    let result = decrypted(&service, &batch);
    assert_eq!(result.plaintexts, vec![b"amount".to_vec(); 300]);
}
