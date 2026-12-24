//! Issuing UTXO keys: the recipient list, the salt, and key separation (INV-02, INV-06).

use super::*;

#[test]
fn every_request_draws_a_new_salt_and_new_keys() {
    let service = service();
    let owner = recipient_signer();
    let request = encryption_keys(&service, vec![recipient(&owner, TAG)]);
    let body = jcs_serialize(&envelope(&service, &request)).unwrap();
    // Replaying the same bytes issues other keys too.
    let [first, second] = [(); 2].map(|()| {
        let response = execute(&service, body.as_bytes()).unwrap();
        match open(&service, &request, &response) {
            ServiceResult::EncryptionKeys(issued) => issued,
            other => panic!("expected an EncryptionKeys result, got {other:?}"),
        }
    });
    assert_ne!(first.salt, second.salt);
    assert_ne!(first.keys[0].utxo_key, second.keys[0].utxo_key);
    assert_eq!(
        first.keys[0].nullifier_public_key,
        second.keys[0].nullifier_public_key
    );
}

#[test]
fn keys_come_in_request_order_and_separate_addresses_and_tags() {
    let service = service();
    let (owner, other) = (recipient_signer(), SigningKey::from_bytes(&[9; 32]));
    let recipients = vec![
        recipient(&owner, TAG),
        recipient(&other, TAG),
        recipient(&owner, [1; 32]),
    ];
    let issued = issued(&service, recipients.clone());
    let nullifiers = [&owner, &other, &owner].map(|key| nullifier_public_key(&service, key));
    assert_eq!(
        issued
            .keys
            .iter()
            .map(|keys| keys.nullifier_public_key)
            .collect::<Vec<_>>(),
        nullifiers
    );
    assert_ne!(nullifiers[0], nullifiers[1]);
    assert_ne!(issued.keys[0].utxo_key, issued.keys[1].utxo_key);
    assert_ne!(issued.keys[0].utxo_key, issued.keys[2].utxo_key);
    assert_ne!(issued.keys[1].utxo_key, issued.keys[2].utxo_key);

    // Each key is the one its owner's `Decrypt` derives from the same tag and salt.
    for (signer, index) in [(&owner, 0), (&other, 1), (&owner, 2)] {
        let item = DecryptItem {
            ciphertext: UtxoKey::from_bytes(&issued.keys[index].utxo_key).encrypt(
                b"ten usdc",
                &issued.salt,
                7,
            ),
            tag: recipients[index].tag,
            salt: issued.salt.to_vec(),
            slot_index: 7,
            label: DecryptLabel::Transfer,
        };
        let request = decrypt(&service, signer, NETWORK, vec![item]);
        assert_eq!(
            decrypted(&service, &request).plaintexts,
            [b"ten usdc".to_vec()],
            "{index}"
        );
    }
}

#[test]
fn a_request_names_1_to_16_distinct_recipients() {
    let service = service();
    let owner = recipient_signer();
    let distinct = |count: u8| (0..count).map(|i| recipient(&owner, [i; 32])).collect();
    assert_eq!(issued(&service, distinct(1)).keys.len(), 1);
    assert_eq!(issued(&service, distinct(16)).keys.len(), 16);
    refused(&service, &encryption_keys(&service, Vec::new()));
    refused(&service, &encryption_keys(&service, distinct(17)));

    let mut repeated: Vec<KeyRecipient> = distinct(3);
    repeated.push(repeated[0].clone());
    refused(&service, &encryption_keys(&service, repeated));
}

/// One bad address fails the request, whatever its position.
#[test]
fn one_bad_address_issues_no_keys() {
    let service = service();
    let good = recipient(&recipient_signer(), TAG);
    let bad = KeyRecipient {
        address: "not base58!".into(),
        tag: TAG,
    };
    refused(
        &service,
        &encryption_keys(&service, vec![good.clone(), bad.clone()]),
    );
    refused(&service, &encryption_keys(&service, vec![bad, good]));
}
