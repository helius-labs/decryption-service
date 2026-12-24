//! Enclave owner Ed25519 signature, address validation, and batch binding tests (INV-02, INV-04).

use super::*;

#[test]
fn a_decrypt_needs_the_owner_signature_over_this_request_and_network() {
    let service = service();
    let owner = recipient_signer();
    let items = vec![transfer_output(&service, &owner, b"ten usdc", 0)];
    let valid = decrypt(&service, &owner, NETWORK, items.clone());
    assert!(call(&service, &valid).is_ok());

    refused(
        &service,
        &decrypt(&service, &owner, other(NETWORK), items.clone()),
    );

    let mainnet = service_with_quorum_seed_and_network(1, Network::Mainnet);
    assert!(call(
        &mainnet,
        &decrypt(&mainnet, &owner, Network::Mainnet, items.clone())
    )
    .is_ok());
    refused(&mainnet, &decrypt(&mainnet, &owner, Network::Devnet, items));

    type Edit = fn(&mut ServiceRequest);
    let edits: [(&str, Edit); 8] = [
        ("signer", |request| {
            let ServiceOperation::Decrypt { signer, .. } = &mut request.operation else {
                unreachable!()
            };
            *signer = base58(&SigningKey::from_bytes(&[9; 32]));
        }),
        ("signature", |request| {
            let ServiceOperation::Decrypt { signature, .. } = &mut request.operation else {
                unreachable!()
            };
            signature[1] ^= 1;
        }),
        ("signature scheme", |request| {
            let ServiceOperation::Decrypt { signature, .. } = &mut request.operation else {
                unreachable!()
            };
            signature[0] = 1;
        }),
        ("ciphertext", |request| {
            request_items(request)[0].ciphertext[0] ^= 1
        }),
        ("tag", |request| request_items(request)[0].tag[0] ^= 1),
        ("salt", |request| request_items(request)[0].salt[0] ^= 1),
        ("slot", |request| request_items(request)[0].slot_index = 1),
        ("response key", |request| {
            request.client_response_public_key = response_public_key_bytes(&[0x43; 32])
        }),
    ];
    let digest = service_request_digest(&valid).unwrap();
    for (field, edit) in edits {
        let mut request = valid.clone();
        edit(&mut request);
        assert_eq!(
            service_request_digest(&request).unwrap() == digest,
            field.starts_with("signature"),
            "{field}"
        );
        assert_eq!(
            encrypted_response(&service, &request).unwrap_err(),
            OperationError::Invalid,
            "{field}",
        );
    }
}

#[test]
fn a_signature_binds_the_batch_order_and_length() {
    let service = service();
    let owner = recipient_signer();
    let request = decrypt(
        &service,
        &owner,
        NETWORK,
        vec![
            transfer_output(&service, &owner, b"first", 0),
            transfer_output(&service, &owner, b"second", 1),
        ],
    );
    let mut reordered = request.clone();
    request_items(&mut reordered).swap(0, 1);
    refused(&service, &reordered);
    let mut shorter = request;
    let ServiceOperation::Decrypt { items, .. } = &mut shorter.operation else {
        unreachable!()
    };
    items.pop();
    refused(&service, &shorter);
}

fn request_items(request: &mut ServiceRequest) -> &mut [DecryptItem] {
    let ServiceOperation::Decrypt { items, .. } = &mut request.operation else {
        unreachable!()
    };
    items
}

#[test]
fn even_an_empty_batch_requires_the_owners_signature() {
    let service = service();
    let owner = recipient_signer();
    let mut request = decrypt(&service, &owner, NETWORK, Vec::new());
    let message = decrypt_message(
        &owner.verifying_key().to_bytes(),
        NETWORK,
        &service_request_digest(&request).unwrap(),
    );
    let stranger = SigningKey::from_bytes(&[9; 32]);
    let valid = testing::sign(&owner, &message);
    let forged = testing::sign(&stranger, &message);
    let mut noncanonical = valid.clone();
    noncanonical[33..].fill(0xff);
    // Only `0x00 || signature[64]` is a signature: no bare Ed25519, other scheme or length.
    let without_scheme = valid[1..].to_vec();
    let other_scheme = [&[1], &valid[1..]].concat();
    let longer = [valid.as_slice(), &[0]].concat();
    for invalid in [
        Vec::new(),
        vec![0; 65],
        forged,
        noncanonical,
        without_scheme,
        other_scheme,
        valid[..64].to_vec(),
        longer,
    ] {
        let ServiceOperation::Decrypt { signature, .. } = &mut request.operation else {
            unreachable!()
        };
        *signature = invalid;
        refused(&service, &request);
    }
}

#[test]
fn only_an_address_a_key_can_sign_for_has_keys() {
    let service = service();
    let off_curve = (0u8..=255)
        .map(|byte| [byte; 32])
        .find(|bytes| ed25519_dalek::VerifyingKey::from_bytes(bytes).is_err())
        .expect("an off-curve address");
    // The identity point, of order one.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    // The point (0, -1), of order two: y = p - 1.
    let mut order_two = [0xff; 32];
    order_two[0] = 0xec;
    order_two[31] = 0x7f;
    // A point with y = 0, of order four.
    let order_four = [0u8; 32];
    for small_order in [identity, order_two, order_four] {
        assert!(ed25519_dalek::VerifyingKey::from_bytes(&small_order).is_ok());
    }
    for address in [
        bs58::encode(off_curve).into_string(),
        bs58::encode(identity).into_string(),
        bs58::encode(order_two).into_string(),
        bs58::encode(order_four).into_string(),
        "not base58!".to_owned(),
    ] {
        for operation in [
            ServiceOperation::EncryptionKeys {
                recipients: vec![KeyRecipient {
                    address: address.clone(),
                    tag: TAG,
                }],
            },
            ServiceOperation::Export {
                owner: address.clone(),
                signature: vec![0; 65],
            },
            ServiceOperation::Decrypt {
                signer: address,
                signature: vec![0; 65],
                items: Vec::new(),
                grant: None,
            },
        ] {
            refused(&service, &request(&service, operation));
        }
    }
}
