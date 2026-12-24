//! Exporting a user seed, which only its owner may do (INV-02, INV-04).

use super::*;

fn exported(service: &Service, request: &ServiceRequest) -> UserSeed {
    match call(service, request).unwrap() {
        ServiceResult::Export(exported) => UserSeed::from_bytes(&exported.user_seed),
        other => panic!("expected an Export result, got {other:?}"),
    }
}

/// The exported seed does everything the service does for the owner, without it.
#[test]
fn an_exported_seed_opens_the_owners_utxos() {
    let service = service();
    let owner = recipient_signer();
    let output = transfer_output(&service, &owner, b"ten usdc", 3);
    let seed = exported(&service, &export(&service, &owner, NETWORK));

    let salt: [u8; 16] = output.salt.as_slice().try_into().unwrap();
    assert_eq!(
        seed.utxo_key(&output.tag, &salt)
            .decrypt(&output.ciphertext, &salt, 3),
        b"ten usdc"
    );
    let outputs = decrypted(&service, &decrypt(&service, &owner, NETWORK, vec![output]));
    assert_eq!(*seed.nullifier_secret(), outputs.nullifier_secret);

    // Change the owner encrypts with its seed opens through the service too.
    let change = DecryptItem {
        ciphertext: seed
            .utxo_key(&TAG, &[8; 16])
            .encrypt(b"change", &[8; 16], 0),
        tag: TAG,
        salt: vec![8; 16],
        slot_index: 0,
        label: DecryptLabel::Transfer,
    };
    assert_eq!(
        decrypted(&service, &decrypt(&service, &owner, NETWORK, vec![change])).plaintexts,
        [b"change".to_vec()]
    );

    let stranger = SigningKey::from_bytes(&[9; 32]);
    assert_ne!(
        exported(&service, &export(&service, &stranger, NETWORK)),
        seed
    );
}

#[test]
fn an_export_needs_the_owners_signature_over_this_request_and_network() {
    let service = service();
    let owner = recipient_signer();
    let stranger = SigningKey::from_bytes(&[9; 32]);
    let valid = export(&service, &owner, NETWORK);
    assert!(call(&service, &valid).is_ok());
    refused(&service, &export(&service, &owner, other(NETWORK)));

    let with = |edit: &dyn Fn(&mut String, &mut Vec<u8>)| {
        let mut request = valid.clone();
        let ServiceOperation::Export { owner, signature } = &mut request.operation else {
            unreachable!()
        };
        edit(owner, signature);
        request
    };
    let digest = service_request_digest(&valid).unwrap();
    let address = owner.verifying_key().to_bytes();
    let message = export_message(&address, NETWORK, &digest);
    // A signature the owner made for a Decrypt is not one for an Export.
    let as_decrypt = testing::sign(&owner, &decrypt_message(&address, NETWORK, &digest));
    for refusal in [
        with(&|_, signature| signature.clear()),
        with(&|_, signature| signature[0] = 1),
        with(&|_, signature| signature[1] ^= 1),
        with(&|_, signature| {
            signature.remove(0);
        }),
        with(&|_, signature| *signature = testing::sign(&stranger, &message)),
        with(&|_, signature| signature.clone_from(&as_decrypt)),
        with(&|owner, _| *owner = base58(&stranger)),
    ] {
        refused(&service, &refusal);
    }

    // The signature covers the response key, so a captured request cannot be retargeted.
    let mut retargeted = valid;
    retargeted.client_response_public_key = response_public_key_bytes(&[0x43; 32]);
    refused(&service, &retargeted);
}

/// A view grant is for `Decrypt`. The wire has no place for one in an `Export`.
#[test]
fn a_grant_cannot_be_attached_to_an_export() {
    let service = service();
    let request = export(&service, &recipient_signer(), NETWORK);
    let mut wire = serde_json::to_value(&request).unwrap();
    wire["operation"]["grant"] = serde_json::json!({});
    let body = testing::encrypt_request(&service, &jcs_serialize(&wire).unwrap());
    assert_eq!(
        execute(&service, jcs_serialize(&body).unwrap().as_bytes()).unwrap_err(),
        OperationError::Invalid
    );
}
