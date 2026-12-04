//! Enclave delegated view-grant authorization and window enforcement tests (INV-09).

use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::Signer as _;
use spr_decryption_wire::protocol::{
    decrypt_message, service_request_digest, view_grant_digest, view_grant_message, DecryptItem,
    ViewGrant, MAX_VIEW_GRANT_MS,
};
use spr_keypair::NullifierKey;

use super::{
    base58, decrypted, refused, request, service, service_keys, transfer_output, Service,
    ServiceOperation, ServiceRequest, SigningKey,
};

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn grant(
    service: &Service,
    owner: &SigningKey,
    grantee: &SigningKey,
    not_before_ms: u64,
    expiry_ms: u64,
) -> ViewGrant {
    let mut grant = ViewGrant {
        owner: base58(owner),
        grantee: base58(grantee),
        network: service.release.network,
        quorum_key_id: service.release.quorum_key_id.clone(),
        quorum_key_epoch: service.release.quorum_key_epoch,
        not_before_ms,
        expiry_ms,
        signature: [0; 64],
    };
    grant.signature = sign(owner, &grant);
    grant
}

fn sign(owner: &SigningKey, grant: &ViewGrant) -> [u8; 64] {
    owner
        .sign(&view_grant_message(
            &owner.verifying_key().to_bytes(),
            &view_grant_digest(grant).unwrap(),
        ))
        .to_bytes()
}

fn signed(
    service: &Service,
    signer: &SigningKey,
    items: Vec<DecryptItem>,
    grant: Option<ViewGrant>,
) -> ServiceRequest {
    let mut request = request(
        service,
        ServiceOperation::Decrypt {
            signer: base58(signer),
            signature: [0; 64],
            items,
            grant: grant.map(Box::new),
        },
    );
    let message = decrypt_message(
        &signer.verifying_key().to_bytes(),
        service.release.network,
        &service_request_digest(&request).unwrap(),
    );
    let ServiceOperation::Decrypt { signature, .. } = &mut request.operation else {
        unreachable!("request is a Decrypt");
    };
    *signature = signer.sign(&message).to_bytes();
    request
}

#[test]
fn a_grantee_opens_the_owners_utxos_during_the_window() {
    let service = service();
    let owner = SigningKey::from_bytes(&[5; 32]);
    let grantee = SigningKey::from_bytes(&[9; 32]);
    let (viewing, nullifier) = service_keys(&service, &owner);
    let now = now_ms();
    let outputs = decrypted(
        &service,
        &signed(
            &service,
            &grantee,
            vec![transfer_output(viewing, b"ten usdc", 0)],
            Some(grant(
                &service,
                &owner,
                &grantee,
                now - 60_000,
                now + 60_000,
            )),
        ),
    );
    assert_eq!(outputs.plaintexts, [b"ten usdc".to_vec()]);
    assert_eq!(
        NullifierKey::from_secret(outputs.nullifier_secret)
            .pubkey()
            .unwrap(),
        nullifier
    );
}

#[test]
fn a_grant_is_refused_outside_its_rules() {
    let service = service();
    let owner = SigningKey::from_bytes(&[5; 32]);
    let grantee = SigningKey::from_bytes(&[9; 32]);
    let (viewing, _) = service_keys(&service, &owner);
    let items = vec![transfer_output(viewing, b"ten usdc", 0)];
    let now = now_ms();
    let valid = grant(&service, &owner, &grantee, now - 60_000, now + 60_000);

    refused(
        &service,
        &signed(
            &service,
            &grantee,
            items.clone(),
            Some(grant(
                &service,
                &owner,
                &grantee,
                now - 120_000,
                now - 60_000,
            )),
        ),
    );

    let mut too_long = valid.clone();
    too_long.not_before_ms = now - 60_000;
    too_long.expiry_ms = too_long.not_before_ms + MAX_VIEW_GRANT_MS + 1;
    too_long.signature = sign(&owner, &too_long);
    refused(
        &service,
        &signed(&service, &grantee, items.clone(), Some(too_long)),
    );

    refused(
        &service,
        &signed(&service, &owner, items.clone(), Some(valid.clone())),
    );

    let mut flipped = valid.clone();
    flipped.signature[0] ^= 0xff;
    refused(
        &service,
        &signed(&service, &grantee, items.clone(), Some(flipped)),
    );

    let mut other_epoch = valid.clone();
    other_epoch.quorum_key_epoch = other_epoch.quorum_key_epoch.wrapping_add(1);
    other_epoch.signature = sign(&owner, &other_epoch);
    refused(
        &service,
        &signed(&service, &grantee, items.clone(), Some(other_epoch)),
    );

    // Not-yet-valid grant (future not_before_ms).
    refused(
        &service,
        &signed(
            &service,
            &grantee,
            items.clone(),
            Some(grant(
                &service,
                &owner,
                &grantee,
                now + 60_000,
                now + 120_000,
            )),
        ),
    );

    // Self-grant (owner == grantee).
    refused(
        &service,
        &signed(
            &service,
            &owner,
            items.clone(),
            Some(grant(&service, &owner, &owner, now - 60_000, now + 60_000)),
        ),
    );

    // Wrong network bound inside the grant.
    let mut wrong_network = valid.clone();
    wrong_network.network = super::other(service.release.network);
    wrong_network.signature = sign(&owner, &wrong_network);
    refused(
        &service,
        &signed(&service, &grantee, items.clone(), Some(wrong_network)),
    );

    // Wrong quorum_key_id bound inside the grant.
    let mut wrong_quorum = valid.clone();
    wrong_quorum.quorum_key_id.push_str("-other");
    wrong_quorum.signature = sign(&owner, &wrong_quorum);
    refused(
        &service,
        &signed(&service, &grantee, items.clone(), Some(wrong_quorum)),
    );

    // A stranger signing a decrypt request carrying grantee's valid grant.
    let stranger = SigningKey::from_bytes(&[12; 32]);
    refused(&service, &signed(&service, &stranger, items, Some(valid)));
}

#[test]
fn a_grant_swapped_in_after_the_grantee_signed_is_refused() {
    let service = service();
    let owner = SigningKey::from_bytes(&[5; 32]);
    let other_owner = SigningKey::from_bytes(&[6; 32]);
    let grantee = SigningKey::from_bytes(&[9; 32]);
    let now = now_ms();
    let granted = |owner| grant(&service, owner, &grantee, now - 60_000, now + 60_000);

    // The grantee holds both grants, and each opens a request signed with it.
    let approved = signed(&service, &grantee, Vec::new(), Some(granted(&owner)));
    let other = signed(&service, &grantee, Vec::new(), Some(granted(&other_owner)));
    decrypted(&service, &approved);
    decrypted(&service, &other);

    // The signature covers the grant, so it does not carry over to the other one.
    let mut swapped = approved.clone();
    let ServiceOperation::Decrypt { grant, .. } = &mut swapped.operation else {
        unreachable!("request is a Decrypt");
    };
    *grant = Some(Box::new(granted(&other_owner)));
    assert_ne!(
        service_request_digest(&swapped).unwrap(),
        service_request_digest(&approved).unwrap()
    );
    refused(&service, &swapped);

    // Nor does it cover the same request with the grant removed.
    let mut removed = approved;
    let ServiceOperation::Decrypt { grant, .. } = &mut removed.operation else {
        unreachable!("request is a Decrypt");
    };
    *grant = None;
    refused(&service, &removed);
}
