//! Session tests covering INV-20 (the compiled-in trust: a network with none fails closed, and a
//! file for another network or an invalid one is refused) and INV-29 (the verified Boot Proof
//! cache answers exactly as verifying again would).

use std::cell::Cell;

use qos_core::protocol::services::boot::manifest::canonical_json_hash;
use spr_decryption_wire::constants::MAX_CLOCK_SKEW_MS;
use spr_decryption_wire::crypto::sign_p256_message;

use super::*;
use crate::attestation::tests::{
    approved, manifest_under, operator, replica_key, trust_mock_root, trust_pinning, Claims,
    ATTESTED_MS,
};
use crate::attestation::TEST_ROOT;

fn code(error: ClientError) -> ErrorCode {
    match error {
        ClientError::Protocol(error) => error.code,
        other => panic!("protocol error, got {other}"),
    }
}

#[test]
fn the_compiled_in_trust_is_valid_or_absent() {
    let devnet = pinned_trust(Network::Devnet).expect("the devnet trust file validates");
    assert_eq!(devnet.network, Network::Devnet);
    assert_eq!(
        devnet,
        parse_strict_json::<NetworkTrust>(DEVNET_TRUST_JSON).unwrap()
    );

    // A network whose file is `null` has no trust yet. Mainnet's is, until it is pinned.
    assert_eq!(
        code(parse_pinned_trust("null", Network::Devnet).unwrap_err()),
        ErrorCode::ReleaseNotPinned
    );
    assert_eq!(MAINNET_TRUST_JSON.trim(), "null");
    assert_eq!(
        code(pinned_trust(Network::Mainnet).unwrap_err()),
        ErrorCode::ReleaseNotPinned
    );

    assert_eq!(
        code(parse_pinned_trust(DEVNET_TRUST_JSON, Network::Mainnet).unwrap_err()),
        ErrorCode::NetworkMismatch
    );
    let no_threshold = DEVNET_TRUST_JSON.replace(r#""threshold": 2"#, r#""threshold": 0"#);
    assert_ne!(no_threshold, DEVNET_TRUST_JSON);
    assert_eq!(
        code(parse_pinned_trust(&no_threshold, Network::Devnet).unwrap_err()),
        ErrorCode::TrustInvalid
    );
    let mut invalid = devnet;
    invalid.manifest_set.threshold = 0;
    assert_eq!(
        code(
            Session::new(invalid, "https://enclave.example".into())
                .err()
                .unwrap()
        ),
        ErrorCode::TrustInvalid
    );
}

thread_local! {
    static CLOCK_MS: Cell<u64> = const { Cell::new(ATTESTED_MS) };
}

#[test]
fn a_verified_boot_proof_is_reused_only_where_verifying_again_would_accept_it() {
    trust_mock_root();
    let approver = operator(1);
    let manifest = manifest_under(1, &[&approver]);
    let session = Session::new(trust_pinning(&manifest), "https://enclave.example".into())
        .unwrap()
        .with_clock(|| CLOCK_MS.get());

    let app_proof = |secret: &[u8; 32]| AppProof {
        scheme: TVC_APP_PROOF_SCHEME.into(),
        public_key: replica_key(secret).to_vec(),
        proof_payload: "{}".into(),
        signature: sign_p256_message(secret, b"{}").unwrap().to_vec(),
    };
    let secret = [9u8; 32];
    let proof = app_proof(&secret);
    let boot = BootProof {
        attestation: Claims::of(&manifest, &replica_key(&secret)).attest(),
        ephemeral_public_key: replica_key(&secret),
        manifest_envelope: approved(&manifest, &[&approver]),
    };
    let verified = session.verify_reply_boot(&proof, &boot).unwrap();
    assert_eq!(verified.manifest_hash, canonical_json_hash(&manifest));
    assert_eq!(session.verified_boots().entries.len(), 1);

    // From here a full verification fails, so an accepted reply is the cache answering.
    TEST_ROOT.set(None);
    assert_eq!(session.verify_reply_boot(&proof, &boot).unwrap(), verified);

    // The App Proof signature is checked on every reply.
    let mut bad_signature = proof.clone();
    bad_signature.signature[0] ^= 1;
    assert_eq!(
        code(
            session
                .verify_reply_boot(&bad_signature, &boot)
                .unwrap_err()
        ),
        ErrorCode::InvalidSignature
    );

    // An entry answers for the App Proof key it was verified for, not for another key that
    // presents the same Boot Proof.
    assert_eq!(
        code(
            session
                .verify_reply_boot(&app_proof(&[10u8; 32]), &boot)
                .unwrap_err()
        ),
        ErrorCode::BootProofUnverified
    );

    // Any other Boot Proof bytes are verified, not looked up.
    let mut other_attestation = boot.clone();
    other_attestation.attestation.push(0);
    let mut other_envelope = boot.clone();
    other_envelope.manifest_envelope.push(b' ');
    let mut other_key = boot.clone();
    other_key.ephemeral_public_key[1] ^= 1;
    for changed in [&other_attestation, &other_envelope, &other_key] {
        assert_eq!(
            code(session.verify_reply_boot(&proof, changed).unwrap_err()),
            ErrorCode::BootProofUnverified
        );
    }
    // A byte moved across a field boundary is another key.
    let split = |attestation: &[u8], envelope: &[u8]| {
        verified_boot_key(
            &boot.ephemeral_public_key,
            &BootProof {
                attestation: attestation.to_vec(),
                ephemeral_public_key: boot.ephemeral_public_key,
                manifest_envelope: envelope.to_vec(),
            },
        )
    };
    assert_ne!(split(b"ab", b"c"), split(b"a", b"bc"));

    // The entry is not honoured while its attestation is in the future of the clock.
    CLOCK_MS.set(ATTESTED_MS - MAX_CLOCK_SKEW_MS - 1);
    assert_eq!(
        code(session.verify_reply_boot(&proof, &boot).unwrap_err()),
        ErrorCode::BootProofUnverified
    );
    CLOCK_MS.set(ATTESTED_MS - MAX_CLOCK_SKEW_MS);
    session.verify_reply_boot(&proof, &boot).unwrap();
    assert_eq!(session.verified_boots().entries.len(), 1);
}

#[test]
fn the_verified_boot_cache_is_bounded_and_drops_the_oldest_entry() {
    let mut boots = VerifiedBoots::default();
    let verified = VerifiedBoot {
        manifest_hash: [0; SHA256_LEN],
        attestation_ms: 1,
    };
    let key = |index: usize| {
        let mut key = [0u8; SHA256_LEN];
        key[..8].copy_from_slice(&(index as u64).to_be_bytes());
        key
    };
    for index in 0..=MAX_VERIFIED_BOOTS {
        boots.insert(key(index), verified);
        // Verifying the same proof again does not take a second slot.
        boots.insert(key(index), verified);
    }
    assert_eq!(boots.entries.len(), MAX_VERIFIED_BOOTS);
    assert_eq!(boots.order.len(), MAX_VERIFIED_BOOTS);
    assert!(!boots.entries.contains_key(&key(0)));
    assert!(boots.entries.contains_key(&key(1)));
    assert!(boots.entries.contains_key(&key(MAX_VERIFIED_BOOTS)));
}
