//! Session crypto and mainnet trust-anchor tests covering INV-05 (QOS response envelope round-trip)
//! and INV-20 (fail-closed mainnet anchor pinning, threshold >= 2, and bounded policy lifetime).

use p256::ecdsa::SigningKey;
use qos_p256::encrypt::{P256EncryptPair, P256EncryptPublic};
use spr_decryption_wire::constants::{API_VERSION, EXPECTED_TURNKEY_TRUST_ROOT_ID};
use spr_decryption_wire::release::{sign_release_policy, ReleaseAuthorityKey};
use spr_decryption_wire::types::{ManifestSetMember, ManifestSetPolicy, ReleaseAuthoritySignature};

use super::*;

#[test]
fn qos_envelope_round_trips_the_response_key() {
    let pair = P256EncryptPair::generate();
    let other = P256EncryptPair::generate();
    let public = P256EncryptPublic::from_bytes(&pair.public_key().to_bytes()).unwrap();
    let envelope = public.encrypt(b"opened-note").unwrap();
    let opened = pair.decrypt(&envelope).unwrap();
    assert_eq!(&*opened, b"opened-note");
    assert!(other.decrypt(&envelope).is_err());
    assert!(pair.decrypt(&envelope[..envelope.len() - 1]).is_err());
}

fn mainnet_fixture() -> (SignedReleasePolicy, PinnedReleaseAuthorities, MainnetTrust) {
    let s1 = [11u8; 32];
    let s2 = [12u8; 32];
    let p1 = SigningKey::from_slice(&s1)
        .unwrap()
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let p2 = SigningKey::from_slice(&s2)
        .unwrap()
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let quorum = [p1.as_slice(), p2.as_slice()].concat();
    let pcrs = spr_decryption_wire::IdentityPcrs {
        pcr0: [1; 48],
        pcr1: [2; 48],
        pcr2: [3; 48],
        pcr3: [4; 48],
    };
    let policy = ReleasePolicy {
        version: API_VERSION,
        network: Network::Mainnet,
        security_domain_id: [0x22; 32],
        namespace: "prod".into(),
        manifest_set: ManifestSetPolicy {
            threshold: 1,
            members: vec![ManifestSetMember {
                alias: "op".into(),
                public_key: quorum.clone(),
            }],
        },
        minimum_manifest_nonce: 0,
        allowed_qos_identity_pcrs: vec![pcrs],
        quorum_key_id: "prod-quorum".into(),
        quorum_key_epoch: 1,
        quorum_public_key: quorum.clone(),
        allowed_operations: vec![
            OperationKind::ServicePublicKeys,
            OperationKind::ServiceDecrypt,
        ],
        max_encrypted_request_bytes: 1_000_000,
        max_encrypted_response_bytes: 1_000_000,
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID.into(),
        valid_from_ms: 1_700_000_000_000,
        expires_at_ms: 1_700_086_400_000,
        revocation_epoch: 1,
    };
    let authorities = PinnedReleaseAuthorities {
        authority_set_id: "mainnet-v1".into(),
        threshold: 2,
        keys: vec![
            ReleaseAuthorityKey {
                key_id: "k1".into(),
                public_key: p1,
            },
            ReleaseAuthorityKey {
                key_id: "k2".into(),
                public_key: p2,
            },
        ],
        minimum_revocation_epoch: 1,
    };
    let signed = SignedReleasePolicy {
        signatures: vec![
            ReleaseAuthoritySignature {
                key_id: "k1".into(),
                signature: sign_release_policy(&policy, &s1).unwrap().to_vec(),
            },
            ReleaseAuthoritySignature {
                key_id: "k2".into(),
                signature: sign_release_policy(&policy, &s2).unwrap().to_vec(),
            },
        ],
        authority_set_id: "mainnet-v1".into(),
        policy,
    };
    let trust = MainnetTrust {
        release_authorities: authorities.clone(),
        security_domain_id: [0x22; 32],
        quorum_public_key: quorum,
        maximum_policy_lifetime_ms: 86_400_000,
    };
    (signed, authorities, trust)
}

#[test]
fn mainnet_binding_fails_closed_when_unpinned_and_validates_anchors() {
    let (signed, authorities, trust) = mainnet_fixture();
    assert_eq!(
        bind_mainnet_release(&signed, &authorities, None)
            .unwrap_err()
            .code,
        ErrorCode::ReleaseNotPinned
    );
    bind_mainnet_release(&signed, &authorities, Some(&trust)).unwrap();

    let mut empty_pcrs = signed.clone();
    empty_pcrs.policy.allowed_qos_identity_pcrs.clear();
    assert_eq!(
        bind_mainnet_release(&empty_pcrs, &authorities, Some(&trust))
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );

    let mut over_lifetime = signed.clone();
    over_lifetime.policy.expires_at_ms += 1;
    assert_eq!(
        bind_mainnet_release(&over_lifetime, &authorities, Some(&trust))
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );

    let mut zero_valid_from = signed.clone();
    zero_valid_from.policy.valid_from_ms = 0;
    zero_valid_from.policy.expires_at_ms = 60_000;
    assert_eq!(
        bind_mainnet_release(&zero_valid_from, &authorities, Some(&trust))
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );

    let mut above_safe_int = signed.clone();
    above_safe_int.policy.valid_from_ms = spr_decryption_wire::constants::MAX_SAFE_INTEGER;
    above_safe_int.policy.expires_at_ms = spr_decryption_wire::constants::MAX_SAFE_INTEGER + 1;
    assert_eq!(
        bind_mainnet_release(&above_safe_int, &authorities, Some(&trust))
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );

    let mut wrong_domain = signed.clone();
    wrong_domain.policy.security_domain_id[0] ^= 1;
    assert_eq!(
        bind_mainnet_release(&wrong_domain, &authorities, Some(&trust))
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );

    let mut wrong_quorum = signed.clone();
    wrong_quorum.policy.quorum_public_key[0] ^= 1;
    assert_eq!(
        bind_mainnet_release(&wrong_quorum, &authorities, Some(&trust))
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );

    let mut wrong_authorities = authorities.clone();
    wrong_authorities.authority_set_id = "other-set".into();
    assert_eq!(
        bind_mainnet_release(&signed, &wrong_authorities, Some(&trust))
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );

    let single_sig_trust = MainnetTrust {
        release_authorities: PinnedReleaseAuthorities {
            threshold: 1,
            ..authorities.clone()
        },
        security_domain_id: trust.security_domain_id,
        quorum_public_key: trust.quorum_public_key.clone(),
        maximum_policy_lifetime_ms: trust.maximum_policy_lifetime_ms,
    };
    assert_eq!(
        bind_mainnet_release(
            &signed,
            &single_sig_trust.release_authorities,
            Some(&single_sig_trust)
        )
        .unwrap_err()
        .code,
        ErrorCode::ReleasePolicyInvalid
    );
    let err = PolicyStore::new(
        Network::Mainnet,
        Some(signed),
        authorities,
        pinned_mainnet_trust().unwrap(),
        None,
        || 1_700_000_000_001,
    )
    .err()
    .expect("unpinned mainnet fails closed");
    assert!(matches!(
        err,
        ClientError::Protocol(TvcError {
            code: ErrorCode::ReleaseNotPinned,
            ..
        })
    ));
}

#[test]
fn verified_boot_cache_respects_bounds_digests_policy_and_app_signatures() {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use spr_decryption_wire::constants::MAX_CLOCK_SKEW_MS;
    use spr_decryption_wire::crypto::sign_p256_message;

    thread_local! {
        static CACHE_CLOCK_MS: Cell<u64> = const { Cell::new(1_700_000_600_000) };
    }
    fn cache_clock() -> u64 {
        CACHE_CLOCK_MS.with(Cell::get)
    }
    fn set_cache_clock(ms: u64) {
        CACHE_CLOCK_MS.with(|c| c.set(ms));
    }

    // VerifiedBootBounds boundary checks match assert_fresh + assert_cert_valid_at exactly.
    let bounds = VerifiedBootBounds {
        attestation_ms: 1_700_000_500_000,
        root_not_before_ms: 1_600_000_000_000,
        root_not_after_ms: 1_700_050_000_000,
    };
    assert!(!bounds.is_valid_at(0));
    assert!(!bounds.is_valid_at(bounds.attestation_ms - MAX_CLOCK_SKEW_MS - 1));
    assert!(bounds.is_valid_at(bounds.attestation_ms - MAX_CLOCK_SKEW_MS));
    assert!(bounds.is_valid_at(bounds.root_not_after_ms));
    assert!(!bounds.is_valid_at(bounds.root_not_after_ms + 1));

    // boot_proof_digest distinguishes field boundaries and single-bit mutations.
    let mut ephemeral_bytes = [0x04; QOS_P256_PUBLIC_LEN];
    let signing_secret = [9u8; 32];
    let signing_point = SigningKey::from_slice(&signing_secret)
        .unwrap()
        .verifying_key()
        .to_sec1_point(false);
    ephemeral_bytes[SEC1_UNCOMPRESSED_LEN..].copy_from_slice(signing_point.as_bytes());

    let boot_a = BootProof {
        attestation: b"ab".to_vec(),
        ephemeral_public_key: ephemeral_bytes,
        manifest_envelope: b"c".to_vec(),
    };
    let boot_b = BootProof {
        attestation: b"a".to_vec(),
        ephemeral_public_key: ephemeral_bytes,
        manifest_envelope: b"bc".to_vec(),
    };
    assert_ne!(boot_proof_digest(&boot_a), boot_proof_digest(&boot_b));

    // Bounded capacity evicts cleanly without growing unboundedly.
    let bounded = VerifiedBootCache::new();
    for i in 0..=MAX_VERIFIED_BOOT_CACHE_ENTRIES {
        let mut digest = [0u8; SHA256_LEN];
        digest[0..8].copy_from_slice(&(i as u64).to_be_bytes());
        bounded.insert(
            VerifiedBootKey::Direct {
                policy_digest: digest,
                ephemeral_key: ephemeral_bytes,
            },
            bounds,
        );
    }
    assert_eq!(bounded.entries.lock().unwrap().len(), 1);

    // Build a devnet Session with a counting BootProofs backend and a signed AppProof.
    struct CountingBootProofs {
        calls: AtomicUsize,
        boot: BootProof,
    }
    impl BootProofs for CountingBootProofs {
        fn boot_proof(&self, _: &[u8; QOS_P256_PUBLIC_LEN]) -> Result<BootProof, ClientError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.boot.clone())
        }
    }
    struct NoopTransport;
    impl Transport for NoopTransport {
        fn get(&self, _: &str, _: usize) -> Result<Vec<u8>, ClientError> {
            Err(ClientError::Transport)
        }
        fn post(&self, _: &str, _: &str, _: usize) -> Result<Vec<u8>, ClientError> {
            Err(ClientError::Transport)
        }
        fn post_with_api_key(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: usize,
        ) -> Result<Vec<u8>, ClientError> {
            Err(ClientError::Transport)
        }
    }

    let (mut signed, authorities, _) = mainnet_fixture();
    signed.policy.network = Network::Devnet;
    signed.signatures = vec![
        ReleaseAuthoritySignature {
            key_id: "k1".into(),
            signature: sign_release_policy(&signed.policy, &[11u8; 32])
                .unwrap()
                .to_vec(),
        },
        ReleaseAuthoritySignature {
            key_id: "k2".into(),
            signature: sign_release_policy(&signed.policy, &[12u8; 32])
                .unwrap()
                .to_vec(),
        },
    ];
    let policy_digest = policy_signing_digest(&signed.policy).unwrap();
    set_cache_clock(1_700_000_600_000);

    let (session, transport) = Session::connect(ConnectConfig {
        network: Network::Devnet,
        endpoint: "https://enclave.example".into(),
        release: Some(signed.clone()),
        authorities,
        dynamic_policy: None,
        transport: NoopTransport,
        boot_proofs: CountingBootProofs {
            calls: AtomicUsize::new(0),
            boot: boot_a.clone(),
        },
        now_ms: Some(cache_clock),
    })
    .unwrap();

    let payload = "{}";
    let signature = sign_p256_message(&signing_secret, payload.as_bytes()).unwrap();
    let app_proof = AppProof {
        scheme: TVC_APP_PROOF_SCHEME.into(),
        public_key: ephemeral_bytes.to_vec(),
        proof_payload: payload.into(),
        signature: signature.to_vec(),
    };

    // 1. Direct mode: pre-seeded verified entry skips BootProofs lookup & verification.
    session.boot_cache.insert(
        VerifiedBootKey::Direct {
            policy_digest,
            ephemeral_key: ephemeral_bytes,
        },
        bounds,
    );
    session
        .verify_operation_key(&app_proof, &transport)
        .expect("direct cache hit skips boot_proof lookup");
    assert_eq!(session.boot_proofs.calls.load(Ordering::SeqCst), 0);

    // Moving clock before attestation_ms - MAX_CLOCK_SKEW_MS misses cache and fails closed.
    set_cache_clock(bounds.attestation_ms - MAX_CLOCK_SKEW_MS - 1);
    let err = session
        .verify_operation_key(&app_proof, &transport)
        .unwrap_err();
    assert!(matches!(
        err,
        ClientError::Protocol(TvcError {
            code: ErrorCode::BootProofUnverified,
            ..
        })
    ));
    assert_eq!(session.boot_proofs.calls.load(Ordering::SeqCst), 1);

    // Moving clock past root_not_after_ms (while policy is still valid) also misses cache.
    set_cache_clock(bounds.root_not_after_ms + 1);
    let err = session
        .verify_operation_key(&app_proof, &transport)
        .unwrap_err();
    assert!(matches!(
        err,
        ClientError::Protocol(TvcError {
            code: ErrorCode::BootProofUnverified,
            ..
        })
    ));
    assert_eq!(session.boot_proofs.calls.load(Ordering::SeqCst), 2);

    // 2. Bundled mode: pre-seeded entry for exact (policy, key, boot_digest) hits cache,
    //    but tampering AppProof signature, BootProof bytes, or policy expiry still fails closed.
    set_cache_clock(1_700_000_600_000);
    session.boot_cache.insert(
        VerifiedBootKey::Bundled {
            policy_digest,
            ephemeral_key: ephemeral_bytes,
            boot_digest: boot_proof_digest(&boot_a),
        },
        bounds,
    );
    session
        .verify_reply_boot_cached(&app_proof, &boot_a, &transport)
        .expect("bundled cache hit accepts exact verified reply");

    // Tampered AppProof signature is ALWAYS rejected even on a Boot Proof cache hit.
    let mut bad_sig = app_proof.clone();
    bad_sig.signature[0] ^= 1;
    assert!(matches!(
        session.verify_reply_boot_cached(&bad_sig, &boot_a, &transport),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::InvalidSignature,
            ..
        }))
    ));

    // Tampered BootProof bytes for the same ephemeral_key miss cache and fail closed.
    let mut tampered_boot = boot_a.clone();
    tampered_boot.attestation[0] ^= 1;
    assert!(matches!(
        session.verify_reply_boot_cached(&app_proof, &tampered_boot, &transport),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::BootProofUnverified,
            ..
        }))
    ));

    // Expired release policy fails closed even with a cached Boot Proof.
    set_cache_clock(signed.policy.expires_at_ms + 1);
    assert!(matches!(
        session.verify_reply_boot_cached(&app_proof, &boot_a, &transport),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::ExpiredRequest,
            ..
        }))
    ));
}
