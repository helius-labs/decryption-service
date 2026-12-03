//! Deployment manifest verification, policy ceremony (propose/sign/assemble/verify), and compatibility gate tests (INV-21).

use base64::{engine::general_purpose::STANDARD, Engine};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use spr_decryption_wire::constants::EXPECTED_TURNKEY_TRUST_ROOT_ID;
use spr_decryption_wire::crypto::public_key_uncompressed;
use spr_decryption_wire::encoding::{decode_lower_hex, encode_lower_hex};
use spr_decryption_wire::policy::{
    verify_signed_release_policy, IdentityPcrs, MainnetTrust, ManifestSetMember, ManifestSetPolicy,
    PinnedReleaseAuthorities, ReleaseAuthorityKey,
};
use spr_decryption_wire::protocol::Network;

use crate::cli::PolicySignArgs;
use crate::config::{read_json, write_json, ReleaseConfig, ReleaseContext};
use crate::deploy::{expected_pivot_args, Approved, TurnkeyDeployment};
use crate::policy::{
    assemble_signed_policy, build_policy_proposal, check_policy_accepts_deployment, devnet_sign,
    load_policy_file, sign_command, sign_policy_proposal, verify_policy_document, AssembleInput,
    DevnetReleasePin, ExpiryTier, PolicyProposalInput, PolicySignatureFragment, VerifyPolicyInput,
    DAY_MS,
};

fn pinned_manifest_set() -> ManifestSetPolicy {
    let key = |seed: u8| {
        let sk = SigningKey::from_slice(&[seed; 32]).unwrap();
        let pk = public_key_uncompressed(&p256::PublicKey::from(sk.verifying_key()));
        [pk, pk].concat()
    };
    ManifestSetPolicy {
        threshold: 2,
        members: vec![
            ManifestSetMember {
                alias: "op-1".into(),
                public_key: key(0x11),
            },
            ManifestSetMember {
                alias: "op-2".into(),
                public_key: key(0x22),
            },
        ],
    }
}

fn pcrs(byte: u8) -> IdentityPcrs {
    IdentityPcrs {
        pcr0: [byte; 48],
        pcr1: [byte; 48],
        pcr2: [byte; 48],
        pcr3: [byte; 48],
    }
}

fn mainnet_trust_fixture() -> (MainnetTrust, Vec<(String, String)>) {
    let mut trust = MainnetTrust {
        release_authorities: PinnedReleaseAuthorities {
            authority_set_id: "mainnet-v1".into(),
            threshold: 2,
            keys: vec![],
            minimum_revocation_epoch: 1,
        },
        security_domain_id: [3; 32],
        quorum_public_key: vec![],
        maximum_policy_lifetime_ms: 30 * DAY_MS,
    };
    let authority_keys: Vec<(String, String)> = [1u8, 2u8]
        .into_iter()
        .map(|i| {
            let secret = [i; 32];
            let key_id = format!("authority-{i}");
            let signing_key = SigningKey::from_slice(&secret).unwrap();
            let public = p256::PublicKey::from(signing_key.verifying_key());
            let public_key = public_key_uncompressed(&public).to_vec();
            trust.quorum_public_key.extend_from_slice(&public_key);
            trust.release_authorities.keys.push(ReleaseAuthorityKey {
                key_id: key_id.clone(),
                public_key,
            });
            (key_id, encode_lower_hex(&secret))
        })
        .collect();
    trust.validate().unwrap();
    (trust, authority_keys)
}

fn sample_approved(quorum_public_key: Vec<u8>, nonce: u32) -> Approved {
    Approved {
        manifest_digest: "11".repeat(32),
        executable_digest: "22".repeat(32),
        quorum_public_key,
        namespace: "spr-decryption".into(),
        manifest_set: pinned_manifest_set(),
        manifest_nonce: nonce,
        share_set_threshold: 2,
        qos_version: "0.12.1".into(),
        pivot_args: vec![],
        container_url: format!(
            "ghcr.io/helius-labs/decryption-service@sha256:{}",
            "aa".repeat(32)
        ),
    }
}

#[test]
fn authentic_deployment_binds_app_runtime_image_and_manifest() {
    let config: ReleaseConfig =
        serde_json::from_str(include_str!("../../decryption-service/deploy/release.json")).unwrap();
    let devnet = ReleaseContext {
        network: Network::Devnet,
        config: &config,
        app: &config.networks.devnet,
    };
    let mainnet = ReleaseContext {
        network: Network::Mainnet,
        config: &config,
        app: &config.networks.devnet,
    };
    let envelope: Value = serde_json::from_str(include_str!(
        "../../decryption-service/tests/fixtures/qos-0.12.1-manifest-envelope.json"
    ))
    .unwrap();
    let mut manifest = envelope["manifest"].clone();
    let repository = &config.image_repository;
    let digest = "aa".repeat(32);
    let release_id = "0123456789ab";
    let tagged = format!("{repository}:{release_id}@sha256:{digest}");
    let canonical = format!("{repository}@sha256:{digest}");
    let mut descriptor = mainnet.deployment_descriptor(
        &tagged,
        release_id,
        manifest["pivot"]["hash"].as_str().unwrap(),
    );
    assert!(descriptor
        .pivot_args
        .windows(2)
        .any(|pair| pair == ["--network", "mainnet"]));
    assert!(devnet
        .deployment_descriptor(
            &tagged,
            release_id,
            manifest["pivot"]["hash"].as_str().unwrap()
        )
        .pivot_args
        .windows(2)
        .any(|pair| pair == ["--network", "devnet"]));
    descriptor.pivot_args.clear();
    let key = decode_lower_hex(manifest["namespace"]["quorumKey"].as_str().unwrap()).unwrap();
    let api = json!({
        "id": "deployment",
        "organizationId": "org",
        "appId": mainnet.app.app_id,
        "qosVersion": mainnet.config.qos_version,
        "debugMode": false,
        "pivotContainer": { "containerUrl": canonical },
    });
    let approve = |release: &ReleaseContext<'_>, api: &Value, manifest: &Value, key: &[u8]| {
        let mut api = api.clone();
        api["manifest"] =
            json!({ "manifest": STANDARD.encode(serde_json::to_vec(manifest).unwrap()) });
        serde_json::from_value::<TurnkeyDeployment>(api)
            .unwrap()
            .approve(release, "deployment", "org", &descriptor, key)
    };
    let approved = approve(&devnet, &api, &manifest, &key).unwrap();
    assert_eq!(
        approved.manifest_digest,
        "016748a03b94269ade9b75c7b4231a2940cc3c85aabade226a956ea80ab374b0"
    );
    manifest["manifestSet"]["threshold"] = json!("2");
    manifest["shareSet"]["threshold"] = json!("2");
    approve(&mainnet, &api, &manifest, &key).unwrap();
    let mut tagged_api = api.clone();
    tagged_api["pivotContainer"]["containerUrl"] = json!(tagged);
    approve(&mainnet, &tagged_api, &manifest, &key).unwrap();
    assert!(approve(&mainnet, &api, &manifest, &vec![0; key.len()]).is_err());

    for (field, value) in [
        ("appId", json!("other-app")),
        ("organizationId", json!("other-org")),
        ("id", json!("other-deployment")),
        ("qosVersion", json!("other-version")),
        ("debugMode", json!(true)),
        ("delete", json!(true)),
        (
            "pivotContainer",
            json!({"containerUrl": format!("{repository}@sha256:{}", "bb".repeat(32))}),
        ),
    ] {
        let mut changed = api.clone();
        changed[field] = value;
        assert!(
            approve(&mainnet, &changed, &manifest, &key).is_err(),
            "{field}"
        );
    }
    for (field, value) in [
        ("args", json!(["--unexpected"])),
        ("debugMode", json!(true)),
        ("hash", json!("ee".repeat(32))),
        ("env", json!({"UNEXPECTED": {"plain": {"value": "value"}}})),
    ] {
        let mut changed = manifest.clone();
        changed["pivot"][field] = value;
        assert!(approve(&mainnet, &api, &changed, &key).is_err(), "{field}");
    }
    manifest["shareSet"]["threshold"] = json!("1");
    assert!(approve(&mainnet, &api, &manifest, &key).is_err());
    manifest["shareSet"]["threshold"] = json!("2");
    manifest["manifestSet"]["threshold"] = json!("1");
    assert!(approve(&mainnet, &api, &manifest, &key).is_err());

    // `approve_live` verifies declarative pivot args (including `--network`) without rebuilding a Docker descriptor.
    manifest["manifestSet"]["threshold"] = json!("2");
    manifest["pivot"]["args"] = json!(expected_pivot_args(&mainnet, release_id));
    let mut live_api = api.clone();
    live_api["manifest"] =
        json!({ "manifest": STANDARD.encode(serde_json::to_vec(&manifest).unwrap()) });
    let live_approved = serde_json::from_value::<TurnkeyDeployment>(live_api.clone())
        .unwrap()
        .approve_live(&mainnet, "deployment", "org", &key)
        .unwrap();
    assert_eq!(
        live_approved.pivot_args,
        expected_pivot_args(&mainnet, release_id)
    );

    // Wrong network arg must fail `approve_live`.
    assert!(serde_json::from_value::<TurnkeyDeployment>(live_api)
        .unwrap()
        .approve_live(&devnet, "deployment", "org", &key)
        .is_err());
}

#[test]
fn policy_ceremony_propose_sign_assemble_and_verify_end_to_end() {
    let (trust, authority_keys) = mainnet_trust_fixture();
    let approved = sample_approved(trust.quorum_public_key.clone(), 5);
    let now = 1_700_000_000_000u64;

    // 1. Propose steady-state mainnet policy (20 days within 30d ceiling).
    let proposal = build_policy_proposal(PolicyProposalInput {
        network: Network::Mainnet,
        security_domain_id: trust.security_domain_id,
        quorum_key_id: "quorum-mainnet-1",
        quorum_key_epoch: 1,
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID,
        default_validity_days: 30,
        current_qos_pcrs: pcrs(0x10),
        extra_qos_pcrs: None,
        approved: &approved,
        trust: Some(&trust),
        previous: None,
        minimum_manifest_nonce: Some(3),
        revocation_epoch: Some(2),
        valid_days: Some(20),
        valid_from_ms: now,
    })
    .unwrap();
    assert_eq!(proposal.policy.allowed_qos_identity_pcrs, vec![pcrs(0x10)]);
    assert_eq!(proposal.policy.minimum_manifest_nonce, 3);
    assert_eq!(proposal.policy.revocation_epoch, 2);

    // Propose rejects > maximumPolicyLifetimeMs, duplicate extra PCRs, or nonce > approved nonce.
    assert!(build_policy_proposal(PolicyProposalInput {
        network: Network::Mainnet,
        security_domain_id: trust.security_domain_id,
        quorum_key_id: "quorum-mainnet-1",
        quorum_key_epoch: 1,
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID,
        default_validity_days: 30,
        current_qos_pcrs: pcrs(0x10),
        extra_qos_pcrs: Some(pcrs(0x10)),
        approved: &approved,
        trust: Some(&trust),
        previous: None,
        minimum_manifest_nonce: None,
        revocation_epoch: None,
        valid_days: Some(20),
        valid_from_ms: now,
    })
    .is_err());
    assert!(build_policy_proposal(PolicyProposalInput {
        network: Network::Mainnet,
        security_domain_id: trust.security_domain_id,
        quorum_key_id: "quorum-mainnet-1",
        quorum_key_epoch: 1,
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID,
        default_validity_days: 30,
        current_qos_pcrs: pcrs(0x10),
        extra_qos_pcrs: None,
        approved: &approved,
        trust: Some(&trust),
        previous: None,
        minimum_manifest_nonce: None,
        revocation_epoch: None,
        valid_days: Some(31),
        valid_from_ms: now,
    })
    .is_err());
    assert!(build_policy_proposal(PolicyProposalInput {
        network: Network::Mainnet,
        security_domain_id: trust.security_domain_id,
        quorum_key_id: "quorum-mainnet-1",
        quorum_key_epoch: 1,
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID,
        default_validity_days: 30,
        current_qos_pcrs: pcrs(0x10),
        extra_qos_pcrs: None,
        approved: &approved,
        trust: Some(&trust),
        previous: None,
        minimum_manifest_nonce: Some(6),
        revocation_epoch: None,
        valid_days: Some(20),
        valid_from_ms: now,
    })
    .is_err());

    // 2. Offline signing by 2 distinct authorities (including tamper + bad-key rejection).
    let sig1 = sign_policy_proposal(&proposal, &authority_keys[0].0, &authority_keys[0].1).unwrap();
    let sig2_full =
        sign_policy_proposal(&proposal, &authority_keys[1].0, &authority_keys[1].1).unwrap();
    // Simulate a minimal external HSM/KMS JSON fragment omitting optional authoritySetId/digest.
    let sig2: PolicySignatureFragment = serde_json::from_value(json!({
        "keyId": sig2_full.key_id,
        "signature": encode_lower_hex(&sig2_full.signature),
    }))
    .unwrap();

    let mut tampered = proposal.clone();
    tampered.digest = "00".repeat(32);
    assert!(sign_policy_proposal(&tampered, &authority_keys[0].0, &authority_keys[0].1).is_err());
    assert!(sign_policy_proposal(&proposal, &authority_keys[0].0, "abcd").is_err());

    // 3. Assemble and verify threshold, duplicate key rejection, mismatched digest, and expiry tiers.
    let signed_v1 = assemble_signed_policy(AssembleInput {
        proposal: &proposal,
        fragments: &[sig1.clone(), sig2.clone()],
        authorities: &trust.release_authorities,
        trust: Some(&trust),
        previous: None,
        now_ms: now,
    })
    .unwrap();

    // Insufficient threshold (1 of 2) fails closed.
    assert!(assemble_signed_policy(AssembleInput {
        proposal: &proposal,
        fragments: std::slice::from_ref(&sig1),
        authorities: &trust.release_authorities,
        trust: Some(&trust),
        previous: None,
        now_ms: now,
    })
    .is_err());

    // Duplicate authority keyId fails closed.
    assert!(assemble_signed_policy(AssembleInput {
        proposal: &proposal,
        fragments: &[sig1.clone(), sig1.clone()],
        authorities: &trust.release_authorities,
        trust: Some(&trust),
        previous: None,
        now_ms: now,
    })
    .is_err());

    // Mismatched digest in fragment fails closed.
    let mut wrong_digest_sig = sig1.clone();
    wrong_digest_sig.digest = Some("ff".repeat(32));
    assert!(assemble_signed_policy(AssembleInput {
        proposal: &proposal,
        fragments: &[wrong_digest_sig, sig2.clone()],
        authorities: &trust.release_authorities,
        trust: Some(&trust),
        previous: None,
        now_ms: now,
    })
    .is_err());

    // Expiry tiers: Healthy (>=14d), WarningUnder14Days (<14d), CriticalUnder7Days (<7d), Expired -> Err.
    assert_eq!(
        verify_policy_document(VerifyPolicyInput {
            signed: &signed_v1,
            network: Network::Mainnet,
            authorities: &trust.release_authorities,
            trust: Some(&trust),
            previous: None,
            now_ms: now,
        })
        .unwrap()
        .tier,
        ExpiryTier::Healthy
    );
    assert_eq!(
        verify_policy_document(VerifyPolicyInput {
            signed: &signed_v1,
            network: Network::Mainnet,
            authorities: &trust.release_authorities,
            trust: Some(&trust),
            previous: None,
            now_ms: now + 10 * DAY_MS,
        })
        .unwrap()
        .tier,
        ExpiryTier::WarningUnder14Days
    );
    assert_eq!(
        verify_policy_document(VerifyPolicyInput {
            signed: &signed_v1,
            network: Network::Mainnet,
            authorities: &trust.release_authorities,
            trust: Some(&trust),
            previous: None,
            now_ms: now + 15 * DAY_MS,
        })
        .unwrap()
        .tier,
        ExpiryTier::CriticalUnder7Days
    );
    assert!(verify_policy_document(VerifyPolicyInput {
        signed: &signed_v1,
        network: Network::Mainnet,
        authorities: &trust.release_authorities,
        trust: Some(&trust),
        previous: None,
        now_ms: now + 21 * DAY_MS,
    })
    .is_err());

    // 4. QOS 2-PCR transition proposal enforces monotonicity against v1.
    let transition = build_policy_proposal(PolicyProposalInput {
        network: Network::Mainnet,
        security_domain_id: trust.security_domain_id,
        quorum_key_id: "quorum-mainnet-1",
        quorum_key_epoch: 1,
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID,
        default_validity_days: 30,
        current_qos_pcrs: pcrs(0x10),
        extra_qos_pcrs: Some(pcrs(0x20)),
        approved: &approved,
        trust: Some(&trust),
        previous: Some(&signed_v1.policy),
        minimum_manifest_nonce: None,
        revocation_epoch: None,
        valid_days: Some(20),
        valid_from_ms: now + 1_000,
    })
    .unwrap();
    assert_eq!(
        transition.policy.allowed_qos_identity_pcrs,
        vec![pcrs(0x10), pcrs(0x20)]
    );
    // Inherited monotonicity floors from previous policy.
    assert_eq!(transition.policy.minimum_manifest_nonce, 3);
    assert_eq!(transition.policy.revocation_epoch, 2);

    // Rolling back minimum_manifest_nonce or revocation_epoch against previous policy fails.
    assert!(build_policy_proposal(PolicyProposalInput {
        network: Network::Mainnet,
        security_domain_id: trust.security_domain_id,
        quorum_key_id: "quorum-mainnet-1",
        quorum_key_epoch: 1,
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID,
        default_validity_days: 30,
        current_qos_pcrs: pcrs(0x10),
        extra_qos_pcrs: None,
        approved: &approved,
        trust: Some(&trust),
        previous: Some(&signed_v1.policy),
        minimum_manifest_nonce: Some(2),
        revocation_epoch: Some(2),
        valid_days: Some(20),
        valid_from_ms: now + 1_000,
    })
    .is_err());
    assert!(build_policy_proposal(PolicyProposalInput {
        network: Network::Mainnet,
        security_domain_id: trust.security_domain_id,
        quorum_key_id: "quorum-mainnet-1",
        quorum_key_epoch: 1,
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID,
        default_validity_days: 30,
        current_qos_pcrs: pcrs(0x10),
        extra_qos_pcrs: None,
        approved: &approved,
        trust: Some(&trust),
        previous: Some(&signed_v1.policy),
        minimum_manifest_nonce: Some(3),
        revocation_epoch: Some(1),
        valid_days: Some(20),
        valid_from_ms: now + 1_000,
    })
    .is_err());

    let t_sig1 =
        sign_policy_proposal(&transition, &authority_keys[0].0, &authority_keys[0].1).unwrap();
    let t_sig2 =
        sign_policy_proposal(&transition, &authority_keys[1].0, &authority_keys[1].1).unwrap();
    let signed_v2 = assemble_signed_policy(AssembleInput {
        proposal: &transition,
        fragments: &[t_sig1, t_sig2],
        authorities: &trust.release_authorities,
        trust: Some(&trust),
        previous: Some(&signed_v1.policy),
        now_ms: now + 1_000,
    })
    .unwrap();

    // Re-verifying v1 against v2 as previous fails monotonicity (rollback rejected).
    assert!(verify_policy_document(VerifyPolicyInput {
        signed: &signed_v1,
        network: Network::Mainnet,
        authorities: &trust.release_authorities,
        trust: Some(&trust),
        previous: Some(&signed_v2.policy),
        now_ms: now + 1_000,
    })
    .is_err());

    // Devnet one-time signing refuses mainnet and works for devnet.
    assert!(devnet_sign(signed_v1.policy.clone()).is_err());
    let mut devnet_policy = signed_v1.policy.clone();
    devnet_policy.network = Network::Devnet;
    let (dev_signed, dev_auth) = devnet_sign(devnet_policy).unwrap();
    verify_signed_release_policy(&dev_signed, &dev_auth, Network::Devnet, now).unwrap();
}

#[test]
fn policy_compatibility_gate_blocks_incompatible_promote_or_rollback() {
    let (trust, _) = mainnet_trust_fixture();
    let approved = sample_approved(trust.quorum_public_key.clone(), 5);
    let proposal = build_policy_proposal(PolicyProposalInput {
        network: Network::Mainnet,
        security_domain_id: trust.security_domain_id,
        quorum_key_id: "quorum-mainnet-1",
        quorum_key_epoch: 1,
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID,
        default_validity_days: 30,
        current_qos_pcrs: pcrs(0x10),
        extra_qos_pcrs: Some(pcrs(0x20)),
        approved: &approved,
        trust: Some(&trust),
        previous: None,
        minimum_manifest_nonce: Some(4),
        revocation_epoch: Some(1),
        valid_days: Some(20),
        valid_from_ms: 1_700_000_000_000,
    })
    .unwrap();
    let policy = &proposal.policy;

    // Both old and new QOS PCRs pass during a 2-PCR transition window.
    check_policy_accepts_deployment(policy, &approved, &pcrs(0x10)).unwrap();
    check_policy_accepts_deployment(policy, &approved, &pcrs(0x20)).unwrap();
    // Unapproved QOS PCR is blocked before promote/rollback.
    assert!(check_policy_accepts_deployment(policy, &approved, &pcrs(0x30)).is_err());

    // Revoked manifest nonce (< minimumManifestNonce) is blocked.
    let revoked_nonce = Approved {
        manifest_nonce: 3,
        ..approved.clone()
    };
    assert!(check_policy_accepts_deployment(policy, &revoked_nonce, &pcrs(0x10)).is_err());

    // Mismatched namespace, manifestSet, or Quorum key is blocked.
    let wrong_ns = Approved {
        namespace: "other-ns".into(),
        ..approved.clone()
    };
    assert!(check_policy_accepts_deployment(policy, &wrong_ns, &pcrs(0x10)).is_err());

    let mut wrong_set = approved.clone();
    wrong_set.manifest_set.threshold = 1;
    assert!(check_policy_accepts_deployment(policy, &wrong_set, &pcrs(0x10)).is_err());

    let wrong_key = Approved {
        quorum_public_key: vec![0x99; approved.quorum_public_key.len()],
        ..approved
    };
    assert!(check_policy_accepts_deployment(policy, &wrong_key, &pcrs(0x10)).is_err());
}

#[test]
fn offline_policy_sign_command_and_policy_file_loaders_work_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let (trust, authority_keys) = mainnet_trust_fixture();
    let approved = sample_approved(trust.quorum_public_key.clone(), 2);
    let now = 1_700_000_000_000u64;
    let proposal = build_policy_proposal(PolicyProposalInput {
        network: Network::Mainnet,
        security_domain_id: trust.security_domain_id,
        quorum_key_id: "quorum-mainnet-1",
        quorum_key_epoch: 1,
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID,
        default_validity_days: 30,
        current_qos_pcrs: pcrs(0x10),
        extra_qos_pcrs: None,
        approved: &approved,
        trust: Some(&trust),
        previous: None,
        minimum_manifest_nonce: Some(1),
        revocation_epoch: Some(1),
        valid_days: Some(20),
        valid_from_ms: now,
    })
    .unwrap();

    let proposal_path = dir.path().join("proposal.json");
    write_json(&proposal_path, &proposal).unwrap();

    let mut fragments = Vec::new();
    for (key_id, secret_hex) in &authority_keys {
        let key_path = dir.path().join(format!("{key_id}.hex"));
        std::fs::write(&key_path, format!("{secret_hex}\n")).unwrap();
        let sig_path = dir.path().join(format!("{key_id}.sig.json"));
        sign_command(&PolicySignArgs {
            proposal: proposal_path.clone(),
            key_id: key_id.clone(),
            secret_key_env: None,
            secret_key_file: Some(key_path),
            out: Some(sig_path.clone()),
        })
        .unwrap();
        fragments.push(read_json::<PolicySignatureFragment>(&sig_path).unwrap());
    }

    let signed = assemble_signed_policy(AssembleInput {
        proposal: &proposal,
        fragments: &fragments,
        authorities: &trust.release_authorities,
        trust: Some(&trust),
        previous: None,
        now_ms: now,
    })
    .unwrap();
    let mainnet_policy_path = dir.path().join("mainnet-policy.json");
    write_json(&mainnet_policy_path, &signed).unwrap();
    let loaded_mainnet =
        load_policy_file(&mainnet_policy_path, Network::Mainnet, Some(&trust)).unwrap();
    assert_eq!(loaded_mainnet.signed, signed);

    // Devnet pin file wraps both releasePolicy and releaseAuthorities.
    let mut devnet_policy = signed.policy.clone();
    devnet_policy.network = Network::Devnet;
    let (dev_signed, dev_auth) = devnet_sign(devnet_policy).unwrap();
    let devnet_pin_path = dir.path().join("devnet.json");
    write_json(
        &devnet_pin_path,
        &DevnetReleasePin {
            release_policy: dev_signed.clone(),
            release_authorities: dev_auth.clone(),
        },
    )
    .unwrap();
    let loaded_devnet = load_policy_file(&devnet_pin_path, Network::Devnet, None).unwrap();
    assert_eq!(loaded_devnet.signed, dev_signed);
    assert_eq!(loaded_devnet.authorities, dev_auth);
}
