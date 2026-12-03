//! Committed, content-addressed protocol conformance fixtures.

use std::collections::BTreeMap;
use std::path::Path;

use p256::ecdsa::Signature;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::SecretKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::page::{page_encrypted_request_len, page_inner_json};
use spr_decryption_wire::constants::{
    API_VERSION, EMPTY_RECIPIENT_CIPHERTEXT_LEN, EXPECTED_TURNKEY_TRUST_ROOT_ID,
    MAX_ENCRYPTED_REQUEST_BYTES, MAX_ENCRYPTED_RESPONSE_BYTES, QOS_ENVELOPE_OVERHEAD,
    QOS_P256_PUBLIC_LEN, UTXOS_PER_SIGNATURE,
};
use spr_decryption_wire::crypto::{
    public_key_uncompressed, result_digest, sign_p256_message, sign_p256_prehash,
    verify_p256_message, verify_p256_prehash,
};
use spr_decryption_wire::encoding::{
    canonicalize_json_value, decode_lower_hex, encode_lower_hex, jcs_serialize,
};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::policy::{
    policy_signing_digest, sign_release_policy, verify_signed_release_policy, IdentityPcrs,
    ManifestSetMember, ManifestSetPolicy, PinnedReleaseAuthorities, ReleaseAuthorityKey,
    ReleaseAuthoritySignature, ReleasePolicy, SignedReleasePolicy,
};
use spr_decryption_wire::protocol::{
    Network, OperationKind, OperationProofPayload, NULLIFIER_SECRET_LEN, SERVICE_PROOF_TYPE,
    X25519_PUBLIC_KEY_LEN,
};

// The SDK reproduces this fixed envelope and qos_p256 decrypts it.
const QOS_ENVELOPE: &str = concat!(
    "b8eed57f215ff730803d234304155e35a882f0a6e145dee2c97429b1236cfa62107872a33c25537",
    "cbf61930c324a75b0d7e0979d0df22fdb74b834294a0f69192f7704c41be1615225d4ee68452600",
    "00005cd56a73bfd2a1f67113b8c52e2d69a9ead364f101fabe9d87a937b2d47204958014e7d39805",
);

const OPERATIONS: [OperationKind; 2] = [
    OperationKind::ServicePublicKeys,
    OperationKind::ServiceDecrypt,
];

fn sha256_label(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}

/// A signature over SHA-256(digest) must not pass as a signature over `digest`;
/// the TypeScript client checks the same fixture.
pub fn reject_double_hashed_signature(
    public_sec1: &[u8],
    digest: &[u8; 32],
    double_hashed_signature: &[u8],
) -> Result<(), TvcError> {
    match verify_p256_prehash(public_sec1, digest, double_hashed_signature) {
        Ok(()) => Err(TvcError::new(ErrorCode::InvalidSignature)),
        Err(error) if error.code == ErrorCode::InvalidSignature => Ok(()),
        Err(error) => Err(error),
    }
}

fn high_s_signature(low_s: &[u8; 64]) -> [u8; 64] {
    let sig = Signature::from_slice(low_s).expect("valid low-S signature");
    Signature::from_scalars(*sig.r(), -*sig.s())
        .expect("negated s is non-zero")
        .to_bytes()
        .into()
}

fn der_encode_signature(raw: &[u8; 64]) -> Vec<u8> {
    Signature::from_slice(raw)
        .expect("valid raw signature")
        .to_der()
        .as_bytes()
        .to_vec()
}

fn authority_public(secret: &[u8; 32]) -> Vec<u8> {
    public_key_uncompressed(
        &SecretKey::from_slice(secret)
            .expect("authority scalar")
            .public_key(),
    )
    .to_vec()
}

fn sample_pcrs(seed: u8) -> IdentityPcrs {
    IdentityPcrs {
        pcr0: [seed; 48],
        pcr1: [seed.wrapping_add(1); 48],
        pcr2: [seed.wrapping_add(2); 48],
        pcr3: [seed.wrapping_add(3); 48],
    }
}

fn sample_policy(quorum_public_key: Vec<u8>) -> ReleasePolicy {
    let encrypt = authority_public(&sha256_label("decryption-service-test-manifest-encrypt"));
    let sign = authority_public(&sha256_label("decryption-service-test-manifest-sign"));
    ReleasePolicy {
        version: API_VERSION,
        network: Network::Devnet,
        security_domain_id: sha256_label("decryption-service-test-security-domain"),
        namespace: "fixture-namespace".into(),
        manifest_set: ManifestSetPolicy {
            threshold: 1,
            members: vec![ManifestSetMember {
                alias: "fixture-operator".into(),
                public_key: [encrypt, sign].concat(),
            }],
        },
        minimum_manifest_nonce: 0,
        allowed_qos_identity_pcrs: vec![sample_pcrs(0x10)],
        quorum_key_id: "quorum-dev-1".to_owned(),
        quorum_key_epoch: 1,
        quorum_public_key,
        allowed_operations: OPERATIONS.to_vec(),
        max_encrypted_request_bytes: u32::try_from(MAX_ENCRYPTED_REQUEST_BYTES).expect("u32"),
        max_encrypted_response_bytes: u32::try_from(MAX_ENCRYPTED_RESPONSE_BYTES).expect("u32"),
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID.to_owned(),
        valid_from_ms: 1_700_000_000_000,
        expires_at_ms: 1_800_000_000_000,
        revocation_epoch: 0,
    }
}

/// Build the committed fixture set. File bodies are compact JSON objects.
pub fn fixture_files() -> Result<BTreeMap<String, String>, TvcError> {
    let client_sk = sha256_label("decryption-service-test-client-sk");
    let encryption_sk = sha256_label("decryption-service-test-encryption-sk");
    let signing_sk = sha256_label("decryption-service-test-signing-sk");
    let ephemeral_sk = sha256_label("decryption-service-test-ephemeral-sk");
    let wrong_sk = sha256_label("decryption-service-test-wrong-sk");
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&sha256_label("decryption-service-test-nonce")[..12]);

    let client_key = SecretKey::from_slice(&client_sk).expect("test client scalar");
    let client_public = public_key_uncompressed(&client_key.public_key());
    let encryption_public = authority_public(&encryption_sk);
    let signing_public = authority_public(&signing_sk);
    let quorum = [encryption_public.as_slice(), signing_public.as_slice()].concat();
    let envelope = decode_lower_hex(QOS_ENVELOPE)?;

    let mut files = BTreeMap::new();
    let mut insert = |name: &str, value: Value| {
        files.insert(name.to_owned(), fixture_json(&value));
    };

    let jcs_input = json!({"b": 1, "a": {"d": true, "c": "z"}, "arr": [2, 1]});
    let jcs = canonicalize_json_value(&jcs_input)?;
    insert(
        "jcs-object-sort.json",
        json!({
            "id": "jcs-object-sort",
            "input": jcs_input,
            "canonical_json": jcs,
            "canonical_sha256": encode_lower_hex(&Sha256::digest(jcs.as_bytes())),
        }),
    );

    let canonical_values: Vec<Value> = [0u64, 1, 1_700_000_000_000, u64::MAX]
        .into_iter()
        .map(|n| {
            let s = n.to_string();
            json!({"input": s, "encoded": s})
        })
        .collect();
    insert(
        "canonical-u64.json",
        json!({
            "id": "canonical-u64",
            "values": canonical_values,
            "negative": ["01", "+1", "1.0", "0x1", ""],
        }),
    );

    let message = "decryption-service-test-signature";
    let digest: [u8; 32] = Sha256::digest(message.as_bytes()).into();
    let raw_sig = sign_p256_prehash(&client_sk, &digest)?;
    verify_p256_prehash(&client_public, &digest, &raw_sig).expect("raw sig");
    let double_hash: [u8; 32] = Sha256::digest(digest).into();
    let double_sig = sign_p256_prehash(&client_sk, &double_hash)?;
    reject_double_hashed_signature(&client_public, &digest, &double_sig)?;

    insert(
        "p256-signatures.json",
        json!({
            "id": "p256-signatures",
            "public_key": encode_lower_hex(&client_public),
            "digest": encode_lower_hex(&digest),
            "raw_low_s": encode_lower_hex(&raw_sig),
            "der": encode_lower_hex(&der_encode_signature(&raw_sig)),
            "high_s": encode_lower_hex(&high_s_signature(&raw_sig)),
            "compressed_public_key": encode_lower_hex(
                client_key.public_key().to_encoded_point(true).as_bytes(),
            ),
            "double_hash_digest": encode_lower_hex(&double_hash),
            "double_hash_signature": encode_lower_hex(&double_sig),
            "message": message,
        }),
    );

    insert(
        "qos-p256-public.json",
        json!({
            "id": "qos-p256-public",
            "public_key": encode_lower_hex(&quorum),
            "length": QOS_P256_PUBLIC_LEN,
            "encryption_sec1": encode_lower_hex(&encryption_public),
            "signing_sec1": encode_lower_hex(&signing_public),
        }),
    );

    insert(
        "qos-borsh-envelope.json",
        json!({
            "id": "qos-borsh-envelope",
            "receiver_encryption_public": encode_lower_hex(&encryption_public),
            "ephemeral_secret": encode_lower_hex(&ephemeral_sk),
            "nonce": encode_lower_hex(&nonce),
            "plaintext": encode_lower_hex(b"qos-envelope-plaintext"),
            "envelope": encode_lower_hex(&envelope),
        }),
    );

    let mut truncated = envelope.clone();
    truncated.truncate(envelope.len().saturating_sub(8));
    insert(
        "qos-negative.json",
        json!({
            "id": "qos-negative",
            "truncated_envelope": encode_lower_hex(&truncated),
            "wrong_receiver_secret": encode_lower_hex(&wrong_sk),
            "envelope": encode_lower_hex(&envelope),
        }),
    );

    insert(
        "json-reject.json",
        json!({
            "id": "json-reject",
            "unknown_field": "{\"status\":\"Healthy\",\"extra\":true}",
            "duplicate_field": "{\"status\":\"Healthy\",\"status\":\"Healthy\"}",
        }),
    );

    let proof = OperationProofPayload {
        r#type: SERVICE_PROOF_TYPE.to_owned(),
        version: API_VERSION,
        request_id: [0x11; 32],
        request_digest: [0x22; 32],
        result_digest: result_digest(b"encrypted-result"),
        operation: OperationKind::ServiceDecrypt,
    };
    let proof_payload = jcs_serialize(&proof)?;
    let proof_sig = sign_p256_message(&signing_sk, proof_payload.as_bytes())?;
    let high_s_sig = high_s_signature(&proof_sig);
    let non_jcs_payload = serde_json::to_string(&proof).unwrap();
    let non_jcs_sig = sign_p256_message(&signing_sk, non_jcs_payload.as_bytes())?;
    verify_p256_message(&signing_public, proof_payload.as_bytes(), &proof_sig)?;
    assert_eq!(
        verify_p256_message(&signing_public, proof_payload.as_bytes(), &high_s_sig)
            .unwrap_err()
            .code,
        ErrorCode::HighSSignature
    );
    insert(
        "proof-payload-utf8.json",
        json!({
            "id": "proof-payload-utf8",
            "proof_payload": proof_payload,
            "proof_payload_hex": encode_lower_hex(proof_payload.as_bytes()),
            "public_key": encode_lower_hex(&quorum),
            "signature": encode_lower_hex(&proof_sig),
            "high_s_signature": encode_lower_hex(&high_s_sig),
            "non_jcs_payload": non_jcs_payload,
            "non_jcs_signature": encode_lower_hex(&non_jcs_sig),
        }),
    );

    insert(
        "digests.json",
        json!({
            "id": "digests",
            "result_digest": encode_lower_hex(&result_digest(b"encrypted-result")),
        }),
    );

    insert(
        "signed-release-policy.json",
        signed_release_policy_fixture(quorum.clone())?,
    );
    insert("policy-store.json", policy_store_fixture(quorum)?);

    let page_inner = page_inner_json()?;
    insert(
        "page-limit.json",
        json!({
            "utxos_per_signature": UTXOS_PER_SIGNATURE,
            "empty_recipient_ciphertext_len": EMPTY_RECIPIENT_CIPHERTEXT_LEN,
            "qos_envelope_overhead": QOS_ENVELOPE_OVERHEAD,
            "page_inner_json_len": page_inner.len(),
            "empty_page_encrypted_request_bytes": page_encrypted_request_len()?,
            "max_encrypted_request_bytes": MAX_ENCRYPTED_REQUEST_BYTES,
            "max_encrypted_response_bytes": MAX_ENCRYPTED_RESPONSE_BYTES,
            "nullifier_secret_len": NULLIFIER_SECRET_LEN,
            "x25519_public_key_len": X25519_PUBLIC_KEY_LEN,
        }),
    );

    Ok(files)
}

fn release_authority_secret(index: usize) -> [u8; 32] {
    sha256_label(&format!(
        "decryption-service-test-release-authority-{index}"
    ))
}

fn fixture_authorities() -> PinnedReleaseAuthorities {
    PinnedReleaseAuthorities {
        authority_set_id: "dev-release-1".to_owned(),
        threshold: 1,
        minimum_revocation_epoch: 0,
        keys: (1..=3)
            .map(|i| ReleaseAuthorityKey {
                key_id: format!("release-{i}"),
                public_key: authority_public(&release_authority_secret(i)),
            })
            .collect(),
    }
}

fn sign_fixture_policy(policy: ReleasePolicy) -> Result<SignedReleasePolicy, TvcError> {
    let signature = sign_release_policy(&policy, &release_authority_secret(1))?.to_vec();
    Ok(SignedReleasePolicy {
        policy,
        authority_set_id: "dev-release-1".to_owned(),
        signatures: vec![ReleaseAuthoritySignature {
            key_id: "release-1".to_owned(),
            signature,
        }],
    })
}

/// Policy-store scenarios both clients replay: what the store serves, or the code it fails
/// with, after each CDN response, and how many fetches it has made by then. A `cdn` of
/// `null` is a step the store must answer from cache.
fn policy_store_fixture(quorum: Vec<u8>) -> Result<Value, TvcError> {
    const T0: u64 = 1_700_000_000_000;
    const DAY: u64 = 86_400_000;
    const TTL: u64 = 300_000;
    const FRESH: u64 = T0 + 5_000;
    const EXPIRED: u64 = T0 + DAY + 1;

    let authorities = fixture_authorities();
    let base = ReleasePolicy {
        revocation_epoch: 2,
        minimum_manifest_nonce: 5,
        valid_from_ms: T0,
        expires_at_ms: T0 + DAY,
        ..sample_policy(quorum)
    };
    let renewed = ReleasePolicy {
        valid_from_ms: T0 + 1_000,
        expires_at_ms: T0 + DAY + 1_000,
        ..base.clone()
    };
    let lower_epoch = ReleasePolicy {
        revocation_epoch: 1,
        ..renewed.clone()
    };
    let lower_nonce = ReleasePolicy {
        minimum_manifest_nonce: 4,
        ..renewed.clone()
    };
    let older_valid_from = ReleasePolicy {
        valid_from_ms: T0 - 1,
        expires_at_ms: T0 + DAY - 1,
        ..base.clone()
    };
    let mut forged = sign_fixture_policy(renewed.clone())?;
    forged.signatures[0].signature[0] ^= 1;
    assert_eq!(
        verify_signed_release_policy(&forged, &authorities, Network::Devnet, FRESH)
            .unwrap_err()
            .code,
        ErrorCode::InvalidSignature
    );

    let step = |now: u64, cdn: Value, expect: Value, fetches: u64| json!({"now_ms": now.to_string(), "cdn": cdn, "expect": expect, "fetches": fetches});
    let policy = |name: &str| json!({ "policy": name });
    let status = |code: u16| json!({ "status": code });
    let error = |code: ErrorCode| json!({"error": code.as_str()});

    Ok(json!({
        "id": "policy-store",
        "network": Network::Devnet,
        "authorities": authorities,
        "cache_ttl_ms": TTL,
        "policies": {
            "base": sign_fixture_policy(base)?,
            "renewed": sign_fixture_policy(renewed)?,
            "lower_epoch": sign_fixture_policy(lower_epoch)?,
            "lower_nonce": sign_fixture_policy(lower_nonce)?,
            "older_valid_from": sign_fixture_policy(older_valid_from)?,
            "forged": forged,
        },
        "scenarios": [
            {
                "name": "adopts a renewed policy and serves it from cache for the TTL",
                "initial": "base",
                "steps": [
                    step(FRESH, policy("renewed"), policy("renewed"), 1),
                    step(FRESH + TTL - 1, Value::Null, policy("renewed"), 1),
                    step(FRESH + TTL, policy("renewed"), policy("renewed"), 2),
                ],
            },
            {
                "name": "keeps the cached policy when a refresh is rejected or fails, retrying once per TTL",
                "initial": "base",
                "steps": [
                    step(FRESH, policy("lower_epoch"), policy("base"), 1),
                    step(FRESH, Value::Null, policy("base"), 1),
                    step(FRESH + TTL, policy("lower_nonce"), policy("base"), 2),
                    step(FRESH + 2 * TTL, policy("older_valid_from"), policy("base"), 3),
                    step(FRESH + 3 * TTL, policy("forged"), policy("base"), 4),
                    step(FRESH + 4 * TTL, status(404), policy("base"), 5),
                    step(FRESH + 5 * TTL, status(503), policy("base"), 6),
                    step(FRESH + 6 * TTL, status(429), policy("base"), 7),
                ],
            },
            {
                "name": "fails closed once the cached policy expires, until a valid refresh lands",
                "initial": "base",
                "steps": [
                    step(EXPIRED, status(503), error(ErrorCode::ExpiredRequest), 1),
                    step(EXPIRED, status(429), error(ErrorCode::ExpiredRequest), 2),
                    step(EXPIRED, policy("lower_epoch"), error(ErrorCode::ReleasePolicyInvalid), 3),
                    step(EXPIRED, status(404), error(ErrorCode::DiscoveryUntrusted), 4),
                    step(EXPIRED, policy("renewed"), policy("renewed"), 5),
                ],
            },
            {
                "name": "pins the first verified policy when none is bundled",
                "initial": null,
                "steps": [
                    step(FRESH, status(404), error(ErrorCode::DiscoveryUntrusted), 1),
                    step(FRESH, policy("base"), policy("base"), 2),
                    step(FRESH + 1, Value::Null, policy("base"), 2),
                ],
            },
        ],
    }))
}

fn signed_release_policy_fixture(quorum: Vec<u8>) -> Result<Value, TvcError> {
    let policy = sample_policy(quorum);
    let authorities = fixture_authorities();
    let sign = sign_fixture_policy;
    let reject = |s: &SignedReleasePolicy, a: &PinnedReleaseAuthorities, net: Network, now: u64| {
        verify_signed_release_policy(s, a, net, now)
            .expect_err("the case is refused")
            .code
            .as_str()
    };

    const NOW: u64 = 1_750_000_000_000;
    let signed = sign(policy.clone())?;
    verify_signed_release_policy(&signed, &authorities, Network::Devnet, NOW).expect("signed");

    let mut unsigned = signed.clone();
    unsigned.signatures.clear();
    let mut duplicate = signed.clone();
    duplicate.signatures.push(signed.signatures[0].clone());
    let mut unknown = signed.clone();
    unknown.signatures[0].key_id = "release-unknown".to_owned();
    let mut mutated = signed.clone();
    mutated.policy.namespace = "other-namespace".to_owned();
    let mut wrong_trust_root = signed.clone();
    wrong_trust_root.policy.turnkey_trust_root_id = "other-root".to_owned();

    let zero_threshold = PinnedReleaseAuthorities {
        threshold: 0,
        ..authorities.clone()
    };
    let revoking_authorities = PinnedReleaseAuthorities {
        minimum_revocation_epoch: 1,
        ..authorities.clone()
    };

    let with_pcrs = |pcrs: Vec<IdentityPcrs>| -> Result<SignedReleasePolicy, TvcError> {
        sign(ReleasePolicy {
            allowed_qos_identity_pcrs: pcrs,
            ..policy.clone()
        })
    };
    let two_pcrs_signed = with_pcrs(vec![sample_pcrs(0x10), sample_pcrs(0x20)])?;
    verify_signed_release_policy(&two_pcrs_signed, &authorities, Network::Devnet, NOW)
        .expect("two distinct PCR tuples");
    let empty_pcrs = with_pcrs(vec![])?;
    let duplicate_pcrs = with_pcrs(vec![sample_pcrs(0x10), sample_pcrs(0x10)])?;
    let too_many_pcrs = with_pcrs(vec![
        sample_pcrs(0x10),
        sample_pcrs(0x20),
        sample_pcrs(0x30),
    ])?;

    Ok(json!({
        "id": "signed-release-policy",
        "now_ms": NOW.to_string(),
        "network": Network::Devnet,
        "authorities": authorities,
        "signed": signed,
        "two_pcrs_signed": two_pcrs_signed,
        "policy_digest": encode_lower_hex(&policy_signing_digest(&policy)?),
        "empty_signatures": reject(&unsigned, &authorities, Network::Devnet, NOW),
        "empty_signatures_input": unsigned,
        "duplicate_key_id": reject(&duplicate, &authorities, Network::Devnet, NOW),
        "duplicate_key_id_input": duplicate,
        "unknown_key_id": reject(&unknown, &authorities, Network::Devnet, NOW),
        "unknown_key_id_input": unknown,
        "mutated_policy": reject(&mutated, &authorities, Network::Devnet, NOW),
        "mutated_policy_input": mutated,
        "zero_threshold": reject(&signed, &zero_threshold, Network::Devnet, NOW),
        "zero_threshold_authorities": zero_threshold,
        "expired": reject(&signed, &authorities, Network::Devnet, 1_900_000_000_000),
        "expired_now_ms": "1900000000000",
        "wrong_trust_root": reject(&wrong_trust_root, &authorities, Network::Devnet, NOW),
        "wrong_trust_root_input": wrong_trust_root,
        "revoked_epoch": reject(&signed, &revoking_authorities, Network::Devnet, NOW),
        "revoked_epoch_authorities": revoking_authorities,
        "wrong_network": reject(&signed, &authorities, Network::Mainnet, NOW),
        "wrong_network_expected": Network::Mainnet,
        "empty_pcrs": reject(&empty_pcrs, &authorities, Network::Devnet, NOW),
        "empty_pcrs_input": empty_pcrs,
        "duplicate_pcrs": reject(&duplicate_pcrs, &authorities, Network::Devnet, NOW),
        "duplicate_pcrs_input": duplicate_pcrs,
        "too_many_pcrs": reject(&too_many_pcrs, &authorities, Network::Devnet, NOW),
        "too_many_pcrs_input": too_many_pcrs,
    }))
}

/// A fixture body as canonical JSON, so its bytes do not depend on whether a
/// linked crate turns on `serde_json/preserve_order`.
fn fixture_json(value: &Value) -> String {
    canonicalize_json_value(value).expect("fixture json")
}

pub fn manifest_for(files: &BTreeMap<String, String>) -> Value {
    let entries = files
        .iter()
        .map(|(name, body)| {
            (
                name.clone(),
                json!(encode_lower_hex(&Sha256::digest(body.as_bytes()))),
            )
        })
        .collect();
    json!({
        "algorithm": "sha256",
        "files": Value::Object(entries),
    })
}

pub fn write_fixtures(dir: &Path) -> Result<(), TvcError> {
    std::fs::create_dir_all(dir).expect("create fixtures dir");
    let files = fixture_files()?;
    let manifest = serde_json::to_string_pretty(&manifest_for(&files)).expect("manifest");
    for (name, body) in &files {
        std::fs::write(dir.join(name), body.as_bytes()).expect("write fixture");
    }
    std::fs::write(dir.join("MANIFEST.json"), manifest.as_bytes()).expect("write manifest");
    Ok(())
}

pub fn verify_fixtures(dir: &Path) -> Result<(), TvcError> {
    let files = fixture_files()?;
    let committed_manifest: Value =
        serde_json::from_slice(&std::fs::read(dir.join("MANIFEST.json")).expect("read manifest"))
            .expect("parse manifest");
    assert_eq!(
        committed_manifest,
        manifest_for(&files),
        "fixture manifest mismatch"
    );
    for (name, body) in files {
        let committed = std::fs::read_to_string(dir.join(&name)).expect("read fixture");
        assert_eq!(committed, body, "fixture {name} mismatch");
    }
    Ok(())
}
