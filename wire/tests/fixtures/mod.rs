//! Committed, content-addressed protocol conformance fixtures.

use std::collections::BTreeMap;
use std::path::Path;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use ml_kem::DecapsulationKey1024;
use p256::ecdsa::Signature;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::SecretKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use sha3::Sha3_512;

use super::page::{page_encrypted_request_len, page_inner_json};
use spr_decryption_wire::constants::{
    EMPTY_RECIPIENT_CIPHERTEXT_LEN, MAX_ENCRYPTED_REQUEST_BYTES, MAX_ENCRYPTED_RESPONSE_BYTES,
    QOS_P256_PUBLIC_LEN, SEC1_UNCOMPRESSED_LEN, UTXOS_PER_SIGNATURE,
};
use spr_decryption_wire::crypto::{
    public_key_uncompressed, result_digest, sign_p256_message, sign_p256_prehash,
    verify_p256_message, verify_p256_prehash,
};
use spr_decryption_wire::encoding::{canonicalize_json_value, encode_lower_hex, jcs_serialize};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::frame::{FrameSecretKey, FRAME_KEY_SEED_LEN, FRAME_OVERHEAD};
use spr_decryption_wire::keys::{UserSeed, SEED_VERSION};
use spr_decryption_wire::protocol::{
    encode_ed25519_signature, view_grant_digest, view_grant_message, Network, OperationKind,
    OperationProofPayload, ViewGrant, NULLIFIER_SECRET_LEN, SERVICE_PROOF_TYPE,
};
use spr_decryption_wire::trust::{ManifestSet, ManifestSetMember, NetworkTrust};

/// The frame of [`spr_decryption_wire::frame`] with fixed encapsulation randomness, built here
/// from the primitives so that the committed bytes do not come from the code they check.
fn frame_with(
    receiver_seed: &[u8; FRAME_KEY_SEED_LEN],
    encapsulation_randomness: &[u8; 32],
    info: &str,
    plaintext: &[u8],
) -> Vec<u8> {
    let receiver = DecapsulationKey1024::from_seed((*receiver_seed).into());
    let (kem_ciphertext, shared_secret) = receiver
        .encapsulation_key()
        .encapsulate_deterministic(&(*encapsulation_randomness).into());
    let mut okm = [0u8; 44];
    Hkdf::<Sha3_512>::new(None, &shared_secret)
        .expand(info.as_bytes(), &mut okm)
        .expect("44 bytes of output");
    let sealed = Aes256Gcm::new_from_slice(&okm[..32])
        .expect("a 32-byte key")
        .encrypt(Nonce::from_slice(&okm[32..]), plaintext)
        .expect("fixture frame");
    [kem_ciphertext.as_slice(), &sealed].concat()
}

/// 64 bytes of key generation seed for `label`.
fn frame_key_seed(label: &str) -> [u8; FRAME_KEY_SEED_LEN] {
    Sha512::digest(label.as_bytes()).into()
}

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

fn p256_public(label: &str) -> Vec<u8> {
    public_key_uncompressed(
        &SecretKey::from_slice(&sha256_label(label))
            .expect("test scalar")
            .public_key(),
    )
    .to_vec()
}

/// One valid `NetworkTrust` and one-change variants of it that both clients must refuse with
/// `error`: at parse for the unknown field, in `validate` for the rest.
fn trust_fixture(quorum_public_key: Vec<u8>, request_public_key: Vec<u8>) -> Value {
    let valid = NetworkTrust {
        network: Network::Devnet,
        namespace: "fixture-namespace".into(),
        manifest_set: ManifestSet {
            threshold: 2,
            members: (1..=3)
                .map(|i| ManifestSetMember {
                    alias: format!("fixture-operator-{i}"),
                    public_key: [
                        p256_public(&format!("decryption-service-test-operator-{i}-encrypt")),
                        p256_public(&format!("decryption-service-test-operator-{i}-sign")),
                    ]
                    .concat(),
                })
                .collect(),
        },
        quorum_public_key,
        request_public_key,
    };
    valid.validate().expect("the fixture trust is valid");
    // Uncompressed-point framing around (0, 0), which is not on the curve.
    let off_curve = |key: &mut [u8]| key[SEC1_UNCOMPRESSED_LEN + 1..].fill(0);

    let variant = |name: &str, change: &dyn Fn(&mut NetworkTrust)| {
        let mut trust = valid.clone();
        change(&mut trust);
        let error = trust.validate().expect_err("the variant is refused").code;
        json!({"name": name, "error": error.as_str(), "trust": trust})
    };
    let mut invalid = vec![
        variant("zero_threshold", &|t| t.manifest_set.threshold = 0),
        variant("threshold_above_member_count", &|t| {
            t.manifest_set.threshold = 4
        }),
        variant("duplicate_alias", &|t| {
            t.manifest_set.members[1].alias = t.manifest_set.members[0].alias.clone()
        }),
        variant("duplicate_member_key", &|t| {
            t.manifest_set.members[1].public_key = t.manifest_set.members[0].public_key.clone()
        }),
        variant("bad_member_key", &|t| {
            off_curve(&mut t.manifest_set.members[2].public_key)
        }),
        variant("bad_quorum_key", &|t| off_curve(&mut t.quorum_public_key)),
        // The first coefficient is 4095, above the ML-KEM modulus.
        variant("bad_request_key", &|t| {
            t.request_public_key[..2].copy_from_slice(&[0xff, 0xff])
        }),
        variant("short_request_key", &|t| {
            t.request_public_key.truncate(1567)
        }),
        variant("empty_namespace", &|t| t.namespace.clear()),
        variant("empty_alias", &|t| t.manifest_set.members[0].alias.clear()),
        variant("mainnet_threshold_1", &|t| {
            t.network = Network::Mainnet;
            t.manifest_set.threshold = 1;
        }),
    ];
    let mut unknown_field = json!(valid);
    unknown_field["revocationEpoch"] = json!("0");
    invalid.push(json!({
        "name": "unknown_field",
        "error": ErrorCode::UnknownJsonField.as_str(),
        "trust": unknown_field,
    }));

    json!({"id": "trust", "valid": valid, "invalid": invalid})
}

/// Build the committed fixture set. File bodies are compact JSON objects.
pub fn fixture_files() -> Result<BTreeMap<String, String>, TvcError> {
    let client_sk = sha256_label("decryption-service-test-client-sk");
    let signing_sk = sha256_label("decryption-service-test-signing-sk");
    let request_seed = frame_key_seed("decryption-service-test-request-key");
    let wrong_seed = frame_key_seed("decryption-service-test-wrong-key");
    let request_public = FrameSecretKey::from_seed(&request_seed)
        .public_key()
        .to_bytes();

    let client_key = SecretKey::from_slice(&client_sk).expect("test client scalar");
    let client_public = public_key_uncompressed(&client_key.public_key());
    let encryption_public = p256_public("decryption-service-test-encryption-sk");
    let signing_public = p256_public("decryption-service-test-signing-sk");
    let quorum = [encryption_public.as_slice(), signing_public.as_slice()].concat();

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

    let frame_plaintext = b"mlkem-frame-plaintext";
    let randomness = sha256_label("decryption-service-test-encapsulation");
    let frame = |info| frame_with(&request_seed, &randomness, info, frame_plaintext);
    insert(
        "mlkem-frame.json",
        json!({
            "id": "mlkem-frame",
            "receiver_seed": encode_lower_hex(&request_seed),
            "receiver_public_key": encode_lower_hex(&request_public),
            "wrong_receiver_seed": encode_lower_hex(&wrong_seed),
            "encapsulation_randomness": encode_lower_hex(&randomness),
            "plaintext": encode_lower_hex(frame_plaintext),
            "request_frame": encode_lower_hex(&frame("TSPP/decryption-service/request/v1")),
            "response_frame": encode_lower_hex(&frame("TSPP/decryption-service/response/v1")),
        }),
    );

    let user_seed = UserSeed {
        seed_version: SEED_VERSION,
        user_seed: [1; 32],
    };
    let (tag, salt, slot_index) = ([2; 32], [3; 16], 5);
    let utxo_plaintext = b"ten usdc, and enough bytes to span two AES blocks";
    let utxo_key = user_seed.utxo_key(&tag, &salt);
    insert(
        "user-keys.json",
        json!({
            "id": "user-keys",
            "user_seed": encode_lower_hex(&user_seed.user_seed),
            "nullifier_secret": encode_lower_hex(&user_seed.nullifier_secret().nullifier_secret),
            "tag": encode_lower_hex(&tag),
            "salt": encode_lower_hex(&salt),
            "slot_index": slot_index.to_string(),
            "utxo_key": encode_lower_hex(utxo_key.as_bytes()),
            "plaintext": encode_lower_hex(utxo_plaintext),
            "ciphertext": encode_lower_hex(&utxo_key.encrypt(utxo_plaintext, &salt, slot_index)),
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
        request_digest: [0x22; 32],
        result_digest: result_digest(b"encrypted-result"),
        operation: OperationKind::ServiceDecrypt,
        timestamp_ms: 1_700_000_000_000,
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

    // Base58 of 32 bytes of 0x07 (the owner) and of 0x09 (the grantee).
    let view_grant = ViewGrant {
        owner: "US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx".to_owned(),
        grantee: "cGfHiC6Kgg3FpFZvgwGcswsCRtp4aBP2fzuXRQPizuN".to_owned(),
        network: Network::Mainnet,
        not_before_ms: 1_700_000_000_000,
        expiry_ms: 1_700_001_800_000,
        signature: encode_ed25519_signature(&[0; 64]),
    };
    let view_grant_hash = view_grant_digest(&view_grant)?;
    insert(
        "digests.json",
        json!({
            "id": "digests",
            "result_digest": encode_lower_hex(&result_digest(b"encrypted-result")),
            "view_grant": {
                "grant": view_grant,
                "owner_public_key": encode_lower_hex(&[7u8; 32]),
                "digest": encode_lower_hex(&view_grant_hash),
                "message": encode_lower_hex(&view_grant_message(&[7; 32], &view_grant_hash)),
            },
        }),
    );

    insert("trust.json", trust_fixture(quorum, request_public));

    let page_inner = page_inner_json()?;
    insert(
        "page-limit.json",
        json!({
            "utxos_per_signature": UTXOS_PER_SIGNATURE,
            "empty_recipient_ciphertext_len": EMPTY_RECIPIENT_CIPHERTEXT_LEN,
            "frame_overhead": FRAME_OVERHEAD,
            "page_inner_json_len": page_inner.len(),
            "empty_page_encrypted_request_bytes": page_encrypted_request_len()?,
            "max_encrypted_request_bytes": MAX_ENCRYPTED_REQUEST_BYTES,
            "max_encrypted_response_bytes": MAX_ENCRYPTED_RESPONSE_BYTES,
            "nullifier_secret_len": NULLIFIER_SECRET_LEN,
        }),
    );

    Ok(files)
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
