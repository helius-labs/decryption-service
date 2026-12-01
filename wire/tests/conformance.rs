//! Protocol conformance: canonical encoding, P-256, QOS envelope, bindings, and HTTP (INV-08, INV-11, INV-12, INV-19, INV-22).

use std::path::PathBuf;
use std::sync::OnceLock;

use p256::elliptic_curve::sec1::ToSec1Point;
use p256::SecretKey;
use sha2::{Digest, Sha256};
use spr_decryption_wire::constants::{
    default_policy_url, API_VERSION, DEFAULT_DEVNET_POLICY_URL, DEFAULT_MAINNET_POLICY_URL,
    DEFAULT_POLICY_CDN_ORIGIN,
};
use spr_decryption_wire::crypto::{
    parse_uncompressed_sec1, sign_p256_prehash, verify_p256_prehash,
};
use spr_decryption_wire::encoding::{
    canonicalize_json_str, decode_decimal_u64, decode_lower_hex, parse_strict_json,
};
use spr_decryption_wire::error::ErrorCode;
mod fixtures;
mod page;

use fixtures::{
    bind_discovery_to_policy, reject_double_hashed_signature, verify_fixtures, write_fixtures,
};
use spr_decryption_wire::release::{check_policy_monotonicity, verify_signed_release_policy};
use spr_decryption_wire::types::{HealthResponse, Network, ServiceInfo};
use spr_decryption_wire::{PinnedReleaseAuthorities, ReleasePolicy, SignedReleasePolicy};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn verify_committed_fixtures() {
    static FIXTURES: OnceLock<()> = OnceLock::new();
    FIXTURES.get_or_init(|| verify_fixtures(&fixtures_dir()).unwrap());
}

#[test]
fn verifies_committed_content_addressed_fixtures() {
    verify_committed_fixtures();
}

#[test]
#[ignore = "run explicitly through `just regenerate-wire-fixtures`"]
fn regenerate_content_addressed_fixtures() {
    write_fixtures(&fixtures_dir()).unwrap();
    verify_fixtures(&fixtures_dir()).unwrap();
}

#[test]
fn jcs_sorts_keys_and_round_trips() {
    let canonical = canonicalize_json_str(r#"{"b":1,"a":2}"#).unwrap();
    assert_eq!(canonical, r#"{"a":2,"b":1}"#);
    let unicode = canonicalize_json_str(r#"{"\ue000":1,"𝄞":"\u001B"}"#).unwrap();
    assert_eq!(unicode, "{\"𝄞\":\"\\u001b\",\"\u{e000}\":1}");
    assert!(canonicalize_json_str(r#"{"x":"\ud800"}"#).is_err());
}

#[test]
fn canonical_u64_rejects_leading_zeros_and_signs() {
    assert_eq!(decode_decimal_u64("0").unwrap(), 0);
    assert_eq!(
        decode_decimal_u64("1700000000000").unwrap(),
        1_700_000_000_000
    );
    assert_eq!(decode_decimal_u64(&u64::MAX.to_string()).unwrap(), u64::MAX);
    assert_eq!(
        decode_decimal_u64("01").unwrap_err().code,
        ErrorCode::InvalidDecimal
    );
    assert_eq!(
        decode_decimal_u64("+1").unwrap_err().code,
        ErrorCode::InvalidDecimal
    );
    assert_eq!(
        decode_decimal_u64("1.0").unwrap_err().code,
        ErrorCode::InvalidDecimal
    );
}

#[test]
fn unknown_and_duplicate_json_fields_are_rejected() {
    let unknown = parse_strict_json::<HealthResponse>(r#"{"status":"Healthy","extra":true}"#);
    assert_eq!(unknown.unwrap_err().code, ErrorCode::UnknownJsonField);
    let duplicate =
        parse_strict_json::<HealthResponse>(r#"{"status":"Healthy","status":"Healthy"}"#);
    assert_eq!(duplicate.unwrap_err().code, ErrorCode::DuplicateJsonField);
}

#[test]
fn p256_rejects_der_high_s_compressed_and_double_hash() {
    verify_committed_fixtures();
    let body = std::fs::read_to_string(fixtures_dir().join("p256-signatures.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let public = decode_lower_hex(value["public_key"].as_str().unwrap()).unwrap();
    let digest: [u8; 32] = decode_lower_hex(value["digest"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let raw = decode_lower_hex(value["raw_low_s"].as_str().unwrap()).unwrap();
    let der = decode_lower_hex(value["der"].as_str().unwrap()).unwrap();
    let high = decode_lower_hex(value["high_s"].as_str().unwrap()).unwrap();
    let compressed = decode_lower_hex(value["compressed_public_key"].as_str().unwrap()).unwrap();
    let double_sig = decode_lower_hex(value["double_hash_signature"].as_str().unwrap()).unwrap();

    verify_p256_prehash(&public, &digest, &raw).unwrap();
    assert_eq!(
        verify_p256_prehash(&public, &digest, &der)
            .unwrap_err()
            .code,
        ErrorCode::DerSignatureRejected
    );
    assert_eq!(
        verify_p256_prehash(&public, &digest, &high)
            .unwrap_err()
            .code,
        ErrorCode::HighSSignature
    );
    assert_eq!(
        parse_uncompressed_sec1(&compressed).unwrap_err().code,
        ErrorCode::CompressedKeyRejected
    );
    reject_double_hashed_signature(&public, &digest, &double_sig).unwrap();
}

#[test]
fn health_does_not_leak_deployment_details() {
    verify_committed_fixtures();
    let body = std::fs::read_to_string(fixtures_dir().join("http-skeleton.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["health_body"], r#"{"status":"Healthy"}"#);
    assert_eq!(value["health_has_release_id"], false);
    assert_eq!(value["health_status"], 200);
    let info: ServiceInfo = parse_strict_json(value["info_body"].as_str().unwrap()).unwrap();
    assert_eq!(info.version, API_VERSION);
}

#[test]
fn uppercase_hex_is_rejected() {
    assert_eq!(
        decode_lower_hex("AA").unwrap_err().code,
        ErrorCode::InvalidHex
    );
    assert_eq!(
        decode_lower_hex("0xab").unwrap_err().code,
        ErrorCode::InvalidHex
    );
}

#[test]
fn sign_prehash_is_stable_for_test_scalar() {
    let sk = Sha256::digest(b"decryption-service-test-client-sk");
    let digest = Sha256::digest(b"digest");
    let a = sign_p256_prehash(&sk.into(), &digest.into()).unwrap();
    let b = sign_p256_prehash(&sk.into(), &digest.into()).unwrap();
    assert_eq!(a, b);
    let _ = SecretKey::from_slice(sk.as_slice())
        .unwrap()
        .public_key()
        .to_sec1_point(false);
}

#[test]
fn discovery_binding_matches_fixture() {
    verify_committed_fixtures();
    let body = std::fs::read_to_string(fixtures_dir().join("discovery-binding.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let policy: ReleasePolicy = serde_json::from_value(value["policy"].clone()).unwrap();
    let info: ServiceInfo = serde_json::from_value(value["info"].clone()).unwrap();
    bind_discovery_to_policy(&info, &policy).unwrap();
    for case in value["cases"].as_array().unwrap() {
        let mutated: ServiceInfo = serde_json::from_value(case["info"].clone()).unwrap();
        let error = bind_discovery_to_policy(&mutated, &policy).unwrap_err();
        assert_eq!(
            error.code.as_str(),
            case["error"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn signed_release_policy_rejects_empty_duplicate_unknown_and_mutated() {
    verify_committed_fixtures();
    let body = std::fs::read_to_string(fixtures_dir().join("signed-release-policy.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let signed: SignedReleasePolicy = serde_json::from_value(value["signed"].clone()).unwrap();
    let authorities: PinnedReleaseAuthorities =
        serde_json::from_value(value["authorities"].clone()).unwrap();
    let now_ms = decode_decimal_u64(value["now_ms"].as_str().unwrap()).unwrap();
    let network: Network = serde_json::from_value(value["network"].clone()).unwrap();
    verify_signed_release_policy(&signed, &authorities, network, now_ms).unwrap();
    let mut repeated_key = authorities.clone();
    let mut alias = repeated_key.keys[0].clone();
    alias.key_id = "distinct-id".to_owned();
    repeated_key.keys.push(alias);
    assert_eq!(
        verify_signed_release_policy(&signed, &repeated_key, network, now_ms)
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid,
    );
    assert_eq!(value["empty_signatures"], "ReleasePolicyInvalid");
    assert_eq!(value["duplicate_key_id"], "ReleasePolicyInvalid");
    assert_eq!(value["unknown_key_id"], "ReleasePolicyInvalid");
    assert_eq!(value["mutated_policy"], "InvalidSignature");
    assert_eq!(value["wrong_trust_root"], "ReleasePolicyInvalid");
    assert_eq!(value["revoked_epoch"], "ReleasePolicyInvalid");
    assert_eq!(value["wrong_network"], "NetworkMismatch");
    assert_eq!(value["empty_pcrs"], "ReleasePolicyInvalid");
    assert_eq!(value["duplicate_pcrs"], "ReleasePolicyInvalid");
    assert_eq!(value["too_many_pcrs"], "ReleasePolicyInvalid");
    let two_pcrs: SignedReleasePolicy =
        serde_json::from_value(value["two_pcrs_signed"].clone()).unwrap();
    verify_signed_release_policy(&two_pcrs, &authorities, network, now_ms).unwrap();
    let other: Network = serde_json::from_value(value["wrong_network_expected"].clone()).unwrap();
    assert_eq!(
        verify_signed_release_policy(&signed, &authorities, other, now_ms)
            .unwrap_err()
            .code,
        ErrorCode::NetworkMismatch
    );
}

#[test]
fn policy_monotonicity_accepts_forward_transitions_and_rejects_rollbacks() {
    verify_committed_fixtures();
    let body = std::fs::read_to_string(fixtures_dir().join("signed-release-policy.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let signed: SignedReleasePolicy = serde_json::from_value(value["signed"].clone()).unwrap();
    let mut current = signed.policy;
    current.revocation_epoch = 2;
    current.minimum_manifest_nonce = 5;

    // Identical policy is accepted (idempotent refresh).
    check_policy_monotonicity(&current, &current).unwrap();

    // Renewal with later valid_from_ms and expires_at_ms is accepted.
    let mut renewed = current.clone();
    renewed.valid_from_ms += 1_000;
    renewed.expires_at_ms += 86_400_000;
    check_policy_monotonicity(&current, &renewed).unwrap();

    // Raising revocation_epoch or minimum_manifest_nonce is accepted even with shorter lifetime.
    let mut revoked = current.clone();
    revoked.revocation_epoch += 1;
    revoked.expires_at_ms -= 1_000;
    check_policy_monotonicity(&current, &revoked).unwrap();

    let mut bumped_nonce = current.clone();
    bumped_nonce.minimum_manifest_nonce += 1;
    check_policy_monotonicity(&current, &bumped_nonce).unwrap();

    // Rolling back revocation_epoch is rejected, even with later timestamps.
    let mut older_epoch = renewed.clone();
    older_epoch.revocation_epoch = current.revocation_epoch - 1;
    assert_eq!(
        check_policy_monotonicity(&current, &older_epoch)
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );

    // Rolling back minimum_manifest_nonce is rejected, even when raising revocation_epoch.
    let mut older_nonce = revoked.clone();
    older_nonce.minimum_manifest_nonce = current.minimum_manifest_nonce - 1;
    assert_eq!(
        check_policy_monotonicity(&current, &older_nonce)
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );

    // Replaying an older policy within the same (epoch, nonce) is rejected.
    let mut older_valid_from = current.clone();
    older_valid_from.valid_from_ms -= 1;
    assert_eq!(
        check_policy_monotonicity(&current, &older_valid_from)
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );

    let mut shorter_expiry = current.clone();
    shorter_expiry.expires_at_ms -= 1;
    assert_eq!(
        check_policy_monotonicity(&current, &shorter_expiry)
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );

    // Cross-domain, cross-network, and cross-Quorum-key replacements are rejected.
    let mut wrong_network = renewed.clone();
    wrong_network.network = Network::Mainnet;
    assert_eq!(
        check_policy_monotonicity(&current, &wrong_network)
            .unwrap_err()
            .code,
        ErrorCode::NetworkMismatch
    );
    let mut wrong_domain = renewed.clone();
    wrong_domain.security_domain_id[0] ^= 1;
    assert_eq!(
        check_policy_monotonicity(&current, &wrong_domain)
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );
    let mut wrong_key = renewed;
    wrong_key.quorum_public_key[0] ^= 1;
    assert_eq!(
        check_policy_monotonicity(&current, &wrong_key)
            .unwrap_err()
            .code,
        ErrorCode::ReleasePolicyInvalid
    );
}

#[test]
fn default_policy_cdn_urls_match_canonical_origin_and_paths() {
    assert_eq!(
        DEFAULT_POLICY_CDN_ORIGIN,
        "https://d3gbdb0egjwcw9.cloudfront.net"
    );
    assert_eq!(
        default_policy_url(Network::Devnet),
        DEFAULT_DEVNET_POLICY_URL
    );
    assert_eq!(
        default_policy_url(Network::Mainnet),
        DEFAULT_MAINNET_POLICY_URL
    );
    assert_eq!(
        DEFAULT_DEVNET_POLICY_URL,
        format!("{DEFAULT_POLICY_CDN_ORIGIN}/decryption-policy/devnet.json")
    );
    assert_eq!(
        DEFAULT_MAINNET_POLICY_URL,
        format!("{DEFAULT_POLICY_CDN_ORIGIN}/decryption-policy/mainnet.json")
    );
}
