//! Protocol conformance: canonical encoding, view-grant digest, P-256, QOS envelope, and pinned
//! network trust (INV-09, INV-11, INV-12, INV-19, INV-20).

use std::path::PathBuf;
use std::sync::OnceLock;

use serde::Deserialize;
use spr_decryption_wire::constants::MAX_IDENTIFIER_LEN;
use spr_decryption_wire::crypto::{parse_uncompressed_sec1, verify_p256_prehash};
use spr_decryption_wire::encoding::{
    canonicalize_json_value, decode_decimal_u64, decode_lower_hex, encode_lower_hex,
    parse_strict_json, parse_strict_struct,
};
use spr_decryption_wire::error::ErrorCode;
mod fixtures;
mod page;

use fixtures::{reject_double_hashed_signature, verify_fixtures, write_fixtures};
use spr_decryption_wire::protocol::{view_grant_digest, view_grant_message, Network, ViewGrant};
use spr_decryption_wire::trust::NetworkTrust;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HealthBody {
    #[expect(dead_code)]
    status: String,
}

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
    let canonical =
        canonicalize_json_value(&serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap()).unwrap();
    assert_eq!(canonical, r#"{"a":2,"b":1}"#);
    let unicode =
        canonicalize_json_value(&serde_json::from_str(r#"{"\ue000":1,"𝄞":"\u001B"}"#).unwrap())
            .unwrap();
    assert_eq!(unicode, "{\"𝄞\":\"\\u001b\",\"\u{e000}\":1}");
}

#[test]
fn strict_parsers_reject_a_lone_surrogate_as_key_and_as_value() {
    for lone in [r#"{"status":"\ud800"}"#, r#"{"\ud800":"Healthy"}"#] {
        assert_eq!(
            parse_strict_json::<serde_json::Value>(lone)
                .unwrap_err()
                .code,
            ErrorCode::InvalidCanonicalJson,
            "{lone}"
        );
        assert_eq!(
            parse_strict_struct::<HealthBody>(lone).unwrap_err().code,
            ErrorCode::InvalidCanonicalJson,
            "{lone}"
        );
    }
    // The paired form of the same escape is accepted, so the refusal is the lone half.
    parse_strict_json::<serde_json::Value>(r#"{"status":"\ud834\udd1e"}"#).unwrap();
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
    let unknown = parse_strict_json::<HealthBody>(r#"{"status":"Healthy","extra":true}"#);
    assert_eq!(unknown.unwrap_err().code, ErrorCode::UnknownJsonField);
    let duplicate = parse_strict_json::<HealthBody>(r#"{"status":"Healthy","status":"Healthy"}"#);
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
fn network_trust_accepts_the_fixture_and_refuses_each_one_change_variant() {
    verify_committed_fixtures();
    let body = std::fs::read_to_string(fixtures_dir().join("trust.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let check = |trust: &serde_json::Value| {
        parse_strict_json::<NetworkTrust>(&trust.to_string())?.validate()
    };

    check(&value["valid"]).unwrap();
    let invalid = value["invalid"].as_array().unwrap();
    let names: Vec<&str> = invalid
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "zero_threshold",
            "threshold_above_member_count",
            "duplicate_alias",
            "duplicate_member_key",
            "bad_member_key",
            "bad_quorum_key",
            "empty_namespace",
            "empty_quorum_key_id",
            "zero_quorum_key_epoch",
            "empty_alias",
            "mainnet_threshold_1",
            "unknown_field",
        ]
    );
    for variant in invalid {
        let name = variant["name"].as_str().unwrap();
        let expected = if name == "unknown_field" {
            ErrorCode::UnknownJsonField
        } else {
            ErrorCode::TrustInvalid
        };
        assert_eq!(
            check(&variant["trust"]).unwrap_err().code,
            expected,
            "{name}"
        );
        assert_eq!(variant["error"], expected.as_str(), "{name}");
    }
}

/// The bounds `validate` draws: a threshold equal to the member count passes, mainnet needs two
/// approvals where devnet needs one, and an identifier may be exactly `MAX_IDENTIFIER_LEN` long.
#[test]
fn network_trust_bounds_are_exact() {
    verify_committed_fixtures();
    let body = std::fs::read_to_string(fixtures_dir().join("trust.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let valid: NetworkTrust = serde_json::from_value(value["valid"].clone()).unwrap();
    let refused = |trust: &NetworkTrust| {
        assert_eq!(trust.validate().unwrap_err().code, ErrorCode::TrustInvalid);
    };

    let mut trust = valid.clone();
    trust.manifest_set.threshold = 3;
    trust.validate().unwrap();

    trust.manifest_set.threshold = 1;
    trust.validate().unwrap();
    trust.network = Network::Mainnet;
    refused(&trust);
    trust.manifest_set.threshold = 2;
    trust.validate().unwrap();

    let fields: [fn(&mut NetworkTrust) -> &mut String; 3] = [
        |t| &mut t.namespace,
        |t| &mut t.quorum_key_id,
        |t| &mut t.manifest_set.members[0].alias,
    ];
    for field in fields {
        let mut trust = valid.clone();
        *field(&mut trust) = "n".repeat(MAX_IDENTIFIER_LEN);
        trust.validate().unwrap();
        field(&mut trust).push('n');
        refused(&trust);
    }

    // Each half of a QOS key is checked, and so is its length.
    for half in [0, 65] {
        let mut trust = valid.clone();
        trust.quorum_public_key[half] = 0x02;
        refused(&trust);
    }
    let mut trust = valid.clone();
    trust.quorum_public_key.truncate(65);
    refused(&trust);
    let mut trust = valid;
    trust.manifest_set.members[0].public_key.push(0);
    refused(&trust);
}

/// The digest and off-chain message of one view grant, which the TypeScript client checks from
/// the same `digests.json` entry.
#[test]
fn the_view_grant_digest_and_message_are_pinned() {
    use sha2::{Digest, Sha256};

    const DIGEST: &str = "b2570bceab141c2d8b0ba8702a26d42fd6d371017a50027c7f7ca5464afe823c";
    const MESSAGE: &str = concat!(
        "ff736f6c616e61206f6666636861696e00633f364747049cf5b201551ec5172cbcd6517ff59ad0b38ee572f6fe1b7f8e",
        "15000107070707070707070707070707070707070707070707070707070707070707076600545350502f646563727970",
        "74696f6e2d736572766963652f766965772d6772616e742f76312f623235373062636561623134316332643862306261",
        "38373032613236643432666436643337313031376135303032376337663763613534363461666538323363"
    );

    verify_committed_fixtures();
    let body = std::fs::read_to_string(fixtures_dir().join("digests.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let vector = &value["view_grant"];
    let grant: ViewGrant = serde_json::from_value(vector["grant"].clone()).unwrap();
    let owner: [u8; 32] = decode_lower_hex(vector["owner_public_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    let digest = view_grant_digest(&grant).unwrap();
    assert_eq!(encode_lower_hex(&digest), DIGEST);
    assert_eq!(vector["digest"], DIGEST);
    // The digest is over the grant without its signature, under the grant's own domain.
    let unsigned = concat!(
        r#"{"expiry_ms":"1700001800000","grantee":"cGfHiC6Kgg3FpFZvgwGcswsCRtp4aBP2fzuXRQPizuN","#,
        r#""network":"mainnet","not_before_ms":"1700000000000","#,
        r#""owner":"US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx","#,
        r#""quorum_key_epoch":"1","quorum_key_id":"quorum-dev-1"}"#,
    );
    let mut preimage = b"SPR_DECRYPTION_SERVICE_VIEW_GRANT_V1\0".to_vec();
    preimage.extend_from_slice(unsigned.as_bytes());
    assert_eq!(encode_lower_hex(&Sha256::digest(&preimage)), DIGEST);
    let mut resigned = grant.clone();
    resigned.signature = [1; 64];
    assert_eq!(view_grant_digest(&resigned).unwrap(), digest);

    let message = view_grant_message(&owner, &digest);
    assert_eq!(encode_lower_hex(&message), MESSAGE);
    assert_eq!(vector["message"], MESSAGE);
    let payload = format!("TSPP/decryption-service/view-grant/v1/{DIGEST}");
    let mut expected = b"\xffsolana offchain\0".to_vec();
    expected.extend_from_slice(&Sha256::digest(b"TSPP/decryption-service/view-grant/v1"));
    expected.extend_from_slice(&[0, 1]);
    expected.extend_from_slice(&owner);
    expected.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    expected.extend_from_slice(payload.as_bytes());
    assert_eq!(message, expected);
}
