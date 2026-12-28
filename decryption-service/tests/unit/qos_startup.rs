//! Enclave QOS v2 manifest loading, argument binding, and debug/env refusal tests (INV-01, INV-03, INV-23).

use std::fs;
use std::path::PathBuf;

use qos_core::protocol::services::boot::manifest::ManifestEnvelopeV2;
use spr_decryption_wire::crypto::request_key_hash;
use spr_decryption_wire::encoding::encode_lower_hex;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use qos_core::{EPHEMERAL_KEY_FILE, MANIFEST_FILE, QUORUM_FILE};
use qos_nsm::mock::MockNsm;
use qos_nsm::types::{NsmErrorCode, NsmRequest, NsmResponse};
use qos_nsm::{nitro, NsmProvider};
use qos_p256::P256Pair;

use crate::enclave::clock::NSM_MAX_STALENESS;
use crate::enclave::{require_hosted_pivot, Service};
use crate::ops::keys;
use crate::tests::testing;
use crate::Release;

// Synthetic v2 envelope serialized by qos_core 0.12.1's storage writer.
// The embedded manifest uses the Quorum key derived from seed [0x11; 32].
const ENVELOPE: &[u8] = include_bytes!("../fixtures/qos-0.12.1-manifest-envelope.json");
const EPHEMERAL_SEED: u8 = 0x22;

struct FixtureDir(PathBuf);

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn load(quorum_seed: u8, envelope: &[u8]) -> io::Result<Service> {
    load_with(quorum_seed, envelope, &[])
}

fn load_with(quorum_seed: u8, envelope: &[u8], argv: &[String]) -> io::Result<Service> {
    load_with_nsm(
        testing::release(),
        quorum_seed,
        envelope,
        argv,
        Arc::new(MockNsm::new()),
        NSM_MAX_STALENESS,
    )
}

fn load_with_nsm(
    release: Release,
    quorum_seed: u8,
    envelope: &[u8],
    argv: &[String],
    nsm: Arc<dyn NsmProvider>,
    clock_max_staleness: Duration,
) -> io::Result<Service> {
    let id = encode_lower_hex(&*qos_p256::bytes_os_rng::<16>());
    let dir = std::env::temp_dir().join(format!("decryption-service-qos-{id}"));
    fs::create_dir(&dir).unwrap();
    let dir = FixtureDir(dir);
    let path = |name: &str| dir.0.join(name.trim_start_matches('/'));
    let ephemeral = path(EPHEMERAL_KEY_FILE);
    let quorum = path(QUORUM_FILE);
    let manifest = path(MANIFEST_FILE);
    fs::write(&ephemeral, encode_lower_hex(&[EPHEMERAL_SEED; 32])).unwrap();
    fs::write(&quorum, encode_lower_hex(&[quorum_seed; 32])).unwrap();
    fs::write(&manifest, envelope).unwrap();

    Service::load_from(
        release,
        &ephemeral,
        &quorum,
        &manifest,
        argv,
        nsm,
        clock_max_staleness,
    )
}

#[test]
fn loads_hosted_qos_manifest_and_keys() {
    let service = load(0x11, ENVELOPE).unwrap();
    let quorum = P256Pair::from_master_seed(&[0x11; 32].into()).unwrap();
    let service_seed = keys::service_seed(&quorum);
    assert_eq!(service.service_seed, service_seed);
    assert_eq!(
        service.request_key.public_key(),
        keys::request_key(&service_seed).public_key()
    );
    let expected = P256Pair::from_master_seed(&[EPHEMERAL_SEED; 32].into()).unwrap();
    assert_eq!(
        service.ephemeral.public_key().to_bytes(),
        expected.public_key().to_bytes()
    );
    assert!(service.attested.is_some());
}

#[test]
fn refuses_a_valid_quorum_key_from_another_manifest() {
    let Err(error) = load(0x44, ENVELOPE) else {
        panic!("startup accepted a quorum key that differs from the manifest");
    };
    assert_eq!(
        error.to_string(),
        "QOS quorum key does not match the approved manifest"
    );
}

#[test]
fn startup_requires_the_request_key_the_launch_arguments_name() {
    let service = load(0x11, ENVELOPE).unwrap();
    let hash = request_key_hash(&service.request_key.public_key().to_bytes());
    let load = |hash| {
        let mut release = testing::release();
        release.request_key_hash = Some(hash);
        let nsm = Arc::new(MockNsm::new());
        load_with_nsm(release, 0x11, ENVELOPE, &[], nsm, NSM_MAX_STALENESS)
    };
    assert!(load(hash).is_ok());
    let Err(error) = load([0; 32]) else {
        panic!("startup accepted a request key other than the one named");
    };
    assert!(error.to_string().contains("--request-key-hash"), "{error}");
}

#[test]
fn startup_requires_the_current_qos_envelope_schema() {
    let mut envelope: serde_json::Value = serde_json::from_slice(ENVELOPE).unwrap();
    let manifest = envelope["manifest"].as_object_mut().unwrap();
    assert!(manifest.remove("version").is_some());
    for version in [None, Some("v1")] {
        if let Some(version) = version {
            envelope["manifest"]["version"] = version.into();
        }
        let encoded = serde_json::to_vec(&envelope).unwrap();
        let Err(error) = load(0x11, &encoded) else {
            panic!("startup accepted QOS manifest schema {version:?}");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[test]
fn startup_rejects_launch_arguments_the_manifest_did_not_approve() {
    let Err(error) = load_with(0x11, ENVELOPE, &["--port".into(), "3000".into()]) else {
        panic!("startup accepted launch arguments the manifest did not approve");
    };
    assert!(error.to_string().contains("launch arguments"), "{error}");
}

#[test]
fn startup_rejects_a_flipped_manifest_approval() {
    let mut envelope: serde_json::Value = serde_json::from_slice(ENVELOPE).unwrap();
    let signature = envelope["manifestSetApprovals"][0]["signature"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut bytes = signature.into_bytes();
    let last = bytes.last_mut().unwrap();
    *last = if *last == b'0' { b'1' } else { b'0' };
    envelope["manifestSetApprovals"][0]["signature"] = String::from_utf8(bytes).unwrap().into();
    let Err(error) = load(0x11, &serde_json::to_vec(&envelope).unwrap()) else {
        panic!("startup accepted a flipped manifest approval");
    };
    assert!(error.to_string().contains("approvals"), "{error}");
}

#[test]
fn startup_rejects_debug_mode_and_a_pivot_environment() {
    use qos_core::protocol::services::boot::{PivotEnvValue, PivotEnvVarName};

    let envelope: ManifestEnvelopeV2 = serde_json::from_slice(ENVELOPE).unwrap();
    let pivot = envelope.manifest.pivot;
    require_hosted_pivot(&pivot, &[]).unwrap();

    let mut debug = pivot.clone();
    debug.debug_mode = true;
    assert!(require_hosted_pivot(&debug, &[]).is_err());

    let mut with_env = pivot;
    with_env
        .env
        .insert(
            PivotEnvVarName::try_from("PATH".to_owned()).unwrap(),
            PivotEnvValue::plain("x".into()).unwrap(),
        )
        .unwrap();
    assert!(require_hosted_pivot(&with_env, &[]).is_err());
}

#[test]
fn launch_arguments_require_valid_network() {
    use clap::Parser;
    use spr_decryption_wire::protocol::Network;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        release: crate::Release,
    }

    let domain = "11".repeat(32);

    for (flag, expected) in [("devnet", Network::Devnet), ("mainnet", Network::Mainnet)] {
        let parsed = TestCli::try_parse_from([
            "tvc_app",
            "--network",
            flag,
            "--security-domain-id",
            &domain,
            "--release-id",
            "0123456789ab",
        ])
        .unwrap();
        assert_eq!(parsed.release.network, expected);
    }

    // Missing --network is refused (never defaults silently).
    assert!(TestCli::try_parse_from([
        "tvc_app",
        "--security-domain-id",
        &domain,
        "--release-id",
        "0123456789ab",
    ])
    .is_err());

    // Unknown --network values are refused.
    for invalid in ["", "testnet", "MAINNET", "Devnet"] {
        assert!(TestCli::try_parse_from([
            "tvc_app",
            "--network",
            invalid,
            "--security-domain-id",
            &domain,
            "--release-id",
            "0123456789ab",
        ])
        .is_err());
    }
}

struct FailingNsm;

impl NsmProvider for FailingNsm {
    fn nsm_process_request(&self, _: NsmRequest) -> NsmResponse {
        NsmResponse::Error(NsmErrorCode::InternalError)
    }

    fn timestamp_ms(&self) -> Result<u64, nitro::AttestError> {
        Err(nitro::AttestError::UnexpectedNsmResponse(
            NsmResponse::Error(NsmErrorCode::InternalError),
        ))
    }
}

#[test]
fn startup_fails_closed_when_nsm_attestation_fails() {
    let Err(error) = load_with_nsm(
        testing::release(),
        0x11,
        ENVELOPE,
        &[],
        Arc::new(FailingNsm),
        NSM_MAX_STALENESS,
    ) else {
        panic!("startup succeeded even though NSM failed to attest");
    };
    assert!(error.to_string().contains("NSM"), "{error}");
}

#[test]
fn startup_rejects_a_manifest_with_fewer_approvals_than_its_threshold() {
    let mut envelope: serde_json::Value = serde_json::from_slice(ENVELOPE).unwrap();
    assert_eq!(envelope["manifest"]["manifestSet"]["threshold"], "1");
    let approvals = envelope["manifestSetApprovals"].as_array_mut().unwrap();
    assert_eq!(approvals.len(), 1);
    approvals.clear();
    let Err(error) = load(0x11, &serde_json::to_vec(&envelope).unwrap()) else {
        panic!("startup accepted a manifest below its approval threshold");
    };
    assert!(error.to_string().contains("approvals"), "{error}");
}

/// How an NSM's attestation document differs from the one startup asked for.
#[derive(Clone, Copy, Debug)]
enum Mismatch {
    None,
    ZeroTimestamp,
    Nonce,
    UserData,
    PublicKey,
    NoUserData,
    NoPublicKey,
}

/// A mock NSM that attests to something other than the startup inputs.
struct MismatchedNsm(MockNsm, Mismatch);

impl NsmProvider for MismatchedNsm {
    fn nsm_process_request(&self, request: NsmRequest) -> NsmResponse {
        let NsmRequest::Attestation {
            mut user_data,
            mut nonce,
            mut public_key,
        } = request
        else {
            return self.0.nsm_process_request(request);
        };
        match self.1 {
            Mismatch::None | Mismatch::ZeroTimestamp => {}
            Mismatch::Nonce => nonce = Some(vec![0x01]),
            Mismatch::UserData => user_data.as_mut().unwrap()[0] ^= 1,
            Mismatch::PublicKey => public_key.as_mut().unwrap()[1] ^= 1,
            Mismatch::NoUserData => user_data = None,
            Mismatch::NoPublicKey => public_key = None,
        }
        let response = self.0.nsm_process_request(NsmRequest::Attestation {
            user_data,
            nonce,
            public_key,
        });
        let NsmResponse::Attestation { mut document } = response else {
            panic!("the mock NSM always attests");
        };
        if matches!(self.1, Mismatch::ZeroTimestamp) {
            // CBOR text(9) "timestamp", then a 64-bit unsigned integer.
            let key = b"\x69timestamp\x1b";
            let value = document
                .windows(key.len())
                .position(|window| window == key)
                .expect("timestamp field")
                + key.len();
            document[value..value + 8].fill(0);
        }
        NsmResponse::Attestation { document }
    }

    fn timestamp_ms(&self) -> Result<u64, nitro::AttestError> {
        self.0.timestamp_ms()
    }
}

#[test]
fn startup_rejects_an_attestation_document_that_does_not_match_its_inputs() {
    let load = |mismatch| {
        let nsm = Arc::new(MismatchedNsm(MockNsm::new(), mismatch));
        load_with_nsm(
            testing::release(),
            0x11,
            ENVELOPE,
            &[],
            nsm,
            NSM_MAX_STALENESS,
        )
    };
    assert!(load(Mismatch::None).is_ok());
    for mismatch in [
        Mismatch::ZeroTimestamp,
        Mismatch::Nonce,
        Mismatch::UserData,
        Mismatch::PublicKey,
        Mismatch::NoUserData,
        Mismatch::NoPublicKey,
    ] {
        let Err(error) = load(mismatch) else {
            panic!("startup accepted an attestation document with {mismatch:?}");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{mismatch:?}");
        assert_eq!(
            error.to_string(),
            "NSM boot attestation document does not match startup inputs",
            "{mismatch:?}"
        );
    }
}
