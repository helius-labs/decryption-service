//! Deployment manifest invariants, the pinned-trust gate, and the `trust` command (INV-21).

use std::fs;
use std::path::Path;

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use spr_decryption_client::operator::AttestedRequestKey;
use spr_decryption_wire::encoding::{decode_lower_hex, decode_lower_hex_array, encode_lower_hex};
use spr_decryption_wire::protocol::Network;
use spr_decryption_wire::trust::NetworkTrust;

use crate::config::{ReleaseConfig, ReleaseContext};
use crate::deploy::manifest::{Approved, TurnkeyDeployment};
use crate::deploy::trust::{pinned_request_key_hash, read_trust};
use crate::deploy::tvc::expected_pivot_args;

/// A devnet pin as `trust` writes it, for the operators `release.json` names. Not the live pin,
/// which is `null` between a change of the enclave's keys and the next `cargo xtask trust`.
const DEVNET_TRUST_JSON: &str = include_str!("fixtures/devnet-trust.json");
const RELEASE_ID: &str = "0123456789ab";

pub(super) fn release_config() -> ReleaseConfig {
    serde_json::from_str(include_str!("../../decryption-service/deploy/release.json")).unwrap()
}

/// The devnet app of `release.json`, addressed as `network`.
pub(super) fn release(config: &ReleaseConfig, network: Network) -> ReleaseContext<'_> {
    ReleaseContext {
        network,
        config,
        app: &config.networks.devnet,
    }
}

pub(super) fn devnet_trust() -> NetworkTrust {
    serde_json::from_str(DEVNET_TRUST_JSON).unwrap()
}

/// A verified deployment that `trust` and the devnet app of `release.json` accept.
pub(super) fn approved_for(trust: &NetworkTrust) -> Approved {
    Approved {
        manifest_digest: "11".repeat(32),
        executable_digest: "22".repeat(32),
        quorum_public_key: trust.quorum_public_key.clone(),
        namespace: trust.namespace.clone(),
        manifest_set: trust.manifest_set.clone(),
        manifest_nonce: 5,
        share_set_threshold: 2,
        qos_version: "0.12.1".into(),
        pivot_args: vec!["--request-key-hash".into(), pinned_request_key_hash(trust)],
        container_url: format!(
            "ghcr.io/helius-labs/decryption-service@sha256:{}",
            "aa".repeat(32)
        ),
    }
}

fn fixture_manifest() -> Value {
    let envelope: Value = serde_json::from_str(include_str!(
        "../../decryption-service/tests/fixtures/qos-0.12.1-manifest-envelope.json"
    ))
    .unwrap();
    envelope["manifest"].clone()
}

/// The fixture manifest carrying the namespace, manifest set, and Quorum key of the devnet pin, and the launch arguments `release` expects.
fn devnet_manifest(release: &ReleaseContext<'_>) -> Value {
    let trust = devnet_trust();
    let mut manifest = fixture_manifest();
    manifest["namespace"]["name"] = json!(trust.namespace);
    manifest["namespace"]["quorumKey"] = json!(encode_lower_hex(&trust.quorum_public_key));
    let members: Vec<Value> = trust
        .manifest_set
        .members
        .iter()
        .map(|m| json!({ "alias": m.alias, "pubKey": encode_lower_hex(&m.public_key) }))
        .collect();
    manifest["manifestSet"] = json!({
        "threshold": trust.manifest_set.threshold.to_string(),
        "members": members,
    });
    manifest["shareSet"]["threshold"] = json!("2");
    manifest["pivot"]["args"] = json!(expected_pivot_args(release, RELEASE_ID, None));
    manifest
}

/// `pivotContainer` and `manifest` as the Turnkey API returns them.
fn pivot_container(container_url: &str) -> Value {
    json!({
        "containerUrl": container_url,
        "path": "/tvc_app",
        "healthCheckType": "TVC_HEALTH_CHECK_TYPE_HTTP",
    })
}

fn encoded(manifest: &Value) -> Value {
    json!({ "id": "manifest", "manifest": STANDARD.encode(serde_json::to_vec(manifest).unwrap()) })
}

fn ready() -> (bool, String) {
    (true, "READY".into())
}

/// What the live replica proves when it runs the deployment being pinned.
fn live(approved: &Approved) -> Result<AttestedRequestKey> {
    Ok(AttestedRequestKey {
        request_public_key: devnet_trust().request_public_key,
        manifest_hash: decode_lower_hex_array(&approved.manifest_digest)?,
    })
}

/// `cargo xtask trust` for a deployment of `manifest` and a replica that answers `request_key`.
fn write_trust(
    release: &ReleaseContext<'_>,
    manifest: &Value,
    status: (bool, String),
    request_key: impl Fn(&Approved) -> Result<AttestedRequestKey>,
    path: &Path,
) -> Result<()> {
    let approved = release.approved_for_pinning(
        &deployment(release, manifest),
        "deployment",
        &status,
        "org",
        &devnet_trust().quorum_public_key,
    )?;
    release.write_trust(&approved, request_key(&approved)?, path)
}

fn deployment(release: &ReleaseContext<'_>, manifest: &Value) -> TurnkeyDeployment {
    serde_json::from_value(json!({
        "id": "deployment",
        "organizationId": "org",
        "appId": release.app.app_id,
        "qosVersion": release.config.qos_version,
        "debugMode": false,
        "pivotContainer": pivot_container(&format!("{}@sha256:{}", release.config.image_repository, "aa".repeat(32))),
        "manifest": encoded(manifest),
    }))
    .unwrap()
}

#[test]
fn authentic_deployment_binds_app_runtime_image_and_manifest() {
    let config = release_config();
    let devnet = release(&config, Network::Devnet);
    let mainnet = release(&config, Network::Mainnet);
    let mut manifest = fixture_manifest();
    let repository = &config.image_repository;
    let digest = "aa".repeat(32);
    let release_id = RELEASE_ID;
    let tagged = format!("{repository}:{release_id}@sha256:{digest}");
    let canonical = format!("{repository}@sha256:{digest}");
    let mut descriptor = mainnet.deployment_descriptor(
        &tagged,
        release_id,
        manifest["pivot"]["hash"].as_str().unwrap(),
        None,
    );
    assert!(descriptor
        .pivot_args
        .windows(2)
        .any(|pair| pair == ["--network", "mainnet"]));
    assert!(devnet
        .deployment_descriptor(
            &tagged,
            release_id,
            manifest["pivot"]["hash"].as_str().unwrap(),
            None,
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
        "pivotContainer": pivot_container(&canonical),
    });
    let approve = |release: &ReleaseContext<'_>, api: &Value, manifest: &Value, key: &[u8]| {
        let mut api = api.clone();
        api["manifest"] = encoded(manifest);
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
            pivot_container(&format!("{repository}@sha256:{}", "bb".repeat(32))),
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
    manifest["pivot"]["args"] = json!(expected_pivot_args(&mainnet, release_id, None));
    let mut live_api = api.clone();
    live_api["manifest"] = encoded(&manifest);
    serde_json::from_value::<TurnkeyDeployment>(live_api.clone())
        .unwrap()
        .approve_live(&mainnet, "deployment", "org", &key)
        .unwrap();

    // A pinned request key hash is an accepted launch argument, and `check_trust` compares it.
    let hash = "ab".repeat(32);
    manifest["pivot"]["args"] = json!(expected_pivot_args(&mainnet, release_id, Some(&hash)));
    let mut hash_api = api.clone();
    hash_api["manifest"] = encoded(&manifest);
    let approved = serde_json::from_value::<TurnkeyDeployment>(hash_api)
        .unwrap()
        .approve_live(&mainnet, "deployment", "org", &key)
        .unwrap();
    assert!(approved
        .pivot_args
        .ends_with(&["--request-key-hash".into(), hash]));

    // Wrong network arg must fail `approve_live`.
    assert!(serde_json::from_value::<TurnkeyDeployment>(live_api)
        .unwrap()
        .approve_live(&devnet, "deployment", "org", &key)
        .is_err());
}

#[test]
fn trust_gate_accepts_a_matching_deployment_and_names_each_field_that_differs() {
    let config = release_config();
    let devnet = release(&config, Network::Devnet);
    let trust = devnet_trust();
    let approved = approved_for(&trust);
    devnet.check_trust(&trust, &approved).unwrap();
    let mut reordered = approved.clone();
    reordered.manifest_set.members.swap(0, 1);
    devnet.check_trust(&trust, &reordered).unwrap();

    // What the manifest provides.
    type Change = fn(&mut Approved);
    let in_manifest: [(&str, Change); 8] = [
        ("namespace", |a| a.namespace.push('x')),
        ("manifestSet", |a| a.manifest_set.threshold = 3),
        ("manifestSet", |a| {
            a.manifest_set.members.pop();
        }),
        ("manifestSet", |a| a.manifest_set.members[2].alias.push('x')),
        ("manifestSet", |a| {
            a.manifest_set.members[2].public_key = a.quorum_public_key.clone();
        }),
        ("quorumPublicKey", |a| {
            a.quorum_public_key = a.manifest_set.members[0].public_key.clone();
        }),
        ("--request-key-hash", |a| a.pivot_args.clear()),
        ("--request-key-hash", |a| a.pivot_args[1] = "00".repeat(32)),
    ];
    for (field, change) in in_manifest {
        let mut deployed = approved.clone();
        change(&mut deployed);
        let error = devnet.check_trust(&trust, &deployed).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("deployment {field} differs")),
            "{field}: {error}"
        );
    }
}

#[test]
fn trust_file_that_is_absent_or_null_is_no_trust_and_a_wrong_or_invalid_one_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("devnet.json");
    assert_eq!(read_trust(&path, Network::Devnet).unwrap(), None);
    fs::write(&path, "null\n").unwrap();
    assert_eq!(read_trust(&path, Network::Devnet).unwrap(), None);

    fs::write(&path, DEVNET_TRUST_JSON).unwrap();
    assert_eq!(
        read_trust(&path, Network::Devnet).unwrap(),
        Some(devnet_trust())
    );
    assert!(read_trust(&path, Network::Mainnet).is_err());

    let mut invalid = devnet_trust();
    invalid.manifest_set.threshold = 4;
    fs::write(&path, serde_json::to_string(&invalid).unwrap()).unwrap();
    assert!(read_trust(&path, Network::Devnet).is_err());
    fs::write(&path, DEVNET_TRUST_JSON.replacen('{', "{\"extra\":1,", 1)).unwrap();
    assert!(read_trust(&path, Network::Devnet).is_err());
}

#[test]
fn trust_command_reproduces_devnet_json_from_the_manifest_and_release_json() {
    let config = release_config();
    let devnet = release(&config, Network::Devnet);
    let manifest = devnet_manifest(&devnet);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trust/devnet.json");
    write_trust(&devnet, &manifest, ready(), live, &path).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), DEVNET_TRUST_JSON);

    // The namespace follows the manifest; `release.json` does not name one.
    let mut rotated = manifest.clone();
    rotated["namespace"]["name"] = json!("prod/tvc/other");
    write_trust(&devnet, &rotated, ready(), live, &path).unwrap();
    let written = read_trust(&path, Network::Devnet).unwrap().unwrap();
    let mut expected = devnet_trust();
    expected.namespace = "prod/tvc/other".into();
    assert_eq!(written, expected);
}

#[test]
fn trust_command_writes_nothing_for_a_manifest_that_fails_the_invariants() {
    let mut config = release_config();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trust.json");
    let key = devnet_trust().quorum_public_key;
    let refused_in = |release: &ReleaseContext<'_>, manifest: &Value, status: (bool, String)| {
        let result = write_trust(release, manifest, status, live, &path);
        assert!(!path.exists());
        result.unwrap_err().to_string()
    };
    let refused =
        |release: &ReleaseContext<'_>, manifest: &Value| refused_in(release, manifest, ready());

    let devnet = release(&config, Network::Devnet);
    let pending = (false, "PROVISIONING".to_owned());
    assert!(refused_in(&devnet, &devnet_manifest(&devnet), pending)
        .contains("not READY (status: PROVISIONING)"));

    // The manifest set must be the operators and threshold `release.json` names.
    let mut single = devnet_manifest(&devnet);
    single["manifestSet"]["threshold"] = json!("1");
    assert!(refused(&devnet, &single).contains("quorumThreshold 2"));
    let mut fewer = devnet_manifest(&devnet);
    fewer["manifestSet"]["members"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(refused(&devnet, &fewer).contains("hostedOperators"));
    let mut more = devnet_manifest(&devnet);
    more["manifestSet"]["members"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "alias": "operator-4", "pubKey": encode_lower_hex(&key) }));
    assert!(refused(&devnet, &more).contains("hostedOperators"));
    let mut renamed = devnet_manifest(&devnet);
    renamed["manifestSet"]["members"][0]["alias"] = json!("someone-else");
    assert!(refused(&devnet, &renamed).contains("hostedOperators"));

    let mut debug = devnet_manifest(&devnet);
    debug["pivot"]["debugMode"] = json!(true);
    assert!(refused(&devnet, &debug).contains("debug mode"));

    let mut env = devnet_manifest(&devnet);
    env["pivot"]["env"] = json!({"UNEXPECTED": {"plain": {"value": "value"}}});
    assert!(refused(&devnet, &env).contains("environment"));

    let mut other_key = devnet_manifest(&devnet);
    other_key["namespace"]["quorumKey"] = fixture_manifest()["namespace"]["quorumKey"].clone();
    assert!(refused(&devnet, &other_key).contains("Quorum public key"));

    // A single approver is a valid devnet pin and never a mainnet one.
    let mainnet = release(&config, Network::Mainnet);
    let mut single_mainnet = devnet_manifest(&mainnet);
    single_mainnet["manifestSet"]["threshold"] = json!("1");
    assert!(refused(&mainnet, &single_mainnet).contains("mainnet requires threshold"));
    config.networks.devnet.quorum_threshold = 1;
    let devnet = release(&config, Network::Devnet);
    write_trust(&devnet, &single, ready(), live, &path).unwrap();
    assert_eq!(
        read_trust(&path, Network::Devnet)
            .unwrap()
            .unwrap()
            .manifest_set
            .threshold,
        1
    );
}

/// The request key comes from the live replica, so nothing is pinned unless that replica runs the
/// manifest of the deployment the operator named and its key is one.
#[test]
fn trust_command_pins_only_a_request_key_the_named_deployment_proved() {
    let config = release_config();
    let devnet = release(&config, Network::Devnet);
    let manifest = devnet_manifest(&devnet);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trust.json");
    let refused = |request_key: &dyn Fn(&Approved) -> Result<AttestedRequestKey>| {
        let result = write_trust(&devnet, &manifest, ready(), request_key, &path);
        assert!(!path.exists());
        result.unwrap_err().to_string()
    };

    assert!(refused(&|_| anyhow::bail!("unproven")).contains("unproven"));
    let other_manifest = |approved: &Approved| {
        Ok(AttestedRequestKey {
            manifest_hash: [0; 32],
            ..live(approved)?
        })
    };
    assert!(refused(&other_manifest).contains("promote the deployment first"));
    let bad_key = |approved: &Approved| {
        Ok(AttestedRequestKey {
            request_public_key: vec![0xff; 1568],
            ..live(approved)?
        })
    };
    assert!(refused(&bad_key).contains("valid trust pin"));
}

/// Whatever `wire/trust` holds is what the release tooling and both clients read.
#[test]
fn the_committed_pins_are_absent_or_valid_for_release_json() {
    let config = release_config();
    let trust_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../wire/trust");
    for network in [Network::Devnet, Network::Mainnet] {
        let trust = read_trust(&trust_dir.join(format!("{network}.json")), network).unwrap();
        if let (Network::Devnet, Some(trust)) = (network, trust) {
            release(&config, network)
                .check_configured_operators(&trust.manifest_set)
                .unwrap();
        }
    }
}
