//! Operator staging provenance, immutable image resolution, readiness, and review-gate tests (INV-21).

use std::cell::RefCell;
use std::io::Cursor;
use std::process::Command;

use serde_json::json;
use spr_decryption_wire::protocol::Network;

use crate::config::{ReleaseConfig, ReleaseContext};
use crate::deploy::cutover::failed_cutover_hint;
use crate::deploy::image::{
    image_digest, normalize_deployment_image, parse_repo_digest, provenance_command,
};
use crate::deploy::manifest::DeploymentSummary;
use crate::deploy::review::{confirm_operator_approval, format_review_diff};
use crate::deploy::tvc::{
    check_candidate_nonce, is_retryable_tvc_error, parse_deployment_ids, parse_deployment_ready,
    parse_manifest_approval_outcome,
};

#[test]
fn image_tag_and_digest_are_bound_to_reviewed_commit() {
    let repo = "ghcr.io/helius-labs/decryption-service";
    let commit = "a".repeat(40);
    let digest = "b".repeat(64);
    let tag = format!("{repo}:{}", &commit[..12]);
    let image = format!("{tag}@sha256:{digest}");
    assert_eq!(image_digest(&image, repo, Some(&commit)).unwrap(), digest);
    assert_eq!(image_digest(&image, repo, None).unwrap(), digest);
    for (invalid, sha) in [
        (tag, Some(commit.as_str())),
        (image.clone(), Some("b".repeat(40).as_str())),
        (
            format!(
                "{repo}:decryption-service-mainnet-{}@sha256:{digest}",
                &commit[..12]
            ),
            Some(commit.as_str()),
        ),
        (
            format!("ghcr.io/other/repo:{}@sha256:{digest}", &commit[..12]),
            Some(commit.as_str()),
        ),
    ] {
        assert!(image_digest(&invalid, repo, sha).is_err());
    }
    let command = provenance_command(repo, &digest, &commit);
    assert_eq!(command.get_program(), "gh");
    assert!(command.get_args().eq([
        "attestation",
        "verify",
        &format!("oci://{repo}@sha256:{digest}"),
        "--repo",
        "helius-labs/decryption-service",
        "--signer-workflow",
        "helius-labs/decryption-service/.github/workflows/publish-enclave-image.yml",
        "--source-ref",
        "refs/heads/main",
        "--source-digest",
        &commit,
        "--predicate-type",
        "https://slsa.dev/provenance/v1",
    ]));
}

#[test]
fn slsa_provenance_is_verified_before_the_image_runs_on_mainnet_and_skipped_on_devnet() {
    let config: ReleaseConfig =
        serde_json::from_str(include_str!("../../decryption-service/deploy/release.json")).unwrap();
    let repo = config.image_repository.as_str();
    let commit = "a".repeat(40);
    let digest = "b".repeat(64);
    let pivot = "c".repeat(64);
    let tagged = format!("{repo}:{}", &commit[..12]);
    let image = format!("{tagged}@sha256:{digest}");

    // Returns the commands seen, as `program arg0 arg1`, plus the outcome.
    let verify = |network, explicit: Option<&str>, provenance_ok: bool| {
        let seen = RefCell::new(Vec::new());
        let record = |command: &Command| {
            let mut words = vec![command.get_program().to_string_lossy().into_owned()];
            words.extend(command.get_args().map(|a| a.to_string_lossy().into_owned()));
            seen.borrow_mut().push(words);
        };
        let run = |command: &mut Command| {
            record(command);
            anyhow::ensure!(provenance_ok, "no matching attestation");
            Ok(())
        };
        let capture = |command: &mut Command| {
            record(command);
            let args: Vec<_> = command.get_args().collect();
            Ok(match args[0].to_str().unwrap() {
                "pull" => Vec::new(),
                "image" => serde_json::to_vec(&[format!("{repo}@sha256:{digest}")]).unwrap(),
                _ => format!("{pivot}  /tvc_app\n").into_bytes(),
            })
        };
        let result = ReleaseContext {
            network,
            config: &config,
            app: &config.networks.devnet,
        }
        .resolve_and_verify_image_with(&commit, explicit, false, &run, &capture);
        (seen.into_inner(), result)
    };
    let provenance = provenance_command(repo, &digest, &commit);
    let provenance: Vec<String> = std::iter::once(provenance.get_program())
        .chain(provenance.get_args())
        .map(|word| word.to_string_lossy().into_owned())
        .collect();

    // Mainnet: provenance for the resolved digest and commit, then the image is run.
    for explicit in [Some(image.as_str()), None] {
        let (seen, result) = verify(Network::Mainnet, explicit, true);
        assert_eq!(result.unwrap(), (image.clone(), pivot.clone()));
        let [.., gh, docker_run] = seen.as_slice() else {
            panic!("expected provenance and measurement commands, saw {seen:?}");
        };
        assert_eq!(gh, &provenance);
        assert_eq!(docker_run[..2], ["docker", "run"]);
        assert_eq!(docker_run[docker_run.len() - 2], image);
        assert_eq!(seen.len(), if explicit.is_some() { 2 } else { 4 });
    }

    // Mainnet: a failed provenance check aborts before the unverified image is run.
    let (seen, result) = verify(Network::Mainnet, Some(&image), false);
    assert!(result.is_err());
    assert_eq!(seen, [provenance]);

    // Devnet: no provenance check; only the image measurement runs.
    let (seen, result) = verify(Network::Devnet, Some(&image), false);
    assert_eq!(result.unwrap(), (image.clone(), pivot));
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0][..2], ["docker", "run"]);
}

#[test]
fn normalize_deployment_image_handles_tagged_and_canonical_digest_refs() {
    let repo = "ghcr.io/helius-labs/decryption-service";
    let commit = "c".repeat(40);
    let digest = "d".repeat(64);
    let expected = format!("{repo}:{}@sha256:{digest}", &commit[..12]);
    assert_eq!(
        normalize_deployment_image(&expected, repo, &commit).as_deref(),
        Some(expected.as_str())
    );
    let canonical = format!("{repo}@sha256:{digest}");
    assert_eq!(
        normalize_deployment_image(&canonical, repo, &commit).as_deref(),
        Some(expected.as_str())
    );
    assert!(normalize_deployment_image(
        &format!("{repo}:{}@sha256:{digest}", "e".repeat(12)),
        repo,
        &commit,
    )
    .is_none());
    assert!(normalize_deployment_image(
        &format!("ghcr.io/other/repo@sha256:{digest}"),
        repo,
        &commit,
    )
    .is_none());
    assert!(
        normalize_deployment_image(&format!("{repo}:{}", &commit[..12]), repo, &commit).is_none()
    );
}

#[test]
fn parse_repo_digest_requires_one_exact_repository_digest() {
    let repo = "ghcr.io/helius-labs/decryption-service";
    let digest = "f".repeat(64);
    let ok = serde_json::to_vec(&vec![format!("{repo}@sha256:{digest}")]).unwrap();
    assert_eq!(parse_repo_digest(&ok, repo).unwrap(), digest);

    let duplicate = serde_json::to_vec(&vec![
        format!("{repo}@sha256:{digest}"),
        format!("{repo}@sha256:{digest}"),
    ])
    .unwrap();
    assert_eq!(parse_repo_digest(&duplicate, repo).unwrap(), digest);

    let ambiguous = serde_json::to_vec(&vec![
        format!("{repo}@sha256:{digest}"),
        format!("{repo}@sha256:{}", "0".repeat(64)),
    ])
    .unwrap();
    assert!(parse_repo_digest(&ambiguous, repo).is_err());

    let wrong_repo =
        serde_json::to_vec(&vec![format!("ghcr.io/other/repo@sha256:{digest}")]).unwrap();
    assert!(parse_repo_digest(&wrong_repo, repo).is_err());

    let uppercase = serde_json::to_vec(&vec![format!("{repo}@sha256:{}", "A".repeat(64))]).unwrap();
    assert!(parse_repo_digest(&uppercase, repo).is_err());
}

#[test]
fn parse_deployment_ids_reads_the_app_status_list_and_fails_closed_without_one() {
    let status = json!({
        "reason": "app_status",
        "targetedDeploymentId": "dep-2",
        "deployments": [
            {"deploymentId": "dep-1", "replicas": {"ready": 3, "desired": 3}},
            {"deploymentId": "dep-2", "replicas": {"ready": 3, "desired": 3}},
        ],
    });
    assert_eq!(parse_deployment_ids(&status).unwrap(), ["dep-1", "dep-2"]);
    assert!(parse_deployment_ids(&json!({"deployments": []}))
        .unwrap()
        .is_empty());
    for malformed in [
        json!({"reason": "app_status"}),
        json!({"deployments": [{"replicas": {}}]}),
        json!({"deployments": [{"deploymentId": ""}]}),
    ] {
        assert!(parse_deployment_ids(&malformed).is_err(), "{malformed}");
    }
}

#[test]
fn parse_deployment_ready_fails_closed_on_non_ready_statuses() {
    for ready_json in [
        json!({
            "reason": "deployment_runtime_status",
            "deploymentId": "dep-1",
            "appId": "app-1",
            "replicas": {"ready": 3, "desired": 3},
        }),
        json!({
            "reason": "deployment_runtime_status",
            "replicas": {"ready": 2, "desired": 1},
        }),
    ] {
        let (ready, _) = parse_deployment_ready(&ready_json, "dep-1").unwrap();
        assert!(ready, "expected ready for {ready_json}");
    }
    for not_ready in [
        json!({"reason": "deployment_runtime_status", "deploymentId": "dep-1", "replicas": {"ready": 0, "desired": 3}}),
        json!({"reason": "deployment_runtime_status", "deploymentId": "dep-1", "replicas": {"ready": 2, "desired": 3}}),
        json!({"reason": "deployment_runtime_status", "deploymentId": "dep-1", "replicas": {"ready": 0, "desired": 0}}),
        json!({"reason": "deployment_runtime_status", "deploymentId": "dep-1", "replicas": null}),
    ] {
        let (ready, _) = parse_deployment_ready(&not_ready, "dep-1").unwrap();
        assert!(!ready, "expected not ready for {not_ready}");
    }
    for invalid in [
        json!({}),
        json!({"status": "READY"}),
        json!({"reason": "command_error", "replicas": {"ready": 3, "desired": 3}}),
        json!({"reason": "deployment_runtime_status", "deploymentId": "dep-other", "replicas": {"ready": 3, "desired": 3}}),
        json!({"reason": "deployment_runtime_status"}),
    ] {
        assert!(
            parse_deployment_ready(&invalid, "dep-1").is_err(),
            "expected error for {invalid}"
        );
    }

    // Hosted manifest approval outcomes and retryable TVC error codes.
    assert_eq!(
        parse_manifest_approval_outcome(&json!({
            "reason": "manifest_approval_posted",
            "quorumReached": true
        }))
        .unwrap(),
        (false, Some(true))
    );
    assert_eq!(
        parse_manifest_approval_outcome(&json!({
            "reason": "manifest_approval_posted",
            "quorumReached": false
        }))
        .unwrap(),
        (false, Some(false))
    );
    assert_eq!(
        parse_manifest_approval_outcome(&json!({
            "reason": "manifest_approval_posted",
            "quorumReached": null
        }))
        .unwrap(),
        (false, None)
    );
    assert_eq!(
        parse_manifest_approval_outcome(&json!({
            "reason": "manifest_approval_already_posted",
            "operatorId": "op-1"
        }))
        .unwrap(),
        (true, None)
    );
    assert!(parse_manifest_approval_outcome(&json!({"reason": "command_error"})).is_err());

    assert!(is_retryable_tvc_error(
        &json!({"code": "not_found", "httpStatus": 404})
    ));
    assert!(is_retryable_tvc_error(&json!({"code": "network_error"})));
    assert!(is_retryable_tvc_error(
        &json!({"code": "api_error", "httpStatus": 500})
    ));
    assert!(!is_retryable_tvc_error(
        &json!({"code": "api_error", "httpStatus": 400})
    ));
    assert!(!is_retryable_tvc_error(
        &json!({"code": "unauthorized", "httpStatus": 401})
    ));
    assert!(!is_retryable_tvc_error(&json!({"code": "usage_error"})));
    // A replica that has not booted yet has no attestation document to provision against.
    assert!(is_retryable_tvc_error(&json!({
        "code": "command_error",
        "message": "attestation document missing in provisioning details response"
    })));
    assert!(!is_retryable_tvc_error(
        &json!({"code": "command_error", "message": "invalid operator"})
    ));
    assert!(!is_retryable_tvc_error(&json!({"code": "command_error"})));
}

#[test]
fn candidate_nonce_floor_typed_confirmation_review_diff_and_failed_cutover_hint_helpers() {
    check_candidate_nonce(5, Some(5)).unwrap();
    check_candidate_nonce(6, Some(5)).unwrap();
    check_candidate_nonce(0, None).unwrap();
    assert!(check_candidate_nonce(4, Some(5)).is_err());

    confirm_operator_approval("dep-123", false, Cursor::new("approve dep-123\n")).unwrap();
    confirm_operator_approval("dep-123", true, Cursor::new("")).unwrap();
    assert!(confirm_operator_approval("dep-123", false, Cursor::new("yes\n")).is_err());
    assert!(confirm_operator_approval("dep-123", false, Cursor::new("approve dep-999\n")).is_err());
    assert!(confirm_operator_approval("dep-123", false, Cursor::new("")).is_err());

    let summary = |id: &str, nonce: u32, hash: &str| DeploymentSummary {
        deploy_id: id.into(),
        container_url: format!("ghcr.io/helius-labs/decryption-service@sha256:{hash}"),
        qos_version: "0.12.1".into(),
        executable_digest: hash.into(),
        manifest_digest: "11".repeat(32),
        manifest_nonce: nonce,
        pivot_args: vec!["--network".into(), "mainnet".into()],
        manifest_set_threshold: 2,
        manifest_set_members: vec!["op-1".into(), "op-2".into()],
        share_set_threshold: 2,
    };
    let live = summary("dep-old", 3, &"aa".repeat(32));
    let cand = summary("dep-new", 4, &"bb".repeat(32));
    let upgrade_diff = format_review_diff(Some(&live), &cand, &"a".repeat(40));
    assert!(upgrade_diff.contains("dep-old -> dep-new"));
    assert!(upgrade_diff.contains("3 -> 4"));
    assert!(upgrade_diff.contains(&"aa".repeat(32)));
    assert!(upgrade_diff.contains(&"bb".repeat(32)));

    let initial_diff = format_review_diff(None, &cand, &"a".repeat(40));
    assert!(initial_diff.contains("initial deployment"));
    assert!(initial_diff.contains("dep-new"));

    let hint = failed_cutover_hint(Some("dep-old"));
    assert!(hint.contains("tvc app set-live-deploy --deploy-id dep-old"));
    assert!(failed_cutover_hint(None).contains("initial bootstrap"));
}
