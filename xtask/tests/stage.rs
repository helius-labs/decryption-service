//! Operator staging provenance, immutable image resolution, readiness, and review-gate tests (INV-21).

use std::io::Cursor;

use serde_json::json;
use spr_decryption_wire::types::Network;

use crate::policy::DeploymentSummary;
use crate::stage::{
    check_candidate_nonce, confirm_operator_approval, format_review_diff, image_digest,
    is_retryable_tvc_error, normalize_deployment_image, parse_deployment_ready,
    parse_manifest_approval_outcome, parse_repo_digest, provenance_command, rollback_hint,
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
    assert!(is_retryable_tvc_error(&json!({
        "reason": "command_error",
        "code": "command_error",
        "message": "attestation document missing in provisioning details response"
    })));
    assert!(is_retryable_tvc_error(&json!({
        "reason": "command_error",
        "code": "command_error",
        "message": "manifest envelope missing in provisioning details response"
    })));
    assert!(!is_retryable_tvc_error(
        &json!({"code": "api_error", "httpStatus": 400})
    ));
    assert!(!is_retryable_tvc_error(
        &json!({"code": "unauthorized", "httpStatus": 401})
    ));
    assert!(!is_retryable_tvc_error(&json!({"code": "usage_error"})));
    assert!(!is_retryable_tvc_error(&json!({
        "reason": "command_error",
        "code": "command_error",
        "message": "attestation document did not match manifest expectations"
    })));
    assert!(!is_retryable_tvc_error(&json!({
        "reason": "command_error",
        "code": "command_error",
        "message": "failed to parse attestation document"
    })));
    assert!(!is_retryable_tvc_error(&json!({"code": "command_error"})));
}

#[test]
fn candidate_nonce_confirmation_diff_and_rollback_hint_enforce_operator_gates() {
    check_candidate_nonce(5, Some(5), Some(5)).unwrap();
    check_candidate_nonce(6, Some(5), Some(4)).unwrap();
    check_candidate_nonce(0, None, None).unwrap();
    assert!(check_candidate_nonce(4, Some(5), Some(0)).is_err());
    assert!(check_candidate_nonce(4, Some(4), Some(5)).is_err());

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

    let hint = rollback_hint(Network::Mainnet, Some("dep-old"));
    assert!(hint.contains("cargo xtask rollback --network mainnet --deploy-id dep-old"));
    assert!(rollback_hint(Network::Mainnet, None).contains("initial bootstrap"));
}
