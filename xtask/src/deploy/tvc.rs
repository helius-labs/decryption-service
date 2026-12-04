use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::ReleaseContext;
use crate::tools::{
    capture, capture_check, run_interactive, tvc, tvc_json, tvc_non_interactive,
    tvc_non_interactive_json,
};

pub(super) const PIVOT_PATH: &str = "/tvc_app";
pub(super) const QOS_INGRESS_PORT: u16 = 3000;
pub(super) const POLL_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Descriptor {
    pub(crate) app_id: String,
    pub(crate) qos_version: String,
    pub(crate) pivot_container_image_url: String,
    pub(crate) pivot_path: String,
    pub(crate) pivot_args: Vec<String>,
    pub(crate) expected_pivot_digest: String,
    pub(crate) dangerous_deploy_debug_mode: bool,
    pub(crate) health_check_type: String,
    pub(crate) health_check_port: u16,
    pub(crate) public_ingress_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) replicas: Option<u32>,
}

impl ReleaseContext<'_> {
    pub(crate) fn deployment_descriptor(
        &self,
        image: &str,
        release_id: &str,
        digest: &str,
    ) -> Descriptor {
        Descriptor {
            app_id: self.app.app_id.clone(),
            qos_version: self.qos_version().into(),
            pivot_container_image_url: image.into(),
            pivot_path: PIVOT_PATH.into(),
            pivot_args: expected_pivot_args(self, release_id),
            expected_pivot_digest: digest.into(),
            dangerous_deploy_debug_mode: false,
            health_check_type: "TVC_HEALTH_CHECK_TYPE_HTTP".into(),
            health_check_port: QOS_INGRESS_PORT,
            public_ingress_port: QOS_INGRESS_PORT,
            replicas: self.app.replicas,
        }
    }
}

pub(crate) fn expected_pivot_args(release: &ReleaseContext<'_>, release_id: &str) -> Vec<String> {
    let port = QOS_INGRESS_PORT.to_string();
    [
        "--host",
        "0.0.0.0",
        "--port",
        &port,
        "--network",
        release.network.as_str(),
        "--security-domain-id",
        &spr_decryption_wire::encoding::encode_lower_hex(&release.app.security_domain_id),
        "--release-id",
        release_id,
    ]
    .map(str::to_owned)
    .into()
}

pub(crate) fn check_candidate_nonce(candidate_nonce: u32, live_nonce: Option<u32>) -> Result<()> {
    if let Some(live) = live_nonce {
        ensure!(
            candidate_nonce >= live,
            "candidate manifest nonce {candidate_nonce} is below current live nonce {live}"
        );
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeploymentRuntimeStatus {
    reason: String,
    #[serde(default)]
    deployment_id: Option<String>,
    replicas: Option<ReplicaCounts>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReplicaCounts {
    ready: u64,
    desired: u64,
}

/// Parses `tvc --message-format json deploy get-status` output fail-closed.
/// Requires `reason == "deployment_runtime_status"`, a matching `deploymentId` when present,
/// a `replicas` field (treating `null` right after approval as not yet ready),
/// and `replicas.desired > 0 && replicas.ready >= replicas.desired`.
pub(crate) fn parse_deployment_ready(
    value: &Value,
    expected_deploy_id: &str,
) -> Result<(bool, String)> {
    ensure!(
        value.get("replicas").is_some(),
        "tvc deploy get-status response is missing replicas"
    );
    let status: DeploymentRuntimeStatus = serde_json::from_value(value.clone())
        .context("tvc deploy get-status response did not match deployment_runtime_status schema")?;
    ensure!(
        status.reason == "deployment_runtime_status",
        "unexpected tvc deploy get-status reason: {}",
        status.reason
    );
    if let Some(id) = status.deployment_id.as_deref() {
        ensure!(
            id == expected_deploy_id,
            "tvc deploy get-status returned deploymentId {id} != expected {expected_deploy_id}"
        );
    }
    let Some(replicas) = status.replicas else {
        return Ok((false, "replicas not yet reported".to_owned()));
    };
    let ready = replicas.desired > 0 && replicas.ready >= replicas.desired;
    Ok((
        ready,
        format!("{}/{} replicas ready", replicas.ready, replicas.desired),
    ))
}

/// Parses the NDJSON terminal line from `tvc deploy approve --message-format json`.
/// Returns `(already_posted, quorum_reached)`.
pub(crate) fn parse_manifest_approval_outcome(value: &Value) -> Result<(bool, Option<bool>)> {
    match value.get("reason").and_then(Value::as_str) {
        Some("manifest_approval_posted") => {
            Ok((false, value.get("quorumReached").and_then(Value::as_bool)))
        }
        Some("manifest_approval_already_posted") => Ok((true, None)),
        other => anyhow::bail!(
            "unexpected tvc deploy approve outcome: {}",
            other.unwrap_or("<missing reason>")
        ),
    }
}

/// Classifies a `tvc --message-format json` error object by its stable `code` field.
/// Returns `true` only for transient conditions right after approval (not yet created/ready,
/// a replica that has not booted and so has no attestation document yet, network hiccups, or
/// HTTP 5xx from the cluster).
pub(crate) fn is_retryable_tvc_error(value: &Value) -> bool {
    match value.get("code").and_then(Value::as_str) {
        Some("not_found" | "network_error") => true,
        Some("api_error") => value
            .get("httpStatus")
            .and_then(Value::as_u64)
            .is_some_and(|status| status >= 500),
        Some("command_error") => value
            .get("message")
            .and_then(Value::as_str)
            .is_some_and(|message| message.starts_with("attestation document missing")),
        _ => false,
    }
}

fn last_json_line(bytes: &[u8]) -> Option<Value> {
    let line = bytes.trim_ascii_end().rsplit(|&b| b == b'\n').next()?;
    serde_json::from_slice(line).ok()
}

pub(crate) fn live_deployment_id(app_id: &str) -> Result<Option<String>> {
    #[derive(Deserialize)]
    struct Apps {
        apps: Vec<App>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct App {
        id: String,
        live_deployment_id: Option<String>,
    }
    let apps: Apps = tvc_json(
        &mut tvc_non_interactive_json(&["app", "list"]),
        capture_check,
    )?;
    Ok(apps
        .apps
        .into_iter()
        .find(|app| app.id == app_id)
        .context("configured app is absent from the active TVC organization")?
        .live_deployment_id
        .filter(|id| !id.is_empty()))
}

/// The deployments of `app_id` that Turnkey still runs; one marked for deletion is not listed.
pub(super) fn deployment_ids(app_id: &str) -> Result<Vec<String>> {
    let status: Value = tvc_json(
        &mut tvc_non_interactive_json(&["app", "status", "--app-id", app_id]),
        capture_check,
    )?;
    parse_deployment_ids(&status)
}

pub(crate) fn parse_deployment_ids(status: &Value) -> Result<Vec<String>> {
    status["deployments"]
        .as_array()
        .context("app status has no deployments list")?
        .iter()
        .map(|deployment| {
            deployment["deploymentId"]
                .as_str()
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .context("app status lists a deployment without an ID")
        })
        .collect()
}

pub(super) fn delete_deployment(deploy_id: &str) -> Result<()> {
    let _: Value = tvc_json(
        &mut tvc_non_interactive_json(&["deploy", "delete", "--deploy-id", deploy_id]),
        capture,
    )?;
    Ok(())
}

pub(super) fn deployment_status(deploy_id: &str) -> Result<(bool, String)> {
    let status: Value = tvc_json(
        &mut tvc_non_interactive_json(&["deploy", "get-status", "--deploy-id", deploy_id]),
        capture_check,
    )?;
    parse_deployment_ready(&status, deploy_id)
}

pub(super) fn set_live_deployment(deploy_id: &str) -> Result<()> {
    let _: Value = tvc_json(
        &mut tvc_non_interactive_json(&["app", "set-live-deploy", "--deploy-id", deploy_id]),
        capture,
    )?;
    Ok(())
}

pub(super) fn approve_hosted_deployment(
    deploy_id: &str,
    operator_id: &str,
    non_interactive: bool,
) -> Result<()> {
    if non_interactive {
        let outcome: Value = tvc_json(
            &mut tvc_non_interactive_json(&[
                "deploy",
                "approve",
                "--deploy-id",
                deploy_id,
                "--operator-id",
                operator_id,
                "--dangerous-skip-interactive",
            ]),
            capture,
        )?;
        let (already_posted, quorum_reached) = parse_manifest_approval_outcome(&outcome)?;
        if already_posted {
            println!("deployment {deploy_id} already approved by hosted operator {operator_id}");
        } else {
            let quorum_note = match quorum_reached {
                Some(true) => " (quorum reached)",
                Some(false) => " (more approvals needed)",
                None => "",
            };
            println!(
                "approved deployment {deploy_id} with hosted operator {operator_id}{quorum_note}"
            );
        }
        return Ok(());
    }
    run_interactive(&mut tvc(&[
        "deploy",
        "approve",
        "--deploy-id",
        deploy_id,
        "--operator-id",
        operator_id,
    ]))
}

pub(super) fn provision_hosted_share(deploy_id: &str, operator_id: &str) -> Result<()> {
    println!("provisioning hosted quorum share for {deploy_id} with operator {operator_id}...");
    run_interactive(&mut tvc_non_interactive(&[
        "deploy",
        "provision",
        "--deploy-id",
        deploy_id,
        "--operator-id",
        operator_id,
    ]))
}

pub(super) fn provision_hosted_share_with_retry(
    deploy_id: &str,
    operator_id: &str,
    deadline: Instant,
) -> Result<()> {
    println!("provisioning hosted quorum share for {deploy_id} with operator {operator_id}...");
    loop {
        let output = tvc_non_interactive_json(&[
            "deploy",
            "provision",
            "--deploy-id",
            deploy_id,
            "--operator-id",
            operator_id,
        ])
        .stdin(Stdio::null())
        .output()
        .context("run tvc deploy provision")?;
        if output.status.success() {
            println!("provisioned hosted quorum share for {deploy_id} with operator {operator_id}");
            return Ok(());
        }
        let parsed = last_json_line(&output.stdout).or_else(|| last_json_line(&output.stderr));
        let retryable = parsed.as_ref().is_some_and(is_retryable_tvc_error);
        let details = if output.stderr.is_empty() {
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        } else {
            String::from_utf8_lossy(&output.stderr).trim().to_owned()
        };
        if !retryable || Instant::now() >= deadline {
            anyhow::bail!("tvc deploy provision failed for operator {operator_id}: {details}");
        }
        println!(
            "waiting for enclave provisioning bundle before retrying operator {operator_id} ({details})..."
        );
        thread::sleep(POLL_INTERVAL);
    }
}
