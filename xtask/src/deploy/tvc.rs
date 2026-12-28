use std::ops::ControlFlow;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use spr_decryption_wire::encoding::encode_lower_hex;
use xshell::{cmd, Shell};

use crate::config::ReleaseContext;
use crate::tools::{tvc, tvc_json};

pub(super) const PIVOT_PATH: &str = "/tvc_app";
pub(super) const REQUEST_KEY_HASH_ARG: &str = "--request-key-hash";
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
        request_key_hash: Option<&str>,
    ) -> Descriptor {
        Descriptor {
            app_id: self.app.app_id.clone(),
            qos_version: self.qos_version().into(),
            pivot_container_image_url: image.into(),
            pivot_path: PIVOT_PATH.into(),
            pivot_args: expected_pivot_args(self, release_id, request_key_hash),
            expected_pivot_digest: digest.into(),
            dangerous_deploy_debug_mode: false,
            health_check_type: "TVC_HEALTH_CHECK_TYPE_HTTP".into(),
            health_check_port: QOS_INGRESS_PORT,
            public_ingress_port: QOS_INGRESS_PORT,
            replicas: self.app.replicas,
        }
    }
}

pub(crate) fn expected_pivot_args(
    release: &ReleaseContext<'_>,
    release_id: &str,
    request_key_hash: Option<&str>,
) -> Vec<String> {
    let port = QOS_INGRESS_PORT.to_string();
    let security_domain_id = encode_lower_hex(&release.app.security_domain_id);
    let mut args = vec![
        "--host",
        "0.0.0.0",
        "--port",
        &port,
        "--network",
        release.network.as_str(),
        "--security-domain-id",
        &security_domain_id,
        "--release-id",
        release_id,
    ];
    if let Some(hash) = request_key_hash {
        args.extend([REQUEST_KEY_HASH_ARG, hash]);
    }
    args.into_iter().map(str::to_owned).collect()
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

/// The deployments of `app_id` that Turnkey still runs; one marked for deletion is not listed.
pub(super) fn deployment_ids(app_id: &str) -> Result<Vec<String>> {
    parse_deployment_ids(&tvc_json(&["app", "status", "--app-id", app_id])?)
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

pub(super) fn create_deployment(descriptor: &Descriptor) -> Result<String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Created {
        deployment_id: String,
    }
    let config = tempfile::NamedTempFile::new()?;
    serde_json::to_writer_pretty(&config, descriptor)?;
    let path = config.path().to_str().context("deploy config path")?;
    let created: Created = tvc_json(&["deploy", "create", "--config-file", path])?;
    Ok(created.deployment_id)
}

pub(super) fn delete_deployment(deploy_id: &str) -> Result<()> {
    tvc_json::<Value>(&["deploy", "delete", "--deploy-id", deploy_id]).map(drop)
}

pub(super) fn deployment_status(deploy_id: &str) -> Result<(bool, String)> {
    let status = tvc_json(&["deploy", "get-status", "--deploy-id", deploy_id])?;
    parse_deployment_ready(&status, deploy_id)
}

pub(super) fn set_live_deployment(deploy_id: &str) -> Result<()> {
    tvc_json::<Value>(&["app", "set-live-deploy", "--deploy-id", deploy_id]).map(drop)
}

/// Interactively, `tvc` shows the manifest and asks the operator itself.
pub(super) fn approve_hosted_deployment(
    deploy_id: &str,
    operator_id: &str,
    interactive: bool,
) -> Result<()> {
    if interactive {
        let sh = Shell::new()?;
        cmd!(
            sh,
            "tvc deploy approve --deploy-id {deploy_id} --operator-id {operator_id}"
        )
        .run()?;
        return Ok(());
    }
    let outcome = tvc_json(&[
        "deploy",
        "approve",
        "--deploy-id",
        deploy_id,
        "--operator-id",
        operator_id,
        "--dangerous-skip-interactive",
    ])?;
    let note = match parse_manifest_approval_outcome(&outcome)? {
        (true, _) => " (already approved)",
        (false, Some(true)) => " (quorum reached)",
        (false, Some(false)) => " (more approvals needed)",
        (false, None) => "",
    };
    println!("approved deployment {deploy_id} with hosted operator {operator_id}{note}");
    Ok(())
}

/// Interactively, `tvc` shows the manifest and asks the operator itself. Otherwise this retries
/// until `deadline` while the enclave has no provisioning bundle yet.
pub(super) fn provision_hosted_share(
    deploy_id: &str,
    operator_id: &str,
    interactive: bool,
    deadline: Instant,
) -> Result<()> {
    let sh = Shell::new()?;
    if interactive {
        cmd!(
            sh,
            "tvc deploy provision --deploy-id {deploy_id} --operator-id {operator_id}"
        )
        .run()?;
        return Ok(());
    }
    let what = format!("operator {operator_id} to provision its share of {deploy_id}");
    wait_for(&what, deadline, || {
        let output = tvc(
            &sh,
            &[
                "deploy",
                "provision",
                "--deploy-id",
                deploy_id,
                "--operator-id",
                operator_id,
                "--dangerous-skip-interactive",
            ],
        )
        .ignore_status()
        .output()?;
        if output.status.success() {
            return Ok(ControlFlow::Break(()));
        }
        // In JSON mode `tvc` reports the error as the last line of stdout.
        let error = [&output.stdout, &output.stderr].map(|out| String::from_utf8_lossy(out));
        let error = error
            .iter()
            .find_map(|out| out.trim().lines().last())
            .unwrap_or_default();
        ensure!(
            serde_json::from_str(error).is_ok_and(|error| is_retryable_tvc_error(&error)),
            "tvc deploy provision failed for operator {operator_id}: {error}"
        );
        Ok(ControlFlow::Continue(error.to_owned()))
    })?;
    println!("provisioned hosted quorum share for {deploy_id} with operator {operator_id}");
    Ok(())
}

/// Calls `attempt` every `POLL_INTERVAL` until it breaks with a value. `Continue(status)` means
/// "not yet" and fails once `deadline` has passed; an error fails at once.
pub(super) fn wait_for<T>(
    what: &str,
    deadline: Instant,
    mut attempt: impl FnMut() -> Result<ControlFlow<T, String>>,
) -> Result<T> {
    let mut last = String::new();
    loop {
        match attempt()? {
            ControlFlow::Break(done) => return Ok(done),
            ControlFlow::Continue(status) if Instant::now() >= deadline => {
                anyhow::bail!("{status} (gave up waiting for {what})")
            }
            ControlFlow::Continue(status) => {
                if status != last {
                    println!("waiting for {what} ({status})...");
                    last = status;
                }
                thread::sleep(POLL_INTERVAL);
            }
        }
    }
}
