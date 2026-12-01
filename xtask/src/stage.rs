use std::env;
use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use spr_decryption_wire::types::{Network, ServiceInfo};

use crate::policy::{
    check_live_info_matches_deployment, check_policy_accepts_deployment,
    load_optional_bundled_policy, load_policy_file, now_ms, verify_policy_document, Approved,
    DeploymentSummary, LoadedPolicy, VerifyPolicyInput,
};
use crate::tools::{
    bridge, capture, capture_check, run, run_interactive, tvc, tvc_json, tvc_non_interactive,
    Credentials,
};
use crate::{
    lower_hex, validate_commit, DevnetArgs, PromoteArgs, ReleaseContext, ReviewArgs, RollbackArgs,
    StageArgs, GIT_SHA_HEX_LEN, SHA256_HEX_LEN, SHORT_SHA_HEX_LEN,
};

const PIVOT_PATH: &str = "/tvc_app";
const QOS_INGRESS_PORT: u16 = 3000;
const CUTOVER_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_secs(2);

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
}

pub(crate) fn release_label(commit: &str) -> Result<&str> {
    validate_commit(commit)?;
    Ok(&commit[..SHORT_SHA_HEX_LEN])
}

/// Validates a network-agnostic published image reference `<repository>:<12-hex-sha>@sha256:<digest>`
/// and optionally binds the tag to a reviewed 40-hex `source_commit`.
pub(crate) fn image_digest<'a>(
    image: &'a str,
    repository: &str,
    source_commit: Option<&str>,
) -> Result<&'a str> {
    let (tag, digest) = image
        .split_once("@sha256:")
        .context("image needs an immutable SHA-256 digest")?;
    let prefix = format!("{repository}:");
    let suffix = tag
        .strip_prefix(&prefix)
        .context("image must belong to the release repository")?;
    ensure!(
        lower_hex(digest, SHA256_HEX_LEN) && lower_hex(suffix, SHORT_SHA_HEX_LEN),
        "image needs a 12-character commit tag and a lowercase SHA-256 digest"
    );
    if let Some(commit) = source_commit {
        ensure!(
            lower_hex(commit, GIT_SHA_HEX_LEN) && suffix == &commit[..SHORT_SHA_HEX_LEN],
            "image tag must name the reviewed source commit"
        );
    }
    Ok(digest)
}

/// Resolves a Turnkey deployment's immutable `containerUrl` (either tagged `<repo>:<sha12>@sha256:<digest>`
/// or canonical digest-only `<repo>@sha256:<digest>`) into the tagged immutable reference for `commit`,
/// avoiding any mutable tag lookup when the deployment already specifies a digest.
pub(crate) fn normalize_deployment_image(
    container_url: &str,
    repository: &str,
    commit: &str,
) -> Option<String> {
    let label = release_label(commit).ok()?;
    if image_digest(container_url, repository, Some(commit)).is_ok() {
        return Some(container_url.to_owned());
    }
    let (prefix, digest) = container_url.split_once("@sha256:")?;
    if prefix == repository && lower_hex(digest, SHA256_HEX_LEN) {
        return Some(format!("{repository}:{label}@sha256:{digest}"));
    }
    None
}

/// Parses `docker image inspect --format '{{json .RepoDigests}}'` output for `<repository>@sha256:<digest>`.
pub(crate) fn parse_repo_digest(repo_digests_json: &[u8], repository: &str) -> Result<String> {
    let entries: Vec<String> =
        serde_json::from_slice(repo_digests_json).context("decode docker RepoDigests")?;
    let prefix = format!("{repository}@sha256:");
    let mut matches: Vec<String> = entries
        .into_iter()
        .filter_map(|entry| entry.strip_prefix(&prefix).map(str::to_owned))
        .filter(|digest| lower_hex(digest, SHA256_HEX_LEN))
        .collect();
    matches.sort();
    matches.dedup();
    ensure!(
        matches.len() == 1,
        "expected exactly one RepoDigest for {repository}, found {}",
        matches.len()
    );
    Ok(matches.remove(0))
}

pub(crate) fn provenance_command(repository: &str, digest: &str, commit: &str) -> Command {
    let mut command = Command::new("gh");
    command.args([
        "attestation",
        "verify",
        &format!("oci://{repository}@sha256:{digest}"),
        "--repo",
        "helius-labs/decryption-service",
        "--signer-workflow",
        "helius-labs/decryption-service/.github/workflows/publish-enclave-image.yml",
        "--source-ref",
        "refs/heads/main",
        "--source-digest",
        commit,
        "--predicate-type",
        "https://slsa.dev/provenance/v1",
    ]);
    command
}

pub(crate) fn expected_pivot_args(release: &ReleaseContext<'_>, release_id: &str) -> Vec<String> {
    let port = QOS_INGRESS_PORT.to_string();
    [
        "--host",
        "0.0.0.0",
        "--port",
        &port,
        "--network",
        release.network().as_str(),
        "--security-domain-id",
        &hex::encode(release.app.security_domain_id),
        "--release-id",
        release_id,
        "--quorum-key-id",
        &release.app.quorum_key_id,
        "--quorum-key-epoch",
        &release.app.quorum_key_epoch.to_string(),
    ]
    .map(str::to_owned)
    .into()
}

/// Checks `candidate_nonce >= live_nonce` and `candidate_nonce >= policy_min_nonce`.
pub(crate) fn check_candidate_nonce(
    candidate_nonce: u32,
    live_nonce: Option<u32>,
    policy_min_nonce: Option<u64>,
) -> Result<()> {
    if let Some(live) = live_nonce {
        ensure!(
            candidate_nonce >= live,
            "candidate manifest nonce {candidate_nonce} is below current live nonce {live}"
        );
    }
    if let Some(floor) = policy_min_nonce {
        ensure!(
            u64::from(candidate_nonce) >= floor,
            "candidate manifest nonce {candidate_nonce} is below active policy minimumManifestNonce {floor}"
        );
    }
    Ok(())
}

/// Parses `tvc deploy get-status --message-format json` output fail-closed.
/// Returns `(true, summary)` only when the reported status is `READY` / `TVC_DEPLOYMENT_STATUS_READY`
/// or when `replicas` reports `desired > 0 && ready >= desired`.
pub(crate) fn parse_deployment_ready(value: &Value) -> Result<(bool, String)> {
    if let Some(raw) = find_status_string(value) {
        let normalized = raw.trim().to_ascii_uppercase();
        let ready = normalized == "READY" || normalized == "TVC_DEPLOYMENT_STATUS_READY";
        return Ok((ready, raw.to_owned()));
    }
    if let Some((ready, desired)) = find_replica_counts(value) {
        return Ok((
            desired > 0 && ready >= desired,
            format!("{ready}/{desired} replicas ready"),
        ));
    }
    if has_null_replicas(value) {
        return Ok((false, "replicas not yet reported".to_owned()));
    }
    anyhow::bail!(
        "tvc deploy get-status response did not include a recognized status or replicas field"
    )
}

fn has_null_replicas(value: &Value) -> bool {
    if matches!(value.get("replicas"), Some(Value::Null)) {
        return true;
    }
    for container in ["deployment", "runtimeStatus", "result"] {
        if let Some(nested) = value.get(container) {
            if has_null_replicas(nested) {
                return true;
            }
        }
    }
    false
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
/// network hiccups, or HTTP 5xx from the cluster).
pub(crate) fn is_retryable_tvc_error(value: &Value) -> bool {
    match value.get("code").and_then(Value::as_str) {
        Some("not_found" | "network_error") => true,
        Some("api_error") => value
            .get("httpStatus")
            .and_then(Value::as_u64)
            .is_some_and(|status| status >= 500),
        _ => false,
    }
}

fn last_json_line(bytes: &[u8]) -> Option<Value> {
    let line = bytes.trim_ascii_end().rsplit(|&b| b == b'\n').next()?;
    serde_json::from_slice(line).ok()
}

fn find_replica_counts(value: &Value) -> Option<(u64, u64)> {
    if let Some(replicas) = value.get("replicas") {
        if let (Some(ready), Some(desired)) = (
            replicas.get("ready").and_then(Value::as_u64),
            replicas.get("desired").and_then(Value::as_u64),
        ) {
            return Some((ready, desired));
        }
    }
    for container in ["deployment", "runtimeStatus", "result"] {
        if let Some(nested) = value.get(container) {
            if let Some(counts) = find_replica_counts(nested) {
                return Some(counts);
            }
        }
    }
    None
}

fn find_status_string(value: &Value) -> Option<&str> {
    for key in ["status", "deploymentStatus", "state", "phase"] {
        if let Some(text) = value.get(key).and_then(Value::as_str) {
            if !text.trim().is_empty() {
                return Some(text);
            }
        }
    }
    for container in ["deployment", "runtimeStatus", "result"] {
        if let Some(nested) = value.get(container) {
            if let Some(found) = find_status_string(nested) {
                return Some(found);
            }
        }
    }
    None
}

pub(crate) fn format_review_diff(
    live: Option<&DeploymentSummary>,
    candidate: &DeploymentSummary,
    commit: &str,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== Candidate Deployment Review ===");
    let _ = writeln!(out, "commit:          {commit}");
    match live {
        Some(live) => {
            let _ = writeln!(
                out,
                "deploy_id:       {} -> {}",
                live.deploy_id, candidate.deploy_id
            );
            let _ = writeln!(
                out,
                "qos_version:     {} -> {}",
                live.qos_version, candidate.qos_version
            );
            let _ = writeln!(
                out,
                "manifest_nonce:  {} -> {}",
                live.manifest_nonce, candidate.manifest_nonce
            );
            let _ = writeln!(out, "live image:      {}", live.container_url);
            let _ = writeln!(out, "cand image:      {}", candidate.container_url);
            let _ = writeln!(out, "live /tvc_app:   {}", live.executable_digest);
            let _ = writeln!(out, "cand /tvc_app:   {}", candidate.executable_digest);
            let _ = writeln!(out, "live manifest:   {}", live.manifest_digest);
            let _ = writeln!(out, "cand manifest:   {}", candidate.manifest_digest);
            let _ = writeln!(
                out,
                "manifest_set:    {}/{} ({}) -> {}/{} ({})",
                live.manifest_set_threshold,
                live.manifest_set_members.len(),
                live.manifest_set_members.join(", "),
                candidate.manifest_set_threshold,
                candidate.manifest_set_members.len(),
                candidate.manifest_set_members.join(", ")
            );
            let _ = writeln!(
                out,
                "share_set_thr:   {} -> {}",
                live.share_set_threshold, candidate.share_set_threshold
            );
            if live.pivot_args == candidate.pivot_args {
                let _ = writeln!(
                    out,
                    "pivot_args:      unchanged ({:?})",
                    candidate.pivot_args
                );
            } else {
                let _ = writeln!(out, "live pivot_args: {:?}", live.pivot_args);
                let _ = writeln!(out, "cand pivot_args: {:?}", candidate.pivot_args);
            }
        }
        None => {
            let _ = writeln!(out, "live deploy_id:  <none> (initial deployment)");
            let _ = writeln!(out, "cand deploy_id:  {}", candidate.deploy_id);
            let _ = writeln!(out, "qos_version:     {}", candidate.qos_version);
            let _ = writeln!(out, "manifest_nonce:  {}", candidate.manifest_nonce);
            let _ = writeln!(out, "image:           {}", candidate.container_url);
            let _ = writeln!(out, "/tvc_app sha256: {}", candidate.executable_digest);
            let _ = writeln!(out, "manifest_digest: {}", candidate.manifest_digest);
            let _ = writeln!(
                out,
                "manifest_set:    {}/{} ({})",
                candidate.manifest_set_threshold,
                candidate.manifest_set_members.len(),
                candidate.manifest_set_members.join(", ")
            );
            let _ = writeln!(out, "share_set_thr:   {}", candidate.share_set_threshold);
            let _ = writeln!(out, "pivot_args:      {:?}", candidate.pivot_args);
        }
    }
    out
}

pub(crate) fn confirm_operator_approval<R: BufRead>(
    deploy_id: &str,
    auto_confirm: bool,
    mut reader: R,
) -> Result<()> {
    if auto_confirm {
        return Ok(());
    }
    let expected = format!("approve {deploy_id}");
    print!("Type `{expected}` to confirm manifest approval: ");
    io::stdout().flush().ok();
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .context("read operator confirmation")?;
    ensure!(
        line.trim() == expected,
        "approval aborted: confirmation did not match `{expected}`"
    );
    Ok(())
}

pub(crate) fn rollback_hint(network: Network, previous_live: Option<&str>) -> String {
    match previous_live {
        Some(prev) => format!(
            "Rollback immediately with:\n  cargo xtask rollback --network {network} --deploy-id {prev}"
        ),
        None => "No previous live deployment was recorded on this app (initial bootstrap).".into(),
    }
}

struct TempDockerImage {
    tag: String,
}

impl Drop for TempDockerImage {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rmi", "-f", &self.tag])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn measure_pivot_digest(image: &str) -> Result<String> {
    let output = capture(Command::new("docker").args([
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--platform",
        "linux/amd64",
        "--entrypoint",
        "sha256sum",
        image,
        PIVOT_PATH,
    ]))?;
    let digest = std::str::from_utf8(&output)?
        .split_ascii_whitespace()
        .next()
        .filter(|digest| lower_hex(digest, SHA256_HEX_LEN))
        .context("could not read /tvc_app SHA-256")?;
    Ok(digest.to_owned())
}

fn reproduce_pivot_digest(commit: &str) -> Result<String> {
    validate_commit(commit)?;
    let epoch_bytes = capture(Command::new("git").args(["show", "-s", "--format=%ct", commit]))
        .with_context(|| format!("resolve git commit timestamp for {commit}"))?;
    let source_date_epoch = std::str::from_utf8(&epoch_bytes)?.trim().to_owned();
    ensure!(
        !source_date_epoch.is_empty() && source_date_epoch.bytes().all(|b| b.is_ascii_digit()),
        "invalid git commit timestamp '{source_date_epoch}'"
    );

    let archive = capture(Command::new("git").args(["archive", "--format=tar", commit]))
        .with_context(|| format!("export clean git tree for {commit}"))?;
    let build_dir = tempfile::tempdir().context("create clean build directory")?;
    let mut tar = Command::new("tar")
        .args(["-xf", "-", "-C"])
        .arg(build_dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("extract git archive with tar")?;
    if let Some(mut stdin) = tar.stdin.take() {
        stdin.write_all(&archive)?;
    }
    let tar_out = tar.wait_with_output()?;
    ensure!(
        tar_out.status.success(),
        "tar extract failed: {}",
        String::from_utf8_lossy(&tar_out.stderr).trim()
    );

    let temp_image = TempDockerImage {
        tag: format!(
            "decryption-service-repro:{}-{}",
            &commit[..SHORT_SHA_HEX_LEN],
            std::process::id()
        ),
    };
    println!("reproducing /tvc_app locally from git commit {commit} (SOURCE_DATE_EPOCH={source_date_epoch})...");
    run_interactive(
        Command::new("docker")
            .args([
                "build",
                "--platform",
                "linux/amd64",
                "--no-cache",
                "--build-arg",
                &format!("SOURCE_DATE_EPOCH={source_date_epoch}"),
                "-f",
                "decryption-service/Dockerfile",
                "-t",
                &temp_image.tag,
            ])
            .arg(build_dir.path()),
    )?;
    measure_pivot_digest(&temp_image.tag)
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
    let apps: Apps = tvc_json(&mut tvc_non_interactive(&["app", "list"]), capture_check)?;
    Ok(apps
        .apps
        .into_iter()
        .find(|app| app.id == app_id)
        .context("configured app is absent from the active TVC organization")?
        .live_deployment_id
        .filter(|id| !id.is_empty()))
}

fn deployment_status(deploy_id: &str) -> Result<(bool, String)> {
    let status: Value = tvc_json(
        &mut tvc_non_interactive(&["deploy", "get-status", "--deploy-id", deploy_id]),
        capture_check,
    )?;
    parse_deployment_ready(&status)
}

fn set_live_deployment(deploy_id: &str) -> Result<()> {
    let _: Value = tvc_json(
        &mut tvc_non_interactive(&["app", "set-live-deploy", "--deploy-id", deploy_id]),
        capture,
    )?;
    Ok(())
}

fn approve_hosted_deployment(
    deploy_id: &str,
    operator_id: &str,
    non_interactive: bool,
) -> Result<()> {
    if non_interactive {
        let outcome: Value = tvc_json(
            &mut tvc_non_interactive(&[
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

fn provision_hosted_share(deploy_id: &str, operator_id: &str) -> Result<()> {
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

fn provision_hosted_share_with_retry(
    deploy_id: &str,
    operator_id: &str,
    deadline: Instant,
) -> Result<()> {
    println!("provisioning hosted quorum share for {deploy_id} with operator {operator_id}...");
    loop {
        let output = tvc_non_interactive(&[
            "deploy",
            "provision",
            "--deploy-id",
            deploy_id,
            "--operator-id",
            operator_id,
            "--message-format",
            "json",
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
        }
    }

    pub(crate) fn live_info(&self) -> Result<ServiceInfo> {
        let output = capture_check(&mut bridge(&["info", &self.app.endpoint]))?;
        serde_json::from_slice(&output).context("decode live discovery")
    }

    fn resolve_image(&self, commit: &str, explicit: Option<&str>) -> Result<String> {
        let repository = &self.config.image_repository;
        let label = release_label(commit)?;
        if let Some(image) = explicit {
            image_digest(image, repository, Some(commit))?;
            return Ok(image.to_owned());
        }
        let tagged = format!("{repository}:{label}");
        capture(Command::new("docker").args(["pull", "--platform", "linux/amd64", &tagged]))?;
        let digests_json = capture(Command::new("docker").args([
            "image",
            "inspect",
            "--format",
            "{{json .RepoDigests}}",
            &tagged,
        ]))?;
        let digest = parse_repo_digest(&digests_json, repository)?;
        Ok(format!("{tagged}@sha256:{digest}"))
    }

    fn resolve_and_verify_image(
        &self,
        commit: &str,
        explicit_image: Option<&str>,
        reproduce: bool,
    ) -> Result<(String, String)> {
        let image = self.resolve_image(commit, explicit_image)?;
        let repository = &self.config.image_repository;
        let digest = image_digest(&image, repository, Some(commit))?;
        if self.network() == Network::Mainnet {
            run(&mut provenance_command(repository, digest, commit))?;
        }
        let pivot_digest = measure_pivot_digest(&image)?;
        if reproduce {
            let reproduced = reproduce_pivot_digest(commit)?;
            ensure!(
                reproduced == pivot_digest,
                "reproduced /tvc_app SHA-256 ({reproduced}) does not match published image ({pivot_digest})"
            );
            println!("reproduced /tvc_app SHA-256 matches published image: {pivot_digest}");
        }
        Ok((image, pivot_digest))
    }

    fn load_verified_active_policy(
        &self,
        explicit_path: Option<&Path>,
        mainnet_trust: Option<&spr_decryption_wire::release::MainnetTrust>,
    ) -> Result<Option<LoadedPolicy>> {
        let loaded = match explicit_path {
            Some(path) => Some(load_policy_file(path, self.network(), mainnet_trust)?),
            None => load_optional_bundled_policy(self, mainnet_trust)?,
        };
        if let Some(loaded) = &loaded {
            verify_policy_document(VerifyPolicyInput {
                signed: &loaded.signed,
                network: self.network(),
                authorities: &loaded.authorities,
                trust: mainnet_trust,
                previous: None,
                now_ms: now_ms()?,
            })?;
        }
        Ok(loaded)
    }

    fn verify_live_cutover(&self, credentials: &Credentials, approved: &Approved) -> Result<()> {
        let deadline = Instant::now() + CUTOVER_PROPAGATION_TIMEOUT;
        loop {
            let err = match self.live_info() {
                Ok(info) => match check_live_info_matches_deployment(self, &info, approved) {
                    Ok(()) => {
                        return self.verify_live_attestation(credentials, &info, approved);
                    }
                    Err(err) => err,
                },
                Err(err) => err,
            };
            if Instant::now() >= deadline {
                return Err(err);
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    pub(crate) fn stage(&self, args: &StageArgs) -> Result<()> {
        let (deploy_id, _) = self.stage_candidate(
            &args.commit,
            args.image.as_deref(),
            args.reproduce,
            args.deploy_id.as_deref(),
        )?;
        println!(
            "Next: operators run `cargo xtask review --network {} --deploy-id {deploy_id} --commit {}`",
            self.network(),
            args.commit
        );
        Ok(())
    }

    fn stage_candidate(
        &self,
        commit: &str,
        explicit_image: Option<&str>,
        reproduce: bool,
        resume_deploy_id: Option<&str>,
    ) -> Result<(String, Approved)> {
        if self.network() == Network::Mainnet {
            self.production_trust()?;
        }
        let release_id = release_label(commit)?;
        let (image, pivot_digest) =
            self.resolve_and_verify_image(commit, explicit_image, reproduce)?;
        let descriptor = self.deployment_descriptor(&image, release_id, &pivot_digest);
        let credentials = Credentials::load()?;
        let live = live_deployment_id(&self.app.app_id)?;
        if let Some(live_id) = &live {
            println!("current live deployment: {live_id} (remains live during staging)");
        }
        let deploy_id = if let Some(id) = resume_deploy_id {
            id.to_owned()
        } else {
            let mut config = tempfile::NamedTempFile::new()?;
            serde_json::to_writer_pretty(&mut config, &descriptor)?;
            writeln!(config)?;
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct CreatedDeployment {
                deployment_id: String,
            }
            let created: CreatedDeployment = tvc_json(
                tvc_non_interactive(&["deploy", "create", "--config-file"]).arg(config.path()),
                capture,
            )?;
            created.deployment_id
        };
        let approved = self.approved_deployment(&deploy_id, &descriptor, &credentials)?;
        println!("deploy_id={deploy_id}");
        println!("image={image}");
        println!("pivot_sha256={pivot_digest}");
        println!("manifest_digest={}", approved.manifest_digest);
        println!("manifest_nonce={}", approved.manifest_nonce);
        Ok((deploy_id, approved))
    }

    pub(crate) fn review(&self, args: &ReviewArgs) -> Result<()> {
        let trust = (self.network() == Network::Mainnet)
            .then(|| self.production_trust())
            .transpose()?;
        let release_id = release_label(&args.commit)?;
        let credentials = Credentials::load()?;
        let candidate_raw = self.fetch_deployment(&args.deploy_id, &credentials)?;

        // Prefer explicit --image; otherwise derive the tagged immutable ref from the deployment's
        // digest-pinned containerUrl so `review` never relies on a mutable tag when a digest exists.
        let inferred_from_deployment = candidate_raw.container_url().and_then(|url| {
            normalize_deployment_image(url, &self.config.image_repository, &args.commit)
        });
        let explicit_or_inferred = args
            .image
            .as_deref()
            .or(inferred_from_deployment.as_deref());
        let (image, pivot_digest) =
            self.resolve_and_verify_image(&args.commit, explicit_or_inferred, args.reproduce)?;
        let descriptor = self.deployment_descriptor(&image, release_id, &pivot_digest);
        let quorum_key = self.quorum_public_key()?;
        let approved = candidate_raw.approve(
            self,
            &args.deploy_id,
            &credentials.organization_id,
            &descriptor,
            &quorum_key,
        )?;

        let live_summary = match live_deployment_id(&self.app.app_id)? {
            Some(live_id) => Some(
                self.fetch_deployment(&live_id, &credentials)?
                    .summarize_for_diff()?,
            ),
            None => None,
        };
        let active_policy =
            self.load_verified_active_policy(args.policy.as_deref(), trust.as_ref())?;
        check_candidate_nonce(
            approved.manifest_nonce,
            live_summary.as_ref().map(|s| s.manifest_nonce),
            active_policy
                .as_ref()
                .map(|p| p.signed.policy.minimum_manifest_nonce),
        )?;

        print!(
            "{}",
            format_review_diff(
                live_summary.as_ref(),
                &approved.summary(&args.deploy_id),
                &args.commit
            )
        );
        if let Some(loaded) = &active_policy {
            match check_policy_accepts_deployment(
                &loaded.signed.policy,
                &approved,
                &self.config.qos_identity_pcrs,
            ) {
                Ok(()) => println!("active policy check: COMPATIBLE (no policy ceremony needed)"),
                Err(err) => println!(
                    "WARNING: active policy does not yet accept this candidate ({err}); publish a transition policy before running `promote`"
                ),
            }
        }

        if args.approve || args.provision {
            let selector = args
                .operator_id
                .as_deref()
                .context("--operator-id is required when --approve or --provision is set")?;
            let op_id = self.app.resolve_operator_id(selector)?;
            let stdin = io::stdin();
            confirm_operator_approval(&args.deploy_id, args.yes, stdin.lock())?;
            if args.approve {
                approve_hosted_deployment(&args.deploy_id, &op_id, args.yes)?;
            }
            if args.provision {
                provision_hosted_share(&args.deploy_id, &op_id)?;
            }
        } else {
            println!(
                "Turnkey-hosted approval & share provisioning commands (threshold {}/{}):",
                self.app.quorum_threshold,
                self.app.hosted_operators.len()
            );
            println!("  # 1. Each approving operator approves the manifest:");
            for op in &self.app.hosted_operators {
                println!(
                    "  cargo xtask review --network {} --deploy-id {} --commit {} --approve --operator-id {}  # {}",
                    self.network(),
                    args.deploy_id,
                    args.commit,
                    op.operator_id,
                    op.name
                );
            }
            println!("  # 2. Once manifest approval reaches threshold, each operator provisions their hosted share:");
            for op in &self.app.hosted_operators {
                println!(
                    "  cargo xtask review --network {} --deploy-id {} --commit {} --provision --operator-id {}  # {}",
                    self.network(),
                    args.deploy_id,
                    args.commit,
                    op.operator_id,
                    op.name
                );
            }
        }
        println!(
            "Once `tvc deploy get-status --deploy-id {}` reports READY, run: cargo xtask promote --network {} --deploy-id {}",
            args.deploy_id,
            self.network(),
            args.deploy_id
        );
        Ok(())
    }

    pub(crate) fn promote(&self, args: &PromoteArgs) -> Result<()> {
        self.promote_deployment(
            &args.deploy_id,
            args.policy.as_deref(),
            args.allow_bootstrap,
            args.skip_set_live,
        )
    }

    fn promote_deployment(
        &self,
        deploy_id: &str,
        policy_path: Option<&Path>,
        allow_bootstrap: bool,
        skip_set_live: bool,
    ) -> Result<()> {
        let trust = (self.network() == Network::Mainnet)
            .then(|| self.production_trust())
            .transpose()?;
        let credentials = Credentials::load()?;
        let previous_live = live_deployment_id(&self.app.app_id)?;
        match &previous_live {
            Some(prev) => println!("previous live deployment (rollback target): {prev}"),
            None => println!("previous live deployment: <none>"),
        }

        if previous_live.as_deref() != Some(deploy_id) {
            let (ready, raw_status) = deployment_status(deploy_id)?;
            ensure!(
                ready,
                "deployment {deploy_id} is not READY (status: {raw_status})"
            );
        }

        let approved = self.approved_live_deployment(deploy_id, &credentials)?;
        let active_policy = self.load_verified_active_policy(policy_path, trust.as_ref())?;
        match active_policy {
            Some(loaded) => {
                check_policy_accepts_deployment(
                    &loaded.signed.policy,
                    &approved,
                    &self.config.qos_identity_pcrs,
                )?;
            }
            None if self.network() == Network::Mainnet && !allow_bootstrap => {
                anyhow::bail!(
                    "no signed mainnet policy found; pass --policy <path> (or --allow-bootstrap for Day-0)"
                );
            }
            None => {
                println!(
                    "note: no bundled/explicit signed policy found for {} (bootstrap mode)",
                    self.network()
                );
            }
        }

        if !skip_set_live && previous_live.as_deref() != Some(deploy_id) {
            set_live_deployment(deploy_id)?;
            println!("promoted {deploy_id} to live on {}", self.network());
        }

        if let Err(err) = self.verify_live_cutover(&credentials, &approved) {
            let hint = rollback_hint(self.network(), previous_live.as_deref());
            anyhow::bail!("post-cutover verification failed: {err}\n{hint}");
        }
        println!(
            "live cutover verified for {} (manifest {})",
            deploy_id, approved.manifest_digest
        );
        Ok(())
    }

    pub(crate) fn rollback(&self, args: &RollbackArgs) -> Result<()> {
        let trust = (self.network() == Network::Mainnet)
            .then(|| self.production_trust())
            .transpose()?;
        let credentials = Credentials::load()?;
        let current_live = live_deployment_id(&self.app.app_id)?;
        if let Some(current) = &current_live {
            println!(
                "rolling back {} from {current} to {}",
                self.network(),
                args.deploy_id
            );
        }

        let approved = self.approved_live_deployment(&args.deploy_id, &credentials)?;
        if let Some(loaded) =
            self.load_verified_active_policy(args.policy.as_deref(), trust.as_ref())?
        {
            check_policy_accepts_deployment(
                &loaded.signed.policy,
                &approved,
                &self.config.qos_identity_pcrs,
            )
            .context("rollback target is incompatible with the active signed policy")?;
        }

        if current_live.as_deref() != Some(args.deploy_id.as_str()) {
            set_live_deployment(&args.deploy_id)?;
        }
        self.verify_live_cutover(&credentials, &approved)?;
        println!(
            "rollback verified for {} (manifest {})",
            args.deploy_id, approved.manifest_digest
        );
        Ok(())
    }

    pub(crate) fn devnet_promote(&self, args: &DevnetArgs) -> Result<()> {
        ensure!(
            self.network() == Network::Devnet,
            "devnet command only targets devnet"
        );
        let operator_ids = self.app.resolve_operator_ids(&args.operator_ids)?;
        let (deploy_id, _) = self.stage_candidate(
            &args.commit,
            args.image.as_deref(),
            args.reproduce,
            args.deploy_id.as_deref(),
        )?;

        let deadline = Instant::now() + Duration::from_secs(args.ready_timeout_secs);
        for op_id in &operator_ids {
            approve_hosted_deployment(&deploy_id, op_id, true)?;
        }
        for op_id in &operator_ids {
            provision_hosted_share_with_retry(&deploy_id, op_id, deadline)?;
        }

        loop {
            let status_note = match deployment_status(&deploy_id) {
                Ok((true, _)) => {
                    println!("deployment {deploy_id} is READY");
                    break;
                }
                Ok((false, raw_status)) => raw_status,
                Err(err) => format!("transient status check error: {err}"),
            };
            if Instant::now() >= deadline {
                anyhow::bail!(
                    "timed out waiting for devnet deployment {deploy_id} to become READY (last status: {status_note})"
                );
            }
            println!("waiting for {deploy_id} ({status_note})...");
            thread::sleep(POLL_INTERVAL);
        }

        self.promote_deployment(&deploy_id, args.policy.as_deref(), true, false)?;

        let hosted_endpoint = args
            .endpoint
            .clone()
            .or_else(|| env::var("SPR_E2E_ENDPOINT").ok().filter(|v| !v.is_empty()));
        if let Some(endpoint) = hosted_endpoint {
            let api_key =
                zeroize::Zeroizing::new(env::var(&args.api_key_env).with_context(|| {
                    format!(
                        "devnet endpoint {endpoint} was provided, but {} is unset",
                        args.api_key_env
                    )
                })?);
            let pin_path = args
                .policy
                .clone()
                .unwrap_or_else(|| self.bundled_policy_path());
            ensure!(
                pin_path.try_exists()?,
                "devnet round-trip check requires a devnet policy pin at {}",
                pin_path.display()
            );
            println!("running synthetic PublicKeys + Decrypt round-trip against {endpoint}...");
            run_interactive(
                Command::new("cargo")
                    .args([
                        "test",
                        "-p",
                        "spr-decryption-client",
                        "--test",
                        "hosted_operations",
                        "--locked",
                        "--",
                        "--ignored",
                        "--exact",
                        "operations_open_one_note",
                        "--nocapture",
                    ])
                    .envs([
                        ("SPR_E2E_ENDPOINT", endpoint.as_str()),
                        ("SPR_E2E_API_KEY", api_key.as_str()),
                        (
                            "SPR_E2E_RELEASE_PIN",
                            pin_path.to_str().context("non-UTF-8 policy path")?,
                        ),
                    ]),
            )?;
        }
        Ok(())
    }
}
