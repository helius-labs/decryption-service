use std::env;
use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use spr_decryption_client::operator::verify_live_replica;
use spr_decryption_client::ReqwestTransport;
use spr_decryption_wire::constants::SHA256_LEN;
use spr_decryption_wire::encoding::encode_lower_hex;
use spr_decryption_wire::protocol::Network;
use spr_decryption_wire::trust::NetworkTrust;

use super::image::{normalize_deployment_image, release_label};
use super::manifest::{Approved, DeploymentSummary, TurnkeyDeployment};
use super::trust::{no_trust_note, read_trust};
use super::tvc::{
    approve_hosted_deployment, check_candidate_nonce, deployment_status, live_deployment_id,
    provision_hosted_share, provision_hosted_share_with_retry, set_live_deployment, POLL_INTERVAL,
};
use crate::cli::{DevnetArgs, PromoteArgs, ReviewArgs, RollbackArgs, StageArgs, TrustArgs};
use crate::config::{write_json, ReleaseContext};
use crate::tools::{capture, run_interactive, tvc_json, tvc_non_interactive_json, Credentials};

/// How long `devnet` waits for share provisioning and READY; re-run with `--deploy-id` to resume.
const DEVNET_READY_TIMEOUT: Duration = Duration::from_secs(300);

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

/// The external reads and writes behind a live cutover, so `promote_with` and `rollback_with`
/// hold only the gating and ordering.
pub(crate) trait CutoverOps {
    /// How long the post-cutover live check retries while replicas roll over.
    const LIVE_CHECK_WINDOW: Duration;
    fn live_deployment_id(&self) -> Result<Option<String>>;
    fn deployment_status(&self, deploy_id: &str) -> Result<(bool, String)>;
    fn approved_deployment(&self, deploy_id: &str) -> Result<Approved>;
    /// The network's pinned trust, or `None` when it has none yet.
    fn trust(&self) -> Result<Option<NetworkTrust>>;
    fn set_live_deployment(&self, deploy_id: &str) -> Result<()>;
    /// The manifest hash of a live replica whose reply verifies against `trust`.
    fn live_manifest_hash(&self, trust: &NetworkTrust) -> Result<[u8; SHA256_LEN]>;
}

struct TurnkeyCutover<'a, 'c> {
    release: &'a ReleaseContext<'c>,
    credentials: Credentials,
}

impl CutoverOps for TurnkeyCutover<'_, '_> {
    const LIVE_CHECK_WINDOW: Duration = Duration::from_secs(30);

    fn live_deployment_id(&self) -> Result<Option<String>> {
        live_deployment_id(&self.release.app.app_id)
    }

    fn deployment_status(&self, deploy_id: &str) -> Result<(bool, String)> {
        deployment_status(deploy_id)
    }

    fn approved_deployment(&self, deploy_id: &str) -> Result<Approved> {
        self.release
            .approved_live_deployment(deploy_id, &self.credentials)
    }

    fn trust(&self) -> Result<Option<NetworkTrust>> {
        read_trust(&self.release.trust_path(), self.release.network)
    }

    fn set_live_deployment(&self, deploy_id: &str) -> Result<()> {
        set_live_deployment(deploy_id)
    }

    fn live_manifest_hash(&self, trust: &NetworkTrust) -> Result<[u8; SHA256_LEN]> {
        let transport = ReqwestTransport::new().context("build live check HTTP client")?;
        verify_live_replica(&self.release.app.endpoint, trust, &transport)
            .context("live replica did not verify against the pinned trust")
    }
}

impl ReleaseContext<'_> {
    pub(crate) fn stage(&self, args: &StageArgs) -> Result<()> {
        let deploy_id = self.stage_candidate(
            &args.commit,
            args.image.as_deref(),
            args.reproduce,
            args.deploy_id.as_deref(),
        )?;
        println!(
            "Next: operators run `cargo xtask review --network {} --deploy-id {deploy_id} --commit {}`",
            self.network,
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
    ) -> Result<String> {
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
                tvc_non_interactive_json(&["deploy", "create", "--config-file"]).arg(config.path()),
                capture,
            )?;
            created.deployment_id
        };
        let approved = credentials
            .get_tvc_deployment::<TurnkeyDeployment>(&deploy_id)?
            .approve(
                self,
                &deploy_id,
                &credentials.organization_id,
                &descriptor,
                &self.quorum_public_key()?,
            )?;
        println!("deploy_id={deploy_id}");
        println!("image={image}");
        println!("pivot_sha256={pivot_digest}");
        println!("manifest_digest={}", approved.manifest_digest);
        println!("manifest_nonce={}", approved.manifest_nonce);
        self.report_trust(&approved)?;
        Ok(deploy_id)
    }

    /// `stage` and `review` report a trust mismatch; `promote` and `rollback` refuse it.
    fn report_trust(&self, approved: &Approved) -> Result<()> {
        match read_trust(&self.trust_path(), self.network)? {
            Some(trust) => match self.check_trust(&trust, approved) {
                Ok(()) => println!("pinned trust check: MATCH"),
                Err(err) => println!("WARNING: {err}; `promote` will refuse this deployment"),
            },
            None => println!("{}", no_trust_note(self.network)),
        }
        Ok(())
    }

    pub(crate) fn review(&self, args: &ReviewArgs) -> Result<()> {
        let release_id = release_label(&args.commit)?;
        let credentials = Credentials::load()?;
        let candidate_raw: TurnkeyDeployment = credentials.get_tvc_deployment(&args.deploy_id)?;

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
                credentials
                    .get_tvc_deployment::<TurnkeyDeployment>(&live_id)?
                    .summarize_for_diff()?,
            ),
            None => None,
        };
        check_candidate_nonce(
            approved.manifest_nonce,
            live_summary.as_ref().map(|s| s.manifest_nonce),
        )?;

        print!(
            "{}",
            format_review_diff(
                live_summary.as_ref(),
                &approved.summary(&args.deploy_id),
                &args.commit
            )
        );
        self.report_trust(&approved)?;

        // `Command::validate` guarantees `--operator-id` is set exactly when approving or provisioning.
        if let Some(selector) = &args.operator_id {
            let op_id = self.app.resolve_operator_id(selector)?;
            confirm_operator_approval(&args.deploy_id, args.yes, io::stdin().lock())?;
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
                    self.network,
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
                    self.network,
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
            self.network,
            args.deploy_id
        );
        Ok(())
    }

    pub(crate) fn promote(&self, args: &PromoteArgs) -> Result<()> {
        self.promote_with(&self.cutover()?, &args.deploy_id)
    }

    fn cutover(&self) -> Result<TurnkeyCutover<'_, '_>> {
        Ok(TurnkeyCutover {
            release: self,
            credentials: Credentials::load()?,
        })
    }

    /// Refuses a deployment that clients pinned to the network's trust would reject.
    fn trust_gate(
        &self,
        ops: &impl CutoverOps,
        approved: &Approved,
    ) -> Result<Option<NetworkTrust>> {
        let trust = ops.trust()?;
        match &trust {
            Some(trust) => self.check_trust(trust, approved)?,
            None => println!("{}", no_trust_note(self.network)),
        }
        Ok(trust)
    }

    /// Skipped when the network has no pinned trust.
    fn verify_live_cutover<O: CutoverOps>(
        &self,
        ops: &O,
        trust: Option<&NetworkTrust>,
        approved: &Approved,
    ) -> Result<()> {
        let Some(trust) = trust else {
            return Ok(());
        };
        let deadline = Instant::now() + O::LIVE_CHECK_WINDOW;
        loop {
            let checked = ops.live_manifest_hash(trust).and_then(|hash| {
                let live = encode_lower_hex(&hash);
                ensure!(
                    live == approved.manifest_digest,
                    "live replica runs manifest {live}, not {}",
                    approved.manifest_digest
                );
                Ok(())
            });
            match checked {
                Ok(()) => {
                    println!(
                        "verified live manifest {} at {}",
                        approved.manifest_digest, self.app.endpoint
                    );
                    return Ok(());
                }
                Err(err) if Instant::now() >= deadline => return Err(err),
                Err(_) => thread::sleep(POLL_INTERVAL),
            }
        }
    }

    pub(crate) fn promote_with(&self, ops: &impl CutoverOps, deploy_id: &str) -> Result<()> {
        let previous_live = ops.live_deployment_id()?;
        match &previous_live {
            Some(prev) => println!("previous live deployment (rollback target): {prev}"),
            None => println!("previous live deployment: <none>"),
        }

        if previous_live.as_deref() != Some(deploy_id) {
            let (ready, raw_status) = ops.deployment_status(deploy_id)?;
            ensure!(
                ready,
                "deployment {deploy_id} is not READY (status: {raw_status})"
            );
        }

        let approved = ops.approved_deployment(deploy_id)?;
        let trust = self.trust_gate(ops, &approved)?;

        if previous_live.as_deref() != Some(deploy_id) {
            ops.set_live_deployment(deploy_id)?;
            println!("promoted {deploy_id} to live on {}", self.network);
        }

        if let Err(err) = self.verify_live_cutover(ops, trust.as_ref(), &approved) {
            let hint = rollback_hint(self.network, previous_live.as_deref());
            anyhow::bail!("post-cutover verification failed: {err:#}\n{hint}");
        }
        println!(
            "live cutover done for {deploy_id} (manifest {})",
            approved.manifest_digest
        );
        Ok(())
    }

    pub(crate) fn rollback(&self, args: &RollbackArgs) -> Result<()> {
        self.rollback_with(&self.cutover()?, &args.deploy_id)
    }

    pub(crate) fn rollback_with(&self, ops: &impl CutoverOps, deploy_id: &str) -> Result<()> {
        let current_live = ops.live_deployment_id()?;
        if let Some(current) = &current_live {
            println!(
                "rolling back {} from {current} to {deploy_id}",
                self.network
            );
        }

        let approved = ops.approved_deployment(deploy_id)?;
        let trust = self.trust_gate(ops, &approved)?;

        if current_live.as_deref() != Some(deploy_id) {
            let (ready, raw_status) = ops.deployment_status(deploy_id)?;
            ensure!(
                ready,
                "rollback target {deploy_id} is not READY (status: {raw_status})"
            );
            ops.set_live_deployment(deploy_id)?;
        }
        self.verify_live_cutover(ops, trust.as_ref(), &approved)?;
        println!(
            "rollback done for {deploy_id} (manifest {})",
            approved.manifest_digest
        );
        Ok(())
    }

    pub(crate) fn trust(&self, args: &TrustArgs) -> Result<()> {
        let credentials = Credentials::load()?;
        self.write_trust(
            &credentials.get_tvc_deployment(&args.deploy_id)?,
            &args.deploy_id,
            &deployment_status(&args.deploy_id)?,
            &credentials.organization_id,
            &self.quorum_public_key()?,
            &self.trust_path(),
        )?;
        println!("Release the SDKs: clients accept this deployment only once they ship this file.");
        Ok(())
    }

    /// Writes the trust clients must pin to accept `deployment`, once it is READY, its manifest
    /// invariants hold, and its manifest set is the one `release.json` names.
    pub(crate) fn write_trust(
        &self,
        deployment: &TurnkeyDeployment,
        deploy_id: &str,
        (ready, raw_status): &(bool, String),
        organization_id: &str,
        quorum_public_key: &[u8],
        path: &Path,
    ) -> Result<()> {
        ensure!(
            *ready,
            "deployment {deploy_id} is not READY (status: {raw_status})"
        );
        let approved =
            deployment.approve_live(self, deploy_id, organization_id, quorum_public_key)?;
        let trust = self.trust_of(&approved)?;
        self.check_configured_operators(&trust.manifest_set)?;
        write_json(path, &trust)
    }

    pub(crate) fn devnet_promote(&self, args: &DevnetArgs) -> Result<()> {
        let operator_ids = self.app.resolve_operator_ids(&args.operator_ids)?;
        let deploy_id = self.stage_candidate(
            &args.commit,
            args.image.as_deref(),
            args.reproduce,
            args.deploy_id.as_deref(),
        )?;

        let deadline = Instant::now() + DEVNET_READY_TIMEOUT;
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

        self.promote(&PromoteArgs {
            network: self.network,
            deploy_id,
        })?;

        let hosted_endpoint = args
            .endpoint
            .clone()
            .or_else(|| env::var("SPR_E2E_ENDPOINT").ok().filter(|v| !v.is_empty()));
        if let Some(endpoint) = hosted_endpoint {
            if env::var_os("HELIUS_API_KEY")
                .or_else(|| env::var_os("API_KEY"))
                .is_none()
            {
                anyhow::bail!(
                    "devnet endpoint {endpoint} was provided, but HELIUS_API_KEY is unset"
                );
            }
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
                        "operations_open_one_utxo",
                        "--nocapture",
                    ])
                    .env("SPR_E2E_ENDPOINT", &endpoint),
            )?;
        }
        Ok(())
    }
}
