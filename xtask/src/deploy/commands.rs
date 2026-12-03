//! Operator deployment commands: `stage`, `review`, `promote`, `rollback`, and `devnet`.

use std::env;
use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use spr_decryption_wire::types::Network;

use super::image::{normalize_deployment_image, release_label};
use super::manifest::{Approved, DeploymentSummary};
use super::tvc::{
    approve_hosted_deployment, check_candidate_nonce, deployment_status, live_deployment_id,
    provision_hosted_share, provision_hosted_share_with_retry, set_live_deployment, POLL_INTERVAL,
};
use crate::cli::{DevnetArgs, PromoteArgs, ReviewArgs, RollbackArgs, StageArgs};
use crate::config::ReleaseContext;
use crate::policy::{check_policy_accepts_deployment, load_verified_active_policy};
use crate::tools::{capture, run_interactive, tvc_json, tvc_non_interactive_json, Credentials};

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

impl ReleaseContext<'_> {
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
                tvc_non_interactive_json(&["deploy", "create", "--config-file"]).arg(config.path()),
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
            load_verified_active_policy(self, args.policy.as_deref(), trust.as_ref())?;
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
        let active_policy = load_verified_active_policy(self, policy_path, trust.as_ref())?;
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
            load_verified_active_policy(self, args.policy.as_deref(), trust.as_ref())?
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
                        "operations_open_one_utxo",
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
