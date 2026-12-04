//! `stage` and `review`: create a candidate deployment, check it, and approve it.

use std::fmt::Write as _;
use std::io::{self, BufRead, Write};

use anyhow::{ensure, Context, Result};
use serde::Deserialize;

use super::image::{normalize_deployment_image, release_label};
use super::manifest::{Approved, DeploymentSummary, TurnkeyDeployment};
use super::trust::{no_trust_note, read_trust};
use super::tvc::{
    approve_hosted_deployment, check_candidate_nonce, live_deployment_id, provision_hosted_share,
};
use crate::cli::{ReviewArgs, StageArgs};
use crate::config::ReleaseContext;
use crate::tools::{capture, tvc_json, tvc_non_interactive_json, Credentials};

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

    pub(super) fn stage_candidate(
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
}
