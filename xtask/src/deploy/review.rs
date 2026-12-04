//! `stage` and `review`: create a candidate deployment, check it, and approve it.

use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::time::Instant;

use anyhow::{ensure, Context, Result};

use super::image::{normalize_deployment_image, release_label};
use super::manifest::{Approved, TurnkeyDeployment};
use super::trust::{no_trust_note, read_trust};
use super::tvc::{
    approve_hosted_deployment, check_candidate_nonce, create_deployment, live_deployment_id,
    provision_hosted_share,
};
use crate::cli::{ReviewArgs, StageArgs};
use crate::config::ReleaseContext;
use crate::tools::Credentials;

/// One line per reviewed field: `live -> candidate`, or the candidate alone when nothing is live.
pub(crate) fn format_review_diff(
    live: Option<(&str, &Approved)>,
    candidate: (&str, &Approved),
    commit: &str,
) -> String {
    let fields = |(deploy_id, deployment): (&str, &Approved)| {
        let set = &deployment.manifest_set;
        let aliases: Vec<_> = set.members.iter().map(|m| m.alias.as_str()).collect();
        [
            ("deploy_id", deploy_id.to_owned()),
            ("qos_version", deployment.qos_version.clone()),
            ("manifest_nonce", deployment.manifest_nonce.to_string()),
            ("image", deployment.container_url.clone()),
            ("/tvc_app", deployment.executable_digest.clone()),
            ("manifest", deployment.manifest_digest.clone()),
            (
                "manifest_set",
                format!(
                    "{}/{} ({})",
                    set.threshold,
                    aliases.len(),
                    aliases.join(", ")
                ),
            ),
            ("share_set_thr", deployment.share_set_threshold.to_string()),
            ("pivot_args", format!("{:?}", deployment.pivot_args)),
        ]
    };
    let mut out = format!("=== Candidate Deployment Review ===\ncommit: {commit}\n");
    let live = live.map(fields);
    for (i, (label, new)) in fields(candidate).into_iter().enumerate() {
        let value = match live.as_ref().map(|live| &live[i].1) {
            None => new,
            Some(old) if *old == new => format!("{new} (unchanged)"),
            Some(old) => format!("{old} -> {new}"),
        };
        let _ = writeln!(out, "{label}: {value}");
    }
    if live.is_none() {
        out.push_str("live: <none> (initial deployment)\n");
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
            create_deployment(config.path())?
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

    /// `stage` and `review` report a trust mismatch; `promote` refuses it.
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

        let live = live_deployment_id(&self.app.app_id)?
            .map(|id| -> Result<_> {
                let deployment: TurnkeyDeployment = credentials.get_tvc_deployment(&id)?;
                Ok((id, deployment.unverified()?))
            })
            .transpose()?;
        check_candidate_nonce(
            approved.manifest_nonce,
            live.as_ref().map(|(_, live)| live.manifest_nonce),
        )?;
        print!(
            "{}",
            format_review_diff(
                live.as_ref().map(|(id, live)| (id.as_str(), live)),
                (&args.deploy_id, &approved),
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
                provision_hosted_share(&args.deploy_id, &op_id, Instant::now())?;
            }
        } else {
            let names: Vec<_> = self
                .app
                .hosted_operators
                .iter()
                .map(|op| op.name.as_str())
                .collect();
            println!(
                "To approve, then provision once {} of {} operators ({}) have approved, re-run with:",
                self.app.quorum_threshold,
                names.len(),
                names.join(", ")
            );
            println!("  --approve --operator-id <name>");
            println!("  --provision --operator-id <name>");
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
