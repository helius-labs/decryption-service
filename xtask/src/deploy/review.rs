//! `stage` and `review`: create a candidate deployment, check it, and approve it.

use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::time::Instant;

use anyhow::{ensure, Context, Result};

use super::image::{normalize_deployment_image, release_label};
use super::manifest::{Approved, TurnkeyDeployment};
use super::trust::{no_trust_note, pinned_request_key_hash, read_trust};
use super::tvc::{
    approve_hosted_deployment, check_candidate_nonce, create_deployment, provision_hosted_share,
    Descriptor,
};
use crate::cli::{BuildArgs, ReviewArgs, StageArgs};
use crate::config::ReleaseContext;
use crate::tools::Credentials;
use spr_decryption_wire::protocol::Network;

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
        let deploy_id = self.stage_candidate(&args.build, args.deploy_id.as_deref())?;
        println!(
            "Next: operators run `cargo xtask review --network {} --deploy-id {deploy_id} --commit {}`",
            self.network, args.build.commit
        );
        Ok(())
    }

    /// Creates a deployment of `build` (or takes `resume_deploy_id`) and verifies what Turnkey
    /// stored for it.
    pub(super) fn stage_candidate(
        &self,
        build: &BuildArgs,
        resume_deploy_id: Option<&str>,
    ) -> Result<String> {
        let descriptor = self.descriptor_of(build)?;
        let credentials = Credentials::load()?;
        if let Some(live_id) = credentials.live_deployment_id(&self.app.app_id)? {
            println!("current live deployment: {live_id} (remains live during staging)");
        }
        let deploy_id = match resume_deploy_id {
            Some(id) => id.to_owned(),
            None => create_deployment(&descriptor)?,
        };
        let approved = TurnkeyDeployment(credentials.deployment(&deploy_id)?).approve(
            self,
            &deploy_id,
            &credentials.organization_id,
            &descriptor,
            &self.quorum_public_key()?,
        )?;
        println!("deploy_id={deploy_id}");
        println!("image={}", descriptor.pivot_container_image_url);
        println!("pivot_sha256={}", descriptor.expected_pivot_digest);
        println!("manifest_digest={}", approved.manifest_digest);
        println!("manifest_nonce={}", approved.manifest_nonce);
        self.report_trust(&approved)?;
        Ok(deploy_id)
    }

    /// The deploy config a deployment of `build` must have, from its verified image.
    fn descriptor_of(&self, build: &BuildArgs) -> Result<Descriptor> {
        let (image, pivot_digest) = self.resolve_and_verify_image(build)?;
        let trust = read_trust(&self.trust_path(), self.network)?;
        Ok(self.deployment_descriptor(
            &image,
            release_label(&build.commit)?,
            &pivot_digest,
            trust.as_ref().map(pinned_request_key_hash).as_deref(),
        ))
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
        ensure!(
            !args.yes || self.network != Network::Mainnet,
            "--yes is disabled on mainnet; confirm interactively before approving"
        );
        let deploy_id = &args.deploy_id;
        let commit = &args.build.commit;
        let credentials = Credentials::load()?;
        let candidate = TurnkeyDeployment(credentials.deployment(deploy_id)?);

        // Without `--image`, take the digest the deployment pins, so no mutable tag is looked up.
        let image = args.build.image.clone().or_else(|| {
            normalize_deployment_image(
                candidate.container_url()?,
                &self.config.image_repository,
                commit,
            )
        });
        let descriptor = self.descriptor_of(&BuildArgs {
            commit: commit.clone(),
            image,
            reproduce: args.build.reproduce,
        })?;
        let approved = candidate.approve(
            self,
            deploy_id,
            &credentials.organization_id,
            &descriptor,
            &self.quorum_public_key()?,
        )?;

        let live = credentials
            .live_deployment_id(&self.app.app_id)?
            .map(|id| -> Result<_> {
                let live = TurnkeyDeployment(credentials.deployment(&id)?).unverified()?;
                Ok((id, live))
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
                (deploy_id, &approved),
                commit
            )
        );
        self.report_trust(&approved)?;

        // clap requires `--operator-id` exactly when approving or provisioning.
        if let Some(selector) = &args.operator_id {
            let operator_id = self.app.resolve_operator_id(selector)?;
            confirm_operator_approval(deploy_id, args.yes, io::stdin().lock())?;
            if args.approve {
                approve_hosted_deployment(deploy_id, &operator_id, !args.yes)?;
            }
            if args.provision {
                provision_hosted_share(deploy_id, &operator_id, !args.yes, Instant::now())?;
            }
        } else {
            let operators = &self.app.hosted_operators;
            let names: Vec<_> = operators.iter().map(|op| op.name.as_str()).collect();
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
            "Once `tvc deploy get-status --deploy-id {deploy_id}` reports READY, run: cargo xtask promote --network {} --deploy-id {deploy_id}",
            self.network
        );
        Ok(())
    }
}
