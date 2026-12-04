//! `promote`: the gates before `set-live-deploy`, the live check after it, and the removal of the
//! deployments it replaces.

use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use spr_decryption_client::operator::verify_live_replica;
use spr_decryption_client::ReqwestTransport;
use spr_decryption_wire::constants::SHA256_LEN;
use spr_decryption_wire::encoding::encode_lower_hex;
use spr_decryption_wire::trust::NetworkTrust;

use super::manifest::Approved;
use super::trust::{no_trust_note, read_trust};
use super::tvc::{
    delete_deployment, deployment_ids, deployment_status, live_deployment_id, set_live_deployment,
    POLL_INTERVAL,
};
use crate::cli::PromoteArgs;
use crate::config::ReleaseContext;
use crate::tools::Credentials;

/// What to do when the deployment just set live does not verify. Nothing has been deleted yet.
pub(crate) fn failed_cutover_hint(previous_live: Option<&str>) -> String {
    match previous_live {
        Some(prev) => format!(
            "The previous live deployment {prev} was kept. Switch back with:\n  tvc app set-live-deploy --deploy-id {prev}"
        ),
        None => "No previous live deployment was recorded on this app (initial bootstrap).".into(),
    }
}

/// The external reads and writes behind a live cutover, so `promote_with` holds only the gating
/// and ordering.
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
    /// Every deployment of the app that Turnkey still runs.
    fn deployment_ids(&self) -> Result<Vec<String>>;
    fn delete_deployment(&self, deploy_id: &str) -> Result<()>;
}

struct TurnkeyCutover<'a, 'c> {
    release: &'a ReleaseContext<'c>,
    credentials: Credentials,
}

impl CutoverOps for TurnkeyCutover<'_, '_> {
    // Replicas of the previous deployment kept answering for over a minute after a devnet cutover.
    const LIVE_CHECK_WINDOW: Duration = Duration::from_secs(180);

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

    fn deployment_ids(&self) -> Result<Vec<String>> {
        deployment_ids(&self.release.app.app_id)
    }

    fn delete_deployment(&self, deploy_id: &str) -> Result<()> {
        delete_deployment(deploy_id)
    }
}
impl ReleaseContext<'_> {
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
        let mut waiting = false;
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
                Err(err) => {
                    if !waiting {
                        println!(
                            "live check not passing yet ({err:#}); retrying for up to {}s while replicas roll over",
                            O::LIVE_CHECK_WINDOW.as_secs()
                        );
                        waiting = true;
                    }
                    thread::sleep(POLL_INTERVAL);
                }
            }
        }
    }

    pub(crate) fn promote_with(&self, ops: &impl CutoverOps, deploy_id: &str) -> Result<()> {
        let previous_live = ops.live_deployment_id()?;
        match &previous_live {
            Some(prev) => println!("previous live deployment: {prev}"),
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
            let hint = failed_cutover_hint(previous_live.as_deref());
            anyhow::bail!("post-cutover verification failed: {err:#}\n{hint}");
        }
        println!(
            "live cutover done for {deploy_id} (manifest {})",
            approved.manifest_digest
        );
        if previous_live.as_deref() == Some(deploy_id) {
            // Nothing was replaced in this run, and a staged candidate may be waiting for review.
            Ok(())
        } else if trust.is_some() {
            self.delete_replaced_deployments(ops, deploy_id)
        } else {
            println!("older deployments kept: the live deployment was not verified");
            Ok(())
        }
    }

    /// Deletes every other deployment of the app once `live` has verified, so the next deployment
    /// has room under Turnkey's per-app limit. There is no rollback: a bad release is replaced by
    /// deploying a good one.
    fn delete_replaced_deployments(&self, ops: &impl CutoverOps, live: &str) -> Result<()> {
        for old in ops.deployment_ids()? {
            if old != live {
                ops.delete_deployment(&old)
                    .with_context(|| format!("{live} is live, but deleting {old} failed"))?;
                println!("deleted replaced deployment {old}");
            }
        }
        Ok(())
    }
}
