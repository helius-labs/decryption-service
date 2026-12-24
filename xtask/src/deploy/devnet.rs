//! `devnet`: stage, approve, provision, promote, and verify in one command.

use std::env;
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use anyhow::{ensure, Result};
use xshell::{cmd, Shell};

use super::trust::read_trust;
use super::tvc::{approve_hosted_deployment, deployment_status, provision_hosted_share, wait_for};
use crate::cli::{DevnetArgs, PromoteArgs};
use crate::config::ReleaseContext;

/// How long `devnet` waits for share provisioning and READY; re-run with `--deploy-id` to resume.
const DEVNET_READY_TIMEOUT: Duration = Duration::from_secs(300);

impl ReleaseContext<'_> {
    pub(crate) fn devnet_promote(&self, args: &DevnetArgs) -> Result<()> {
        let operator_ids = self.app.resolve_operator_ids(&args.operator_ids)?;
        let deploy_id = self.stage_candidate(&args.build, args.deploy_id.as_deref())?;

        let deadline = Instant::now() + DEVNET_READY_TIMEOUT;
        for operator_id in &operator_ids {
            approve_hosted_deployment(&deploy_id, operator_id, false)?;
        }
        for operator_id in &operator_ids {
            provision_hosted_share(&deploy_id, operator_id, false, deadline)?;
        }
        let what = format!("deployment {deploy_id} to become READY");
        wait_for(&what, deadline, || {
            Ok(match deployment_status(&deploy_id) {
                Ok((true, _)) => ControlFlow::Break(()),
                Ok((false, status)) => ControlFlow::Continue(status),
                Err(err) => ControlFlow::Continue(format!("status check failed: {err}")),
            })
        })?;
        println!("deployment {deploy_id} is READY");

        self.promote(&PromoteArgs {
            network: self.network,
            deploy_id,
        })?;

        let endpoint = args
            .endpoint
            .clone()
            .or_else(|| env::var("SPR_E2E_ENDPOINT").ok().filter(|v| !v.is_empty()));
        if let Some(endpoint) = endpoint {
            // The round-trip connects with the compiled-in trust, which is this file.
            if read_trust(&self.trust_path(), self.network)?.is_none() {
                println!(
                    "note: round-trip against {endpoint} skipped: {} is not pinned",
                    self.network
                );
                return Ok(());
            }
            ensure!(
                env::var_os("HELIUS_API_KEY").is_some() || env::var_os("API_KEY").is_some(),
                "devnet endpoint {endpoint} was provided, but HELIUS_API_KEY is unset"
            );
            println!("running synthetic EncryptionKeys + Decrypt + Export round-trip against {endpoint}...");
            let sh = Shell::new()?;
            cmd!(
                sh,
                "cargo test -p spr-decryption-client --test hosted_operations --locked
                    -- --ignored --exact operations_open_one_utxo --nocapture"
            )
            .env("SPR_E2E_ENDPOINT", &endpoint)
            .run()?;
        }
        Ok(())
    }
}
