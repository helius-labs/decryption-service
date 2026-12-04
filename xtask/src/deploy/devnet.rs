//! `devnet`: stage, approve, provision, promote, and verify in one command.

use std::env;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;

use super::tvc::{
    approve_hosted_deployment, deployment_status, provision_hosted_share_with_retry, POLL_INTERVAL,
};
use crate::cli::{DevnetArgs, PromoteArgs};
use crate::config::ReleaseContext;
use crate::tools::run_interactive;

/// How long `devnet` waits for share provisioning and READY; re-run with `--deploy-id` to resume.
const DEVNET_READY_TIMEOUT: Duration = Duration::from_secs(300);

impl ReleaseContext<'_> {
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
