use anyhow::{ensure, Result};
use clap::{Args, Parser, Subcommand};
use spr_decryption_wire::protocol::Network;

use crate::config::{validate_commit, validate_deploy_id};

#[derive(Parser)]
#[command(
    bin_name = "cargo xtask",
    about = "Operator CLI for Turnkey enclave releases and the pinned network trust"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Stage a candidate deployment on the existing Turnkey app without changing live traffic.
    Stage(StageArgs),
    /// Independently verify a staged deployment's provenance, ManifestV2, and diff before approving.
    Review(ReviewArgs),
    /// Promote a READY deployment to live and verify live attestation over `/v1/decryption/operations`.
    Promote(PromoteArgs),
    /// Roll back live traffic to a previous deployment and re-run live verification.
    Rollback(RollbackArgs),
    /// Lightweight devnet promotion (stage -> approve/provision -> promote -> live verification).
    Devnet(DevnetArgs),
    /// Write `client/sdk/trust/<network>.json` from a verified deployment manifest and `release.json`.
    Trust(TrustArgs),
}

#[derive(Args)]
pub(crate) struct StageArgs {
    #[arg(long)]
    pub(crate) network: Network,
    /// Full 40-hex git commit SHA of the enclave build.
    #[arg(long)]
    pub(crate) commit: String,
    /// Explicit immutable image ref `<repo>:<12-sha>@sha256:<digest>`. Resolved from registry if omitted.
    #[arg(long)]
    pub(crate) image: Option<String>,
    /// Rebuild `/tvc_app` locally from `--commit` and require byte-identical SHA-256.
    #[arg(long)]
    pub(crate) reproduce: bool,
    /// Resume and verify an existing candidate deployment ID instead of creating a new one.
    #[arg(long)]
    pub(crate) deploy_id: Option<String>,
}

#[derive(Args)]
pub(crate) struct ReviewArgs {
    #[arg(long)]
    pub(crate) network: Network,
    /// Candidate deployment ID to inspect.
    #[arg(long)]
    pub(crate) deploy_id: String,
    /// Full 40-hex git commit SHA expected for this deployment.
    #[arg(long)]
    pub(crate) commit: String,
    /// Explicit immutable image ref `<repo>:<12-sha>@sha256:<digest>`. Resolved from deployment/registry if omitted.
    #[arg(long)]
    pub(crate) image: Option<String>,
    /// Rebuild `/tvc_app` locally from `--commit` and require byte-identical SHA-256.
    #[arg(long)]
    pub(crate) reproduce: bool,
    /// Run `tvc deploy approve` for `--operator-id` after printing the verified diff and confirming.
    #[arg(long)]
    pub(crate) approve: bool,
    /// Run `tvc deploy provision` for `--operator-id` after printing the verified diff and confirming.
    #[arg(long)]
    pub(crate) provision: bool,
    /// Turnkey-hosted operator UUID (or configured operator name) for `--approve` / `--provision`.
    #[arg(long)]
    pub(crate) operator_id: Option<String>,
    /// Skip the interactive confirmation prompt before invoking `tvc deploy approve` (devnet only).
    #[arg(long)]
    pub(crate) yes: bool,
}

#[derive(Args)]
pub(crate) struct PromoteArgs {
    #[arg(long)]
    pub(crate) network: Network,
    /// READY candidate deployment ID to promote to live.
    #[arg(long)]
    pub(crate) deploy_id: String,
}

#[derive(Args)]
pub(crate) struct RollbackArgs {
    #[arg(long)]
    pub(crate) network: Network,
    /// Previously verified deployment ID to switch live traffic back to.
    #[arg(long)]
    pub(crate) deploy_id: String,
}

#[derive(Args)]
pub(crate) struct DevnetArgs {
    /// Full 40-hex git commit SHA of the enclave build.
    #[arg(long)]
    pub(crate) commit: String,
    /// Explicit immutable image ref `<repo>:<12-sha>@sha256:<digest>`. Resolved from registry if omitted.
    #[arg(long)]
    pub(crate) image: Option<String>,
    /// Rebuild `/tvc_app` locally from `--commit` and require byte-identical SHA-256.
    #[arg(long)]
    pub(crate) reproduce: bool,
    /// Resume an existing devnet candidate deployment ID instead of creating a new one.
    #[arg(long)]
    pub(crate) deploy_id: Option<String>,
    /// Turnkey-hosted operator UUIDs (or names) for approve + provision (repeatable; defaults to quorum threshold from release.json).
    #[arg(long = "operator-id")]
    pub(crate) operator_ids: Vec<String>,
    /// Devnet HTTPS origin for the synthetic PublicKeys + Decrypt check (defaults to `SPR_E2E_ENDPOINT`; needs `SPR_E2E_API_KEY`).
    #[arg(long)]
    pub(crate) endpoint: Option<String>,
}

#[derive(Args)]
pub(crate) struct TrustArgs {
    /// Network whose pin is written.
    pub(crate) network: Network,
    /// Deployment whose manifest becomes the pin.
    #[arg(long)]
    pub(crate) deploy_id: String,
}

impl Command {
    pub(crate) fn validate(&self) -> Result<()> {
        match self {
            Self::Stage(args) => {
                validate_commit(&args.commit)?;
                if let Some(id) = &args.deploy_id {
                    validate_deploy_id(id)?;
                }
            }
            Self::Review(args) => {
                validate_deploy_id(&args.deploy_id)?;
                validate_commit(&args.commit)?;
                let mutating = args.approve || args.provision;
                ensure!(
                    !mutating
                        || args
                            .operator_id
                            .as_deref()
                            .is_some_and(|id| !id.trim().is_empty()),
                    "--operator-id is required when --approve or --provision is set"
                );
                ensure!(
                    args.operator_id.is_none() || mutating,
                    "--operator-id requires --approve or --provision"
                );
                ensure!(
                    !(args.yes && args.network == Network::Mainnet),
                    "--yes is disabled on mainnet; confirm interactively before approving"
                );
                ensure!(
                    !args.yes || mutating,
                    "--yes requires --approve or --provision"
                );
            }
            Self::Promote(PromoteArgs { deploy_id, .. })
            | Self::Rollback(RollbackArgs { deploy_id, .. })
            | Self::Trust(TrustArgs { deploy_id, .. }) => validate_deploy_id(deploy_id)?,
            Self::Devnet(args) => {
                validate_commit(&args.commit)?;
                if let Some(id) = &args.deploy_id {
                    validate_deploy_id(id)?;
                }
            }
        }
        Ok(())
    }
}
