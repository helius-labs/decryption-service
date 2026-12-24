use clap::{ArgGroup, Args, Parser, Subcommand};
use spr_decryption_wire::protocol::Network;

use crate::config::lower_hex;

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
    /// Promote a READY deployment to live, verify live attestation over `/v1/decryption/operations`,
    /// then delete the deployments it replaces.
    Promote(PromoteArgs),
    /// Lightweight devnet promotion (stage -> approve/provision -> promote -> live verification).
    Devnet(DevnetArgs),
    /// Write `wire/trust/<network>.json` from a verified deployment manifest and `release.json`.
    Trust(TrustArgs),
}

/// The enclave build a deployment must run.
#[derive(Args)]
pub(crate) struct BuildArgs {
    /// Full 40-hex git commit SHA of the enclave build.
    #[arg(long, value_parser = commit)]
    pub(crate) commit: String,
    /// Explicit immutable image ref `<repo>:<12-sha>@sha256:<digest>`. Resolved from the
    /// deployment or the registry if omitted.
    #[arg(long)]
    pub(crate) image: Option<String>,
    /// Rebuild `/tvc_app` locally from `--commit` and require byte-identical SHA-256.
    #[arg(long)]
    pub(crate) reproduce: bool,
}

#[derive(Args)]
pub(crate) struct StageArgs {
    #[arg(long)]
    pub(crate) network: Network,
    #[command(flatten)]
    pub(crate) build: BuildArgs,
    /// Resume and verify an existing candidate deployment ID instead of creating a new one.
    #[arg(long, value_parser = non_blank)]
    pub(crate) deploy_id: Option<String>,
}

#[derive(Args)]
#[command(group(ArgGroup::new("action").multiple(true)))]
pub(crate) struct ReviewArgs {
    #[arg(long)]
    pub(crate) network: Network,
    /// Candidate deployment ID to inspect.
    #[arg(long, value_parser = non_blank)]
    pub(crate) deploy_id: String,
    #[command(flatten)]
    pub(crate) build: BuildArgs,
    /// Run `tvc deploy approve` for `--operator-id` after printing the verified diff and confirming.
    #[arg(long, group = "action", requires = "operator_id")]
    pub(crate) approve: bool,
    /// Run `tvc deploy provision` for `--operator-id` after printing the verified diff and confirming.
    #[arg(long, group = "action", requires = "operator_id")]
    pub(crate) provision: bool,
    /// Turnkey-hosted operator UUID (or configured operator name) for `--approve` / `--provision`.
    #[arg(long, value_parser = non_blank, requires = "action")]
    pub(crate) operator_id: Option<String>,
    /// Skip the confirmation prompts before approving (devnet only).
    #[arg(long, requires = "action")]
    pub(crate) yes: bool,
}

#[derive(Args)]
pub(crate) struct PromoteArgs {
    #[arg(long)]
    pub(crate) network: Network,
    /// READY candidate deployment ID to promote to live.
    #[arg(long, value_parser = non_blank)]
    pub(crate) deploy_id: String,
}

#[derive(Args)]
pub(crate) struct DevnetArgs {
    #[command(flatten)]
    pub(crate) build: BuildArgs,
    /// Resume an existing devnet candidate deployment ID instead of creating a new one.
    #[arg(long, value_parser = non_blank)]
    pub(crate) deploy_id: Option<String>,
    /// Turnkey-hosted operator UUIDs (or names) for approve + provision (repeatable; defaults to
    /// the first `quorumThreshold` operators of release.json).
    #[arg(long = "operator-id")]
    pub(crate) operator_ids: Vec<String>,
    /// Devnet HTTPS origin for the synthetic EncryptionKeys + Decrypt + Export check (defaults to
    /// `SPR_E2E_ENDPOINT`; needs `HELIUS_API_KEY`).
    #[arg(long)]
    pub(crate) endpoint: Option<String>,
}

#[derive(Args)]
pub(crate) struct TrustArgs {
    /// Network whose pin is written.
    pub(crate) network: Network,
    /// Deployment whose manifest becomes the pin.
    #[arg(long, value_parser = non_blank)]
    pub(crate) deploy_id: String,
}

fn commit(value: &str) -> Result<String, &'static str> {
    if lower_hex(value, 40) {
        Ok(value.to_owned())
    } else {
        Err("must be a 40-character lowercase git SHA")
    }
}

fn non_blank(value: &str) -> Result<String, &'static str> {
    if value.trim().is_empty() {
        Err("must not be empty")
    } else {
        Ok(value.to_owned())
    }
}
