mod bench;
mod policy;
mod stage;
mod tools;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use clap::{Args, Parser, Subcommand};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use spr_decryption_wire::constants::{MIN_MAINNET_THRESHOLD, SHA256_LEN};
use spr_decryption_wire::encoding::{decimal_u64, hex as wire_hex};
use spr_decryption_wire::release::IdentityPcrs;
use spr_decryption_wire::types::Network;

const APP: &str = "decryption-service";
const DEPLOY_DIR: &str = "decryption-service/deploy";
pub(crate) const GIT_SHA_HEX_LEN: usize = 40;
pub(crate) const SHA256_HEX_LEN: usize = SHA256_LEN * 2;
pub(crate) const SHORT_SHA_HEX_LEN: usize = 12;

#[derive(Parser)]
#[command(
    bin_name = "cargo xtask",
    about = "Operator CLI for Turnkey enclave releases and dynamic signed release policies"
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
    /// Promote a READY deployment to live and verify live discovery, /v1/ping, and Boot Proof.
    Promote(PromoteArgs),
    /// Roll back live traffic to a previous deployment and re-run live verification.
    Rollback(RollbackArgs),
    /// Lightweight devnet promotion (stage -> approve/provision -> promote -> live verification).
    Devnet(DevnetArgs),
    /// Dynamic signed release policy ceremony commands (propose, sign, assemble, verify).
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
    /// Benchmark TVC enclave tiers (`small`, `medium`, `large`) and estimate Helius credit pricing.
    Bench {
        #[command(subcommand)]
        action: bench::BenchCommand,
    },
}

#[derive(Args)]
pub(crate) struct StageArgs {
    #[arg(long, value_parser = parse_network)]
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
    #[arg(long, value_parser = parse_network)]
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
    /// Optional signed policy JSON to check manifest-nonce and PCR compatibility against.
    #[arg(long)]
    pub(crate) policy: Option<PathBuf>,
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
    #[arg(long, value_parser = parse_network)]
    pub(crate) network: Network,
    /// READY candidate deployment ID to promote to live.
    #[arg(long)]
    pub(crate) deploy_id: String,
    /// Signed policy JSON that live clients verify against (defaults to `client/sdk/releases/<network>.json`).
    #[arg(long)]
    pub(crate) policy: Option<PathBuf>,
    /// Allow promoting on Day-0 before any signed mainnet policy exists yet.
    #[arg(long)]
    pub(crate) allow_bootstrap: bool,
    /// Skip `tvc app set-live-deploy` and only run preflight + live post-cutover verification.
    #[arg(long)]
    pub(crate) skip_set_live: bool,
}

#[derive(Args)]
pub(crate) struct RollbackArgs {
    #[arg(long, value_parser = parse_network)]
    pub(crate) network: Network,
    /// Previously verified deployment ID to switch live traffic back to.
    #[arg(long)]
    pub(crate) deploy_id: String,
    /// Signed policy JSON that live clients verify against (defaults to `client/sdk/releases/<network>.json`).
    #[arg(long)]
    pub(crate) policy: Option<PathBuf>,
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
    /// Optional devnet policy pin JSON for policy compatibility and synthetic round-trip check.
    #[arg(long)]
    pub(crate) policy: Option<PathBuf>,
    /// Optional devnet HTTPS origin for synthetic PublicKeys + Decrypt verification.
    #[arg(long)]
    pub(crate) endpoint: Option<String>,
    /// Environment variable holding the devnet API key (defaults to `SPR_E2E_API_KEY`).
    #[arg(long, default_value = "SPR_E2E_API_KEY")]
    pub(crate) api_key_env: String,
    /// Maximum seconds to wait for `tvc deploy get-status` to report READY.
    #[arg(long, default_value_t = 300)]
    pub(crate) ready_timeout_secs: u64,
}

#[derive(Subcommand)]
pub(crate) enum PolicyCommand {
    /// Propose a canonical ReleasePolicy + signing digest against the live attested enclave.
    Propose(PolicyProposeArgs),
    /// Sign a PolicyProposal digest offline with a Release Authority P-256 key.
    Sign(PolicySignArgs),
    /// Assemble detached authority signatures into a verified SignedReleasePolicy JSON for CDN upload.
    Assemble(PolicyAssembleArgs),
    /// Verify a SignedReleasePolicy JSON offline (and optionally against the live enclave).
    Verify(PolicyVerifyArgs),
}

#[derive(Args)]
pub(crate) struct PolicyProposeArgs {
    #[arg(long, value_parser = parse_network)]
    pub(crate) network: Network,
    /// Minimum approved manifest nonce (defaults to previous policy floor or 0).
    #[arg(long)]
    pub(crate) minimum_manifest_nonce: Option<u32>,
    /// Revocation epoch (defaults to max of trust floor and previous policy epoch).
    #[arg(long)]
    pub(crate) revocation_epoch: Option<u64>,
    /// Policy validity window in days (must not exceed MainnetTrust maximumPolicyLifetimeMs on mainnet).
    #[arg(long)]
    pub(crate) valid_days: Option<u64>,
    /// Optional JSON file with a second QOS IdentityPcrs tuple for zero-downtime QOS transitions.
    #[arg(long)]
    pub(crate) extra_qos_pcrs: Option<PathBuf>,
    /// Optional previous SignedReleasePolicy JSON to enforce strict monotonicity against.
    #[arg(long)]
    pub(crate) previous_policy: Option<PathBuf>,
    /// Output path (defaults to `policy-proposal.json`, or `client/sdk/releases/devnet.json` with `--devnet-sign`).
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    /// Devnet only: sign the proposal with a one-time devnet authority and write a DevnetReleasePin.
    #[arg(long)]
    pub(crate) devnet_sign: bool,
}

#[derive(Args)]
pub(crate) struct PolicySignArgs {
    /// Proposal JSON written by `cargo xtask policy propose`.
    pub(crate) proposal: PathBuf,
    /// Authority `keyId` from `releaseAuthorities.keys`.
    #[arg(long)]
    pub(crate) key_id: String,
    /// Name of the environment variable holding the 32-byte hex P-256 private scalar.
    #[arg(long)]
    pub(crate) secret_key_env: Option<String>,
    /// Path to a file containing the 32-byte hex P-256 private scalar.
    #[arg(long)]
    pub(crate) secret_key_file: Option<PathBuf>,
    /// Output path for the detached signature fragment (defaults to `<key-id>.sig.json`).
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct PolicyAssembleArgs {
    /// Proposal JSON written by `cargo xtask policy propose`.
    pub(crate) proposal: PathBuf,
    /// Detached signature fragment JSON files (one per signing authority).
    #[arg(required = true)]
    pub(crate) signatures: Vec<PathBuf>,
    /// Optional previous SignedReleasePolicy JSON to enforce monotonicity against.
    #[arg(long)]
    pub(crate) previous_policy: Option<PathBuf>,
    /// Also verify that the live enclave's Boot Proof and manifest match the assembled policy.
    #[arg(long)]
    pub(crate) verify_live: bool,
    /// Output path for the CDN-ready SignedReleasePolicy JSON (defaults to `mainnet-policy.json`).
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    /// Also archive the assembled policy to `client/sdk/releases/mainnet.json` as the SDK bundled fallback.
    #[arg(long)]
    pub(crate) write_bundled_fallback: bool,
}

#[derive(Args)]
pub(crate) struct PolicyVerifyArgs {
    /// SignedReleasePolicy JSON (or DevnetReleasePin for devnet) to verify.
    pub(crate) policy: PathBuf,
    #[arg(long, value_parser = parse_network)]
    pub(crate) network: Network,
    /// Optional previous policy JSON to verify strict monotonicity against.
    #[arg(long)]
    pub(crate) previous_policy: Option<PathBuf>,
    /// Also verify compatibility against the live enclave's deployment and Boot Proof.
    #[arg(long)]
    pub(crate) verify_live: bool,
}

fn parse_network(value: &str) -> Result<Network, &'static str> {
    match value {
        "devnet" => Ok(Network::Devnet),
        "mainnet" => Ok(Network::Mainnet),
        _ => Err("use devnet or mainnet"),
    }
}

pub(crate) fn validate_commit(commit: &str) -> Result<()> {
    ensure!(
        lower_hex(commit, GIT_SHA_HEX_LEN),
        "--commit must be a 40-character lowercase git SHA"
    );
    Ok(())
}

pub(crate) fn validate_deploy_id(id: &str) -> Result<()> {
    ensure!(!id.trim().is_empty(), "--deploy-id must not be empty");
    Ok(())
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
            Self::Promote(args) => {
                validate_deploy_id(&args.deploy_id)?;
                ensure!(
                    !(args.allow_bootstrap && args.policy.is_some()),
                    "--allow-bootstrap cannot be combined with --policy"
                );
            }
            Self::Rollback(args) => {
                validate_deploy_id(&args.deploy_id)?;
            }
            Self::Devnet(args) => {
                validate_commit(&args.commit)?;
                if let Some(id) = &args.deploy_id {
                    validate_deploy_id(id)?;
                }
                let mut seen = HashSet::new();
                for op in &args.operator_ids {
                    ensure!(!op.trim().is_empty(), "--operator-id must not be empty");
                    ensure!(
                        seen.insert(op.as_str()),
                        "duplicate --operator-id value '{op}'"
                    );
                }
                ensure!(
                    args.ready_timeout_secs > 0,
                    "--ready-timeout-secs must be positive"
                );
            }
            Self::Policy { action } => match action {
                PolicyCommand::Propose(args) => {
                    ensure!(
                        !args.devnet_sign || args.network == Network::Devnet,
                        "--devnet-sign is only allowed on devnet"
                    );
                    if let Some(days) = args.valid_days {
                        ensure!(days > 0, "--valid-days must be positive");
                    }
                }
                PolicyCommand::Sign(args) => {
                    ensure!(
                        !args.key_id.trim().is_empty()
                            && !args.key_id.contains(['/', '\\'])
                            && !args.key_id.contains(".."),
                        "--key-id must be a non-empty identifier without path separators"
                    );
                    ensure!(
                        args.secret_key_env.is_some() ^ args.secret_key_file.is_some(),
                        "specify exactly one of --secret-key-env or --secret-key-file"
                    );
                }
                PolicyCommand::Assemble(args) => {
                    ensure!(
                        !args.signatures.is_empty(),
                        "assemble requires at least one signature file"
                    );
                }
                PolicyCommand::Verify(_) => {}
            },
            Self::Bench { action } => bench::validate(action)?,
        }
        Ok(())
    }

    fn absolutize_paths(&mut self) -> Result<()> {
        let abs = |path: &mut Option<PathBuf>| -> Result<()> {
            if let Some(value) = path.take() {
                *path = Some(std::path::absolute(value)?);
            }
            Ok(())
        };
        match self {
            Self::Stage(_) => {}
            Self::Review(args) => abs(&mut args.policy)?,
            Self::Promote(args) => abs(&mut args.policy)?,
            Self::Rollback(args) => abs(&mut args.policy)?,
            Self::Devnet(args) => abs(&mut args.policy)?,
            Self::Policy { action } => match action {
                PolicyCommand::Propose(args) => {
                    abs(&mut args.extra_qos_pcrs)?;
                    abs(&mut args.previous_policy)?;
                    abs(&mut args.out)?;
                }
                PolicyCommand::Sign(args) => {
                    args.proposal = std::path::absolute(&args.proposal)?;
                    abs(&mut args.secret_key_file)?;
                    abs(&mut args.out)?;
                }
                PolicyCommand::Assemble(args) => {
                    args.proposal = std::path::absolute(&args.proposal)?;
                    for sig in &mut args.signatures {
                        *sig = std::path::absolute(&*sig)?;
                    }
                    abs(&mut args.previous_policy)?;
                    abs(&mut args.out)?;
                }
                PolicyCommand::Verify(args) => {
                    args.policy = std::path::absolute(&args.policy)?;
                    abs(&mut args.previous_policy)?;
                }
            },
            Self::Bench { action } => bench::absolutize_paths(action)?,
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReleaseConfig {
    pub(crate) image_repository: String,
    pub(crate) qos_version: String,
    pub(crate) turnkey_trust_root_id: String,
    pub(crate) qos_identity_pcrs: IdentityPcrs,
    pub(crate) policy_validity_days: u64,
    pub(crate) networks: Networks,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Networks {
    pub(crate) devnet: NetworkConfig,
    pub(crate) mainnet: Option<NetworkConfig>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct HostedOperator {
    pub(crate) name: String,
    pub(crate) operator_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NetworkConfig {
    pub(crate) app_id: String,
    pub(crate) endpoint: String,
    pub(crate) qos_version: Option<String>,
    #[serde(with = "wire_hex")]
    pub(crate) security_domain_id: [u8; SHA256_LEN],
    pub(crate) quorum_key_id: String,
    #[serde(with = "decimal_u64")]
    pub(crate) quorum_key_epoch: u64,
    pub(crate) quorum_threshold: u32,
    pub(crate) hosted_operators: Vec<HostedOperator>,
}

impl NetworkConfig {
    pub(crate) fn resolve_operator_id(&self, selector: &str) -> Result<String> {
        let trimmed = selector.trim();
        ensure!(!trimmed.is_empty(), "--operator-id must not be empty");
        if let Some(op) = self
            .hosted_operators
            .iter()
            .find(|op| op.operator_id == trimmed || op.name == trimmed)
        {
            return Ok(op.operator_id.clone());
        }
        let configured: Vec<String> = self
            .hosted_operators
            .iter()
            .map(|op| format!("{} ({})", op.name, op.operator_id))
            .collect();
        anyhow::bail!(
            "unknown hosted operator '{trimmed}'; configured operators: {}",
            configured.join(", ")
        )
    }

    pub(crate) fn resolve_operator_ids(&self, selectors: &[String]) -> Result<Vec<String>> {
        if selectors.is_empty() {
            let count =
                usize::try_from(self.quorum_threshold).context("quorumThreshold out of range")?;
            ensure!(
                count > 0 && count <= self.hosted_operators.len(),
                "invalid quorumThreshold {} for {} hosted operators",
                self.quorum_threshold,
                self.hosted_operators.len()
            );
            return Ok(self
                .hosted_operators
                .iter()
                .take(count)
                .map(|op| op.operator_id.clone())
                .collect());
        }
        let mut resolved = Vec::with_capacity(selectors.len());
        let mut seen = HashSet::new();
        for selector in selectors {
            let id = self.resolve_operator_id(selector)?;
            ensure!(
                seen.insert(id.clone()),
                "duplicate hosted operator '{id}' in --operator-id list"
            );
            resolved.push(id);
        }
        Ok(resolved)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AppConfig {
    #[serde(with = "wire_hex")]
    pub(crate) quorum_public_key: Vec<u8>,
}

pub(crate) struct ReleaseContext<'a> {
    pub(crate) network: Network,
    pub(crate) config: &'a ReleaseConfig,
    pub(crate) app: &'a NetworkConfig,
}

impl ReleaseContext<'_> {
    pub(crate) fn network(&self) -> Network {
        self.network
    }

    pub(crate) fn qos_version(&self) -> &str {
        self.app
            .qos_version
            .as_deref()
            .unwrap_or(&self.config.qos_version)
    }

    pub(crate) fn bundled_policy_path(&self) -> PathBuf {
        Path::new("client/sdk/releases").join(format!("{}.json", self.network))
    }
}

pub(crate) fn load_release_config() -> Result<ReleaseConfig> {
    read_json(Path::new(DEPLOY_DIR).join("release.json").as_path())
}

pub(crate) fn network_config(config: &ReleaseConfig, network: Network) -> Result<&NetworkConfig> {
    let app = match network {
        Network::Devnet => &config.networks.devnet,
        Network::Mainnet => config
            .networks
            .mainnet
            .as_ref()
            .context("no mainnet app in release.json")?,
    };
    ensure!(
        !app.app_id.is_empty()
            && !app.endpoint.is_empty()
            && !app.quorum_key_id.is_empty()
            && app.quorum_key_epoch > 0,
        "incomplete {network} app config"
    );
    let min_threshold = match network {
        Network::Mainnet => u32::from(MIN_MAINNET_THRESHOLD),
        Network::Devnet => 1,
    };
    ensure!(
        app.quorum_threshold >= min_threshold
            && (app.quorum_threshold as usize) <= app.hosted_operators.len(),
        "{network} quorumThreshold ({}) must be in {}..={}",
        app.quorum_threshold,
        min_threshold,
        app.hosted_operators.len()
    );
    let mut names = HashSet::new();
    let mut ids = HashSet::new();
    for op in &app.hosted_operators {
        ensure!(
            !op.name.is_empty()
                && op.name.trim() == op.name
                && !op.operator_id.is_empty()
                && op.operator_id.trim() == op.operator_id,
            "{network} hostedOperators entries must have non-empty trimmed name and operatorId"
        );
        ensure!(
            names.insert(op.name.as_str()) && ids.insert(op.operator_id.as_str()),
            "{network} hostedOperators entries must have unique name and operatorId"
        );
    }
    Ok(app)
}

pub(crate) fn app_config(network: Network) -> Result<AppConfig> {
    read_json(
        &Path::new(DEPLOY_DIR)
            .join(network.as_str())
            .join(format!("{APP}-{network}.app.json")),
    )
}

pub(crate) fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&data).with_context(|| format!("decode {}", path.display()))
}

pub(crate) fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    use std::io::Write;
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(dir)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    writeln!(file)?;
    file.persist(path)
        .with_context(|| format!("write {}", path.display()))?;
    println!("wrote {}", path.display());
    Ok(())
}

fn dispatch(command: Command) -> Result<()> {
    command.validate()?;
    match command {
        Command::Bench { action } => bench::run(action),
        Command::Policy {
            action: PolicyCommand::Sign(args),
        } => policy::sign_command(&args),
        Command::Policy {
            action: PolicyCommand::Assemble(args),
        } => policy::assemble_command(&args),
        Command::Policy {
            action: PolicyCommand::Verify(args),
        } => policy::verify_command(&args),
        Command::Policy {
            action: PolicyCommand::Propose(args),
        } => {
            let config = load_release_config()?;
            let app = network_config(&config, args.network)?;
            let ctx = ReleaseContext {
                network: args.network,
                config: &config,
                app,
            };
            ctx.policy_propose(&args)
        }
        Command::Stage(args) => {
            let config = load_release_config()?;
            let app = network_config(&config, args.network)?;
            let ctx = ReleaseContext {
                network: args.network,
                config: &config,
                app,
            };
            ctx.stage(&args)
        }
        Command::Review(args) => {
            let config = load_release_config()?;
            let app = network_config(&config, args.network)?;
            let ctx = ReleaseContext {
                network: args.network,
                config: &config,
                app,
            };
            ctx.review(&args)
        }
        Command::Promote(args) => {
            let config = load_release_config()?;
            let app = network_config(&config, args.network)?;
            let ctx = ReleaseContext {
                network: args.network,
                config: &config,
                app,
            };
            ctx.promote(&args)
        }
        Command::Rollback(args) => {
            let config = load_release_config()?;
            let app = network_config(&config, args.network)?;
            let ctx = ReleaseContext {
                network: args.network,
                config: &config,
                app,
            };
            ctx.rollback(&args)
        }
        Command::Devnet(args) => {
            let config = load_release_config()?;
            let app = network_config(&config, Network::Devnet)?;
            let ctx = ReleaseContext {
                network: Network::Devnet,
                config: &config,
                app,
            };
            ctx.devnet_promote(&args)
        }
    }
}

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("missing workspace root")?;
    let mut cli = Cli::parse();
    cli.command.absolutize_paths()?;
    std::env::set_current_dir(root)?;
    dispatch(cli.command)
}

#[cfg(test)]
#[path = "../tests/harness.rs"]
mod tests;
