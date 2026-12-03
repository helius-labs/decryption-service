//! Declarative deploy configuration (`release.json`, `<app>.app.json`),
//! [`ReleaseContext`], and JSON/hex helpers.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use spr_decryption_wire::constants::{MIN_MAINNET_THRESHOLD, SHA256_LEN};
use spr_decryption_wire::encoding::{decimal_u64, hex as wire_hex};
use spr_decryption_wire::policy::IdentityPcrs;
use spr_decryption_wire::protocol::Network;

const APP: &str = "decryption-service";
const DEPLOY_DIR: &str = "decryption-service/deploy";
pub(crate) const GIT_SHA_HEX_LEN: usize = 40;
pub(crate) const SHA256_HEX_LEN: usize = SHA256_LEN * 2;
pub(crate) const SHORT_SHA_HEX_LEN: usize = 12;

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

pub(crate) fn with_release_context<T>(
    network: Network,
    f: impl FnOnce(&ReleaseContext<'_>) -> Result<T>,
) -> Result<T> {
    let config = load_release_config()?;
    let app = network_config(&config, network)?;
    let ctx = ReleaseContext {
        network,
        config: &config,
        app,
    };
    f(&ctx)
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
