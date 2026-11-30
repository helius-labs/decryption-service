//! Service configuration: the shared `config.yaml`, then one network's
//! overlay (`devnet.yaml` or `mainnet.yaml` beside it), then `TVC_GATEWAY_`
//! env overrides (nested fields split on `__`, e.g.
//! `TVC_GATEWAY_TURNKEY__BOOT_PROOF_API_KEY__PRIVATE_KEY`).

use std::net::SocketAddr;
use std::path::Path;

use figment::Figment;
use figment::providers::{Env, Format, Yaml};
use serde::Deserialize;
use spr_tvc_wire::Network;

/// The shared settings every network overlay sits on, in the overlay's directory.
pub const BASE_FILE: &str = "config.yaml";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    Dev,
    Prod,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The network this gateway serves.
    pub network: Network,
    pub stage: Stage,
    pub listen: SocketAddr,
    pub metrics: MetricsConfig,
    /// `Authorization` value the edge proxy sends on every origin request. Secret.
    pub origin_auth_header: String,
    pub dev_api: DevApiConfig,
    /// The decryption-service enclave.
    pub enclave: EnclaveConfig,
    #[serde(default)]
    pub turnkey: TurnkeyConfig,
    /// Optional self-hosted QuorumOS Boot Proof endpoint. When present, the
    /// gateway fetches Boot Proofs from the self-hosted enclave fleet instead
    /// of Turnkey and requires no Turnkey API credentials.
    #[serde(default)]
    pub self_hosted_boot_proof: Option<SelfHostedBootProofConfig>,
}

/// Helius dev-api (`ts-services/dev-api` in helius-labs/monorepo), which
/// resolves the API key a direct caller sends to its project.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevApiConfig {
    /// Without a trailing slash, such as `https://dev-api.helius.xyz/v0`.
    pub base_url: String,
    pub project_cache_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    pub statsd_endpoint: String,
    pub prefix: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnclaveConfig {
    /// Decryption-service TVC public ingress, without a trailing slash.
    pub base_url: String,
    pub request_timeout_ms: u64,
    pub max_body_bytes: usize,
    pub max_in_flight_per_project: u32,
    pub replay_window_secs: u64,
    pub replay_max_entries: usize,
    /// Redis every gateway task shares its replay guard through, such as
    /// `rediss://host:6379/2`. Absent, each process keeps its own.
    #[serde(default)]
    pub replay_redis_url: Option<String>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnkeyConfig {
    #[serde(default)]
    pub api_base_url: String,
    /// Organization that owns the network's TVC application; Boot Proofs are
    /// read here.
    #[serde(default)]
    pub tvc_organization_id: String,
    #[serde(default)]
    pub boot_proof_api_key: Option<TurnkeyApiKey>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfHostedBootProofConfig {
    /// Base URL of the self-hosted Boot Proof registry / hostd ALB, without a
    /// trailing slash (e.g. `http://qos-fleet.internal:3001`).
    pub base_url: String,
    /// Optional `Authorization` header value sent to the internal Boot Proof endpoint.
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default = "default_self_hosted_boot_proof_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_self_hosted_boot_proof_max_body_bytes")]
    pub max_body_bytes: usize,
}

const fn default_self_hosted_boot_proof_timeout_ms() -> u64 {
    5_000
}

const fn default_self_hosted_boot_proof_max_body_bytes() -> usize {
    65_536
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnkeyApiKey {
    pub public_key: String,
    pub private_key: String,
}

pub const MIN_SECRET_LEN: usize = 32;

/// The shared config and the network overlay at `overlay`, such as
/// `configs/devnet.yaml`, under the environment.
pub fn load(overlay: &Path) -> anyhow::Result<Config> {
    let config: Config = files(overlay)?
        .merge(Env::prefixed("TVC_GATEWAY_").split("__"))
        .extract()?;
    config.validate()?;
    Ok(config)
}

/// `config.yaml` beside `overlay`, then `overlay`. Both must exist.
fn files(overlay: &Path) -> anyhow::Result<Figment> {
    anyhow::ensure!(
        overlay.file_name().is_some_and(|name| name != BASE_FILE),
        "--config names a network overlay, such as configs/devnet.yaml, not {}",
        overlay.display()
    );
    Ok(Figment::new()
        .merge(Yaml::file_exact(overlay.with_file_name(BASE_FILE)))
        .merge(Yaml::file_exact(overlay)))
}

impl Config {
    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.origin_auth_header.len() >= MIN_SECRET_LEN,
            "origin_auth_header must be at least {MIN_SECRET_LEN} bytes"
        );
        anyhow::ensure!(
            ["https://", "http://"]
                .iter()
                .any(|scheme| self.enclave.base_url.starts_with(scheme)),
            "enclave.base_url must be the {} enclave's URL, not {:?}",
            self.network,
            self.enclave.base_url
        );
        anyhow::ensure!(
            !self.enclave.base_url.ends_with('/'),
            "enclave.base_url must not end with '/'"
        );
        if let Some(self_hosted) = &self.self_hosted_boot_proof {
            anyhow::ensure!(
                ["https://", "http://"]
                    .iter()
                    .any(|scheme| self_hosted.base_url.starts_with(scheme)),
                "self_hosted_boot_proof.base_url must use http:// or https://, not {:?}",
                self_hosted.base_url
            );
            anyhow::ensure!(
                !self_hosted.base_url.ends_with('/'),
                "self_hosted_boot_proof.base_url must not end with '/'"
            );
            if let Some(auth) = &self_hosted.auth_header {
                anyhow::ensure!(
                    auth.len() >= MIN_SECRET_LEN,
                    "self_hosted_boot_proof.auth_header must be at least {MIN_SECRET_LEN} bytes"
                );
            } else {
                anyhow::ensure!(
                    self.stage != Stage::Prod,
                    "self_hosted_boot_proof.auth_header is required in prod stage"
                );
            }
            anyhow::ensure!(
                self_hosted.request_timeout_ms > 0 && self_hosted.max_body_bytes > 0,
                "self_hosted_boot_proof timeout and max_body_bytes must be positive"
            );
        } else {
            anyhow::ensure!(
                !self.turnkey.api_base_url.is_empty(),
                "turnkey.api_base_url must be configured unless self_hosted_boot_proof is set"
            );
            anyhow::ensure!(
                is_canonical_uuid(&self.turnkey.tvc_organization_id),
                "turnkey.tvc_organization_id must be the {} TVC application's organization, not {:?}",
                self.network,
                self.turnkey.tvc_organization_id
            );
            anyhow::ensure!(
                self.turnkey.boot_proof_api_key.is_some(),
                "turnkey.boot_proof_api_key must be configured unless self_hosted_boot_proof is set"
            );
        }
        anyhow::ensure!(
            !self.dev_api.base_url.ends_with('/'),
            "dev_api.base_url must not end with '/'"
        );
        anyhow::ensure!(
            self.enclave.max_in_flight_per_project > 0,
            "enclave.max_in_flight_per_project must be positive"
        );
        anyhow::ensure!(
            self.enclave.replay_window_secs > 0 && self.enclave.replay_max_entries > 0,
            "enclave replay window and capacity must be positive"
        );
        Ok(())
    }
}

/// A lowercase hyphenated UUID, as Turnkey writes its IDs.
pub fn is_canonical_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

#[cfg(test)]
#[path = "../tests/unit/network_configuration.rs"]
mod tests;
