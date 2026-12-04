//! The `tvc` CLI, and Turnkey API queries through `turnkey_client`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize};
use tokio::runtime::{Builder, Runtime};
use turnkey_client::generated::external::data::v1::TvcDeployment;
use turnkey_client::generated::{GetTvcAppRequest, GetTvcDeploymentRequest};
use turnkey_client::{TurnkeyClient, TurnkeyP256ApiKey};
use xshell::{cmd, Cmd, Shell};

use crate::config::read_json;

const TVC_API: &str = "https://api.turnkey.com";

/// `tvc` that never prompts and reports as JSON lines.
pub(crate) fn tvc<'a>(sh: &'a Shell, args: &[&str]) -> Cmd<'a> {
    cmd!(sh, "tvc --non-interactive --message-format json {args...}")
}

/// Runs `tvc` and decodes the last line it prints, which on failure is its error.
pub(crate) fn tvc_json<T: DeserializeOwned>(args: &[&str]) -> Result<T> {
    let sh = Shell::new()?;
    let output = tvc(&sh, args).ignore_status().output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let last = stdout.trim().lines().last().unwrap_or_default();
    ensure!(
        output.status.success(),
        "tvc {} failed: {last}{}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(last).context("decode TVC response")
}

/// The Turnkey login `tvc` uses: its environment variables, or else its `tvc login` profile.
pub(crate) struct Credentials {
    pub(crate) organization_id: String,
    client: TurnkeyClient<TurnkeyP256ApiKey>,
    runtime: Runtime,
}

impl Credentials {
    pub(crate) fn new(
        organization_id: String,
        api_base_url: &str,
        public_key: &str,
        private_key: &str,
    ) -> Result<Self> {
        let api_key = TurnkeyP256ApiKey::from_strings(private_key.trim(), Some(public_key.trim()))
            .context("load Turnkey API key")?;
        Ok(Self {
            organization_id,
            client: TurnkeyClient::builder()
                .api_key(api_key)
                .base_url(api_base_url)
                .build()?,
            runtime: Builder::new_current_thread().enable_all().build()?,
        })
    }

    pub(crate) fn load() -> Result<Self> {
        match ["TVC_ORG_ID", "TVC_API_KEY_PUBLIC", "TVC_API_KEY_PRIVATE"]
            .map(|name| env::var(name).ok().filter(|value| !value.is_empty()))
        {
            [Some(organization_id), Some(public_key), Some(private_key)] => {
                Self::new(organization_id, TVC_API, &public_key, &private_key)
            }
            [None, None, None] => Self::profile(
                &env::home_dir()
                    .context("cannot find home directory")?
                    .join(".config/turnkey"),
            ),
            _ => anyhow::bail!(
                "set all of TVC_ORG_ID, TVC_API_KEY_PUBLIC, and TVC_API_KEY_PRIVATE, or none"
            ),
        }
    }

    /// The active organization of `tvc.config.toml` in `config_dir`.
    pub(crate) fn profile(config_dir: &Path) -> Result<Self> {
        #[derive(Deserialize)]
        struct Config {
            active_org: String,
            orgs: toml::Table,
        }
        #[derive(Deserialize)]
        struct Org {
            id: String,
            api_key_path: PathBuf,
            api_base_url: Option<String>,
        }
        #[derive(Deserialize)]
        struct ApiKey {
            public_key: String,
            private_key: String,
        }

        let config = fs::read_to_string(config_dir.join("tvc.config.toml")).context(
            "read TVC login; run tvc login or set the TVC API key environment variables",
        )?;
        let mut config: Config = toml::from_str(&config).context("parse TVC login config")?;
        let org: Org = config
            .orgs
            .remove(&config.active_org)
            .context("missing active TVC profile")?
            .try_into()
            .context("parse active TVC profile")?;
        let key: ApiKey = read_json(&org.api_key_path)?;
        Self::new(
            org.id,
            org.api_base_url.as_deref().unwrap_or(TVC_API),
            &key.public_key,
            &key.private_key,
        )
    }

    /// The deployment as Turnkey stores it, manifest included.
    pub(crate) fn deployment(&self, deploy_id: &str) -> Result<TvcDeployment> {
        let request = GetTvcDeploymentRequest {
            organization_id: self.organization_id.clone(),
            deployment_id: deploy_id.to_owned(),
        };
        self.runtime
            .block_on(self.client.get_tvc_deployment(request))?
            .tvc_deployment
            .context("Turnkey returned no deployment")
    }

    pub(crate) fn live_deployment_id(&self, app_id: &str) -> Result<Option<String>> {
        let request = GetTvcAppRequest {
            organization_id: self.organization_id.clone(),
            tvc_app_id: app_id.to_owned(),
        };
        let app = self
            .runtime
            .block_on(self.client.get_tvc_app(request))?
            .tvc_app
            .context("configured app is absent from the active TVC organization")?;
        Ok(app.live_deployment_id.filter(|id| !id.is_empty()))
    }
}
