//! The `tvc` CLI and the one Turnkey API query it has no command for.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;
use turnkey_api_key_stamper::{Stamp, TurnkeyP256ApiKey};
use xshell::{cmd, Cmd, Shell};

use crate::config::read_json;

const TVC_API: &str = "https://api.turnkey.com";
const HTTP_TIMEOUT: Duration = Duration::from_secs(60);

/// `tvc` that never prompts and reports as JSON lines.
pub(crate) fn tvc<'a>(sh: &'a Shell, args: &[&str]) -> Cmd<'a> {
    cmd!(sh, "tvc --non-interactive --message-format json {args...}")
}

/// Runs `tvc` and decodes the last line it prints.
pub(crate) fn tvc_json<T: DeserializeOwned>(args: &[&str]) -> Result<T> {
    let sh = Shell::new()?;
    let output = tvc(&sh, args).read()?;
    serde_json::from_str(output.lines().last().unwrap_or_default()).context("decode TVC response")
}

/// The Turnkey login `tvc` uses: its environment variables, or else its `tvc login` profile.
pub(crate) struct Credentials {
    pub(crate) organization_id: String,
    pub(crate) api_base_url: String,
    pub(crate) api_key: TurnkeyP256ApiKey,
}

impl Credentials {
    pub(crate) fn new(
        organization_id: String,
        api_base_url: String,
        public_key: &str,
        private_key: &str,
    ) -> Result<Self> {
        let api_key = TurnkeyP256ApiKey::from_strings(private_key.trim(), Some(public_key.trim()))
            .context("load Turnkey API key")?;
        Ok(Self {
            organization_id,
            api_base_url,
            api_key,
        })
    }

    pub(crate) fn load() -> Result<Self> {
        match ["TVC_ORG_ID", "TVC_API_KEY_PUBLIC", "TVC_API_KEY_PRIVATE"]
            .map(|name| env::var(name).ok().filter(|value| !value.is_empty()))
        {
            [Some(organization_id), Some(public_key), Some(private_key)] => {
                Self::new(organization_id, TVC_API.into(), &public_key, &private_key)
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
            org.api_base_url.unwrap_or_else(|| TVC_API.into()),
            &key.public_key,
            &key.private_key,
        )
    }

    /// The deployment as Turnkey stores it, manifest included.
    pub(crate) fn get_tvc_deployment<T: DeserializeOwned>(&self, deploy_id: &str) -> Result<T> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Response<T> {
            tvc_deployment: Option<T>,
        }

        let body = json!({
            "organizationId": self.organization_id,
            "deploymentId": deploy_id,
        })
        .to_string();
        let stamp = self
            .api_key
            .stamp(body.as_bytes())
            .context("sign Turnkey API request")?;
        let url = format!(
            "{}/public/v1/query/get_tvc_deployment",
            self.api_base_url.trim_end_matches('/')
        );
        let response = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(HTTP_TIMEOUT)
            .build()
            .context("build Turnkey HTTP client")?
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(stamp.name, stamp.value)
            .body(body)
            .send()
            .with_context(|| format!("POST {url}"))?;
        let status = response.status();
        let text = response.text().context("read Turnkey API response")?;
        ensure!(
            status.is_success(),
            "Turnkey API returned {status}: {}",
            text.trim()
        );
        serde_json::from_str::<Response<T>>(&text)
            .context("decode Turnkey get_tvc_deployment response")?
            .tvc_deployment
            .context("Turnkey returned no deployment")
    }
}
