use std::env;
use std::fs;
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use spr_decryption_wire::encoding::{decode_lower_hex, encode_lower_hex};
use toml_edit::DocumentMut;
use wait_timeout::ChildExt;
use zeroize::Zeroizing;

use crate::config::read_json;

const CHECK_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CHECK_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) fn wait_for_check(child: &mut Child, timeout: Duration) -> Result<ExitStatus> {
    let status = child.wait_timeout(timeout);
    if let Ok(Some(status)) = status {
        return Ok(status);
    }
    child.kill().context("stop release check")?;
    child.wait().context("reap release check")?;
    status.context("wait for release check")?;
    anyhow::bail!("release check timed out after {timeout:?}")
}

pub(crate) fn capture(command: &mut Command) -> Result<Vec<u8>> {
    let output = command
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("run {}", command.get_program().to_string_lossy()))?;
    if !output.status.success() {
        let details = if output.stderr.is_empty() {
            &output.stdout
        } else {
            &output.stderr
        };
        anyhow::bail!(
            "{} failed: {}",
            command.get_program().to_string_lossy(),
            String::from_utf8_lossy(details).trim()
        );
    }
    Ok(output.stdout)
}

pub(crate) fn run(command: &mut Command) -> Result<()> {
    let mut child = command
        .spawn()
        .with_context(|| format!("run {:?}", command.get_program()))?;
    let status = wait_for_check(&mut child, CHECK_TIMEOUT)
        .with_context(|| format!("run {:?}", command.get_program()))?;
    ensure!(
        status.success(),
        "{:?} failed ({status})",
        command.get_program()
    );
    Ok(())
}

/// Runs a long-lived or interactive subprocess (e.g., interactive `tvc deploy approve`
/// or local reproducible `docker build`) with inherited stdio and no 60s kill timeout.
pub(crate) fn run_interactive(command: &mut Command) -> Result<()> {
    let status = command
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("run {:?}", command.get_program()))?;
    ensure!(
        status.success(),
        "{:?} failed ({status})",
        command.get_program()
    );
    Ok(())
}

pub(crate) fn capture_check(command: &mut Command) -> Result<Vec<u8>> {
    let mut stdout = tempfile::tempfile()?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .spawn()
        .with_context(|| format!("run {:?}", command.get_program()))?;
    let status = wait_for_check(&mut child, CHECK_TIMEOUT)
        .with_context(|| format!("run {:?}", command.get_program()))?;
    stdout.rewind()?;
    let mut output = Vec::new();
    stdout
        .take(MAX_CHECK_OUTPUT_BYTES + 1)
        .read_to_end(&mut output)?;
    ensure!(
        output.len() as u64 <= MAX_CHECK_OUTPUT_BYTES,
        "release check output exceeds 4 MiB"
    );
    ensure!(
        status.success(),
        "{:?} failed ({status}): {}",
        command.get_program(),
        String::from_utf8_lossy(&output).trim(),
    );
    Ok(output)
}

pub(crate) fn tvc(args: &[&str]) -> Command {
    let mut command = Command::new("tvc");
    command.args(args);
    command
}

pub(crate) fn tvc_non_interactive(args: &[&str]) -> Command {
    let mut command = Command::new("tvc");
    command.arg("--non-interactive");
    command.args(args);
    command
}

pub(crate) fn tvc_non_interactive_json(args: &[&str]) -> Command {
    let mut command = Command::new("tvc");
    command.args(["--non-interactive", "--message-format", "json"]);
    command.args(args);
    command
}

pub(crate) fn tvc_json<T: DeserializeOwned>(
    command: &mut Command,
    output: fn(&mut Command) -> Result<Vec<u8>>,
) -> Result<T> {
    let json = output(command)?;
    let line = json
        .trim_ascii_end()
        .rsplit(|&b| b == b'\n')
        .next()
        .context("empty TVC response")?;
    serde_json::from_slice(line).context("decode TVC response")
}

const TVC_ORG: &str = "TVC_ORG_ID";
const TVC_PUBLIC: &str = "TVC_API_KEY_PUBLIC";
const TVC_PRIVATE: &str = "TVC_API_KEY_PRIVATE";
const TVC_API: &str = "https://api.turnkey.com";

#[derive(Deserialize)]
struct ApiKey {
    public_key: String,
    private_key: String,
}

pub(crate) struct Credentials {
    pub(crate) organization_id: String,
    api_base_url: String,
    public_key: String,
    private_key: Zeroizing<String>,
}

impl Credentials {
    pub(crate) fn load() -> Result<Self> {
        match [TVC_ORG, TVC_PUBLIC, TVC_PRIVATE]
            .map(|name| env::var(name).ok().filter(|value| !value.is_empty()))
        {
            [Some(organization_id), Some(public_key), Some(private_key)] => Ok(Self {
                organization_id,
                api_base_url: TVC_API.into(),
                public_key,
                private_key: Zeroizing::new(private_key),
            }),
            [None, None, None] => Self::profile(
                &env::home_dir()
                    .context("cannot find home directory")?
                    .join(".config/turnkey"),
            ),
            _ => anyhow::bail!("set all of {TVC_ORG}, {TVC_PUBLIC}, and {TVC_PRIVATE}, or none"),
        }
    }

    pub(crate) fn profile(config_dir: &Path) -> Result<Self> {
        let config = fs::read_to_string(config_dir.join("tvc.config.toml"))
            .context("read TVC login; run tvc login or set the TVC API key environment variables")?
            .parse::<DocumentMut>()
            .context("parse TVC login config")?;
        let name = config
            .get("active_org")
            .and_then(|item| item.as_str())
            .context("missing active_org")?;
        let profile = config
            .get("orgs")
            .and_then(|orgs| orgs.get(name))
            .context("missing active TVC profile")?;
        let field = |key| profile.get(key).and_then(|item| item.as_str());
        let organization_id = field("id")
            .context("missing TVC organization ID")?
            .to_owned();
        let path = PathBuf::from(field("api_key_path").context("missing TVC API key path")?);
        let ApiKey {
            public_key,
            private_key,
        } = read_json(&path)?;
        Ok(Self {
            organization_id,
            api_base_url: field("api_base_url").unwrap_or(TVC_API).to_owned(),
            public_key,
            private_key: Zeroizing::new(private_key),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_endpoint(
        organization_id: String,
        api_base_url: String,
        public_key: String,
        private_key: String,
    ) -> Self {
        Self {
            organization_id,
            api_base_url,
            public_key,
            private_key: Zeroizing::new(private_key),
        }
    }

    pub(crate) fn get_tvc_deployment<T: DeserializeOwned>(&self, deploy_id: &str) -> Result<T> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct GetTvcDeploymentRequest<'a> {
            organization_id: &'a str,
            deployment_id: &'a str,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct GetTvcDeploymentResponse<T> {
            tvc_deployment: Option<T>,
        }

        let body = serde_json::to_string(&GetTvcDeploymentRequest {
            organization_id: &self.organization_id,
            deployment_id: deploy_id,
        })?;
        let stamp = self.stamp(body.as_bytes())?;
        let url = format!(
            "{}/public/v1/query/get_tvc_deployment",
            self.api_base_url.trim_end_matches('/')
        );
        let client = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(CHECK_TIMEOUT)
            .build()
            .context("build Turnkey HTTP client")?;
        let response = client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("X-Stamp", stamp)
            .body(body)
            .send()
            .with_context(|| format!("POST {url}"))?;
        let status = response.status();
        let mut bytes = Vec::new();
        response
            .take(MAX_CHECK_OUTPUT_BYTES + 1)
            .read_to_end(&mut bytes)
            .context("read Turnkey API response")?;
        ensure!(
            bytes.len() as u64 <= MAX_CHECK_OUTPUT_BYTES,
            "Turnkey API response exceeds 4 MiB"
        );
        ensure!(
            status.is_success(),
            "Turnkey API returned {status}: {}",
            String::from_utf8_lossy(&bytes).trim()
        );
        let parsed: GetTvcDeploymentResponse<T> =
            serde_json::from_slice(&bytes).context("decode Turnkey get_tvc_deployment response")?;
        parsed
            .tvc_deployment
            .context("Turnkey returned no deployment")
    }

    fn stamp(&self, message: &[u8]) -> Result<String> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct TurnkeyStamp<'a> {
            public_key: &'a str,
            scheme: &'static str,
            signature: String,
        }

        let raw = Zeroizing::new(
            decode_lower_hex(&self.private_key.trim().to_ascii_lowercase())
                .context("decode Turnkey API private key hex")?,
        );
        let signing_key = SigningKey::from_slice(raw.as_ref())
            .map_err(|_| anyhow::anyhow!("invalid Turnkey API P-256 private key"))?;
        let derived_public = encode_lower_hex(
            signing_key
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes(),
        );
        let expected_public = self.public_key.trim().to_ascii_lowercase();
        ensure!(
            derived_public == expected_public,
            "Turnkey API public key does not match private key"
        );
        let signature: Signature = signing_key.sign(message);
        let signature = signature.normalize_s().unwrap_or(signature);
        let stamp_json = serde_json::to_vec(&TurnkeyStamp {
            public_key: self.public_key.trim(),
            scheme: "SIGNATURE_SCHEME_TK_API_P256",
            signature: encode_lower_hex(signature.to_der().as_bytes()),
        })?;
        Ok(URL_SAFE_NO_PAD.encode(stamp_json))
    }
}
