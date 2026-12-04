use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use spr_decryption_wire::encoding::{decode_lower_hex, encode_lower_hex};
use toml_edit::DocumentMut;
use zeroize::Zeroizing;

use crate::config::read_json;

const HTTP_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

/// Runs a command without stdin and returns its stdout.
pub(crate) fn capture(command: &mut Command) -> Result<Vec<u8>> {
    let output = command
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("run {:?}", command.get_program()))?;
    if !output.status.success() {
        let details = if output.stderr.is_empty() {
            &output.stdout
        } else {
            &output.stderr
        };
        anyhow::bail!(
            "{:?} failed: {}",
            command.get_program(),
            String::from_utf8_lossy(details).trim()
        );
    }
    Ok(output.stdout)
}

/// Runs a command on the operator's terminal, so it can prompt and show its progress.
pub(crate) fn run(command: &mut Command) -> Result<()> {
    let status = command
        .status()
        .with_context(|| format!("run {:?}", command.get_program()))?;
    ensure!(
        status.success(),
        "{:?} failed ({status})",
        command.get_program()
    );
    Ok(())
}

/// `tvc` that never prompts and reports as JSON lines.
pub(crate) fn tvc(args: &[&str]) -> Command {
    let mut command = Command::new("tvc");
    command.args(["--non-interactive", "--message-format", "json"]);
    command.args(args);
    command
}

pub(crate) fn last_line(output: &[u8]) -> &[u8] {
    output
        .trim_ascii_end()
        .rsplit(|&b| b == b'\n')
        .next()
        .unwrap_or_default()
}

/// Runs `tvc` and decodes the last line it prints.
pub(crate) fn tvc_json<T: DeserializeOwned>(args: &[&str]) -> Result<T> {
    serde_json::from_slice(last_line(&capture(&mut tvc(args))?)).context("decode TVC response")
}

const TVC_API: &str = "https://api.turnkey.com";

#[derive(Deserialize)]
struct ApiKey {
    public_key: String,
    private_key: String,
}

pub(crate) struct Credentials {
    pub(crate) organization_id: String,
    pub(crate) api_base_url: String,
    pub(crate) public_key: String,
    pub(crate) private_key: Zeroizing<String>,
}

impl Credentials {
    pub(crate) fn load() -> Result<Self> {
        match ["TVC_ORG_ID", "TVC_API_KEY_PUBLIC", "TVC_API_KEY_PRIVATE"]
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
            _ => anyhow::bail!(
                "set all of TVC_ORG_ID, TVC_API_KEY_PUBLIC, and TVC_API_KEY_PRIVATE, or none"
            ),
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
            .timeout(HTTP_TIMEOUT)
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
            .take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut bytes)
            .context("read Turnkey API response")?;
        ensure!(
            bytes.len() as u64 <= MAX_RESPONSE_BYTES,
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
