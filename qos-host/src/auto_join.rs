//! Idempotent unattended fleet auto-join controller (`boot_key_forward -> export_key -> inject_key`).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use qos_core::protocol::msg::ProtocolMsg;
use qos_core::protocol::services::boot::manifest::VersionedManifestEnvelope;
use qos_crypto::sha_256;
use qos_nsm::types::NsmResponse;
use reqwest::header;

use crate::attestation::{
    nitro_pcr3_for_iam_role, validate_production_manifest, verify_setup_attestation,
};
use crate::server::ControlStatus;
use qos_nsm::nitro::PCR_SHA384_LEN;

#[derive(Debug, Clone)]
pub struct AutoJoinConfig {
    pub local_control_url: String,
    pub local_boot_proof_url: String,
    pub peer_control_urls: Vec<String>,
    pub control_auth_header: Option<String>,
    pub boot_proof_auth_header: Option<String>,
    pub manifest_path: PathBuf,
    pub pivot_path: PathBuf,
    pub expected_pcr0: Option<[u8; PCR_SHA384_LEN]>,
    pub expected_pcr1: Option<[u8; PCR_SHA384_LEN]>,
    pub expected_pcr2: Option<[u8; PCR_SHA384_LEN]>,
    pub expected_iam_role_arn: Option<String>,
    pub root_ca_der: Vec<u8>,
    pub provision_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct AutoJoinOutcome {
    pub already_provisioned: bool,
    pub source_peer: Option<String>,
    pub ephemeral_public_key_hex: String,
}

pub async fn run_auto_join(config: &AutoJoinConfig) -> Result<AutoJoinOutcome> {
    let manifest_raw = std::fs::read_to_string(&config.manifest_path)
        .with_context(|| format!("read manifest {}", config.manifest_path.display()))?;
    let envelope: VersionedManifestEnvelope =
        serde_json::from_str(&manifest_raw).context("parse ManifestEnvelopeV2 JSON")?;
    validate_production_manifest(&envelope)?;

    let VersionedManifestEnvelope::V2(ref env_v2) = envelope else {
        bail!("only ManifestEnvelopeV2 is supported");
    };
    if let Some(exp) = &config.expected_pcr0 {
        ensure!(
            env_v2.manifest.enclave.pcr0.as_slice() == exp.as_slice(),
            "manifest PCR0 does not match pinned --expected-pcr0"
        );
    }
    if let Some(exp) = &config.expected_pcr1 {
        ensure!(
            env_v2.manifest.enclave.pcr1.as_slice() == exp.as_slice(),
            "manifest PCR1 does not match pinned --expected-pcr1"
        );
    }
    if let Some(exp) = &config.expected_pcr2 {
        ensure!(
            env_v2.manifest.enclave.pcr2.as_slice() == exp.as_slice(),
            "manifest PCR2 does not match pinned --expected-pcr2"
        );
    }
    if let Some(role_arn) = &config.expected_iam_role_arn {
        let expected_pcr3 = nitro_pcr3_for_iam_role(role_arn);
        ensure!(
            env_v2.manifest.enclave.pcr3.as_slice() == expected_pcr3.as_slice(),
            "manifest PCR3 does not match pinned --expected-iam-role-arn ({role_arn})"
        );
    }
    let pivot_bytes = std::fs::read(&config.pivot_path)
        .with_context(|| format!("read pivot binary {}", config.pivot_path.display()))?;
    let actual_pivot_hash = sha_256(&pivot_bytes);
    let expected_pivot_hash = env_v2.manifest.pivot.hash;
    ensure!(
        actual_pivot_hash == expected_pivot_hash,
        "pivot binary SHA-256 mismatch: expected {}, got {}",
        hex::encode(expected_pivot_hash),
        hex::encode(actual_pivot_hash)
    );

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .build()
        .context("build auto-join HTTP client")?;

    let local_status = fetch_status(
        &http,
        &config.local_control_url,
        config.control_auth_header.as_deref(),
    )
    .await?;
    if local_status.provisioned {
        let proof = warm_boot_proof(
            &http,
            &config.local_boot_proof_url,
            config.boot_proof_auth_header.as_deref(),
        )
        .await?;
        return Ok(AutoJoinOutcome {
            already_provisioned: true,
            source_peer: None,
            ephemeral_public_key_hex: proof,
        });
    }

    ensure!(
        !config.peer_control_urls.is_empty(),
        "no peer_control_urls provided for unattended auto-join"
    );

    let mut selected_peer: Option<String> = None;
    for peer in &config.peer_control_urls {
        let peer_trimmed = peer.trim_end_matches('/');
        if peer_trimmed == config.local_control_url.trim_end_matches('/') {
            continue;
        }
        match fetch_status(&http, peer_trimmed, config.control_auth_header.as_deref()).await {
            Ok(status) if status.provisioned => {
                selected_peer = Some(peer_trimmed.to_owned());
                break;
            }
            Ok(status) => {
                tracing::info!(peer = peer_trimmed, phase = %status.phase, "skipping unprovisioned peer");
            }
            Err(error) => {
                tracing::warn!(peer = peer_trimmed, %error, "skipping unreachable peer");
            }
        }
    }
    let source_peer = selected_peer.context(
        "no healthy QuorumKeyProvisioned peer found; if the entire fleet is down, run the Shamir cold-boot runbook",
    )?;

    let boot_resp = post_control(
        &http,
        &config.local_control_url,
        config.control_auth_header.as_deref(),
        &ProtocolMsg::BootKeyForwardRequest {
            manifest_envelope: Box::new(envelope.clone()),
            pivot: pivot_bytes,
        },
    )
    .await
    .context("local BootKeyForwardRequest failed")?;
    let target_attestation_doc = match boot_resp {
        ProtocolMsg::BootKeyForwardResponse {
            nsm_response: NsmResponse::Attestation { document },
            ..
        } => document,
        other => bail!("unexpected BootKeyForwardResponse: {other:?}"),
    };
    let _setup_key =
        verify_setup_attestation(&target_attestation_doc, &envelope, &config.root_ca_der)
            .context("local enclave setup attestation failed verification before key-forward")?;

    let export_resp = post_control(
        &http,
        &source_peer,
        config.control_auth_header.as_deref(),
        &ProtocolMsg::ExportKeyRequest {
            manifest_envelope: Box::new(envelope),
            cose_sign1_attestation_doc: target_attestation_doc,
        },
    )
    .await
    .with_context(|| format!("ExportKeyRequest to peer {source_peer} failed"))?;
    let (encrypted_quorum_key, signature) = match export_resp {
        ProtocolMsg::ExportKeyResponse {
            encrypted_quorum_key,
            signature,
        } => (encrypted_quorum_key, signature),
        other => bail!("unexpected ExportKeyResponse from {source_peer}: {other:?}"),
    };

    let inject_resp = post_control(
        &http,
        &config.local_control_url,
        config.control_auth_header.as_deref(),
        &ProtocolMsg::InjectKeyRequest {
            encrypted_quorum_key,
            signature,
        },
    )
    .await
    .context("local InjectKeyRequest failed")?;
    ensure!(
        matches!(inject_resp, ProtocolMsg::InjectKeyResponse),
        "unexpected InjectKeyResponse: {inject_resp:?}"
    );

    let deadline = tokio::time::Instant::now() + config.provision_timeout;
    loop {
        let st = fetch_status(
            &http,
            &config.local_control_url,
            config.control_auth_header.as_deref(),
        )
        .await?;
        if st.provisioned {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "timed out waiting for QuorumKeyProvisioned (last phase: {})",
                st.phase
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let ephemeral_key = warm_boot_proof(
        &http,
        &config.local_boot_proof_url,
        config.boot_proof_auth_header.as_deref(),
    )
    .await?;

    Ok(AutoJoinOutcome {
        already_provisioned: false,
        source_peer: Some(source_peer),
        ephemeral_public_key_hex: ephemeral_key,
    })
}

async fn fetch_status(
    http: &reqwest::Client,
    control_url: &str,
    auth: Option<&str>,
) -> Result<ControlStatus> {
    let url = format!("{}/control/status", control_url.trim_end_matches('/'));
    let mut req = http.get(&url);
    if let Some(a) = auth {
        req = req.header(header::AUTHORIZATION, a);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()
        .with_context(|| format!("GET {url} returned error status"))?;
    resp.json().await.context("parse ControlStatus JSON")
}

/// Sends a `ProtocolMsg` to `{control_url}/control/message` with optional bearer auth.
pub async fn post_control(
    http: &reqwest::Client,
    control_url: &str,
    auth: Option<&str>,
    msg: &ProtocolMsg,
) -> Result<ProtocolMsg> {
    let url = format!("{}/control/message", control_url.trim_end_matches('/'));
    let mut req = http.post(&url).json(msg);
    if let Some(a) = auth {
        req = req.header(header::AUTHORIZATION, a);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("POST {url}"))?
        .error_for_status()
        .with_context(|| format!("POST {url} returned error status"))?;
    resp.json().await.context("parse ProtocolMsg JSON response")
}

async fn warm_boot_proof(
    http: &reqwest::Client,
    boot_proof_url: &str,
    auth: Option<&str>,
) -> Result<String> {
    let url = format!(
        "{}/internal/boot-proof",
        boot_proof_url.trim_end_matches('/')
    );
    let mut req = http.get(&url);
    if let Some(a) = auth {
        req = req.header(header::AUTHORIZATION, a);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()
        .with_context(|| format!("GET {url} returned error status"))?;
    let proof: crate::attestation::WireBootProof =
        resp.json().await.context("parse WireBootProof JSON")?;
    Ok(proof.ephemeral_public_key_hex)
}
