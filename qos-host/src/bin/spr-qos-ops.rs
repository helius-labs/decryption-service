//! Split-custody QuorumOS Operator CLI (`spr-qos-ops`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use clap::{Parser, Subcommand};
use qos_core::protocol::msg::ProtocolMsg;
use qos_core::protocol::services::boot::Approval;
use qos_core::protocol::services::boot::manifest::v2::ManifestV2;
use qos_core::protocol::services::boot::manifest::{
    VersionedManifestEnvelope, canonical_json_hash,
};
use qos_nsm::mock::MOCK_ROOT_CERT_DER;
use qos_nsm::types::NsmResponse;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use spr_qos_host::attestation::{
    aws_nitro_root_ca_der, parse_pcr48, validate_production_manifest, verify_setup_attestation,
};
use spr_qos_host::auto_join::{AutoJoinConfig, post_control, run_auto_join};
use spr_qos_host::ceremony::{
    DEFAULT_QOS_COMMIT, ManifestBuildParams, OperatorPrivateKeyFile, OperatorPublicRecord,
    OperatorShareFile, assemble_manifest, build_manifest, generate_operator_key,
    prepare_encrypted_share, sign_manifest_approval, split_new_quorum_seed,
};
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(name = "spr-qos-ops", about = "Split-custody QuorumOS operator CLI")]
struct Cli {
    /// Use MockNsm root CA instead of real AWS Nitro Root G1 (local dev/tests only).
    #[arg(long, global = true, default_value_t = false)]
    mock_root: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Generate ONE operator's P-256 keypair (0600 private file + shareable public file).
    OperatorKeygen {
        #[arg(long)]
        alias: String,
        #[arg(long)]
        out_private: PathBuf,
        #[arg(long)]
        out_public: PathBuf,
    },
    /// Build an unsigned production `ManifestV2` JSON from `tvc_app`, Nitro `PCR0-2`, and IAM ARN.
    BuildManifest {
        #[arg(long)]
        pivot: PathBuf,
        #[arg(long)]
        pcr0: String,
        #[arg(long)]
        pcr1: String,
        #[arg(long)]
        pcr2: String,
        #[arg(long)]
        iam_role_arn: String,
        #[arg(long)]
        quorum_public_key: String,
        #[arg(long, default_value = DEFAULT_QOS_COMMIT)]
        qos_commit: String,
        #[arg(long = "operator-pub", required = true)]
        operator_pubs: Vec<PathBuf>,
        #[arg(long)]
        threshold: u32,
        #[arg(long)]
        namespace: String,
        #[arg(long)]
        nonce: u32,
        #[arg(long)]
        network: String,
        #[arg(long)]
        release_id: String,
        #[arg(long)]
        security_domain_id: String,
        #[arg(long)]
        quorum_key_id: String,
        #[arg(long)]
        quorum_key_epoch: u64,
        #[arg(long, default_value_t = 3000)]
        app_port: u16,
        #[arg(long)]
        out: PathBuf,
    },
    /// Independently inspect a `ManifestV2` and sign ONE operator's approval.
    SignManifestApproval {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        operator_key: PathBuf,
        #[arg(long)]
        out_approval: PathBuf,
    },
    /// Combine `ManifestV2` + `k` operator approvals into a validated `ManifestEnvelopeV2`.
    AssembleManifest {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long = "approval", required = true)]
        approvals: Vec<PathBuf>,
        #[arg(long)]
        out_envelope: PathBuf,
    },
    /// Cold-boot step 1: send `BootStandardRequest`, verify Nitro Root G1 setup attestation,
    /// and save it for operators to inspect independently before provisioning shares.
    BootStandard {
        #[arg(long)]
        control_url: String,
        #[arg(long, env = "QOS_HOSTD_CONTROL_AUTH_HEADER")]
        control_auth_header: Option<String>,
        #[arg(long)]
        envelope: PathBuf,
        #[arg(long)]
        pivot: PathBuf,
        #[arg(long)]
        out_setup_attestation: PathBuf,
    },
    /// Cold-boot step 2 (run independently by each operator): verify setup attestation,
    /// encrypt ONLY this operator's share, and submit `ProvisionRequest`.
    ProvisionShare {
        #[arg(long)]
        control_url: String,
        #[arg(long, env = "QOS_HOSTD_CONTROL_AUTH_HEADER")]
        control_auth_header: Option<String>,
        #[arg(long)]
        envelope: PathBuf,
        #[arg(long)]
        setup_attestation: PathBuf,
        #[arg(long)]
        operator_key: PathBuf,
        #[arg(long)]
        share: PathBuf,
    },
    /// Unattended replica scale-out or binary upgrade (`v1 -> v2`) with ZERO Shamir shares.
    JoinReplica {
        #[arg(long)]
        source_control_url: String,
        #[arg(long)]
        target_control_url: String,
        #[arg(long)]
        target_boot_proof_url: String,
        #[arg(long, env = "QOS_HOSTD_CONTROL_AUTH_HEADER")]
        control_auth_header: Option<String>,
        #[arg(long, env = "QOS_HOSTD_BOOT_PROOF_AUTH_HEADER")]
        boot_proof_auth_header: Option<String>,
        #[arg(long)]
        envelope: PathBuf,
        #[arg(long)]
        pivot: PathBuf,
        #[arg(long, default_value_t = 120)]
        provision_timeout_secs: u64,
    },
    /// DEV/REHEARSAL ONLY: split a new quorum seed on one machine.
    InitDevQuorum {
        #[arg(long)]
        i_understand_this_is_dev_only: bool,
        #[arg(long = "operator-pub", required = true)]
        operator_pubs: Vec<PathBuf>,
        #[arg(long)]
        threshold: u32,
        #[arg(long)]
        out_dir: PathBuf,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetupAttestationArtifact {
    attestation_doc_b64: String,
    setup_public_key_hex: String,
    manifest_digest_hex: String,
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))
}

fn write_secret_file(path: &Path, content: &str) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("create secret file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", path.display()))?;
    }
    file.write_all(content.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("fsync {}", path.display()))?;
    Ok(())
}

fn build_http_client(timeout: Duration) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .context("build HTTP client")
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let root_ca_der = if cli.mock_root {
        MOCK_ROOT_CERT_DER.to_vec()
    } else {
        aws_nitro_root_ca_der()
    };

    match cli.cmd {
        Cmd::OperatorKeygen {
            alias,
            out_private,
            out_public,
        } => {
            let priv_file = generate_operator_key(alias)?;
            let pub_file = OperatorPublicRecord {
                alias: priv_file.alias.clone(),
                public_key_hex: priv_file.public_key_hex.clone(),
            };
            let priv_json = Zeroizing::new(serde_json::to_string_pretty(&priv_file)?);
            write_secret_file(&out_private, &priv_json)?;
            fs::write(&out_public, serde_json::to_string_pretty(&pub_file)?)?;
            println!("Generated operator keypair for {:?}", pub_file.alias);
        }
        Cmd::BuildManifest {
            pivot,
            pcr0,
            pcr1,
            pcr2,
            iam_role_arn,
            quorum_public_key,
            qos_commit,
            operator_pubs,
            threshold,
            namespace,
            nonce,
            network,
            release_id,
            security_domain_id,
            quorum_key_id,
            quorum_key_epoch,
            app_port,
            out,
        } => {
            let operators = operator_pubs
                .iter()
                .map(|p| read_json::<OperatorPublicRecord>(p))
                .collect::<Result<Vec<_>>>()?;
            let manifest = build_manifest(ManifestBuildParams {
                pivot_bytes: fs::read(&pivot)?,
                pcr0: parse_pcr48("pcr0", &pcr0)?,
                pcr1: parse_pcr48("pcr1", &pcr1)?,
                pcr2: parse_pcr48("pcr2", &pcr2)?,
                iam_role_arn,
                aws_root_certificate_der: root_ca_der,
                qos_commit,
                namespace,
                quorum_public_key: hex::decode(quorum_public_key.trim())
                    .context("decode quorum_public_key")?,
                nonce,
                threshold,
                operators,
                network,
                release_id,
                security_domain_id,
                quorum_key_id,
                quorum_key_epoch,
                app_port,
            })?;
            fs::write(&out, serde_json::to_string_pretty(&manifest)?)?;
            println!(
                "Built ManifestV2 (nonce={nonce}) digest={} -> {}",
                hex::encode(canonical_json_hash(&manifest)),
                out.display()
            );
        }
        Cmd::SignManifestApproval {
            manifest,
            operator_key,
            out_approval,
        } => {
            let manifest: ManifestV2 = read_json(&manifest)?;
            let key: OperatorPrivateKeyFile = read_json(&operator_key)?;
            let approval = sign_manifest_approval(&manifest, &key)?;
            fs::write(&out_approval, serde_json::to_string_pretty(&approval)?)?;
            println!(
                "Signed approval as {:?} -> {}",
                approval.member.alias,
                out_approval.display()
            );
        }
        Cmd::AssembleManifest {
            manifest,
            approvals,
            out_envelope,
        } => {
            let manifest: ManifestV2 = read_json(&manifest)?;
            let parsed = approvals
                .iter()
                .map(|p| read_json::<Approval>(p))
                .collect::<Result<Vec<_>>>()?;
            let envelope = assemble_manifest(manifest, parsed)?;
            fs::write(&out_envelope, serde_json::to_string_pretty(&envelope)?)?;
            println!("Assembled ManifestEnvelopeV2 -> {}", out_envelope.display());
        }
        Cmd::BootStandard {
            control_url,
            control_auth_header,
            envelope,
            pivot,
            out_setup_attestation,
        } => {
            let envelope: VersionedManifestEnvelope = read_json(&envelope)?;
            validate_production_manifest(&envelope)?;
            let http = build_http_client(Duration::from_secs(60))?;
            let resp = post_control(
                &http,
                &control_url,
                control_auth_header.as_deref(),
                &ProtocolMsg::BootStandardRequest {
                    manifest_envelope: Box::new(envelope.clone()),
                    pivot: fs::read(&pivot)?,
                },
            )
            .await?;
            let ProtocolMsg::BootStandardResponse {
                nsm_response: NsmResponse::Attestation { document },
                ..
            } = resp
            else {
                bail!("unexpected BootStandardResponse: {resp:?}");
            };
            let setup_pub = verify_setup_attestation(&document, &envelope, &root_ca_der)?;
            let artifact = SetupAttestationArtifact {
                attestation_doc_b64: base64::engine::general_purpose::STANDARD.encode(&document),
                setup_public_key_hex: hex::encode(setup_pub.to_bytes()),
                manifest_digest_hex: hex::encode(envelope.manifest_hash()),
            };
            fs::write(
                &out_setup_attestation,
                serde_json::to_string_pretty(&artifact)?,
            )?;
            println!(
                "Verified setup attestation ({}) -> {}",
                artifact.setup_public_key_hex,
                out_setup_attestation.display()
            );
        }
        Cmd::ProvisionShare {
            control_url,
            control_auth_header,
            envelope,
            setup_attestation,
            operator_key,
            share,
        } => {
            let envelope: VersionedManifestEnvelope = read_json(&envelope)?;
            let artifact: SetupAttestationArtifact = read_json(&setup_attestation)?;
            let doc_der = base64::engine::general_purpose::STANDARD
                .decode(&artifact.attestation_doc_b64)
                .context("decode attestation_doc_b64")?;
            let key: OperatorPrivateKeyFile = read_json(&operator_key)?;
            let share_file: OperatorShareFile = read_json(&share)?;
            let (encrypted_share, approval) =
                prepare_encrypted_share(&doc_der, &envelope, &root_ca_der, &key, &share_file)?;
            let http = build_http_client(Duration::from_secs(30))?;
            let resp = post_control(
                &http,
                &control_url,
                control_auth_header.as_deref(),
                &ProtocolMsg::ProvisionRequest {
                    share: encrypted_share,
                    approval,
                },
            )
            .await?;
            let ProtocolMsg::ProvisionResponse { reconstructed } = resp else {
                bail!("unexpected ProvisionResponse: {resp:?}");
            };
            println!(
                "Share accepted for {:?}; reconstructed={reconstructed}",
                key.alias
            );
        }
        Cmd::JoinReplica {
            source_control_url,
            target_control_url,
            target_boot_proof_url,
            control_auth_header,
            boot_proof_auth_header,
            envelope,
            pivot,
            provision_timeout_secs,
        } => {
            let outcome = run_auto_join(&AutoJoinConfig {
                local_control_url: target_control_url,
                local_boot_proof_url: target_boot_proof_url,
                peer_control_urls: vec![source_control_url],
                control_auth_header,
                boot_proof_auth_header,
                manifest_path: envelope,
                pivot_path: pivot,
                expected_pcr0: None,
                expected_pcr1: None,
                expected_pcr2: None,
                expected_iam_role_arn: None,
                root_ca_der,
                provision_timeout: Duration::from_secs(provision_timeout_secs),
            })
            .await?;
            println!(
                "Join complete (already_provisioned={}, source={:?}, key={})",
                outcome.already_provisioned, outcome.source_peer, outcome.ephemeral_public_key_hex
            );
        }
        Cmd::InitDevQuorum {
            i_understand_this_is_dev_only,
            operator_pubs,
            threshold,
            out_dir,
        } => {
            ensure!(
                i_understand_this_is_dev_only,
                "refusing single-host quorum split without --i-understand-this-is-dev-only"
            );
            let operators = operator_pubs
                .iter()
                .map(|p| read_json::<OperatorPublicRecord>(p))
                .collect::<Result<Vec<_>>>()?;
            fs::create_dir_all(&out_dir)?;
            let (quorum_pub, shares) = split_new_quorum_seed(&operators, threshold)?;
            for share in &shares {
                let path = out_dir.join(format!("share-{}.json", share.alias));
                let share_json = Zeroizing::new(serde_json::to_string_pretty(share)?);
                write_secret_file(&path, &share_json)?;
            }
            println!(
                "DEV-ONLY split complete ({threshold}/{}) quorum_public_key={quorum_pub}",
                shares.len()
            );
        }
    }
    Ok(())
}
