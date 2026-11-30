//! Split-custody operator ceremony primitives for self-hosted QuorumOS.
//!
//! In production, no single machine holds all operator P-256 keys or Shamir shares:
//! 1. Each operator independently runs `generate_operator_key` on their own host/HSM
//!    and publishes only their `OperatorPublicRecord`.
//! 2. Build/CI produces an unsigned `ManifestV2` (`build_manifest`).
//! 3. Each operator independently verifies the pivot SHA-256 + PCR0-3 and signs
//!    only their own `Approval` (`sign_manifest_approval`).
//! 4. Anyone assembles the `k` approvals (`assemble_manifest`), which checks every
//!    signature and all production manifest invariants.
//! 5. During cold boot (`boot_standard`), each operator independently verifies the
//!    target enclave's AWS Nitro Root G1 setup attestation (`prepare_encrypted_share`)
//!    before encrypting & submitting ONLY their own Shamir share.

use anyhow::{Context, Result, ensure};
use qos_core::protocol::services::boot::manifest::v2::{
    ManifestEnvelopeV2, ManifestV2, PivotConfigV2,
};
use qos_core::protocol::services::boot::manifest::{
    ManifestVersion, VersionedManifestEnvelope, canonical_json_hash,
};
use qos_core::protocol::services::boot::{
    Approval, BridgeConfig, ManifestSet, Namespace, NitroConfig, PivotEnv, QuorumMember,
    RestartPolicy, ShareSet,
};
use qos_crypto::{sha_256, shamir};
use qos_nsm::nitro::PCR_SHA384_LEN;
use qos_p256::{MASTER_SEED_LEN, P256Pair, P256Public};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use spr_tvc_wire::constants::QOS_P256_PUBLIC_LEN;
use zeroize::Zeroizing;

use crate::attestation::{
    nitro_pcr3_for_iam_role, validate_production_manifest, verify_setup_attestation,
};

pub const DEFAULT_QOS_COMMIT: &str = "d5ba738afca275c447f39dc261e1be6e3b80328f";

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorPrivateKeyFile {
    pub alias: String,
    pub seed_hex: Zeroizing<String>,
    pub public_key_hex: String,
}

impl std::fmt::Debug for OperatorPrivateKeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorPrivateKeyFile")
            .field("alias", &self.alias)
            .field("seed_hex", &"<redacted>")
            .field("public_key_hex", &self.public_key_hex)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorPublicRecord {
    pub alias: String,
    pub public_key_hex: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorShareFile {
    pub alias: String,
    pub quorum_public_key_hex: String,
    pub threshold: u32,
    pub total_shares: u32,
    pub share_hex: Zeroizing<String>,
}

impl std::fmt::Debug for OperatorShareFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorShareFile")
            .field("alias", &self.alias)
            .field("quorum_public_key_hex", &self.quorum_public_key_hex)
            .field("threshold", &self.threshold)
            .field("total_shares", &self.total_shares)
            .field("share_hex", &"<redacted>")
            .finish()
    }
}

/// Parameters for building an unsigned production `ManifestV2`.
#[derive(Debug, Clone)]
pub struct ManifestBuildParams {
    pub pivot_bytes: Vec<u8>,
    pub pcr0: [u8; PCR_SHA384_LEN],
    pub pcr1: [u8; PCR_SHA384_LEN],
    pub pcr2: [u8; PCR_SHA384_LEN],
    pub iam_role_arn: String,
    pub aws_root_certificate_der: Vec<u8>,
    pub qos_commit: String,
    pub namespace: String,
    pub quorum_public_key: Vec<u8>,
    pub nonce: u32,
    pub threshold: u32,
    pub operators: Vec<OperatorPublicRecord>,
    pub network: String,
    pub release_id: String,
    pub security_domain_id: String,
    pub quorum_key_id: String,
    pub quorum_key_epoch: u64,
    pub app_port: u16,
}

/// Generate a single operator's P-256 keypair (split custody).
pub fn generate_operator_key(alias: String) -> Result<OperatorPrivateKeyFile> {
    ensure!(!alias.trim().is_empty(), "operator alias must not be empty");
    let mut seed = Zeroizing::new([0u8; MASTER_SEED_LEN]);
    rand::thread_rng().fill_bytes(&mut *seed);
    let pair = P256Pair::from_master_seed(&seed)
        .map_err(|e| anyhow::anyhow!("derive operator P256Pair: {e:?}"))?;
    Ok(OperatorPrivateKeyFile {
        alias,
        seed_hex: Zeroizing::new(hex::encode(*seed)),
        public_key_hex: hex::encode(pair.public_key().to_bytes()),
    })
}

/// Split a newly generated 32-byte quorum master seed into `total` Shamir shares
/// with threshold `threshold`, returning the 130-byte quorum public key hex and one
/// share file per operator. Intended for an offline/air-gapped ceremony or dev bootstrap.
pub fn split_new_quorum_seed(
    operators: &[OperatorPublicRecord],
    threshold: u32,
) -> Result<(String, Vec<OperatorShareFile>)> {
    let total = u32::try_from(operators.len()).context("too many operators")?;
    ensure!(
        threshold >= 2 && threshold <= total,
        "threshold ({threshold}) must satisfy 2 <= threshold <= total ({total})"
    );
    let mut master_seed = Zeroizing::new([0u8; MASTER_SEED_LEN]);
    rand::thread_rng().fill_bytes(&mut *master_seed);
    let quorum_kp = P256Pair::from_master_seed(&master_seed)
        .map_err(|e| anyhow::anyhow!("derive quorum P256Pair: {e:?}"))?;
    let quorum_pub_hex = hex::encode(quorum_kp.public_key().to_bytes());
    let raw_shares = shamir::shares_generate(
        master_seed.as_slice(),
        operators.len(),
        usize::try_from(threshold).context("threshold fits usize")?,
    )
    .map_err(|e| anyhow::anyhow!("Shamir split failed: {e:?}"))?;
    let files = operators
        .iter()
        .zip(raw_shares)
        .map(|(op, share)| OperatorShareFile {
            alias: op.alias.clone(),
            quorum_public_key_hex: quorum_pub_hex.clone(),
            threshold,
            total_shares: total,
            share_hex: Zeroizing::new(hex::encode(share.as_slice())),
        })
        .collect();
    Ok((quorum_pub_hex, files))
}

/// Build an unsigned production `ManifestV2` for `spr-tvc-decryption-service`.
pub fn build_manifest(params: ManifestBuildParams) -> Result<ManifestV2> {
    let total = u32::try_from(params.operators.len()).context("too many operators")?;
    ensure!(
        params.threshold >= 2 && params.threshold <= total,
        "invalid threshold {} for {} operators (production requires threshold >= 2)",
        params.threshold,
        total
    );
    ensure!(
        !params.namespace.trim().is_empty(),
        "namespace must be non-empty"
    );
    ensure!(
        matches!(params.network.as_str(), "devnet" | "mainnet"),
        "network must be devnet or mainnet, got {:?}",
        params.network
    );
    ensure!(
        params.security_domain_id.len() == 64
            && params
                .security_domain_id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "security_domain_id must be 64 lowercase hex characters, got {:?}",
        params.security_domain_id
    );
    ensure!(
        !params.release_id.trim().is_empty(),
        "release_id must be non-empty"
    );
    ensure!(
        !params.quorum_key_id.trim().is_empty(),
        "quorum_key_id must be non-empty"
    );
    ensure!(
        params.quorum_key_epoch >= 1,
        "quorum_key_epoch must be >= 1, got {}",
        params.quorum_key_epoch
    );
    ensure!(
        params.iam_role_arn.starts_with("arn:"),
        "iam_role_arn must be an AWS IAM role ARN starting with \"arn:\", got {:?}",
        params.iam_role_arn
    );
    ensure!(
        params.quorum_public_key.len() == QOS_P256_PUBLIC_LEN,
        "quorum_public_key must be {QOS_P256_PUBLIC_LEN} bytes, got {}",
        params.quorum_public_key.len()
    );
    let pcr3 = nitro_pcr3_for_iam_role(&params.iam_role_arn);
    let pivot_hash = sha_256(&params.pivot_bytes);

    let members: Vec<QuorumMember> = params
        .operators
        .iter()
        .map(|op| {
            let pub_key = hex::decode(&op.public_key_hex)
                .with_context(|| format!("decode public_key_hex for {}", op.alias))?;
            P256Public::from_bytes(&pub_key)
                .map_err(|e| anyhow::anyhow!("invalid P-256 public key for {}: {e:?}", op.alias))?;
            Ok(QuorumMember {
                alias: op.alias.clone(),
                pub_key,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let manifest_set = ManifestSet {
        threshold: params.threshold,
        members: members.clone(),
    };
    let share_set = ShareSet {
        threshold: params.threshold,
        members,
    };

    let args = vec![
        "--host".to_owned(),
        "127.0.0.1".to_owned(),
        "--port".to_owned(),
        params.app_port.to_string(),
        "--network".to_owned(),
        params.network,
        "--security-domain-id".to_owned(),
        params.security_domain_id,
        "--release-id".to_owned(),
        params.release_id,
        "--quorum-key-id".to_owned(),
        params.quorum_key_id,
        "--quorum-key-epoch".to_owned(),
        params.quorum_key_epoch.to_string(),
    ];

    Ok(ManifestV2 {
        version: ManifestVersion::V2,
        namespace: Namespace {
            name: params.namespace,
            quorum_key: params.quorum_public_key,
            nonce: params.nonce,
        },
        pivot: PivotConfigV2 {
            hash: pivot_hash,
            restart: RestartPolicy::Always,
            bridge_config: vec![BridgeConfig::Server {
                port: params.app_port,
                host: "0.0.0.0".to_owned(),
            }],
            debug_mode: false,
            args,
            env: PivotEnv::default(),
        },
        manifest_set,
        share_set,
        enclave: NitroConfig {
            pcr0: params.pcr0.to_vec(),
            pcr1: params.pcr1.to_vec(),
            pcr2: params.pcr2.to_vec(),
            pcr3: pcr3.to_vec(),
            aws_root_certificate: params.aws_root_certificate_der,
            qos_commit: params.qos_commit,
        },
        dns: None,
    })
}

/// Sign a single operator's `Approval` over a `ManifestV2`.
pub fn sign_manifest_approval(
    manifest: &ManifestV2,
    operator_key: &OperatorPrivateKeyFile,
) -> Result<Approval> {
    let pair = load_operator_pair(operator_key)?;
    let manifest_hash = canonical_json_hash(manifest);
    let signature = pair
        .sign(&manifest_hash)
        .map_err(|e| anyhow::anyhow!("sign manifest hash: {e:?}"))?;
    Ok(Approval {
        signature,
        member: QuorumMember {
            alias: operator_key.alias.clone(),
            pub_key: pair.public_key().to_bytes(),
        },
    })
}

/// Assemble a `VersionedManifestEnvelope::V2` from `ManifestV2` and `k` independent
/// operator approvals, verifying every signature and production manifest invariant.
pub fn assemble_manifest(
    manifest: ManifestV2,
    approvals: Vec<Approval>,
) -> Result<VersionedManifestEnvelope> {
    let envelope = VersionedManifestEnvelope::V2(ManifestEnvelopeV2 {
        manifest,
        manifest_set_approvals: approvals,
        share_set_approvals: vec![],
    });
    validate_production_manifest(&envelope)?;
    Ok(envelope)
}

/// Independent operator share provisioning step:
/// Verifies the target enclave's setup attestation against `root_ca_der` +
/// `ManifestEnvelopeV2` (zero trust in host!), encrypts ONLY this operator's
/// Shamir share to the verified setup ephemeral key, and signs this operator's
/// `Approval` for `ProvisionRequest`.
pub fn prepare_encrypted_share(
    setup_attestation_doc_der: &[u8],
    envelope: &VersionedManifestEnvelope,
    root_ca_der: &[u8],
    operator_key: &OperatorPrivateKeyFile,
    share_file: &OperatorShareFile,
) -> Result<(Vec<u8>, Approval)> {
    validate_production_manifest(envelope)?;
    let setup_pub = verify_setup_attestation(setup_attestation_doc_der, envelope, root_ca_der)?;
    let share_bytes =
        Zeroizing::new(hex::decode(share_file.share_hex.as_str()).context("decode share_hex")?);
    let encrypted_share = setup_pub
        .encrypt(&share_bytes)
        .map_err(|e| anyhow::anyhow!("encrypt share to enclave setup key: {e:?}"))?;
    let pair = load_operator_pair(operator_key)?;
    let manifest_hash = envelope.clone().manifest().manifest_hash();
    let approval = Approval {
        signature: pair
            .sign(&manifest_hash)
            .map_err(|e| anyhow::anyhow!("sign share approval: {e:?}"))?,
        member: QuorumMember {
            alias: operator_key.alias.clone(),
            pub_key: pair.public_key().to_bytes(),
        },
    };
    Ok((encrypted_share, approval))
}

fn load_operator_pair(operator_key: &OperatorPrivateKeyFile) -> Result<P256Pair> {
    let raw =
        Zeroizing::new(hex::decode(operator_key.seed_hex.as_str()).context("decode seed_hex")?);
    let arr: [u8; MASTER_SEED_LEN] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("operator seed must be {MASTER_SEED_LEN} bytes"))?;
    let seed = Zeroizing::new(arr);
    P256Pair::from_master_seed(&seed).map_err(|e| anyhow::anyhow!("load operator P256Pair: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_params() -> ManifestBuildParams {
        let k1 = generate_operator_key("op-1".to_owned()).unwrap();
        let k2 = generate_operator_key("op-2".to_owned()).unwrap();
        let op1 = OperatorPublicRecord {
            alias: k1.alias,
            public_key_hex: k1.public_key_hex,
        };
        let op2 = OperatorPublicRecord {
            alias: k2.alias,
            public_key_hex: k2.public_key_hex,
        };
        let (quorum_hex, _) = split_new_quorum_seed(&[op1.clone(), op2.clone()], 2).unwrap();
        ManifestBuildParams {
            namespace: "zolana-devnet".to_owned(),
            nonce: 1,
            quorum_public_key: hex::decode(quorum_hex).unwrap(),
            operators: vec![op1, op2],
            threshold: 2,
            pivot_bytes: b"pivot".to_vec(),
            pcr0: [1u8; 48],
            pcr1: [2u8; 48],
            pcr2: [3u8; 48],
            iam_role_arn: "arn:aws:iam::123456789012:role/qos-node".to_owned(),
            aws_root_certificate_der: vec![0x30, 0x82],
            qos_commit: "d5ba738afca275c447f39dc261e1be6e3b80328f".to_owned(),
            app_port: 3000,
            network: "devnet".to_owned(),
            security_domain_id: "ab".repeat(32),
            release_id: "v1".to_owned(),
            quorum_key_id: "quorum-1".to_owned(),
            quorum_key_epoch: 1,
        }
    }

    #[test]
    fn build_manifest_rejects_malformed_decryption_service_args() {
        assert!(build_manifest(valid_params()).is_ok());

        let mut bad = valid_params();
        bad.security_domain_id = "not-hex".to_owned();
        assert!(build_manifest(bad).is_err());

        let mut bad = valid_params();
        bad.security_domain_id = "AB".repeat(32);
        assert!(build_manifest(bad).is_err());

        let mut bad = valid_params();
        bad.release_id = "  ".to_owned();
        assert!(build_manifest(bad).is_err());

        let mut bad = valid_params();
        bad.quorum_key_id = String::new();
        assert!(build_manifest(bad).is_err());

        let mut bad = valid_params();
        bad.quorum_key_epoch = 0;
        assert!(build_manifest(bad).is_err());

        let mut bad = valid_params();
        bad.iam_role_arn = "not-an-arn".to_owned();
        assert!(build_manifest(bad).is_err());

        let mut bad = valid_params();
        bad.namespace = " ".to_owned();
        assert!(build_manifest(bad).is_err());
    }
}
