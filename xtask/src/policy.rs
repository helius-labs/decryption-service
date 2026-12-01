use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::Generate;
use qos_core::protocol::services::boot::manifest::{canonical_json_hash, ManifestV2};
use qos_p256::P256Public;
use serde::{Deserialize, Serialize};
use serde_json::json;
use spr_decryption_wire::constants::{
    default_policy_url, API_VERSION, EXPECTED_TURNKEY_TRUST_ROOT_ID, MAX_ALLOWED_QOS_IDENTITY_PCRS,
    MAX_ENCRYPTED_POLICY_BYTES, MAX_ENCRYPTED_REQUEST_BYTES, MAX_ENCRYPTED_RESPONSE_BYTES,
    MAX_SAFE_INTEGER, MIN_MAINNET_THRESHOLD,
};
use spr_decryption_wire::crypto::{public_key_uncompressed, verify_p256_prehash};
use spr_decryption_wire::decryption_service::SERVICE_PROOF_TYPE;
use spr_decryption_wire::encoding::hex as wire_hex;
use spr_decryption_wire::release::{
    check_policy_monotonicity, policy_signing_digest, sign_release_policy,
    verify_signed_release_policy, IdentityPcrs, MainnetTrust, PinnedReleaseAuthorities,
    ReleaseAuthorityKey,
};
use spr_decryption_wire::types::{
    ManifestSetMember, ManifestSetPolicy, Network, OperationKind, ReleaseAuthoritySignature,
    ReleasePolicy, ServiceInfo, SignedReleasePolicy,
};
use zeroize::Zeroizing;

use crate::stage::{expected_pivot_args, live_deployment_id, Descriptor};
use crate::tools::{capture_check, verify_live, Credentials};
use crate::{
    app_config, load_release_config, lower_hex, network_config, read_json, write_json,
    PolicyAssembleArgs, PolicyProposeArgs, PolicySignArgs, PolicyVerifyArgs, ReleaseContext,
    SHA256_HEX_LEN,
};

pub(crate) const OPERATIONS: [OperationKind; 2] = [
    OperationKind::ServicePublicKeys,
    OperationKind::ServiceDecrypt,
];

const POLICY_CDN_S3_PREFIX: &str = "s3://zolana-proving-keys/decryption-policy";

fn policy_cdn_s3_uri(network: Network) -> String {
    format!("{POLICY_CDN_S3_PREFIX}/{network}.json")
}
pub(crate) const DAY_MS: u64 = 24 * 60 * 60 * 1_000;
pub(crate) const EXPIRY_WARN_MS: u64 = 14 * DAY_MS;
pub(crate) const EXPIRY_CRITICAL_MS: u64 = 7 * DAY_MS;
const MAX_MANIFEST_B64_BYTES: usize = 1024 * 1024;
const RELEASE_ID_MIN_LEN: usize = 2;
const RELEASE_ID_MAX_LEN: usize = 64;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TurnkeyDeployment {
    pub(crate) id: String,
    organization_id: String,
    app_id: String,
    pub(crate) qos_version: String,
    debug_mode: bool,
    #[serde(default)]
    delete: bool,
    pivot_container: Option<Pivot>,
    manifest: Manifest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pivot {
    container_url: String,
}

#[derive(Deserialize)]
struct Manifest {
    manifest: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Approved {
    pub(crate) manifest_digest: String,
    pub(crate) executable_digest: String,
    #[serde(with = "wire_hex")]
    pub(crate) quorum_public_key: Vec<u8>,
    pub(crate) namespace: String,
    pub(crate) manifest_set: ManifestSetPolicy,
    #[serde(skip_serializing)]
    pub(crate) manifest_nonce: u32,
    #[serde(skip_serializing)]
    pub(crate) share_set_threshold: u32,
    #[serde(skip_serializing)]
    pub(crate) qos_version: String,
    #[serde(skip_serializing)]
    pub(crate) pivot_args: Vec<String>,
    #[serde(skip_serializing)]
    pub(crate) container_url: String,
    #[serde(skip_serializing)]
    pub(crate) release_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PolicyProposal {
    pub(crate) digest: String,
    pub(crate) authority_set_id: String,
    pub(crate) policy: ReleasePolicy,
}

/// Detached signature fragment produced by `cargo xtask policy sign` or an external HSM/KMS signer.
/// `authoritySetId` and `digest` are optional to allow minimal `{ keyId, signature }` fragments,
/// and verified against the proposal whenever present.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PolicySignatureFragment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) authority_set_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) digest: Option<String>,
    pub(crate) key_id: String,
    #[serde(with = "wire_hex")]
    pub(crate) signature: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DevnetReleasePin {
    pub(crate) release_policy: SignedReleasePolicy,
    pub(crate) release_authorities: PinnedReleaseAuthorities,
}

#[derive(Debug, Clone)]
pub(crate) struct LoadedPolicy {
    pub(crate) signed: SignedReleasePolicy,
    pub(crate) authorities: PinnedReleaseAuthorities,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpiryTier {
    Healthy,
    WarningUnder14Days,
    CriticalUnder7Days,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExpiryAssessment {
    pub(crate) remaining_ms: u64,
    pub(crate) tier: ExpiryTier,
}

pub(crate) struct PolicyProposalInput<'a> {
    pub(crate) network: Network,
    pub(crate) security_domain_id: [u8; 32],
    pub(crate) quorum_key_id: &'a str,
    pub(crate) quorum_key_epoch: u64,
    pub(crate) turnkey_trust_root_id: &'a str,
    pub(crate) default_validity_days: u64,
    pub(crate) current_qos_pcrs: IdentityPcrs,
    pub(crate) extra_qos_pcrs: Option<IdentityPcrs>,
    pub(crate) approved: &'a Approved,
    pub(crate) trust: Option<&'a MainnetTrust>,
    pub(crate) previous: Option<&'a ReleasePolicy>,
    pub(crate) minimum_manifest_nonce: Option<u32>,
    pub(crate) revocation_epoch: Option<u64>,
    pub(crate) valid_days: Option<u64>,
    pub(crate) valid_from_ms: u64,
}

pub(crate) struct AssembleInput<'a> {
    pub(crate) proposal: &'a PolicyProposal,
    pub(crate) fragments: &'a [PolicySignatureFragment],
    pub(crate) authorities: &'a PinnedReleaseAuthorities,
    pub(crate) trust: Option<&'a MainnetTrust>,
    pub(crate) previous: Option<&'a ReleasePolicy>,
    pub(crate) now_ms: u64,
}

pub(crate) struct VerifyPolicyInput<'a> {
    pub(crate) signed: &'a SignedReleasePolicy,
    pub(crate) network: Network,
    pub(crate) authorities: &'a PinnedReleaseAuthorities,
    pub(crate) trust: Option<&'a MainnetTrust>,
    pub(crate) previous: Option<&'a ReleasePolicy>,
    pub(crate) now_ms: u64,
}

fn valid_release_id(value: &str) -> bool {
    let valid_char = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    (RELEASE_ID_MIN_LEN..=RELEASE_ID_MAX_LEN).contains(&value.len())
        && valid_char(value.as_bytes()[0])
        && value.bytes().all(|byte| valid_char(byte) || byte == b'-')
}

struct VerifyCommonArgs<'a> {
    release: &'a ReleaseContext<'a>,
    deploy_id: &'a str,
    organization_id: &'a str,
    expected_args: &'a [String],
    quorum_public_key: &'a [u8],
    container_url: String,
    release_id: String,
}

impl TurnkeyDeployment {
    pub(crate) fn container_url(&self) -> Option<&str> {
        self.pivot_container
            .as_ref()
            .map(|pivot| pivot.container_url.as_str())
    }

    fn decode_manifest(&self) -> Result<ManifestV2> {
        let encoded = &self.manifest.manifest;
        ensure!(
            !encoded.is_empty() && encoded.len() <= MAX_MANIFEST_B64_BYTES,
            "deployment has no supported manifest"
        );
        serde_json::from_slice(&STANDARD.decode(encoded)?).context("decode ManifestV2")
    }

    /// Strict verification against a locally constructed `Descriptor` (used by `stage` and `review`).
    pub(crate) fn approve(
        &self,
        release: &ReleaseContext<'_>,
        deploy_id: &str,
        organization_id: &str,
        descriptor: &Descriptor,
        quorum_public_key: &[u8],
    ) -> Result<Approved> {
        let tagged_image = &descriptor.pivot_container_image_url;
        let (_, digest) = tagged_image
            .split_once("@sha256:")
            .context("missing image digest")?;
        let canonical_image = format!("{}@sha256:{digest}", release.config.image_repository);
        let container_url = self
            .container_url()
            .filter(|url| *url == tagged_image || *url == canonical_image)
            .context("deployment does not match the reviewed image digest")?
            .to_owned();
        let approved = self.verify_common(VerifyCommonArgs {
            release,
            deploy_id,
            organization_id,
            expected_args: &descriptor.pivot_args,
            quorum_public_key,
            container_url,
            release_id: extract_release_id(&descriptor.pivot_args).unwrap_or_default(),
        })?;
        ensure!(
            approved.executable_digest == descriptor.expected_pivot_digest,
            "approved manifest does not match the locally built executable"
        );
        Ok(approved)
    }

    /// Verification of an existing Turnkey deployment against declarative app config without
    /// rebuilding a Docker descriptor (used by `promote`, `rollback`, and `policy propose`).
    pub(crate) fn approve_live(
        &self,
        release: &ReleaseContext<'_>,
        deploy_id: &str,
        organization_id: &str,
        quorum_public_key: &[u8],
    ) -> Result<Approved> {
        let container_url = self
            .container_url()
            .context("deployment has no pivot container image")?
            .to_owned();
        let (prefix, digest) = container_url
            .split_once("@sha256:")
            .context("deployment image needs an immutable SHA-256 digest")?;
        ensure!(
            lower_hex(digest, SHA256_HEX_LEN)
                && (prefix == release.config.image_repository
                    || prefix.starts_with(&format!("{}:", release.config.image_repository))),
            "deployment image does not belong to the configured repository"
        );
        let manifest = self.decode_manifest()?;
        let release_id = extract_release_id(&manifest.pivot.args)
            .filter(|id| valid_release_id(id))
            .context("deployment manifest is missing a valid --release-id launch argument")?
            .to_owned();
        let expected_args = expected_pivot_args(release, &release_id);
        self.verify_common(VerifyCommonArgs {
            release,
            deploy_id,
            organization_id,
            expected_args: &expected_args,
            quorum_public_key,
            container_url,
            release_id,
        })
    }

    fn verify_common(&self, args: VerifyCommonArgs<'_>) -> Result<Approved> {
        let mainnet = args.release.network() == Network::Mainnet;
        ensure!(
            !self.debug_mode
                && !self.delete
                && self.id == args.deploy_id
                && self.organization_id == args.organization_id
                && self.app_id == args.release.app.app_id
                && self.qos_version == args.release.qos_version(),
            "deployment does not match the approved app and QOS runtime"
        );
        let manifest = self.decode_manifest()?;
        ensure!(
            manifest.pivot.args == args.expected_args
                && !manifest.pivot.debug_mode
                && manifest.pivot.env.is_empty(),
            "measured launch arguments, environment, or debug mode differ from the declarative config"
        );
        if mainnet {
            let min_threshold = u32::from(MIN_MAINNET_THRESHOLD);
            ensure!(
                manifest.manifest_set.threshold >= min_threshold
                    && manifest.share_set.threshold >= min_threshold,
                "mainnet requires threshold manifest approval and share recovery"
            );
        }
        ensure!(
            manifest.namespace.quorum_key == args.quorum_public_key,
            "approved manifest does not match the configured Quorum public key"
        );
        Ok(Approved {
            manifest_digest: hex::encode(canonical_json_hash(&manifest)),
            executable_digest: hex::encode(manifest.pivot.hash),
            quorum_public_key: args.quorum_public_key.to_vec(),
            namespace: manifest.namespace.name.clone(),
            manifest_set: ManifestSetPolicy {
                threshold: manifest.manifest_set.threshold,
                members: manifest
                    .manifest_set
                    .members
                    .iter()
                    .map(|member| ManifestSetMember {
                        alias: member.alias.clone(),
                        public_key: member.pub_key.clone(),
                    })
                    .collect(),
            },
            manifest_nonce: manifest.namespace.nonce,
            share_set_threshold: manifest.share_set.threshold,
            qos_version: self.qos_version.clone(),
            pivot_args: manifest.pivot.args,
            container_url: args.container_url,
            release_id: args.release_id,
        })
    }

    /// Reads manifest summary for an existing live deployment during `review` diff printing.
    pub(crate) fn summarize_for_diff(&self) -> Result<DeploymentSummary> {
        let manifest = self.decode_manifest()?;
        Ok(DeploymentSummary {
            deploy_id: self.id.clone(),
            container_url: self.container_url().unwrap_or("<none>").to_owned(),
            qos_version: self.qos_version.clone(),
            executable_digest: hex::encode(manifest.pivot.hash),
            manifest_digest: hex::encode(canonical_json_hash(&manifest)),
            manifest_nonce: manifest.namespace.nonce,
            pivot_args: manifest.pivot.args,
            manifest_set_threshold: manifest.manifest_set.threshold,
            manifest_set_members: manifest
                .manifest_set
                .members
                .into_iter()
                .map(|m| m.alias)
                .collect(),
            share_set_threshold: manifest.share_set.threshold,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeploymentSummary {
    pub(crate) deploy_id: String,
    pub(crate) container_url: String,
    pub(crate) qos_version: String,
    pub(crate) executable_digest: String,
    pub(crate) manifest_digest: String,
    pub(crate) manifest_nonce: u32,
    pub(crate) pivot_args: Vec<String>,
    pub(crate) manifest_set_threshold: u32,
    pub(crate) manifest_set_members: Vec<String>,
    pub(crate) share_set_threshold: u32,
}

impl Approved {
    pub(crate) fn summary(&self, deploy_id: &str) -> DeploymentSummary {
        DeploymentSummary {
            deploy_id: deploy_id.to_owned(),
            container_url: self.container_url.clone(),
            qos_version: self.qos_version.clone(),
            executable_digest: self.executable_digest.clone(),
            manifest_digest: self.manifest_digest.clone(),
            manifest_nonce: self.manifest_nonce,
            pivot_args: self.pivot_args.clone(),
            manifest_set_threshold: self.manifest_set.threshold,
            manifest_set_members: self
                .manifest_set
                .members
                .iter()
                .map(|m| m.alias.clone())
                .collect(),
            share_set_threshold: self.share_set_threshold,
        }
    }
}

fn extract_release_id(args: &[String]) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == "--release-id")
        .map(|pair| pair[1].clone())
}

pub(crate) fn load_mainnet_trust_file() -> Result<MainnetTrust> {
    let trust: MainnetTrust =
        read_json::<Option<_>>(Path::new("client/sdk/trust/mainnet.json"))?
            .context("mainnet trust anchors are unavailable in client/sdk/trust/mainnet.json")?;
    trust.validate()?;
    Ok(trust)
}

pub(crate) fn load_policy_file(
    path: &Path,
    network: Network,
    mainnet_trust: Option<&MainnetTrust>,
) -> Result<LoadedPolicy> {
    match network {
        Network::Mainnet => {
            let trust = mainnet_trust.context("mainnet trust anchors are required")?;
            let signed: SignedReleasePolicy = read_json(path)?;
            Ok(LoadedPolicy {
                signed,
                authorities: trust.release_authorities.clone(),
            })
        }
        Network::Devnet => {
            let pin: DevnetReleasePin = read_json(path)?;
            Ok(LoadedPolicy {
                signed: pin.release_policy,
                authorities: pin.release_authorities,
            })
        }
    }
}

pub(crate) fn load_optional_bundled_policy(
    release: &ReleaseContext<'_>,
    mainnet_trust: Option<&MainnetTrust>,
) -> Result<Option<LoadedPolicy>> {
    let path = release.bundled_policy_path();
    if !path.try_exists()? {
        return Ok(None);
    }
    match release.network() {
        Network::Mainnet => {
            let signed: Option<SignedReleasePolicy> = read_json(&path)?;
            let Some(signed) = signed else {
                return Ok(None);
            };
            let trust = mainnet_trust.context("mainnet trust anchors are required")?;
            Ok(Some(LoadedPolicy {
                signed,
                authorities: trust.release_authorities.clone(),
            }))
        }
        Network::Devnet => {
            let pin: Option<DevnetReleasePin> = read_json(&path)?;
            Ok(pin.map(|pin| LoadedPolicy {
                signed: pin.release_policy,
                authorities: pin.release_authorities,
            }))
        }
    }
}

pub(crate) fn check_live_info_matches_deployment(
    release: &ReleaseContext<'_>,
    info: &ServiceInfo,
    approved: &Approved,
) -> Result<()> {
    ensure!(
        info.version == API_VERSION
            && info.proof_type == SERVICE_PROOF_TYPE
            && info.network == release.network()
            && info.security_domain_id == release.app.security_domain_id
            && info.quorum_key_id == release.app.quorum_key_id
            && info.quorum_key_epoch == release.app.quorum_key_epoch
            && info.supported_operations == OPERATIONS
            && info.max_encrypted_request_bytes == MAX_ENCRYPTED_REQUEST_BYTES
            && info.max_encrypted_response_bytes == MAX_ENCRYPTED_RESPONSE_BYTES
            && hex::encode(info.manifest_digest) == approved.manifest_digest
            && hex::encode(info.executable_digest) == approved.executable_digest
            && info.quorum_public_key == approved.quorum_public_key
            && (approved.release_id.is_empty() || info.release_id == approved.release_id),
        "/v1/info does not match the approved deployment manifest"
    );
    Ok(())
}

/// Checks that `policy` accepts a deployment's namespace, manifest set, Quorum key,
/// manifest nonce, and QOS identity PCR0–3 tuple.
pub(crate) fn check_policy_accepts_deployment(
    policy: &ReleasePolicy,
    approved: &Approved,
    qos_pcrs: &IdentityPcrs,
) -> Result<()> {
    ensure!(
        approved.namespace == policy.namespace,
        "deployment namespace '{}' does not match active policy namespace '{}'",
        approved.namespace,
        policy.namespace
    );
    ensure!(
        approved.manifest_set == policy.manifest_set,
        "deployment manifestSet does not match active policy manifestSet; run a policy ceremony first"
    );
    ensure!(
        approved.quorum_public_key == policy.quorum_public_key,
        "deployment Quorum public key does not match active policy"
    );
    ensure!(
        u64::from(approved.manifest_nonce) >= policy.minimum_manifest_nonce,
        "deployment manifest nonce {} is below active policy minimumManifestNonce {}",
        approved.manifest_nonce,
        policy.minimum_manifest_nonce
    );
    ensure!(
        policy.allowed_qos_identity_pcrs.contains(qos_pcrs),
        "deployment QOS identity PCR0-3 is absent from active policy allowedQosIdentityPcrs; publish a 2-PCR transition policy first"
    );
    Ok(())
}

pub(crate) fn build_policy_proposal(input: PolicyProposalInput<'_>) -> Result<PolicyProposal> {
    ensure!(
        input.turnkey_trust_root_id == EXPECTED_TURNKEY_TRUST_ROOT_ID,
        "unexpected Turnkey trust root"
    );
    let mut allowed_qos_identity_pcrs = vec![input.current_qos_pcrs];
    if let Some(extra) = input.extra_qos_pcrs {
        ensure!(
            extra != input.current_qos_pcrs,
            "--extra-qos-pcrs duplicates the current QOS identity PCR tuple"
        );
        allowed_qos_identity_pcrs.push(extra);
    }
    ensure!(
        (1..=MAX_ALLOWED_QOS_IDENTITY_PCRS).contains(&allowed_qos_identity_pcrs.len()),
        "allowed_qos_identity_pcrs must contain 1 or 2 tuples"
    );

    let (max_lifetime_ms, authority_set_id, min_epoch) = match input.trust {
        Some(trust) => {
            ensure!(
                input.network == Network::Mainnet,
                "MainnetTrust only applies to mainnet policies"
            );
            ensure!(
                input.security_domain_id == trust.security_domain_id
                    && input.approved.quorum_public_key == trust.quorum_public_key,
                "candidate must match independently pinned mainnet trust"
            );
            (
                trust.maximum_policy_lifetime_ms,
                trust.release_authorities.authority_set_id.clone(),
                trust.release_authorities.minimum_revocation_epoch,
            )
        }
        None => {
            ensure!(
                input.network == Network::Devnet,
                "mainnet policy proposals require MainnetTrust"
            );
            let default_ms = input
                .default_validity_days
                .checked_mul(DAY_MS)
                .context("invalid policy validity days")?;
            (
                default_ms,
                format!("{}-{}", input.quorum_key_id, input.valid_from_ms),
                0,
            )
        }
    };

    let lifetime_ms = match input.valid_days {
        Some(days) => {
            ensure!(days > 0, "policy validity days must be positive");
            let requested = days
                .checked_mul(DAY_MS)
                .context("policy validity days overflow")?;
            if input.trust.is_some() {
                ensure!(
                    requested <= max_lifetime_ms,
                    "requested --valid-days ({days}d) exceeds MainnetTrust maximumPolicyLifetimeMs"
                );
            }
            requested
        }
        None => max_lifetime_ms,
    };

    let expires_at_ms = input
        .valid_from_ms
        .checked_add(lifetime_ms)
        .context("policy expiry overflow")?;
    ensure!(
        input.valid_from_ms > 0
            && expires_at_ms > input.valid_from_ms
            && expires_at_ms <= MAX_SAFE_INTEGER,
        "invalid policy lifetime"
    );

    let prev_epoch = input.previous.map_or(0, |p| p.revocation_epoch);
    let revocation_epoch = input
        .revocation_epoch
        .unwrap_or_else(|| min_epoch.max(prev_epoch));
    ensure!(
        revocation_epoch >= min_epoch,
        "revocationEpoch {revocation_epoch} is below pinned minimumRevocationEpoch {min_epoch}"
    );

    let prev_nonce = input.previous.map_or(0, |p| p.minimum_manifest_nonce);
    let minimum_manifest_nonce = input
        .minimum_manifest_nonce
        .map(u64::from)
        .unwrap_or(prev_nonce);
    ensure!(
        u64::from(input.approved.manifest_nonce) >= minimum_manifest_nonce,
        "approved manifest nonce {} is below minimumManifestNonce {minimum_manifest_nonce}",
        input.approved.manifest_nonce
    );

    let policy = ReleasePolicy {
        version: API_VERSION,
        network: input.network,
        security_domain_id: input.security_domain_id,
        namespace: input.approved.namespace.clone(),
        manifest_set: input.approved.manifest_set.clone(),
        minimum_manifest_nonce,
        allowed_qos_identity_pcrs,
        quorum_key_id: input.quorum_key_id.to_owned(),
        quorum_key_epoch: input.quorum_key_epoch,
        quorum_public_key: input.approved.quorum_public_key.clone(),
        allowed_operations: OPERATIONS.to_vec(),
        max_encrypted_request_bytes: MAX_ENCRYPTED_POLICY_BYTES,
        max_encrypted_response_bytes: MAX_ENCRYPTED_POLICY_BYTES,
        turnkey_trust_root_id: input.turnkey_trust_root_id.to_owned(),
        valid_from_ms: input.valid_from_ms,
        expires_at_ms,
        revocation_epoch,
    };

    if let Some(trust) = input.trust {
        trust.check_policy_bounds(&policy)?;
    }
    if let Some(previous) = input.previous {
        check_policy_monotonicity(previous, &policy)
            .context("proposed policy violates monotonicity against previous policy")?;
    }

    let digest = hex::encode(policy_signing_digest(&policy)?);
    Ok(PolicyProposal {
        digest,
        authority_set_id,
        policy,
    })
}

pub(crate) fn sign_policy_proposal(
    proposal: &PolicyProposal,
    key_id: &str,
    secret_key_hex: &str,
) -> Result<PolicySignatureFragment> {
    let expected_digest = policy_signing_digest(&proposal.policy)?;
    let expected_hex = hex::encode(expected_digest);
    ensure!(
        proposal.digest == expected_hex,
        "proposal digest mismatch: expected {expected_hex}, got {}",
        proposal.digest
    );
    let raw = Zeroizing::new(
        hex::decode(secret_key_hex.trim()).context("decode 32-byte hex P-256 secret key")?,
    );
    ensure!(
        raw.len() == 32,
        "P-256 secret key must be exactly 32 bytes (64 hex characters)"
    );
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&raw);
    let signing_key = SigningKey::from_slice(secret.as_ref())
        .map_err(|_| anyhow::anyhow!("invalid P-256 private scalar"))?;
    let public = p256::PublicKey::from(signing_key.verifying_key());
    let signature = sign_release_policy(&proposal.policy, &secret)?.to_vec();
    verify_p256_prehash(
        &public_key_uncompressed(&public),
        &expected_digest,
        &signature,
    )
    .context("self-check generated P-256 signature")?;
    Ok(PolicySignatureFragment {
        authority_set_id: Some(proposal.authority_set_id.clone()),
        digest: Some(expected_hex),
        key_id: key_id.to_owned(),
        signature,
    })
}

pub(crate) fn assemble_signed_policy(input: AssembleInput<'_>) -> Result<SignedReleasePolicy> {
    let expected_hex = hex::encode(policy_signing_digest(&input.proposal.policy)?);
    ensure!(
        input.proposal.digest == expected_hex,
        "proposal digest mismatch: expected {expected_hex}, got {}",
        input.proposal.digest
    );
    ensure!(
        !input.fragments.is_empty(),
        "at least one signature fragment is required"
    );

    let mut seen_keys = HashSet::new();
    let mut signatures = Vec::with_capacity(input.fragments.len());
    for fragment in input.fragments {
        if let Some(set_id) = &fragment.authority_set_id {
            ensure!(
                set_id == &input.proposal.authority_set_id,
                "signature fragment for '{}' targets authoritySetId '{set_id}', expected '{}'",
                fragment.key_id,
                input.proposal.authority_set_id
            );
        }
        if let Some(digest) = &fragment.digest {
            ensure!(
                digest == &expected_hex,
                "signature fragment for '{}' signed digest '{digest}', expected '{expected_hex}'",
                fragment.key_id
            );
        }
        ensure!(
            seen_keys.insert(fragment.key_id.clone()),
            "duplicate signature fragment for authority keyId '{}'",
            fragment.key_id
        );
        signatures.push(ReleaseAuthoritySignature {
            key_id: fragment.key_id.clone(),
            signature: fragment.signature.clone(),
        });
    }

    let signed = SignedReleasePolicy {
        policy: input.proposal.policy.clone(),
        authority_set_id: input.proposal.authority_set_id.clone(),
        signatures,
    };

    verify_policy_document(VerifyPolicyInput {
        signed: &signed,
        network: input.proposal.policy.network,
        authorities: input.authorities,
        trust: input.trust,
        previous: input.previous,
        now_ms: input.now_ms,
    })?;
    Ok(signed)
}

pub(crate) fn verify_policy_document(input: VerifyPolicyInput<'_>) -> Result<ExpiryAssessment> {
    if input.network == Network::Mainnet {
        let trust = input
            .trust
            .context("mainnet verification requires MainnetTrust")?;
        trust.bind_release(input.signed, input.authorities)?;
        trust.check_policy_bounds(&input.signed.policy)?;
    }
    verify_signed_release_policy(input.signed, input.authorities, input.network, input.now_ms)?;
    if let Some(previous) = input.previous {
        check_policy_monotonicity(previous, &input.signed.policy)
            .context("candidate policy violates monotonicity against previous policy")?;
    }
    let remaining_ms = input
        .signed
        .policy
        .expires_at_ms
        .saturating_sub(input.now_ms);
    let tier = if remaining_ms < EXPIRY_CRITICAL_MS {
        ExpiryTier::CriticalUnder7Days
    } else if remaining_ms < EXPIRY_WARN_MS {
        ExpiryTier::WarningUnder14Days
    } else {
        ExpiryTier::Healthy
    };
    Ok(ExpiryAssessment { remaining_ms, tier })
}

pub(crate) fn sign_command(args: &PolicySignArgs) -> Result<()> {
    let proposal: PolicyProposal = read_json(&args.proposal)?;
    let secret_hex = Zeroizing::new(match (&args.secret_key_env, &args.secret_key_file) {
        (Some(var), None) => {
            env::var(var).with_context(|| format!("environment variable {var} is not set"))?
        }
        (None, Some(path)) => fs::read_to_string(path)
            .with_context(|| format!("read secret key file {}", path.display()))?,
        _ => anyhow::bail!("specify exactly one of --secret-key-env or --secret-key-file"),
    });
    let fragment = sign_policy_proposal(&proposal, &args.key_id, &secret_hex)?;
    let out = args
        .out
        .clone()
        .unwrap_or_else(|| Path::new(&format!("{}.sig.json", args.key_id)).to_path_buf());
    write_json(&out, &fragment)?;
    println!(
        "signed proposal digest {} as authority '{}'",
        proposal.digest, args.key_id
    );
    Ok(())
}

pub(crate) fn assemble_command(args: &PolicyAssembleArgs) -> Result<()> {
    let proposal: PolicyProposal = read_json(&args.proposal)?;
    ensure!(
        proposal.policy.network == Network::Mainnet,
        "policy assemble is for threshold-signed mainnet policies; use `policy propose --network devnet --devnet-sign` for devnet"
    );
    let trust = load_mainnet_trust_file()?;
    let mut fragments = Vec::with_capacity(args.signatures.len());
    for path in &args.signatures {
        fragments.push(read_json::<PolicySignatureFragment>(path)?);
    }

    let previous = match &args.previous_policy {
        Some(path) => Some(read_json::<SignedReleasePolicy>(path)?.policy),
        None => {
            let bundled = Path::new("client/sdk/releases/mainnet.json");
            if bundled.try_exists()? {
                read_json::<Option<SignedReleasePolicy>>(bundled)?.map(|s| s.policy)
            } else {
                None
            }
        }
    };

    let now = now_ms()?;
    let signed = assemble_signed_policy(AssembleInput {
        proposal: &proposal,
        fragments: &fragments,
        authorities: &trust.release_authorities,
        trust: Some(&trust),
        previous: previous.as_ref(),
        now_ms: now,
    })?;

    if args.verify_live {
        let config = load_release_config()?;
        let app = network_config(&config, Network::Mainnet)?;
        let ctx = ReleaseContext {
            network: Network::Mainnet,
            config: &config,
            app,
        };
        ctx.verify_policy_against_live(&signed.policy)?;
    }

    let out = args
        .out
        .clone()
        .unwrap_or_else(|| Path::new("mainnet-policy.json").to_path_buf());
    write_json(&out, &signed)?;
    if args.write_bundled_fallback {
        write_json(Path::new("client/sdk/releases/mainnet.json"), &signed)?;
    }
    println!(
        "assembled verified mainnet SignedReleasePolicy (revocationEpoch={}, minimumManifestNonce={}, allowedQosIdentityPcrs={})",
        signed.policy.revocation_epoch,
        signed.policy.minimum_manifest_nonce,
        signed.policy.allowed_qos_identity_pcrs.len()
    );
    println!(
        "Upload to the policy CDN:\n  aws s3 cp {} {} \\\n    --content-type application/json \\\n    --cache-control \"public, max-age=300\"\nCDN URL: {}",
        out.display(),
        policy_cdn_s3_uri(Network::Mainnet),
        default_policy_url(Network::Mainnet)
    );
    Ok(())
}

pub(crate) fn verify_command(args: &PolicyVerifyArgs) -> Result<()> {
    let trust = if args.network == Network::Mainnet {
        Some(load_mainnet_trust_file()?)
    } else {
        None
    };
    let loaded = load_policy_file(&args.policy, args.network, trust.as_ref())?;
    let previous = match &args.previous_policy {
        Some(path) => Some(
            load_policy_file(path, args.network, trust.as_ref())?
                .signed
                .policy,
        ),
        None => None,
    };
    let assessment = verify_policy_document(VerifyPolicyInput {
        signed: &loaded.signed,
        network: args.network,
        authorities: &loaded.authorities,
        trust: trust.as_ref(),
        previous: previous.as_ref(),
        now_ms: now_ms()?,
    })?;

    if args.verify_live {
        let config = load_release_config()?;
        let app = network_config(&config, args.network)?;
        let ctx = ReleaseContext {
            network: args.network,
            config: &config,
            app,
        };
        ctx.verify_policy_against_live(&loaded.signed.policy)?;
    }

    let remaining_days = assessment.remaining_ms / DAY_MS;
    let status = match assessment.tier {
        ExpiryTier::Healthy => "OK",
        ExpiryTier::WarningUnder14Days => "WARNING (<14d remaining)",
        ExpiryTier::CriticalUnder7Days => "CRITICAL (<7d remaining)",
    };
    println!(
        "verified {} policy: revocationEpoch={}, minimumManifestNonce={}, pcrs={}, expires in {}d [{}]",
        args.network,
        loaded.signed.policy.revocation_epoch,
        loaded.signed.policy.minimum_manifest_nonce,
        loaded.signed.policy.allowed_qos_identity_pcrs.len(),
        remaining_days,
        status
    );
    Ok(())
}

impl ReleaseContext<'_> {
    pub(crate) fn production_trust(&self) -> Result<MainnetTrust> {
        let trust = load_mainnet_trust_file()?;
        let mainnet = app_config(Network::Mainnet)?;
        let devnet = &self.config.networks.devnet;
        let devnet_key = app_config(Network::Devnet)?.quorum_public_key;
        ensure!(
            trust.security_domain_id == self.app.security_domain_id
                && trust.quorum_public_key == mainnet.quorum_public_key,
            "mainnet app must match the independently pinned Quorum key and security domain"
        );
        ensure!(
            devnet.app_id != self.app.app_id
                && devnet.security_domain_id != trust.security_domain_id
                && devnet_key != trust.quorum_public_key,
            "mainnet and devnet require separate apps, domains, and Quorum keys"
        );
        if let Some(previous) =
            read_json::<Option<SignedReleasePolicy>>(&self.bundled_policy_path())?
        {
            ensure!(
                previous.policy.security_domain_id == trust.security_domain_id
                    && previous.policy.quorum_public_key == trust.quorum_public_key,
                "changing the pinned Quorum domain requires recipient migration"
            );
        }
        Ok(trust)
    }

    pub(crate) fn fetch_deployment(
        &self,
        deploy_id: &str,
        credentials: &Credentials,
    ) -> Result<TurnkeyDeployment> {
        serde_json::from_slice(&capture_check(
            &mut credentials.bridge(&["deployment", deploy_id]),
        )?)
        .context("decode authenticated Turnkey deployment")
    }

    pub(crate) fn quorum_public_key(&self) -> Result<Vec<u8>> {
        let app = app_config(self.network())?;
        P256Public::from_bytes(&app.quorum_public_key)
            .map_err(|error| anyhow::anyhow!("invalid Turnkey app Quorum key ({error:?})"))?;
        Ok(app.quorum_public_key)
    }

    pub(crate) fn approved_deployment(
        &self,
        deploy_id: &str,
        descriptor: &Descriptor,
        credentials: &Credentials,
    ) -> Result<Approved> {
        let deployment = self.fetch_deployment(deploy_id, credentials)?;
        let quorum_key = self.quorum_public_key()?;
        deployment.approve(
            self,
            deploy_id,
            &credentials.organization_id,
            descriptor,
            &quorum_key,
        )
    }

    pub(crate) fn approved_live_deployment(
        &self,
        deploy_id: &str,
        credentials: &Credentials,
    ) -> Result<Approved> {
        let deployment = self.fetch_deployment(deploy_id, credentials)?;
        let quorum_key = self.quorum_public_key()?;
        deployment.approve_live(self, deploy_id, &credentials.organization_id, &quorum_key)
    }

    pub(crate) fn verify_live_attestation(
        &self,
        credentials: &Credentials,
        info: &ServiceInfo,
        approved: &Approved,
    ) -> Result<()> {
        check_live_info_matches_deployment(self, info, approved)?;
        verify_live(
            credentials,
            &json!({
                "endpoint": self.app.endpoint,
                "info": info,
                "approved": approved,
                "qosIdentityPcrs": &self.config.qos_identity_pcrs,
                "turnkeyTrustRootId": self.config.turnkey_trust_root_id,
            }),
        )?;
        println!(
            "verified live manifest {} at {}",
            approved.manifest_digest, self.app.endpoint
        );
        Ok(())
    }

    fn verify_policy_against_live(&self, policy: &ReleasePolicy) -> Result<()> {
        let credentials = Credentials::load()?;
        let live_id = live_deployment_id(&self.app.app_id)?
            .context("no live deployment found for configured app")?;
        let approved = self.approved_live_deployment(&live_id, &credentials)?;
        check_policy_accepts_deployment(policy, &approved, &self.config.qos_identity_pcrs)?;
        let info = self.live_info()?;
        self.verify_live_attestation(&credentials, &info, &approved)
    }

    pub(crate) fn policy_propose(&self, args: &PolicyProposeArgs) -> Result<()> {
        let trust = (self.network() == Network::Mainnet)
            .then(|| self.production_trust())
            .transpose()?;
        let credentials = Credentials::load()?;
        let live_id = live_deployment_id(&self.app.app_id)?
            .context("no live deployment found; promote a deployment before proposing a policy")?;
        let approved = self.approved_live_deployment(&live_id, &credentials)?;
        let info = self.live_info()?;
        self.verify_live_attestation(&credentials, &info, &approved)?;

        let extra_qos_pcrs: Option<IdentityPcrs> =
            args.extra_qos_pcrs.as_deref().map(read_json).transpose()?;
        let previous = match &args.previous_policy {
            Some(path) => Some(
                load_policy_file(path, self.network(), trust.as_ref())?
                    .signed
                    .policy,
            ),
            None => load_optional_bundled_policy(self, trust.as_ref())?.map(|p| p.signed.policy),
        };

        let proposal = build_policy_proposal(PolicyProposalInput {
            network: self.network(),
            security_domain_id: self.app.security_domain_id,
            quorum_key_id: &self.app.quorum_key_id,
            quorum_key_epoch: self.app.quorum_key_epoch,
            turnkey_trust_root_id: &self.config.turnkey_trust_root_id,
            default_validity_days: self.config.policy_validity_days,
            current_qos_pcrs: self.config.qos_identity_pcrs,
            extra_qos_pcrs,
            approved: &approved,
            trust: trust.as_ref(),
            previous: previous.as_ref(),
            minimum_manifest_nonce: args.minimum_manifest_nonce,
            revocation_epoch: args.revocation_epoch,
            valid_days: args.valid_days,
            valid_from_ms: now_ms()?,
        })?;

        if args.devnet_sign {
            let (signed, authorities) = devnet_sign(proposal.policy)?;
            let out = args
                .out
                .clone()
                .unwrap_or_else(|| self.bundled_policy_path());
            write_json(
                &out,
                &DevnetReleasePin {
                    release_policy: signed,
                    release_authorities: authorities,
                },
            )?;
            println!("wrote devnet release pin to {}", out.display());
            println!(
                "Note: --devnet-sign generates a one-time authority keypair. Existing devnet clients\n\
                 stay on their bundled pin by default; if you also publish to the devnet CDN for\n\
                 monitors or explicit policyUrl callers, extract .releasePolicy:\n\
                   jq '.releasePolicy' {} > /tmp/devnet-signed-policy.json\n\
                   aws s3 cp /tmp/devnet-signed-policy.json {} \\\n\
                     --content-type application/json \\\n\
                     --cache-control \"public, max-age=300\"\n\
                 CDN URL: {}",
                out.display(),
                policy_cdn_s3_uri(Network::Devnet),
                default_policy_url(Network::Devnet)
            );
            return Ok(());
        }

        let out = args
            .out
            .clone()
            .unwrap_or_else(|| Path::new("policy-proposal.json").to_path_buf());
        write_json(&out, &proposal)?;
        println!("proposal digest: {}", proposal.digest);
        println!(
            "Next: each Release Authority signs {} with `cargo xtask policy sign {} --key-id <id> --secret-key-env <VAR>`",
            out.display(),
            out.display()
        );
        Ok(())
    }
}

pub(crate) fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

pub(crate) fn devnet_sign(
    policy: ReleasePolicy,
) -> Result<(SignedReleasePolicy, PinnedReleaseAuthorities)> {
    ensure!(
        policy.network == Network::Devnet,
        "mainnet requires independent release authorities"
    );
    let signing_key =
        SigningKey::try_generate().map_err(|_| anyhow::anyhow!("generate devnet signing key"))?;
    let secret = Zeroizing::new(signing_key.to_bytes().into());
    let public = p256::PublicKey::from(signing_key.verifying_key());
    let authority_set_id = format!("{}-{}", policy.quorum_key_id, policy.valid_from_ms);
    let key_id = format!("{}-authority-1", policy.quorum_key_id);
    let signature = sign_release_policy(&policy, &secret)?.to_vec();
    let authorities = PinnedReleaseAuthorities {
        authority_set_id: authority_set_id.clone(),
        threshold: 1,
        minimum_revocation_epoch: 0,
        keys: vec![ReleaseAuthorityKey {
            key_id: key_id.clone(),
            public_key: public_key_uncompressed(&public).to_vec(),
        }],
    };
    let now = policy.valid_from_ms;
    let signed = SignedReleasePolicy {
        policy,
        authority_set_id,
        signatures: vec![ReleaseAuthoritySignature { key_id, signature }],
    };
    verify_signed_release_policy(&signed, &authorities, Network::Devnet, now)?;
    Ok((signed, authorities))
}
