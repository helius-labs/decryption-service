//! Authenticated Turnkey deployment manifest verification, production trust binding,
//! and live enclave `/v1/info` + attestation verification.

use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use qos_core::protocol::services::boot::manifest::{canonical_json_hash, ManifestV2};
use qos_p256::P256Public;
use serde::{Deserialize, Serialize};
use serde_json::json;
use spr_decryption_wire::constants::{
    API_VERSION, MAX_ENCRYPTED_REQUEST_BYTES, MAX_ENCRYPTED_RESPONSE_BYTES, MIN_MAINNET_THRESHOLD,
};
use spr_decryption_wire::decryption_service::SERVICE_PROOF_TYPE;
use spr_decryption_wire::encoding::hex as wire_hex;
use spr_decryption_wire::release::MainnetTrust;
use spr_decryption_wire::types::{
    ManifestSetMember, ManifestSetPolicy, Network, OperationKind, ServiceInfo, SignedReleasePolicy,
};

use super::tvc::{expected_pivot_args, Descriptor, POLL_INTERVAL};
use crate::config::{app_config, lower_hex, read_json, ReleaseContext, SHA256_HEX_LEN};
use crate::policy::load_mainnet_trust_file;
use crate::tools::{bridge, capture_check, verify_live, Credentials};

pub(crate) const OPERATIONS: [OperationKind; 2] = [
    OperationKind::ServicePublicKeys,
    OperationKind::ServiceDecrypt,
];

const CUTOVER_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(30);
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

fn valid_release_id(value: &str) -> bool {
    let valid_char = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    (RELEASE_ID_MIN_LEN..=RELEASE_ID_MAX_LEN).contains(&value.len())
        && valid_char(value.as_bytes()[0])
        && value.bytes().all(|byte| valid_char(byte) || byte == b'-')
}

fn extract_release_id(args: &[String]) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == "--release-id")
        .map(|pair| pair[1].clone())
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

    pub(crate) fn live_info(&self) -> Result<ServiceInfo> {
        let output = capture_check(&mut bridge(&["info", &self.app.endpoint]))?;
        serde_json::from_slice(&output).context("decode live discovery")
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

    pub(super) fn verify_live_cutover(
        &self,
        credentials: &Credentials,
        approved: &Approved,
    ) -> Result<()> {
        let deadline = Instant::now() + CUTOVER_PROPAGATION_TIMEOUT;
        loop {
            let err = match self.live_info() {
                Ok(info) => match check_live_info_matches_deployment(self, &info, approved) {
                    Ok(()) => {
                        return self.verify_live_attestation(credentials, &info, approved);
                    }
                    Err(err) => err,
                },
                Err(err) => err,
            };
            if Instant::now() >= deadline {
                return Err(err);
            }
            thread::sleep(POLL_INTERVAL);
        }
    }
}
