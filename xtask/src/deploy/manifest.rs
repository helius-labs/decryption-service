use anyhow::{ensure, Context, Result};
use qos_core::protocol::services::boot::manifest::{canonical_json_hash, ManifestV2};
use qos_p256::P256Public;
use serde::Deserialize;
use spr_decryption_wire::constants::MIN_MAINNET_THRESHOLD;
use spr_decryption_wire::encoding::encode_lower_hex;
use spr_decryption_wire::protocol::Network;
use spr_decryption_wire::trust::{ManifestSet, ManifestSetMember};
use turnkey_client::generated::external::data::v1::TvcDeployment;

use super::tvc::{expected_pivot_args, Descriptor, REQUEST_KEY_HASH_ARG};
use crate::config::{app_config, lower_hex, ReleaseContext, SHA256_HEX_LEN, SHORT_SHA_HEX_LEN};
use crate::tools::Credentials;

/// A deployment as the Turnkey API returns it.
#[derive(Deserialize)]
#[serde(transparent)]
pub(crate) struct TurnkeyDeployment(pub(crate) TvcDeployment);

/// What a deployment's manifest says. `approve` and `approve_live` return it verified against the
/// release config; `unverified` only reads it.
#[derive(Debug, Clone)]
pub(crate) struct Approved {
    pub(crate) manifest_digest: String,
    pub(crate) executable_digest: String,
    pub(crate) quorum_public_key: Vec<u8>,
    pub(crate) namespace: String,
    pub(crate) manifest_set: ManifestSet,
    pub(crate) manifest_nonce: u32,
    pub(crate) share_set_threshold: u32,
    pub(crate) qos_version: String,
    pub(crate) pivot_args: Vec<String>,
    pub(crate) container_url: String,
}

impl TurnkeyDeployment {
    pub(crate) fn container_url(&self) -> Option<&str> {
        self.0
            .pivot_container
            .as_ref()
            .map(|pivot| pivot.container_url.as_str())
    }

    fn decode_manifest(&self) -> Result<ManifestV2> {
        let manifest = self.0.manifest.as_ref().map(|m| m.manifest.as_slice());
        let manifest = manifest
            .filter(|json| !json.is_empty())
            .context("deployment has no manifest")?;
        serde_json::from_slice(manifest).context("decode ManifestV2")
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
        let approved = self.verify_common(
            release,
            deploy_id,
            organization_id,
            &descriptor.pivot_args,
            quorum_public_key,
            container_url,
        )?;
        ensure!(
            approved.executable_digest == descriptor.expected_pivot_digest,
            "approved manifest does not match the locally built executable"
        );
        Ok(approved)
    }

    /// Verification of an existing Turnkey deployment against declarative app config without
    /// rebuilding a Docker descriptor (used by `promote` and `trust`).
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
        let arg = |name| {
            let mut pairs = manifest.pivot.args.windows(2);
            pairs
                .find(|pair| pair[0] == name)
                .map(|pair| pair[1].as_str())
        };
        let release_id = arg("--release-id")
            .filter(|id| lower_hex(id, SHORT_SHA_HEX_LEN))
            .context("deployment manifest is missing a valid --release-id launch argument")?;
        let expected_args = expected_pivot_args(release, release_id, arg(REQUEST_KEY_HASH_ARG));
        self.verify_common(
            release,
            deploy_id,
            organization_id,
            &expected_args,
            quorum_public_key,
            container_url,
        )
    }

    fn verify_common(
        &self,
        release: &ReleaseContext<'_>,
        deploy_id: &str,
        organization_id: &str,
        expected_args: &[String],
        quorum_public_key: &[u8],
        container_url: String,
    ) -> Result<Approved> {
        ensure!(
            !self.0.debug_mode
                && !self.0.delete
                && self.0.id == deploy_id
                && self.0.organization_id == organization_id
                && self.0.app_id == release.app.app_id
                && self.0.qos_version == release.qos_version(),
            "deployment does not match the approved app and QOS runtime"
        );
        let manifest = self.decode_manifest()?;
        ensure!(
            manifest.pivot.args == expected_args
                && !manifest.pivot.debug_mode
                && manifest.pivot.env.is_empty(),
            "measured launch arguments, environment, or debug mode differ from the declarative config"
        );
        if release.network == Network::Mainnet {
            let min_threshold = u32::from(MIN_MAINNET_THRESHOLD);
            ensure!(
                manifest.manifest_set.threshold >= min_threshold
                    && manifest.share_set.threshold >= min_threshold,
                "mainnet requires threshold manifest approval and share recovery"
            );
        }
        ensure!(
            manifest.namespace.quorum_key == quorum_public_key,
            "approved manifest does not match the configured Quorum public key"
        );
        Ok(self.read(manifest, container_url))
    }

    /// The unverified manifest of a deployment, for the `review` diff against the live one.
    pub(crate) fn unverified(&self) -> Result<Approved> {
        let container_url = self.container_url().unwrap_or("<none>").to_owned();
        Ok(self.read(self.decode_manifest()?, container_url))
    }

    fn read(&self, manifest: ManifestV2, container_url: String) -> Approved {
        Approved {
            manifest_digest: encode_lower_hex(&canonical_json_hash(&manifest)),
            executable_digest: encode_lower_hex(&manifest.pivot.hash),
            quorum_public_key: manifest.namespace.quorum_key,
            namespace: manifest.namespace.name,
            manifest_set: ManifestSet {
                threshold: manifest.manifest_set.threshold,
                members: manifest
                    .manifest_set
                    .members
                    .into_iter()
                    .map(|member| ManifestSetMember {
                        alias: member.alias,
                        public_key: member.pub_key,
                    })
                    .collect(),
            },
            manifest_nonce: manifest.namespace.nonce,
            share_set_threshold: manifest.share_set.threshold,
            qos_version: self.0.qos_version.clone(),
            pivot_args: manifest.pivot.args,
            container_url,
        }
    }
}

impl ReleaseContext<'_> {
    pub(crate) fn ensure_separate_from_devnet(&self) -> Result<()> {
        if self.network == Network::Mainnet {
            let devnet = &self.config.networks.devnet;
            ensure!(
                devnet.app_id != self.app.app_id
                    && devnet.security_domain_id != self.app.security_domain_id
                    && app_config(Network::Devnet)?.quorum_public_key
                        != app_config(Network::Mainnet)?.quorum_public_key,
                "mainnet and devnet require separate apps, domains, and Quorum keys"
            );
        }
        Ok(())
    }

    pub(crate) fn quorum_public_key(&self) -> Result<Vec<u8>> {
        let app = app_config(self.network)?;
        P256Public::from_bytes(&app.quorum_public_key)
            .map_err(|error| anyhow::anyhow!("invalid Turnkey app Quorum key ({error:?})"))?;
        Ok(app.quorum_public_key)
    }

    pub(crate) fn approved_live_deployment(
        &self,
        deploy_id: &str,
        credentials: &Credentials,
    ) -> Result<Approved> {
        let deployment = TurnkeyDeployment(credentials.deployment(deploy_id)?);
        let quorum_key = self.quorum_public_key()?;
        deployment.approve_live(self, deploy_id, &credentials.organization_id, &quorum_key)
    }
}
