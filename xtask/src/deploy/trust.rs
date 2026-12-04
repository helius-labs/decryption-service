//! The pinned `NetworkTrust` of a network: read it, compare it with a deployment, derive it.

use std::fs;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use spr_decryption_wire::encoding::parse_strict_json;
use spr_decryption_wire::protocol::Network;
use spr_decryption_wire::trust::NetworkTrust;

use super::manifest::Approved;
use crate::config::ReleaseContext;

/// `None` when `path` is absent or holds `null`: the network is not pinned yet.
pub(crate) fn read_trust(path: &Path, network: Network) -> Result<Option<NetworkTrust>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let json = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let Some(trust) = parse_strict_json::<Option<NetworkTrust>>(&json)
        .with_context(|| format!("decode {}", path.display()))?
    else {
        return Ok(None);
    };
    ensure!(
        trust.network == network,
        "{} pins {}, not {network}",
        path.display(),
        trust.network
    );
    trust
        .validate()
        .with_context(|| format!("validate {}", path.display()))?;
    Ok(Some(trust))
}

pub(crate) fn no_trust_note(network: Network) -> String {
    format!(
        "note: {network} has no pinned trust yet; trust gate and live check skipped. Once the deployment is live, run `cargo xtask trust {network} --deploy-id <id>` and release the SDKs"
    )
}

impl ReleaseContext<'_> {
    /// What clients must pin to accept `approved`.
    pub(crate) fn trust_of(&self, approved: &Approved) -> Result<NetworkTrust> {
        let trust = NetworkTrust {
            network: self.network,
            namespace: approved.namespace.clone(),
            manifest_set: approved.manifest_set.clone(),
            quorum_key_id: self.app.quorum_key_id.clone(),
            quorum_key_epoch: self.app.quorum_key_epoch,
            quorum_public_key: approved.quorum_public_key.clone(),
        };
        trust
            .validate()
            .context("deployment manifest and release.json do not form a valid trust pin")?;
        Ok(trust)
    }

    pub(crate) fn check_trust(&self, pinned: &NetworkTrust, approved: &Approved) -> Result<()> {
        let deployed = self.trust_of(approved)?;
        for (field, same) in [
            ("namespace", deployed.namespace == pinned.namespace),
            ("manifestSet", deployed.manifest_set == pinned.manifest_set),
            (
                "quorumPublicKey",
                deployed.quorum_public_key == pinned.quorum_public_key,
            ),
            (
                "quorumKeyId",
                deployed.quorum_key_id == pinned.quorum_key_id,
            ),
            (
                "quorumKeyEpoch",
                deployed.quorum_key_epoch == pinned.quorum_key_epoch,
            ),
        ] {
            ensure!(
                same,
                "deployment {field} differs from the pinned {} trust; pinned clients would reject it (if intended, run `cargo xtask trust` and release the SDKs first)",
                self.network
            );
        }
        Ok(())
    }
}
