//! The pinned `NetworkTrust` of a network: read it, compare it with a deployment, derive it.

use std::fs;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use spr_decryption_client::operator::{fetch_request_key, AttestedRequestKey, ManifestTrust};
use spr_decryption_client::ReqwestTransport;
use spr_decryption_wire::encoding::{encode_lower_hex, parse_strict_json};
use spr_decryption_wire::protocol::Network;
use spr_decryption_wire::trust::{ManifestSet, NetworkTrust};

use super::manifest::{Approved, TurnkeyDeployment};
use super::tvc::deployment_status;
use crate::cli::TrustArgs;
use crate::config::{write_json, ReleaseContext};
use crate::tools::Credentials;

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
    /// What clients must pin to accept `approved` and encrypt to `request_public_key`.
    pub(crate) fn trust_of(
        &self,
        approved: &Approved,
        request_public_key: Vec<u8>,
    ) -> Result<NetworkTrust> {
        let trust = NetworkTrust {
            network: self.network,
            namespace: approved.namespace.clone(),
            manifest_set: approved.manifest_set.clone(),
            quorum_public_key: approved.quorum_public_key.clone(),
            request_public_key,
        };
        trust.validate().context(
            "deployment manifest, request key and release.json do not form a valid trust pin",
        )?;
        Ok(trust)
    }

    /// Compares what the manifest says. A manifest does not name the request key: the enclave
    /// derives it from the Quorum key, and the live check after a cutover encrypts to the pinned
    /// one, so an enclave with another request key fails there.
    pub(crate) fn check_trust(&self, pinned: &NetworkTrust, approved: &Approved) -> Result<()> {
        let deployed = self.trust_of(approved, pinned.request_public_key.clone())?;
        for (field, same) in [
            ("namespace", deployed.namespace == pinned.namespace),
            (
                "manifestSet",
                same_manifest_set(&deployed.manifest_set, &pinned.manifest_set),
            ),
            (
                "quorumPublicKey",
                deployed.quorum_public_key == pinned.quorum_public_key,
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

    /// The manifest set `trust` pins must be the operators and threshold `release.json` names.
    pub(crate) fn check_configured_operators(&self, set: &ManifestSet) -> Result<()> {
        let operators = &self.app.hosted_operators;
        ensure!(
            set.threshold == self.app.quorum_threshold,
            "manifest set threshold {} is not the {} quorumThreshold {} of release.json",
            set.threshold,
            self.network,
            self.app.quorum_threshold
        );
        ensure!(
            set.members.len() == operators.len()
                && operators
                    .iter()
                    .all(|op| set.members.iter().any(|member| member.alias == op.name)),
            "manifest set members ({}) are not the {} hostedOperators of release.json",
            set.members
                .iter()
                .map(|member| member.alias.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            self.network
        );
        Ok(())
    }
}

/// Both sets have distinct members, so equal size and containment is set equality.
fn same_manifest_set(deployed: &ManifestSet, pinned: &ManifestSet) -> bool {
    deployed.threshold == pinned.threshold
        && deployed.members.len() == pinned.members.len()
        && deployed
            .members
            .iter()
            .all(|member| pinned.members.contains(member))
}

impl ReleaseContext<'_> {
    pub(crate) fn trust(&self, args: &TrustArgs) -> Result<()> {
        let credentials = Credentials::load()?;
        self.write_trust(
            &TurnkeyDeployment(credentials.deployment(&args.deploy_id)?),
            &args.deploy_id,
            &deployment_status(&args.deploy_id)?,
            &credentials.organization_id,
            &self.quorum_public_key()?,
            |approved| self.live_request_key(approved),
            &self.trust_path(),
        )?;
        println!("Release the SDKs: clients accept this deployment only once they ship this file.");
        Ok(())
    }

    /// The request key of the replica behind the app endpoint, attested under `approved`.
    fn live_request_key(&self, approved: &Approved) -> Result<AttestedRequestKey> {
        let transport = ReqwestTransport::new().context("build request key HTTP client")?;
        let trust = ManifestTrust {
            namespace: &approved.namespace,
            manifest_set: &approved.manifest_set,
            quorum_public_key: &approved.quorum_public_key,
        };
        fetch_request_key(&self.app.endpoint, trust, &transport)
            .context("the live replica did not prove its request key")
    }

    /// Writes the trust clients must pin to accept `deployment`, once it is READY, its manifest
    /// invariants hold, its manifest set is the one `release.json` names, and a replica running
    /// that very manifest proved its request key.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_trust(
        &self,
        deployment: &TurnkeyDeployment,
        deploy_id: &str,
        (ready, raw_status): &(bool, String),
        organization_id: &str,
        quorum_public_key: &[u8],
        request_key: impl FnOnce(&Approved) -> Result<AttestedRequestKey>,
        path: &Path,
    ) -> Result<()> {
        ensure!(
            *ready,
            "deployment {deploy_id} is not READY (status: {raw_status})"
        );
        let approved =
            deployment.approve_live(self, deploy_id, organization_id, quorum_public_key)?;
        self.check_configured_operators(&approved.manifest_set)?;
        let live = request_key(&approved)?;
        ensure!(
            encode_lower_hex(&live.manifest_hash) == approved.manifest_digest,
            "the live replica at {} runs manifest {}, not {} of deployment {deploy_id}; promote it first",
            self.app.endpoint,
            encode_lower_hex(&live.manifest_hash),
            approved.manifest_digest
        );
        let trust = self.trust_of(&approved, live.request_public_key)?;
        write_json(path, &trust)
    }
}
