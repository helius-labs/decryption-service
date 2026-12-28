//! The pinned `NetworkTrust` of a network: read it, compare it with a deployment, derive it.

use std::fs;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use spr_decryption_client::operator::{fetch_request_key, AttestedRequestKey, ManifestTrust};
use spr_decryption_client::ReqwestTransport;
use spr_decryption_wire::crypto::request_key_hash;
use spr_decryption_wire::encoding::{encode_lower_hex, parse_strict_json};
use spr_decryption_wire::protocol::Network;
use spr_decryption_wire::trust::{ManifestSet, NetworkTrust};

use super::manifest::{Approved, TurnkeyDeployment};
use super::tvc::{deployment_status, REQUEST_KEY_HASH_ARG};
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

/// The `--request-key-hash` of a release that serves the pinned request key.
pub(crate) fn pinned_request_key_hash(trust: &NetworkTrust) -> String {
    encode_lower_hex(&request_key_hash(&trust.request_public_key))
}

impl ReleaseContext<'_> {
    pub(crate) fn check_trust(&self, pinned: &NetworkTrust, approved: &Approved) -> Result<()> {
        let request_key_arg = [REQUEST_KEY_HASH_ARG, &pinned_request_key_hash(pinned)];
        for (field, same) in [
            ("namespace", approved.namespace == pinned.namespace),
            (
                "manifestSet",
                same_manifest_set(&approved.manifest_set, &pinned.manifest_set),
            ),
            (
                "quorumPublicKey",
                approved.quorum_public_key == pinned.quorum_public_key,
            ),
            (
                REQUEST_KEY_HASH_ARG,
                approved
                    .pivot_args
                    .windows(2)
                    .any(|pair| pair == request_key_arg),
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
        let approved = self.approved_for_pinning(
            &TurnkeyDeployment(credentials.deployment(&args.deploy_id)?),
            &args.deploy_id,
            &deployment_status(&args.deploy_id)?,
            &credentials.organization_id,
            &self.quorum_public_key()?,
        )?;
        let live = self.live_request_key(&approved)?;
        self.write_trust(&approved, live, &self.trust_path())?;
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

    /// The manifest of `deployment`, once it is READY, its manifest invariants hold, and its
    /// manifest set is the one `release.json` names.
    pub(crate) fn approved_for_pinning(
        &self,
        deployment: &TurnkeyDeployment,
        deploy_id: &str,
        (ready, raw_status): &(bool, String),
        organization_id: &str,
        quorum_public_key: &[u8],
    ) -> Result<Approved> {
        ensure!(
            *ready,
            "deployment {deploy_id} is not READY (status: {raw_status})"
        );
        let approved =
            deployment.approve_live(self, deploy_id, organization_id, quorum_public_key)?;
        self.check_configured_operators(&approved.manifest_set)?;
        Ok(approved)
    }

    /// Writes the trust clients must pin to accept `approved` and encrypt to the request key that
    /// a replica running that very manifest proved.
    pub(crate) fn write_trust(
        &self,
        approved: &Approved,
        live: AttestedRequestKey,
        path: &Path,
    ) -> Result<()> {
        let live_manifest = encode_lower_hex(&live.manifest_hash);
        ensure!(
            live_manifest == approved.manifest_digest,
            "the live replica at {} runs manifest {live_manifest}, not {}; promote the deployment first",
            self.app.endpoint,
            approved.manifest_digest
        );
        let trust = NetworkTrust {
            network: self.network,
            namespace: approved.namespace.clone(),
            manifest_set: approved.manifest_set.clone(),
            quorum_public_key: approved.quorum_public_key.clone(),
            request_public_key: live.request_public_key,
        };
        trust.validate().context(
            "deployment manifest, request key and release.json do not form a valid trust pin",
        )?;
        write_json(path, &trust)
    }
}
