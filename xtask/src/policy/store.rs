//! Release policy file loading, deployment compatibility gates, and wall-clock helper.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use spr_decryption_wire::policy::{
    IdentityPcrs, MainnetTrust, PinnedReleaseAuthorities, ReleasePolicy, SignedReleasePolicy,
};
use spr_decryption_wire::protocol::Network;

use super::ceremony::{verify_policy_document, VerifyPolicyInput};
use crate::config::{read_json, ReleaseContext};
use crate::deploy::Approved;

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

pub(crate) fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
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

pub(super) fn load_optional_bundled_policy(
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

pub(crate) fn load_verified_active_policy(
    release: &ReleaseContext<'_>,
    explicit_path: Option<&Path>,
    mainnet_trust: Option<&MainnetTrust>,
) -> Result<Option<LoadedPolicy>> {
    let loaded = match explicit_path {
        Some(path) => Some(load_policy_file(path, release.network(), mainnet_trust)?),
        None => load_optional_bundled_policy(release, mainnet_trust)?,
    };
    if let Some(loaded) = &loaded {
        verify_policy_document(VerifyPolicyInput {
            signed: &loaded.signed,
            network: release.network(),
            authorities: &loaded.authorities,
            trust: mainnet_trust,
            previous: None,
            now_ms: now_ms()?,
        })?;
    }
    Ok(loaded)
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
