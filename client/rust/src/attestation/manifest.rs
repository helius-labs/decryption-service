//! Manifest envelope approval against the pinned manifest set.

use qos_core::protocol::services::boot::manifest::{
    canonical_json_hash, VersionedManifestEnvelope,
};
use qos_core::protocol::services::boot::QuorumMember;
use spr_decryption_wire::constants::SHA256_LEN;
use spr_decryption_wire::error::TvcError;
use spr_decryption_wire::trust::ManifestSetMember;

use super::{unverified, ManifestTrust};

/// A manifest the pinned operators approved: its hash and its own PCR0-3, which the Nitro
/// attestation must carry.
pub(super) struct ApprovedManifest {
    pub(super) hash: [u8; SHA256_LEN],
    pub(super) pcrs: [Vec<u8>; 4],
}

pub(super) fn approved_manifest(
    envelope: &[u8],
    trust: ManifestTrust<'_>,
) -> Result<ApprovedManifest, TvcError> {
    let versioned =
        VersionedManifestEnvelope::try_from_slice_compat(envelope).map_err(|_| unverified())?;
    let VersionedManifestEnvelope::V2(parsed) = &versioned else {
        return Err(unverified());
    };
    let manifest = &parsed.manifest;
    let set = &manifest.manifest_set;
    // `check_approvals` counts approvals against the manifest's own set, so that set must be
    // the pinned one first.
    if set.threshold != trust.manifest_set.threshold
        || !same_members(&trust.manifest_set.members, &set.members)
    {
        return Err(unverified());
    }
    versioned.check_approvals().map_err(|_| unverified())?;
    if manifest.pivot.debug_mode
        || !manifest.pivot.env.is_empty()
        || manifest.namespace.name != trust.namespace
        || manifest.namespace.quorum_key != trust.quorum_public_key
    {
        return Err(unverified());
    }
    let enclave = &manifest.enclave;
    Ok(ApprovedManifest {
        hash: canonical_json_hash(manifest),
        pcrs: [&enclave.pcr0, &enclave.pcr1, &enclave.pcr2, &enclave.pcr3].map(Clone::clone),
    })
}

fn same_members(pinned: &[ManifestSetMember], live: &[QuorumMember]) -> bool {
    pinned.len() == live.len()
        && pinned.iter().all(|member| {
            live.iter()
                .any(|live| live.alias == member.alias && live.pub_key == member.public_key)
        })
}
