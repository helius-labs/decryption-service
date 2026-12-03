//! Manifest envelope approval against the pinned manifest set.

use spr_decryption_wire::constants::SHA256_LEN;
use spr_decryption_wire::error::TvcError;
use spr_decryption_wire::policy::{IdentityPcrs, ManifestSetMember, ReleasePolicy};

/// The manifest hash and matched PCR tuple when the pinned manifest set approved this envelope.
///
/// The caller must check the Nitro attestation document's PCR0–3 against the returned
/// [`IdentityPcrs`] so manifest and attestation measurements never mix across allowed entries.
pub(crate) fn approved_manifest_digest(
    envelope: &[u8],
    policy: &ReleasePolicy,
) -> Result<([u8; SHA256_LEN], IdentityPcrs), TvcError> {
    use qos_core::protocol::services::boot::manifest::{
        canonical_json_hash, VersionedManifestEnvelope,
    };

    let fail = || TvcError::boot("manifest");
    let versioned =
        VersionedManifestEnvelope::try_from_slice_compat(envelope).map_err(|_| fail())?;
    let VersionedManifestEnvelope::V2(parsed) = &versioned else {
        return Err(fail());
    };
    let manifest = &parsed.manifest;
    let set = &manifest.manifest_set;
    if set.threshold != policy.manifest_set.threshold
        || !same_manifest_set(&policy.manifest_set.members, &set.members)
    {
        return Err(fail());
    }
    versioned.check_approvals().map_err(|_| fail())?;
    if manifest.pivot.debug_mode
        || !manifest.pivot.env.is_empty()
        || manifest.namespace.name != policy.namespace
        || u64::from(manifest.namespace.nonce) < policy.minimum_manifest_nonce
        || manifest.namespace.quorum_key != policy.quorum_public_key
    {
        return Err(fail());
    }
    let matched_pcrs = policy
        .allowed_qos_identity_pcrs
        .iter()
        .copied()
        .find(|pcrs| {
            manifest.enclave.pcr0 == pcrs.pcr0
                && manifest.enclave.pcr1 == pcrs.pcr1
                && manifest.enclave.pcr2 == pcrs.pcr2
                && manifest.enclave.pcr3 == pcrs.pcr3
        })
        .ok_or_else(fail)?;
    Ok((canonical_json_hash(manifest), matched_pcrs))
}

fn same_manifest_set(
    pinned: &[ManifestSetMember],
    live: &[qos_core::protocol::services::boot::QuorumMember],
) -> bool {
    pinned.len() == live.len()
        && pinned.iter().all(|member| {
            live.iter()
                .any(|live| live.alias == member.alias && live.pub_key == member.public_key)
        })
}
