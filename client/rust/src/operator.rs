//! Live replica attestation check for workspace operator tooling (`xtask`).
//!
//! Posts one encrypted `PublicKeys` operation directly to the enclave's
//! `POST /v1/decryption/operations` endpoint and verifies the replica's
//! App Proof, decrypted result, self-served QOS manifest envelope, and AWS Nitro
//! Boot Proof against an operator-approved deployment.

use qos_core::protocol::services::boot::manifest::{
    canonical_json_hash, VersionedManifestEnvelope,
};
use spr_decryption_wire::constants::{
    API_VERSION, EXPECTED_TURNKEY_TRUST_ROOT_ID, MAX_ENCRYPTED_RESPONSE_BYTES, SHA256_LEN,
};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::policy::IdentityPcrs;
use spr_decryption_wire::protocol::{
    service_request_digest, ServiceOperation, ServiceRequest, ServiceResult,
};

use crate::attestation::{now_ms, verify_boot_proof};
use crate::client::exchange::{
    bind_operation_proof, open_service_result, parse_operation_answer, random_32,
    response_http_limit, seal_request,
};
use crate::connection::{
    join, require_https_origin, response_keypair, verify_app_signature, Transport,
};
use crate::ClientError;

/// Ed25519 basepoint B (compressed Edwards Y, prime order l) — valid, on-curve, non-weak.
pub(crate) const PROBE_OWNER_ED25519: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// Expected measurements of a live enclave deployment to verify over HTTPS.
pub struct LiveReplicaCheck<'a> {
    pub endpoint: &'a str,
    pub quorum_key_id: &'a str,
    pub quorum_key_epoch: u64,
    pub quorum_public_key: &'a [u8],
    pub manifest_digest: [u8; SHA256_LEN],
    pub executable_digest: [u8; SHA256_LEN],
    pub qos_identity_pcrs: IdentityPcrs,
    pub turnkey_trust_root_id: &'a str,
}

/// Verifies a live enclave directly at `POST <endpoint>/v1/decryption/operations`:
/// Quorum key possession, App Proof, self-served manifest envelope, and AWS Nitro Boot Proof.
pub fn verify_live_replica(
    check: &LiveReplicaCheck<'_>,
    transport: &dyn Transport,
) -> Result<(), ClientError> {
    if check.turnkey_trust_root_id != EXPECTED_TURNKEY_TRUST_ROOT_ID {
        return Err(TvcError::new(ErrorCode::ReleasePolicyInvalid).into());
    }
    require_https_origin(check.endpoint)?;

    let (pair, public) = response_keypair();
    let request = ServiceRequest {
        version: API_VERSION,
        request_id: random_32()?,
        quorum_key_id: check.quorum_key_id.to_owned(),
        quorum_key_epoch: check.quorum_key_epoch,
        client_response_public_key: public,
        operation: ServiceOperation::PublicKeys {
            address: bs58::encode(PROBE_OWNER_ED25519).into_string(),
        },
    };
    let digest = service_request_digest(&request)?;
    let wire = seal_request(&request, check.quorum_public_key)?;
    let limit = response_http_limit(MAX_ENCRYPTED_RESPONSE_BYTES)?;
    let url = join(check.endpoint, "/v1/decryption/operations");
    let body = transport.post(&url, &wire, limit)?;
    let (response, boot) = parse_operation_answer(&body)?;
    if response.version != API_VERSION || response.request_id != request.request_id {
        return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into());
    }
    if response.encrypted_result.len() as u64 > MAX_ENCRYPTED_RESPONSE_BYTES {
        return Err(ClientError::ResponseTooLarge);
    }

    verify_app_signature(&response.tvc_app_proof)?;
    verify_live_manifest(&boot.manifest_envelope, check)?;
    verify_boot_proof(
        &response.tvc_app_proof.public_key,
        &boot,
        &check.manifest_digest,
        &check.qos_identity_pcrs,
        now_ms(),
    )?;
    bind_operation_proof(
        &response.tvc_app_proof,
        &digest,
        &response.encrypted_result,
        &request.request_id,
        request.operation.kind(),
    )?;

    if !matches!(
        open_service_result(&pair, &response.encrypted_result)?,
        ServiceResult::PublicKeys { .. }
    ) {
        return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch).into());
    }
    Ok(())
}

fn verify_live_manifest(envelope: &[u8], check: &LiveReplicaCheck<'_>) -> Result<(), TvcError> {
    let fail = || TvcError::boot("manifest");
    let versioned =
        VersionedManifestEnvelope::try_from_slice_compat(envelope).map_err(|_| fail())?;
    let VersionedManifestEnvelope::V2(parsed) = &versioned else {
        return Err(fail());
    };
    versioned.check_approvals().map_err(|_| fail())?;
    let manifest = &parsed.manifest;
    if manifest.pivot.debug_mode
        || !manifest.pivot.env.is_empty()
        || canonical_json_hash(manifest) != check.manifest_digest
        || manifest.pivot.hash != check.executable_digest
        || manifest.namespace.quorum_key != check.quorum_public_key
        || manifest.enclave.pcr0.as_slice() != check.qos_identity_pcrs.pcr0.as_slice()
        || manifest.enclave.pcr1.as_slice() != check.qos_identity_pcrs.pcr1.as_slice()
        || manifest.enclave.pcr2.as_slice() != check.qos_identity_pcrs.pcr2.as_slice()
        || manifest.enclave.pcr3.as_slice() != check.qos_identity_pcrs.pcr3.as_slice()
    {
        return Err(fail());
    }
    Ok(())
}
