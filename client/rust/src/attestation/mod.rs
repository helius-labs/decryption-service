//! Boot Proof verification: the manifest envelope against the pinned manifest set, then the
//! Nitro COSE_Sign1 signature, AWS Nitro X.509 certificate chain, PCR0–3, PCR17, replica
//! ephemeral key, and freshness.

pub(crate) mod cbor;
mod manifest;
mod nitro;

pub(crate) use manifest::approved_manifest_digest;
use nitro::*;

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sha2::{Digest, Sha384};
use spr_decryption_wire::constants::{
    MAX_CLOCK_SKEW_MS, QOS_P256_PUBLIC_LEN, SHA256_LEN, SHA384_LEN,
};
use spr_decryption_wire::encoding::{encode_lower_hex, jcs_serialize};
use spr_decryption_wire::error::{ErrorCode, TvcError};
pub use spr_decryption_wire::policy::IdentityPcrs;

use self::cbor::{decode_cbor, decode_nitro_cbor, Cbor};

const PCR_COUNT: usize = 32;
const LIVE_MANIFEST_DOMAIN: &str = "qos-live-manifest-pcr-commitment-v1";
/// The attestation document and the ephemeral key the Boot Proof names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootProof {
    pub attestation: Vec<u8>,
    pub ephemeral_public_key: [u8; QOS_P256_PUBLIC_LEN],
    /// QOS manifest envelope. Empty on the synthetic documents the chain tests build.
    pub manifest_envelope: Vec<u8>,
}

/// Time validity bounds of a cryptographically verified Boot Proof.
///
/// Reusing a cached entry when [`VerifiedBootBounds::is_valid_at`] holds under
/// the exact same policy, ephemeral key, and Boot Proof bytes is equivalent to
/// re-running `approved_manifest_digest` and `verify_boot_proof`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerifiedBootBounds {
    pub(crate) attestation_ms: u64,
    pub(crate) root_not_before_ms: u64,
    pub(crate) root_not_after_ms: u64,
}

impl VerifiedBootBounds {
    pub(crate) fn is_valid_at(self, now_ms: u64) -> bool {
        now_ms > 0
            && self.attestation_ms <= now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
            && now_ms >= self.root_not_before_ms
            && now_ms <= self.root_not_after_ms
    }
}

pub(crate) fn verify_boot_proof(
    app_ephemeral_public_key: &[u8],
    boot: &BootProof,
    manifest_digest: &[u8; SHA256_LEN],
    expected: &IdentityPcrs,
    now_ms: u64,
) -> Result<VerifiedBootBounds, TvcError> {
    let decoded = decode_attestation(boot).map_err(|_| TvcError::boot("decode"))?;
    let attestation_ms = validate_shape(&decoded.document).map_err(|_| TvcError::boot("shape"))?;
    assert_fresh(attestation_ms, now_ms).map_err(|_| TvcError::boot("timestamp"))?;
    verify_bindings(
        app_ephemeral_public_key,
        boot,
        &decoded.document,
        manifest_digest,
        expected,
    )
    .map_err(|_| TvcError::boot("bindings"))?;
    let (root_not_before_ms, root_not_after_ms) = verify_aws(
        decoded.protected,
        decoded.payload,
        decoded.signature,
        &decoded.document,
        attestation_ms,
        now_ms,
    )
    .map_err(|_| TvcError::boot("aws-chain"))?;
    Ok(VerifiedBootBounds {
        attestation_ms,
        root_not_before_ms,
        root_not_after_ms,
    })
}

struct DecodedAttestation<'a> {
    protected: &'a [u8],
    payload: &'a [u8],
    signature: &'a [u8],
    document: Cbor<'a>,
}

fn decode_attestation(boot: &BootProof) -> Result<DecodedAttestation<'_>, TvcError> {
    let decoded = decode_cbor(&boot.attestation)?;
    let [protected, _, payload, signature] = decoded.as_array()? else {
        return Err(unverified());
    };
    let payload_bytes = payload.as_bytes()?;
    Ok(DecodedAttestation {
        protected: protected.as_bytes()?,
        payload: payload_bytes,
        signature: signature.as_bytes()?,
        document: decode_nitro_cbor(payload_bytes)?,
    })
}

fn verify_aws(
    protected: &[u8],
    payload: &[u8],
    signature: &[u8],
    attestation: &Cbor<'_>,
    attestation_ms: u64,
    now_ms: u64,
) -> Result<(u64, u64), TvcError> {
    let certificate = attestation.map_get_str("certificate")?.as_bytes()?;
    let bundle = attestation.map_get_str("cabundle")?.as_array()?;
    if bundle.is_empty() {
        return Err(unverified());
    }
    let cabundle: Vec<&[u8]> = bundle
        .iter()
        .map(Cbor::as_bytes)
        .collect::<Result<_, _>>()?;
    verify_cose(protected, payload, signature, certificate)?;
    let root = pinned_root()?;
    verify_certificate_chain_with_bounds(
        certificate,
        &cabundle,
        &root.der,
        root.bounds,
        attestation_ms,
        now_ms,
    )
}

fn unverified() -> TvcError {
    TvcError::new(ErrorCode::BootProofUnverified)
}

fn validate_shape(attestation: &Cbor<'_>) -> Result<u64, TvcError> {
    let module_id = attestation.map_get_str("module_id")?.as_str()?;
    if module_id.is_empty() || attestation.map_get_str("digest")?.as_str()? != "SHA384" {
        return Err(unverified());
    }
    let timestamp = attestation.map_get_str("timestamp")?.as_i64()?;
    let timestamp = u64::try_from(timestamp)
        .ok()
        .filter(|&ms| ms > 0)
        .ok_or_else(unverified)?;
    match attestation.map_get_str("nonce") {
        Ok(Cbor::Null) | Err(_) => {}
        Ok(_) => return Err(unverified()),
    }
    let pcrs = attestation.map_get_str("pcrs")?;
    if pcrs.as_map()?.len() != PCR_COUNT {
        return Err(unverified());
    }
    for index in 0..PCR_COUNT as i64 {
        if pcrs.map_get_int(index)?.as_bytes()?.len() != SHA384_LEN {
            return Err(unverified());
        }
    }
    Ok(timestamp)
}

fn assert_fresh(timestamp_ms: u64, now_ms: u64) -> Result<(), TvcError> {
    if now_ms == 0 || timestamp_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(unverified());
    }
    Ok(())
}

fn verify_bindings(
    app_ephemeral_public_key: &[u8],
    boot: &BootProof,
    attestation: &Cbor<'_>,
    manifest_digest: &[u8; SHA256_LEN],
    expected: &IdentityPcrs,
) -> Result<(), TvcError> {
    let manifest = attestation.map_get_str("user_data")?.as_bytes()?;
    if manifest != manifest_digest.as_slice() {
        return Err(unverified());
    }
    let attested = attestation.map_get_str("public_key")?.as_bytes()?;
    if app_ephemeral_public_key != attested || boot.ephemeral_public_key.as_slice() != attested {
        return Err(unverified());
    }
    let pcrs = attestation.map_get_str("pcrs")?;
    let pinned = [expected.pcr0, expected.pcr1, expected.pcr2, expected.pcr3];
    for (index, expected_pcr) in (0..).zip(&pinned) {
        if pcrs.map_get_int(index)?.as_bytes()? != expected_pcr.as_slice() {
            return Err(unverified());
        }
    }
    if pcrs.map_get_int(17)?.as_bytes()? != live_manifest_pcr(manifest, attested).as_slice() {
        return Err(unverified());
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LiveManifestCommitment<'a> {
    domain: &'a str,
    ephemeral_public_key: String,
    manifest_hash: String,
}

fn live_manifest_pcr(manifest: &[u8], ephemeral: &[u8]) -> [u8; SHA384_LEN] {
    let preimage = jcs_serialize(&LiveManifestCommitment {
        domain: LIVE_MANIFEST_DOMAIN,
        ephemeral_public_key: encode_lower_hex(ephemeral),
        manifest_hash: encode_lower_hex(manifest),
    })
    .expect("ASCII manifest commitment");
    let commitment = Sha384::digest(preimage.as_bytes());
    Sha384::new()
        .chain_update([0u8; SHA384_LEN])
        .chain_update(commitment)
        .finalize()
        .into()
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "../../tests/unit/attestation.rs"]
mod tests;
