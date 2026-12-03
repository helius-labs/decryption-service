//! Self-served Nitro Boot Proof built once at startup from `/dev/nsm` and `/qos.manifest`.

use std::io;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use qos_nsm::nitro::unsafe_attestation_doc_from_der;
use qos_nsm::types::{NsmRequest, NsmResponse};
use qos_nsm::NsmProvider;
use serde::Serialize;
use serde_json::value::RawValue;
use spr_decryption_wire::constants::{QOS_P256_PUBLIC_LEN, SHA256_LEN};
use spr_decryption_wire::encoding::encode_lower_hex;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BootProofWire {
    aws_attestation_doc_b64: String,
    ephemeral_public_key_hex: String,
    qos_manifest_envelope_b64: String,
}

/// Pre-serialized Boot Proof JSON alongside the hypervisor-signed timestamp from
/// the attestation document.
pub(crate) struct BootProofBundle {
    pub json: Box<RawValue>,
    pub attestation_timestamp_ms: u64,
}

/// Requests a live Nitro attestation document bound to `manifest_digest` and
/// `ephemeral_public_key`, verifies its shape against those inputs, and
/// pre-serializes the wire Boot Proof JSON once for the lifetime of this replica.
///
/// Quorum OS has already extended and locked PCR17 with the live manifest
/// commitment before pivoting to this executable, so the returned COSE_Sign1
/// document carries identical PCR0–3 and PCR17 measurements.
pub(crate) fn build_boot_proof(
    nsm: &dyn NsmProvider,
    manifest_digest: &[u8; SHA256_LEN],
    ephemeral_public_key: &[u8],
    manifest_envelope_bytes: &[u8],
) -> io::Result<BootProofBundle> {
    if ephemeral_public_key.len() != QOS_P256_PUBLIC_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "QOS ephemeral public key has an unexpected length",
        ));
    }
    if manifest_envelope_bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "QOS manifest envelope is empty",
        ));
    }

    let response = nsm.nsm_process_request(NsmRequest::Attestation {
        user_data: Some(manifest_digest.to_vec()),
        nonce: None,
        public_key: Some(ephemeral_public_key.to_vec()),
    });
    let NsmResponse::Attestation { document } = response else {
        return Err(io::Error::other(
            "NSM failed to produce boot attestation document",
        ));
    };

    let doc = unsafe_attestation_doc_from_der(&document).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "NSM returned invalid attestation document",
        )
    })?;
    if doc.timestamp == 0
        || doc.nonce.is_some()
        || doc.user_data.as_deref().map(Vec::as_slice) != Some(manifest_digest.as_slice())
        || doc.public_key.as_deref().map(Vec::as_slice) != Some(ephemeral_public_key)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NSM boot attestation document does not match startup inputs",
        ));
    }

    let serialized = serde_json::to_string(&BootProofWire {
        aws_attestation_doc_b64: STANDARD.encode(&document),
        ephemeral_public_key_hex: encode_lower_hex(ephemeral_public_key),
        qos_manifest_envelope_b64: STANDARD.encode(manifest_envelope_bytes),
    })
    .map_err(io::Error::other)?;
    let json = RawValue::from_string(serialized).map_err(io::Error::other)?;

    Ok(BootProofBundle {
        json,
        attestation_timestamp_ms: doc.timestamp,
    })
}
