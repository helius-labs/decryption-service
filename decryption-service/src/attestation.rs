//! Self-served Nitro Boot Proof built once at startup from `/dev/nsm` and `/qos.manifest`.

use std::io;

use axum::body::Bytes;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use qos_nsm::nitro::unsafe_attestation_doc_from_der;
use qos_nsm::types::{NsmRequest, NsmResponse};
use qos_nsm::NsmProvider;
use spr_decryption_wire::constants::{QOS_P256_PUBLIC_LEN, SHA256_LEN};
use spr_decryption_wire::encoding::encode_lower_hex;

/// Pre-serialized Boot Proof JSON (`{"awsAttestationDocB64":...,"ephemeralPublicKeyHex":...,"qosManifestEnvelopeB64":...}`)
/// alongside the hypervisor-signed timestamp from the attestation document.
pub(crate) struct BootProofBundle {
    pub json: Bytes,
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

    let aws_attestation_doc_b64 = STANDARD.encode(&document);
    let ephemeral_public_key_hex = encode_lower_hex(ephemeral_public_key);
    let qos_manifest_envelope_b64 = STANDARD.encode(manifest_envelope_bytes);

    // Base64 and lowercase hex contain no JSON-escapable characters, and keys
    // are emitted in canonical alphabetical order matching the client contract.
    let json = format!(
        r#"{{"awsAttestationDocB64":"{aws_attestation_doc_b64}","ephemeralPublicKeyHex":"{ephemeral_public_key_hex}","qosManifestEnvelopeB64":"{qos_manifest_envelope_b64}"}}"#,
    );

    Ok(BootProofBundle {
        json: Bytes::from(json),
        attestation_timestamp_ms: doc.timestamp,
    })
}

/// Splices a pre-serialized `EncryptedResponse` and pre-serialized `BootProof`
/// into the `{"response":...,"bootProof":...}` payload without re-parsing either.
pub(crate) fn compose_operated(response_json: &str, boot_proof_json: &[u8]) -> Vec<u8> {
    const PREFIX: &[u8] = br#"{"response":"#;
    const MIDDLE: &[u8] = br#","bootProof":"#;
    let mut out = Vec::with_capacity(
        PREFIX.len() + response_json.len() + MIDDLE.len() + boot_proof_json.len() + 1,
    );
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(response_json.as_bytes());
    out.extend_from_slice(MIDDLE);
    out.extend_from_slice(boot_proof_json);
    out.push(b'}');
    out
}
