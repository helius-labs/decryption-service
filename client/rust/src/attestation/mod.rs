//! Boot Proof verification: the manifest envelope against the pinned [`NetworkTrust`] (ours),
//! then the Nitro attestation through Turnkey's `qos_nsm` (COSE_Sign1 signature, X.509 chain to
//! the AWS Nitro root, `user_data`, PCR0-3, PCR17).

mod manifest;

use std::time::{SystemTime, UNIX_EPOCH};

use qos_nsm::nitro::{
    attestation_doc_from_der, cert_from_pem, unsafe_attestation_doc_from_der,
    verify_attestation_doc_against_manifest_live, ManifestAttestationInput, AWS_ROOT_CERT_PEM,
};
use spr_decryption_wire::constants::{MAX_CLOCK_SKEW_MS, QOS_P256_PUBLIC_LEN, SHA256_LEN};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::trust::NetworkTrust;

use self::manifest::approved_manifest;

/// The Boot Proof a reply carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BootProof {
    pub(crate) attestation: Vec<u8>,
    pub(crate) ephemeral_public_key: [u8; QOS_P256_PUBLIC_LEN],
    pub(crate) manifest_envelope: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerifiedBoot {
    pub(crate) manifest_hash: [u8; SHA256_LEN],
    pub(crate) attestation_ms: u64,
}

/// The one check of a Boot Proof that depends on the clock.
pub(crate) fn is_from_the_future(attestation_ms: u64, now_ms: u64) -> bool {
    attestation_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
}

/// Every failure is [`ErrorCode::BootProofUnverified`].
pub(crate) fn verify_boot_proof(
    app_proof_public_key: &[u8],
    boot: &BootProof,
    trust: &NetworkTrust,
    now_ms: u64,
) -> Result<VerifiedBoot, TvcError> {
    let manifest = approved_manifest(&boot.manifest_envelope, trust)?;
    // Nitro leaf certificates live three hours and enclaves outlive them, so the chain is
    // validated at the document's own timestamp. It is read unauthenticated here; the document
    // that carries it is authenticated next.
    let attestation_ms = unsafe_attestation_doc_from_der(&boot.attestation)
        .map_err(|_| unverified())?
        .timestamp;
    if is_from_the_future(attestation_ms, now_ms) {
        return Err(unverified());
    }
    let document = attestation_doc_from_der(&boot.attestation, &root_der()?, attestation_ms / 1000)
        .map_err(|_| unverified())?;
    let attested = document.public_key.as_ref().map(|key| key.as_slice());
    if attested != Some(app_proof_public_key)
        || attested != Some(boot.ephemeral_public_key.as_slice())
    {
        return Err(unverified());
    }
    let [pcr0, pcr1, pcr2, pcr3] = &manifest.pcrs;
    verify_attestation_doc_against_manifest_live(
        &document,
        ManifestAttestationInput {
            manifest_hash: &manifest.hash,
            pcr0,
            pcr1,
            pcr2,
            pcr3,
        },
    )
    .map_err(|_| unverified())?;
    Ok(VerifiedBoot {
        manifest_hash: manifest.hash,
        attestation_ms,
    })
}

fn root_der() -> Result<Vec<u8>, TvcError> {
    #[cfg(test)]
    if let Some(root) = TEST_ROOT.get() {
        return Ok(root.to_vec());
    }
    cert_from_pem(AWS_ROOT_CERT_PEM).map_err(|_| unverified())
}

#[cfg(test)]
thread_local! {
    /// The root a test thread trusts in place of the AWS Nitro root. Not compiled outside tests.
    pub(crate) static TEST_ROOT: std::cell::Cell<Option<&'static [u8]>> =
        const { std::cell::Cell::new(None) };
}

fn unverified() -> TvcError {
    TvcError::new(ErrorCode::BootProofUnverified)
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "../../tests/unit/attestation.rs"]
pub(crate) mod tests;
