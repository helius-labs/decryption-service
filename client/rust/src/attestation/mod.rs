//! Boot Proof verification, strict Nitro CBOR decoding, and release policy store.
//!
//! Checks the manifest envelope against the pinned manifest set, then the
//! Nitro COSE_Sign1 signature, AWS Nitro X.509 certificate chain, PCR0–3,
//! PCR17, replica ephemeral key, and freshness.

pub(crate) mod cbor;
pub(crate) mod policy;

pub use policy::{
    DynamicPolicyConfig, DEFAULT_POLICY_CACHE_TTL_MS, DEFAULT_POLICY_REFRESH_COOLDOWN_MS,
};

use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{Signature, VerifyingKey};
use p384::pkcs8::DecodePublicKey;
use rustls_pki_types::{CertificateDer, UnixTime};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha384};
use spr_decryption_wire::constants::{
    MAX_CLOCK_SKEW_MS, QOS_P256_PUBLIC_LEN, SHA256_LEN, SHA384_LEN,
};
use spr_decryption_wire::encoding::{encode_lower_hex, jcs_serialize};
use spr_decryption_wire::error::{ErrorCode, TvcError};
pub use spr_decryption_wire::policy::IdentityPcrs;
use spr_decryption_wire::policy::{ManifestSetMember, ReleasePolicy};
use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage};
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{KeyUsage as X509KeyUsage, KeyUsages};
use x509_cert::Certificate;

use self::cbor::{decode_cbor, decode_nitro_cbor, encode_cose_sig_structure, Cbor};

const PCR_COUNT: usize = 32;
const COSE_HEADER_ALG: i64 = 1;
const COSE_ALG_ES384: i64 = -35;
const LIVE_MANIFEST_DOMAIN: &str = "qos-live-manifest-pcr-commitment-v1";
const AWS_ROOT_SHA256: &str = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";
const AWS_NITRO_ROOT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIICETCCAZagAwIBAgIRAPkxdWgbkK/hHUbMtOTn+FYwCgYIKoZIzj0EAwMwSTEL\n\
MAkGA1UEBhMCVVMxDzANBgNVBAoMBkFtYXpvbjEMMAoGA1UECwwDQVdTMRswGQYD\n\
VQQDDBJhd3Mubml0cm8tZW5jbGF2ZXMwHhcNMTkxMDI4MTMyODA1WhcNNDkxMDI4\n\
MTQyODA1WjBJMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGQW1hem9uMQwwCgYDVQQL\n\
DANBV1MxGzAZBgNVBAMMEmF3cy5uaXRyby1lbmNsYXZlczB2MBAGByqGSM49AgEG\n\
BSuBBAAiA2IABPwCVOumCMHzaHDimtqQvkY4MpJzbolL//Zy2YlES1BR5TSksfbb\n\
48C8WBoyt7F2Bw7eEtaaP+ohG2bnUs990d0JX28TcPQXCEPZ3BABIeTPYwEoCWZE\n\
h8l5YoQwTcU/9KNCMEAwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUkCW1DdkF\n\
R+eWw5b6cp3PmanfS5YwDgYDVR0PAQH/BAQDAgGGMAoGCCqGSM49BAMDA2kAMGYC\n\
MQCjfy+Rocm9Xue4YnwWmNJVA44fA0P5W2OpYow9OYCVRaEevL8uO1XYru5xtMPW\n\
rfMCMQCi85sWBbJwKKXdS6BptQFuZbT73o/gBh1qUxl/nNr12UO8Yfwr6wPLb+6N\n\
IwLz3/Y=\n\
-----END CERTIFICATE-----";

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
    let floor = u32::try_from(policy.minimum_manifest_nonce).map_err(|_| fail())?;
    if manifest.pivot.debug_mode
        || !manifest.pivot.env.is_empty()
        || manifest.namespace.name != policy.namespace
        || manifest.namespace.nonce < floor
        || manifest.namespace.quorum_key != policy.quorum_public_key
    {
        return Err(fail());
    }
    let matched_pcrs = policy
        .allowed_qos_identity_pcrs
        .iter()
        .copied()
        .find(|pcrs| {
            pcr_bytes(&manifest.enclave.pcr0, &pcrs.pcr0)
                && pcr_bytes(&manifest.enclave.pcr1, &pcrs.pcr1)
                && pcr_bytes(&manifest.enclave.pcr2, &pcrs.pcr2)
                && pcr_bytes(&manifest.enclave.pcr3, &pcrs.pcr3)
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

fn pcr_bytes(live: &[u8], pinned: &[u8; SHA384_LEN]) -> bool {
    live == pinned.as_slice()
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
    verify_certificate_chain(certificate, &cabundle, attestation_ms, now_ms)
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
    for index in 0..PCR_COUNT {
        let bytes = pcrs
            .map_get_int(i64::try_from(index).map_err(|_| unverified())?)?
            .as_bytes()?;
        if bytes.len() != SHA384_LEN {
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
    if attested.len() != QOS_P256_PUBLIC_LEN
        || app_ephemeral_public_key != attested
        || boot.ephemeral_public_key.as_slice() != attested
    {
        return Err(unverified());
    }
    let pcrs = attestation.map_get_str("pcrs")?;
    let pinned = [expected.pcr0, expected.pcr1, expected.pcr2, expected.pcr3];
    for (index, expected_pcr) in pinned.iter().enumerate() {
        let actual = pcrs
            .map_get_int(i64::try_from(index).map_err(|_| unverified())?)?
            .as_bytes()?;
        if actual != expected_pcr.as_slice() {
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

fn verify_cose(
    protected: &[u8],
    payload: &[u8],
    signature: &[u8],
    certificate: &[u8],
) -> Result<(), TvcError> {
    let header = decode_cbor(protected)?;
    if header.map_get_int(COSE_HEADER_ALG)?.as_i64()? != COSE_ALG_ES384 {
        return Err(unverified());
    }
    let leaf = Certificate::from_der(certificate).map_err(|_| unverified())?;
    let spki_der = leaf
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| unverified())?;
    let key = VerifyingKey::from_public_key_der(&spki_der).map_err(|_| unverified())?;
    let signature = Signature::from_slice(signature).map_err(|_| unverified())?;
    let signed = encode_cose_sig_structure(protected, payload);
    key.verify(&signed, &signature).map_err(|_| unverified())
}

fn verify_certificate_chain(
    leaf: &[u8],
    cabundle: &[impl AsRef<[u8]>],
    attestation_ms: u64,
    now_ms: u64,
) -> Result<(u64, u64), TvcError> {
    let root = pinned_root()?;
    verify_certificate_chain_with_bounds(
        leaf,
        cabundle,
        &root.der,
        root.bounds,
        attestation_ms,
        now_ms,
    )
}

#[cfg(test)]
fn verify_certificate_chain_against_root(
    leaf: &[u8],
    cabundle: &[impl AsRef<[u8]>],
    root_der: &[u8],
    attestation_ms: u64,
    now_ms: u64,
) -> Result<(u64, u64), TvcError> {
    let root = Certificate::from_der(root_der).map_err(|_| unverified())?;
    let bounds = cert_validity_bounds_ms(&root)?;
    verify_certificate_chain_with_bounds(leaf, cabundle, root_der, bounds, attestation_ms, now_ms)
}

fn verify_certificate_chain_with_bounds(
    leaf: &[u8],
    cabundle: &[impl AsRef<[u8]>],
    root_der: &[u8],
    root_bounds: (u64, u64),
    attestation_ms: u64,
    now_ms: u64,
) -> Result<(u64, u64), TvcError> {
    let (not_before_ms, not_after_ms) = root_bounds;
    if now_ms < not_before_ms
        || now_ms > not_after_ms
        || attestation_ms < not_before_ms
        || attestation_ms > not_after_ms
    {
        return Err(unverified());
    }

    let root_cert_der = CertificateDer::from(root_der);
    let anchor = anchor_from_trusted_cert(&root_cert_der).map_err(|_| unverified())?;
    let leaf_cert_der = CertificateDer::from(leaf);
    let end_entity = EndEntityCert::try_from(&leaf_cert_der).map_err(|_| unverified())?;
    // cabundle[0] is an untrusted copy of the root; pass only intermediates to webpki.
    let mut intermediates = Vec::with_capacity(cabundle.len().saturating_sub(1));
    for der in cabundle.iter().skip(1) {
        let der = der.as_ref();
        // webpki does not enforce KeyUsage.keyCertSign on intermediates; check it when present.
        assert_key_cert_sign_if_present(der)?;
        intermediates.push(CertificateDer::from(der));
    }
    // Validate leaf and intermediate lifetimes at the attestation timestamp:
    // enclaves outlive the 3-hour Nitro leaf cert, so `now_ms` applies only to the root.
    let validation_time = UnixTime::since_unix_epoch(Duration::from_secs(
        Duration::from_millis(attestation_ms).as_secs(),
    ));
    end_entity
        .verify_for_usage(
            &[webpki::ring::ECDSA_P384_SHA384],
            &[anchor],
            &intermediates,
            validation_time,
            KeyUsage::server_auth(),
            None,
            None,
        )
        .map(|_| root_bounds)
        .map_err(|_| unverified())
}

fn cert_validity_bounds_ms(cert: &Certificate) -> Result<(u64, u64), TvcError> {
    let validity = &cert.tbs_certificate.validity;
    let not_before = validity
        .not_before
        .to_system_time()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| unverified())?;
    let not_after = validity
        .not_after
        .to_system_time()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| unverified())?;
    let not_before_ms = u64::try_from(not_before.as_millis()).map_err(|_| unverified())?;
    let not_after_ms = u64::try_from(not_after.as_millis()).map_err(|_| unverified())?;
    if not_before_ms > not_after_ms {
        return Err(unverified());
    }
    Ok((not_before_ms, not_after_ms))
}

fn assert_key_cert_sign_if_present(der: &[u8]) -> Result<(), TvcError> {
    let cert = Certificate::from_der(der).map_err(|_| unverified())?;
    for ext in cert.tbs_certificate.extensions.as_deref().unwrap_or(&[]) {
        if ext.extn_id == X509KeyUsage::OID {
            let usage =
                X509KeyUsage::from_der(ext.extn_value.as_bytes()).map_err(|_| unverified())?;
            if !usage.0.contains(KeyUsages::KeyCertSign) {
                return Err(unverified());
            }
        }
    }
    Ok(())
}

struct PinnedRoot {
    der: Vec<u8>,
    bounds: (u64, u64),
}

fn pinned_root() -> Result<&'static PinnedRoot, TvcError> {
    static ROOT: OnceLock<Result<PinnedRoot, ()>> = OnceLock::new();
    ROOT.get_or_init(|| {
        let (label, der) =
            x509_cert::der::pem::decode_vec(AWS_NITRO_ROOT_PEM.as_bytes()).map_err(|_| ())?;
        if label != "CERTIFICATE" || encode_lower_hex(&Sha256::digest(&der)) != AWS_ROOT_SHA256 {
            return Err(());
        }
        let cert = Certificate::from_der(&der).map_err(|_| ())?;
        let bounds = cert_validity_bounds_ms(&cert).map_err(|_| ())?;
        Ok(PinnedRoot { der, bounds })
    })
    .as_ref()
    .map_err(|_| unverified())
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
