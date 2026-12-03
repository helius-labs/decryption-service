//! Nitro COSE_Sign1 signature and X.509 chain up to the pinned AWS root.

use std::sync::OnceLock;
use std::time::{Duration, UNIX_EPOCH};

use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{Signature, VerifyingKey};
use p384::pkcs8::DecodePublicKey;
use rustls_pki_types::{CertificateDer, UnixTime};
use sha2::{Digest, Sha256};
use spr_decryption_wire::encoding::encode_lower_hex;
use spr_decryption_wire::error::TvcError;
use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage};
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{KeyUsage as X509KeyUsage, KeyUsages};
use x509_cert::Certificate;

use super::cbor::{decode_cbor, encode_cose_sig_structure};
use super::unverified;

pub(super) const COSE_HEADER_ALG: i64 = 1;
pub(super) const COSE_ALG_ES384: i64 = -35;
pub(super) const AWS_ROOT_SHA256: &str =
    "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";
pub(super) const AWS_NITRO_ROOT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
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

pub(super) fn verify_cose(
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

#[cfg(test)]
pub(super) fn verify_certificate_chain_against_root(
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

pub(super) fn verify_certificate_chain_with_bounds(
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
    let validation_time = UnixTime::since_unix_epoch(Duration::from_secs(attestation_ms / 1000));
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

pub(super) fn cert_validity_bounds_ms(cert: &Certificate) -> Result<(u64, u64), TvcError> {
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

pub(super) fn assert_key_cert_sign_if_present(der: &[u8]) -> Result<(), TvcError> {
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

pub(super) struct PinnedRoot {
    pub(super) der: Vec<u8>,
    pub(super) bounds: (u64, u64),
}

pub(super) fn pinned_root() -> Result<&'static PinnedRoot, TvcError> {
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
