//! AWS Nitro attestation, PCR3 derivation, production manifest validation, and
//! 3-field `WireBootProof` verification — delegating cryptographic and PCR16/17
//! commitment checks directly to `qos_core` and `qos_nsm`.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use qos_core::protocol::services::boot::manifest::VersionedManifestEnvelope;
use qos_core::protocol::services::boot::{BridgeConfig, RestartPolicy};
use qos_nsm::nitro::{
    self, ManifestAttestationInput, PCR_SHA384_LEN, attestation_doc_from_der, cert_from_pem,
    verify_attestation_doc_against_manifest_live, verify_attestation_doc_against_manifest_setup,
};
use qos_p256::P256Public;
use serde::{Deserialize, Serialize};
use spr_tvc_wire::constants::{QOS_P256_PUBLIC_LEN, SHA384_LEN};

/// Fleet-level identity pinned across peer Boot Proof lookups so a compromised
/// or unrelated enclave cannot poison or evict this node's Boot Proof cache.
/// Intentionally excludes `pcr0..2` and `pivot.hash` so rolling `tvc_app` and
/// QuorumOS EIF upgrades continue forwarding Boot Proofs across peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetIdentity {
    pub namespace: String,
    pub quorum_key: Vec<u8>,
    pub pcr3: Vec<u8>,
}

impl FleetIdentity {
    pub fn from_envelope(envelope: &VersionedManifestEnvelope) -> Result<Self> {
        let VersionedManifestEnvelope::V2(env_v2) = envelope else {
            bail!("only ManifestEnvelopeV2 is supported in production");
        };
        Ok(Self {
            namespace: env_v2.manifest.namespace.name.clone(),
            quorum_key: env_v2.manifest.namespace.quorum_key.clone(),
            pcr3: env_v2.manifest.enclave.pcr3.clone(),
        })
    }
}

/// Exact 3-field wire Boot Proof served by `spr-qos-hostd` and consumed by
/// `tvc-gateway`, `spr-tvc-client`, and `@heliuslabs/spr-decryption-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireBootProof {
    pub aws_attestation_doc_b64: String,
    pub ephemeral_public_key_hex: String,
    pub qos_manifest_envelope_b64: String,
}

/// Deterministic PCR3 derivation matching AWS Nitro (`SHA384(0^48 || role_arn)`).
pub fn nitro_pcr3_for_iam_role(role_arn: &str) -> [u8; SHA384_LEN] {
    nitro::pcr_extend_sha384(&[0u8; PCR_SHA384_LEN], role_arn.as_bytes())
        .expect("48-byte initial PCR")
}

/// Real AWS Nitro Enclaves Root G1 certificate in DER format.
pub fn aws_nitro_root_ca_der() -> Vec<u8> {
    cert_from_pem(nitro::AWS_ROOT_CERT_PEM).expect("decode embedded AWS Nitro Root G1 PEM")
}

/// Parse a 96-character hex SHA-384 PCR digest.
pub fn parse_pcr48(label: &str, value: &str) -> Result<[u8; PCR_SHA384_LEN]> {
    let bytes = hex::decode(value.trim()).with_context(|| format!("decode {label} hex"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{label} must be {PCR_SHA384_LEN} bytes (96 hex chars)"))
}

/// Validate production policy invariants and k-of-n approvals on a
/// `VersionedManifestEnvelope` using `qos_core`'s canonical approval verifier.
pub fn validate_production_manifest(envelope: &VersionedManifestEnvelope) -> Result<()> {
    let VersionedManifestEnvelope::V2(env_v2) = envelope else {
        bail!("only ManifestEnvelopeV2 is supported in production");
    };
    let m = &env_v2.manifest;
    ensure!(!m.pivot.debug_mode, "manifest must have debug_mode=false");
    ensure!(m.pivot.env.is_empty(), "manifest pivot.env must be empty");
    ensure!(
        m.pivot.restart == RestartPolicy::Always,
        "manifest pivot.restart must be Always"
    );
    ensure!(
        !m.pivot.bridge_config.is_empty(),
        "manifest must configure at least one Server bridge"
    );
    for bridge in &m.pivot.bridge_config {
        match bridge {
            BridgeConfig::Server { port, .. } => {
                ensure!(*port > 0, "manifest bridge_config port must be non-zero");
            }
            other => bail!("manifest bridge_config must be Server, got {other:?}"),
        }
    }
    ensure!(m.namespace.nonce >= 1, "manifest nonce must be >= 1");
    ensure!(
        m.namespace.quorum_key.len() == QOS_P256_PUBLIC_LEN,
        "manifest quorum_key must be {QOS_P256_PUBLIC_LEN} bytes"
    );
    for (idx, pcr) in [
        (0, &m.enclave.pcr0),
        (1, &m.enclave.pcr1),
        (2, &m.enclave.pcr2),
        (3, &m.enclave.pcr3),
    ] {
        ensure!(
            pcr.len() == PCR_SHA384_LEN && pcr.iter().any(|&b| b != 0),
            "manifest PCR{idx} must be {PCR_SHA384_LEN} non-zero bytes"
        );
    }
    ensure!(
        !m.enclave.aws_root_certificate.is_empty(),
        "manifest enclave.aws_root_certificate must not be empty"
    );
    ensure!(
        m.manifest_set.threshold >= 2
            && m.manifest_set.members.len() >= m.manifest_set.threshold as usize,
        "manifest_set requires threshold >= 2 and members >= threshold"
    );
    ensure!(
        m.share_set.threshold >= 2 && m.share_set.members.len() >= m.share_set.threshold as usize,
        "share_set requires threshold >= 2 and members >= threshold"
    );
    envelope
        .check_approvals()
        .map_err(|e| anyhow::anyhow!("manifest approval verification failed: {e:?}"))?;
    Ok(())
}

/// Verify a Nitro setup attestation document (`BootStandardResponse` /
/// `BootKeyForwardResponse`) via `qos_nsm`, returning the setup P-256 key.
pub fn verify_setup_attestation(
    attestation_doc_der: &[u8],
    envelope: &VersionedManifestEnvelope,
    root_ca_der: &[u8],
) -> Result<P256Public> {
    let doc = attestation_doc_from_der(attestation_doc_der, root_ca_der, now_unix_secs())
        .map_err(|e| anyhow::anyhow!("Nitro setup attestation verification failed: {e:?}"))?;
    let hash = envelope.manifest_hash();
    let cfg = envelope.enclave();
    verify_attestation_doc_against_manifest_setup(
        &doc,
        ManifestAttestationInput {
            manifest_hash: &hash,
            pcr0: &cfg.pcr0,
            pcr1: &cfg.pcr1,
            pcr2: &cfg.pcr2,
            pcr3: &cfg.pcr3,
        },
    )
    .map_err(|e| anyhow::anyhow!("setup attestation manifest check failed: {e:?}"))?;

    let key_bytes = doc
        .public_key
        .as_deref()
        .context("setup attestation missing public_key")?;
    ensure!(
        key_bytes.len() == QOS_P256_PUBLIC_LEN,
        "unexpected setup public key length"
    );
    P256Public::from_bytes(key_bytes)
        .map_err(|e| anyhow::anyhow!("invalid setup public key: {e:?}"))
}

/// Verify a live Nitro attestation document (`LiveAttestationDocResponse`) via
/// `qos_nsm` (root chain, `PCR0-3`, `user_data`, empty `nonce`, exact `PCR17`)
/// and construct a verified 3-field `WireBootProof`.
pub fn verify_live_boot_proof(
    attestation_doc_der: &[u8],
    envelope: &VersionedManifestEnvelope,
    root_ca_der: &[u8],
) -> Result<WireBootProof> {
    validate_production_manifest(envelope)?;
    let doc = attestation_doc_from_der(attestation_doc_der, root_ca_der, now_unix_secs())
        .map_err(|e| anyhow::anyhow!("Nitro live attestation verification failed: {e:?}"))?;
    let hash = envelope.manifest_hash();
    let cfg = envelope.enclave();
    verify_attestation_doc_against_manifest_live(
        &doc,
        ManifestAttestationInput {
            manifest_hash: &hash,
            pcr0: &cfg.pcr0,
            pcr1: &cfg.pcr1,
            pcr2: &cfg.pcr2,
            pcr3: &cfg.pcr3,
        },
    )
    .map_err(|e| anyhow::anyhow!("live attestation manifest check failed: {e:?}"))?;

    let ephemeral_pub = doc
        .public_key
        .as_deref()
        .context("live attestation missing public_key")?;
    ensure!(
        ephemeral_pub.len() == QOS_P256_PUBLIC_LEN,
        "live attestation public_key must be {QOS_P256_PUBLIC_LEN} bytes"
    );
    P256Public::from_bytes(ephemeral_pub)
        .map_err(|e| anyhow::anyhow!("invalid live ephemeral public key: {e:?}"))?;

    let envelope_json = serde_json::to_vec(envelope).context("serialize ManifestEnvelopeV2")?;
    Ok(WireBootProof {
        aws_attestation_doc_b64: base64::engine::general_purpose::STANDARD
            .encode(attestation_doc_der),
        ephemeral_public_key_hex: hex::encode(ephemeral_pub),
        qos_manifest_envelope_b64: base64::engine::general_purpose::STANDARD.encode(envelope_json),
    })
}

/// Verify a `WireBootProof` received from a peer host against `root_ca_der`,
/// confirm its attested ephemeral key equals `expected_key_hex`, and (when
/// provided) pin its fleet identity (`namespace`, `quorum_key`, `pcr3`).
pub fn verify_wire_boot_proof(
    proof: &WireBootProof,
    expected_key_hex: &str,
    root_ca_der: &[u8],
    expected_identity: Option<&FleetIdentity>,
) -> Result<WireBootProof> {
    ensure!(
        proof.ephemeral_public_key_hex == expected_key_hex,
        "peer boot proof ephemeral key mismatch"
    );
    let doc_der = base64::engine::general_purpose::STANDARD
        .decode(&proof.aws_attestation_doc_b64)
        .context("decode peer awsAttestationDocB64")?;
    let env_json = base64::engine::general_purpose::STANDARD
        .decode(&proof.qos_manifest_envelope_b64)
        .context("decode peer qosManifestEnvelopeB64")?;
    let envelope: VersionedManifestEnvelope =
        serde_json::from_slice(&env_json).context("parse peer ManifestEnvelopeV2 JSON")?;
    if let Some(expected) = expected_identity {
        let actual = FleetIdentity::from_envelope(&envelope)?;
        ensure!(
            actual == *expected,
            "peer boot proof fleet identity mismatch (namespace/quorum_key/pcr3)"
        );
    }
    let verified = verify_live_boot_proof(&doc_der, &envelope, root_ca_der)?;
    ensure!(
        verified.ephemeral_public_key_hex == expected_key_hex,
        "verified peer boot proof key mismatch"
    );
    Ok(verified)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_secs()
}

/// Strict lowercase hex check of exact length.
pub fn is_lower_hex(value: &str, expected_hex_len: usize) -> bool {
    value.len() == expected_hex_len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
