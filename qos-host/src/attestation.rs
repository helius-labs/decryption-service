//! AWS Nitro attestation, PCR3 derivation, production manifest validation, and
//! 3-field `WireBootProof` construction.

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use qos_core::protocol::services::boot::manifest::{
    VersionedManifestEnvelope, canonical_json_hash,
};
use qos_core::protocol::services::boot::{BridgeConfig, RestartPolicy};
use qos_nsm::nitro::{
    self, LIVE_MANIFEST_COMMITMENT_PCR_INDEX, Live, PCR_SHA384_LEN, Setup,
    attestation_doc_from_der, expected_manifest_commitment_pcr,
};
use qos_p256::P256Public;
use serde::{Deserialize, Serialize};
use spr_tvc_wire::constants::{QOS_P256_PUBLIC_LEN, SHA384_LEN};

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
    let (_label, der) = x509_cert::der::pem::decode_vec(nitro::AWS_ROOT_CERT_PEM)
        .expect("decode embedded AWS Nitro Root G1 PEM");
    der
}

/// Validate production security invariants on a `VersionedManifestEnvelope`
/// before submitting it to an enclave or signing off on a release.
pub fn validate_production_manifest(envelope: &VersionedManifestEnvelope) -> Result<()> {
    let VersionedManifestEnvelope::V2(env_v2) = envelope else {
        bail!("only ManifestEnvelopeV2 is supported in production");
    };
    let manifest = &env_v2.manifest;
    ensure!(
        !manifest.pivot.debug_mode,
        "manifest must have pivot.debug_mode=false"
    );
    ensure!(
        manifest.pivot.env.is_empty(),
        "manifest pivot.env must be empty in production"
    );
    ensure!(
        manifest.pivot.restart == RestartPolicy::Always,
        "manifest pivot.restart must be Always"
    );
    ensure!(
        !manifest.pivot.bridge_config.is_empty(),
        "manifest pivot.bridge_config must configure at least one Server bridge"
    );
    for bridge in &manifest.pivot.bridge_config {
        match bridge {
            BridgeConfig::Server { port, .. } => {
                ensure!(*port > 0, "manifest bridge_config port must be non-zero");
            }
            other => bail!("manifest bridge_config must be Server, got {other:?}"),
        }
    }
    ensure!(
        manifest.namespace.nonce >= 1,
        "manifest namespace.nonce must be >= 1"
    );
    ensure!(
        manifest.namespace.quorum_key.len() == QOS_P256_PUBLIC_LEN,
        "manifest namespace.quorum_key must be {QOS_P256_PUBLIC_LEN} bytes"
    );

    let nitro = &manifest.enclave;
    for (idx, pcr) in [
        (0, &nitro.pcr0),
        (1, &nitro.pcr1),
        (2, &nitro.pcr2),
        (3, &nitro.pcr3),
    ] {
        ensure!(
            pcr.len() == PCR_SHA384_LEN,
            "manifest PCR{idx} must be {PCR_SHA384_LEN} bytes, got {}",
            pcr.len()
        );
        ensure!(
            pcr.iter().any(|&b| b != 0),
            "manifest PCR{idx} must not be all-zero"
        );
    }

    let threshold = manifest.manifest_set.threshold as usize;
    ensure!(
        threshold >= 2,
        "manifest_set threshold must be >= 2 in production (got {threshold})"
    );
    ensure!(
        manifest.manifest_set.members.len() >= threshold,
        "manifest_set members ({}) < threshold ({threshold})",
        manifest.manifest_set.members.len()
    );
    let share_threshold = manifest.share_set.threshold as usize;
    ensure!(
        share_threshold >= 2,
        "share_set threshold must be >= 2 in production (got {share_threshold})"
    );
    ensure!(
        manifest.share_set.members.len() >= share_threshold,
        "share_set members ({}) < threshold ({share_threshold})",
        manifest.share_set.members.len()
    );
    ensure!(
        !nitro.aws_root_certificate.is_empty(),
        "manifest enclave.aws_root_certificate must not be empty"
    );

    // Verify k-of-n unique operator P-256 approvals over canonical manifest hash.
    let manifest_hash = canonical_json_hash(manifest);
    let mut seen_keys: HashSet<Vec<u8>> = HashSet::new();
    let mut valid_approvals = 0usize;
    for approval in &env_v2.manifest_set_approvals {
        let member_match = manifest
            .manifest_set
            .members
            .iter()
            .any(|m| m.alias == approval.member.alias && m.pub_key == approval.member.pub_key);
        ensure!(
            member_match,
            "approval from unknown manifest_set member {:?}",
            approval.member.alias
        );
        ensure!(
            seen_keys.insert(approval.member.pub_key.clone()),
            "duplicate approval from member {:?}",
            approval.member.alias
        );
        let pub_key = P256Public::from_bytes(&approval.member.pub_key)
            .map_err(|e| anyhow::anyhow!("invalid operator public key: {e:?}"))?;
        pub_key
            .verify(&manifest_hash, &approval.signature)
            .map_err(|e| {
                anyhow::anyhow!(
                    "invalid manifest approval signature from {:?}: {e:?}",
                    approval.member.alias
                )
            })?;
        valid_approvals += 1;
    }
    ensure!(
        valid_approvals >= threshold,
        "manifest has {valid_approvals} valid approvals, requires at least {threshold}"
    );
    Ok(())
}

/// Verify a Nitro setup attestation document (returned by `BootStandardResponse`
/// or `BootKeyForwardResponse`) against `root_ca_der`, expected `PCR0-3`,
/// `user_data == manifest_hash`, empty `nonce`, and `PCR16` setup commitment.
///
/// Returns the enclave's verified setup ephemeral P-256 public key.
pub fn verify_setup_attestation(
    attestation_doc_der: &[u8],
    envelope: &VersionedManifestEnvelope,
    root_ca_der: &[u8],
) -> Result<P256Public> {
    let manifest = envelope.clone().manifest();
    let expected_hash = manifest.manifest_hash();
    let doc = attestation_doc_from_der(attestation_doc_der, root_ca_der, now_unix_secs())
        .map_err(|e| anyhow::anyhow!("Nitro setup attestation verification failed: {e:?}"))?;

    ensure!(
        doc.user_data.as_ref().map(|b| b.as_slice()) == Some(expected_hash.as_slice()),
        "setup attestation user_data does not match manifest hash"
    );
    ensure!(
        doc.nonce.is_none(),
        "setup attestation must not contain a nonce"
    );

    let nitro_cfg = manifest.enclave();
    for (idx, exp) in [
        (0usize, nitro_cfg.pcr0.as_slice()),
        (1, nitro_cfg.pcr1.as_slice()),
        (2, nitro_cfg.pcr2.as_slice()),
        (3, nitro_cfg.pcr3.as_slice()),
    ] {
        let actual = doc
            .pcrs
            .get(&idx)
            .map(|b| b.as_slice())
            .with_context(|| format!("setup attestation missing PCR{idx}"))?;
        ensure!(
            actual == exp,
            "setup attestation PCR{idx} mismatch: expected {}, got {}",
            hex::encode(exp),
            hex::encode(actual)
        );
    }

    let setup_bytes = doc
        .public_key
        .as_deref()
        .context("setup attestation missing public_key")?;
    let setup_key = P256Public::from_bytes(setup_bytes)
        .map_err(|e| anyhow::anyhow!("invalid setup public key: {e:?}"))?;
    ensure!(
        setup_key.to_bytes().len() == QOS_P256_PUBLIC_LEN,
        "unexpected setup public key length"
    );

    let expected_pcr16 = expected_manifest_commitment_pcr::<Setup>(&expected_hash, setup_bytes)
        .map_err(|e| anyhow::anyhow!("expected PCR16 computation failed: {e:?}"))?;
    let actual_pcr16 = doc
        .pcrs
        .get(&usize::from(nitro::SETUP_MANIFEST_COMMITMENT_PCR_INDEX))
        .map(|b| b.as_slice())
        .context("setup attestation missing PCR16")?;
    ensure!(
        actual_pcr16 == expected_pcr16.as_slice(),
        "setup attestation PCR16 mismatch"
    );

    Ok(setup_key)
}

/// Verify a live Nitro attestation document (returned by
/// `LiveAttestationDocResponse`) against `root_ca_der`, expected `PCR0-3`,
/// `user_data == manifest_hash`, empty `nonce`, and exact `PCR17` live
/// commitment, producing a verified 3-field `WireBootProof`.
pub fn verify_live_boot_proof(
    attestation_doc_der: &[u8],
    envelope: &VersionedManifestEnvelope,
    root_ca_der: &[u8],
) -> Result<WireBootProof> {
    validate_production_manifest(envelope)?;
    let manifest = envelope.clone().manifest();
    let expected_hash = manifest.manifest_hash();
    let doc = attestation_doc_from_der(attestation_doc_der, root_ca_der, now_unix_secs())
        .map_err(|e| anyhow::anyhow!("Nitro live attestation verification failed: {e:?}"))?;

    ensure!(
        doc.user_data.as_ref().map(|b| b.as_slice()) == Some(expected_hash.as_slice()),
        "live attestation user_data does not match manifest hash"
    );
    ensure!(
        doc.nonce.is_none(),
        "live attestation must not contain a nonce"
    );

    let nitro_cfg = manifest.enclave();
    for (idx, exp) in [
        (0usize, nitro_cfg.pcr0.as_slice()),
        (1, nitro_cfg.pcr1.as_slice()),
        (2, nitro_cfg.pcr2.as_slice()),
        (3, nitro_cfg.pcr3.as_slice()),
    ] {
        let actual = doc
            .pcrs
            .get(&idx)
            .map(|b| b.as_slice())
            .with_context(|| format!("live attestation missing PCR{idx}"))?;
        ensure!(
            actual == exp,
            "live attestation PCR{idx} mismatch: expected {}, got {}",
            hex::encode(exp),
            hex::encode(actual)
        );
    }

    let ephemeral_pub = doc
        .public_key
        .as_deref()
        .context("live attestation missing public_key")?;
    ensure!(
        ephemeral_pub.len() == QOS_P256_PUBLIC_LEN,
        "live attestation public_key must be {QOS_P256_PUBLIC_LEN} bytes, got {}",
        ephemeral_pub.len()
    );
    P256Public::from_bytes(ephemeral_pub)
        .map_err(|e| anyhow::anyhow!("invalid live ephemeral public key: {e:?}"))?;

    let expected_pcr17 = expected_manifest_commitment_pcr::<Live>(&expected_hash, ephemeral_pub)
        .map_err(|e| anyhow::anyhow!("expected PCR17 computation failed: {e:?}"))?;
    let pcr17 = doc
        .pcrs
        .get(&usize::from(LIVE_MANIFEST_COMMITMENT_PCR_INDEX))
        .map(|b| b.as_slice())
        .context("live attestation missing PCR17")?;
    ensure!(
        pcr17 == expected_pcr17.as_slice(),
        "live attestation PCR17 mismatch"
    );

    let envelope_json =
        serde_json::to_vec(envelope).context("serialize ManifestEnvelopeV2 for WireBootProof")?;
    Ok(WireBootProof {
        aws_attestation_doc_b64: base64::engine::general_purpose::STANDARD
            .encode(attestation_doc_der),
        ephemeral_public_key_hex: hex::encode(ephemeral_pub),
        qos_manifest_envelope_b64: base64::engine::general_purpose::STANDARD.encode(envelope_json),
    })
}

/// Cryptographically verify a `WireBootProof` received from a peer host against
/// `root_ca_der` and confirm its attested ephemeral key matches `expected_key_hex`.
pub fn verify_wire_boot_proof(
    proof: &WireBootProof,
    expected_key_hex: &str,
    root_ca_der: &[u8],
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
