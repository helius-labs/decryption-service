//! QOS boot, manifest verification, self-attested Nitro Boot Proof, and enclave runtime state.

pub(crate) mod attestation;
pub(crate) mod clock;
pub(crate) mod release;

use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use qos_core::protocol::services::boot::manifest::{
    canonical_json_hash, ManifestEnvelopeV2, VersionedManifestEnvelope,
};
use qos_core::protocol::services::boot::PivotConfigV2;
use qos_core::{EPHEMERAL_KEY_FILE, MANIFEST_FILE, QUORUM_FILE};
use qos_nsm::{Nsm, NsmProvider};
use qos_p256::P256Pair;
use serde_json::value::RawValue;
use spr_decryption_wire::crypto::request_key_hash;
use spr_decryption_wire::frame::FrameSecretKey;

use crate::enclave::attestation::build_boot_proof;
use crate::enclave::clock::{NsmClock, NSM_MAX_STALENESS};
use crate::enclave::release::Release;
use crate::http::limits::{ConcurrencyLimits, InFlightLimiter};
use crate::ops::envelope::request_key_answer;
use crate::ops::keys::{self, ServiceSeed};

/// What a replica answers with once it is attested. Both are fixed for its lifetime.
pub(crate) struct Attested {
    pub boot_proof: Box<RawValue>,
    /// The body of the request-key route.
    pub request_key_answer: Bytes,
}

/// A running release: measured launch configuration, the ephemeral key, the keys derived from
/// the Quorum master seed, self-attested Nitro Boot Proof, NSM-anchored clock, and admission
/// limits. The Quorum key itself is dropped once boot is done.
pub struct Service {
    pub(crate) release: Release,
    pub(crate) ephemeral: P256Pair,
    pub(crate) service_seed: ServiceSeed,
    pub(crate) request_key: FrameSecretKey,
    pub(crate) attested: Option<Arc<Attested>>,
    /// The Boot Proof's attestation timestamp, which every App Proof repeats.
    pub(crate) attestation_timestamp_ms: u64,
    pub(crate) clock: Arc<NsmClock>,
    pub(crate) limits: InFlightLimiter,
}

impl Service {
    /// Configures global and per-project in-flight admission limits.
    pub fn with_concurrency_limits(mut self, limits: ConcurrencyLimits) -> io::Result<Self> {
        if limits.max_in_flight == 0 || limits.max_in_flight_per_project == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "concurrency limits must be greater than zero",
            ));
        }
        self.limits = InFlightLimiter::new(limits);
        Ok(self)
    }

    /// Loads the QOS keys from canonical paths, verifies the approved manifest,
    /// requests this replica's Nitro Boot Proof from `/dev/nsm`, and anchors the
    /// enclave clock to NSM. The process arguments must equal the manifest's pivot arguments.
    pub fn load(release: Release) -> io::Result<Self> {
        let argv: Vec<String> = std::env::args().skip(1).collect();
        Self::load_from(
            release,
            Path::new(EPHEMERAL_KEY_FILE),
            Path::new(QUORUM_FILE),
            Path::new(MANIFEST_FILE),
            &argv,
            Arc::new(Nsm),
            NSM_MAX_STALENESS,
        )
    }

    pub(crate) fn load_from(
        release: Release,
        ephemeral_path: &Path,
        quorum_path: &Path,
        manifest_path: &Path,
        argv: &[String],
        nsm: Arc<dyn NsmProvider>,
        clock_max_staleness: Duration,
    ) -> io::Result<Self> {
        let ephemeral = P256Pair::from_hex_file(ephemeral_path)
            .map_err(|_| io::Error::other("failed to load QOS ephemeral key"))?;
        let quorum = P256Pair::from_hex_file(quorum_path)
            .map_err(|_| io::Error::other("failed to load QOS quorum key"))?;
        let manifest_bytes = fs::read(manifest_path)?;
        let versioned = VersionedManifestEnvelope::try_from_slice_compat(&manifest_bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        versioned
            .check_approvals()
            .map_err(|_| io::Error::other("QOS manifest approvals do not meet the threshold"))?;
        let VersionedManifestEnvelope::V2(ManifestEnvelopeV2 { manifest, .. }) = versioned else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "QOS manifest envelope must be schema v2",
            ));
        };
        if manifest.namespace.quorum_key != quorum.public_key().to_bytes() {
            return Err(io::Error::other(
                "QOS quorum key does not match the approved manifest",
            ));
        }
        require_hosted_pivot(&manifest.pivot, argv)?;
        let manifest_digest = canonical_json_hash(&manifest);
        let ephemeral_public_key = ephemeral.public_key().to_bytes();

        let before = Instant::now();
        let boot_proof = build_boot_proof(
            nsm.as_ref(),
            &manifest_digest,
            &ephemeral_public_key,
            &manifest_bytes,
        )?;
        let captured_at = before + before.elapsed() / 2;
        let clock = Arc::new(NsmClock::new(
            nsm,
            boot_proof.attestation_timestamp_ms,
            captured_at,
            clock_max_staleness,
        )?);

        let service_seed = keys::service_seed(&quorum);
        let request_key = keys::request_key(&service_seed);
        let request_public_key = request_key.public_key();
        if release
            .request_key_hash
            .is_some_and(|hash| hash != request_key_hash(&request_public_key.to_bytes()))
        {
            return Err(io::Error::other(
                "the request key does not match --request-key-hash",
            ));
        }
        let request_key_answer = request_key_answer(
            &ephemeral,
            boot_proof.attestation_timestamp_ms,
            &request_public_key,
            &boot_proof.json,
        )
        .map_err(|_| io::Error::other("failed to sign the request key"))?;
        Ok(Self {
            release,
            ephemeral,
            service_seed,
            request_key,
            attested: Some(Arc::new(Attested {
                boot_proof: boot_proof.json,
                request_key_answer,
            })),
            attestation_timestamp_ms: boot_proof.attestation_timestamp_ms,
            clock,
            limits: InFlightLimiter::new(ConcurrencyLimits::default()),
        })
    }
}

/// The process may boot only with the launch configuration the manifest approved.
pub(crate) fn require_hosted_pivot(pivot: &PivotConfigV2, argv: &[String]) -> io::Result<()> {
    if pivot.debug_mode || !pivot.env.is_empty() || pivot.args.as_slice() != argv {
        return Err(io::Error::other(
            "QOS launch arguments do not match the approved manifest",
        ));
    }
    Ok(())
}
