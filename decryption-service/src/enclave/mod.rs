//! QOS boot, manifest verification, self-attested Nitro Boot Proof, and enclave runtime state.

pub(crate) mod attestation;
pub(crate) mod clock;
pub(crate) mod release;

use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use qos_core::protocol::services::boot::manifest::{
    canonical_json_hash, ManifestEnvelopeV2, VersionedManifestEnvelope,
};
use qos_core::protocol::services::boot::PivotConfigV2;
use qos_core::{EPHEMERAL_KEY_FILE, MANIFEST_FILE, QUORUM_FILE};
use qos_nsm::{Nsm, NsmProvider};
use qos_p256::P256Pair;
use spr_decryption_wire::encoding::jcs_serialize;
use spr_decryption_wire::types::{HealthResponse, HealthStatus, ServiceInfo};
use zeroize::Zeroizing;

use crate::enclave::attestation::build_boot_proof;
use crate::enclave::clock::{EnclaveClock, NsmClock, NSM_MAX_STALENESS};
use crate::enclave::release::Release;
use crate::http::limits::{ConcurrencyLimits, InFlightLimiter};
use crate::ops::keys::{self, MASTER_SEED_LEN};

/// A running release: advertised discovery metadata, QOS keys, cached Quorum
/// master seed, self-attested Nitro Boot Proof, NSM-anchored clock, and admission limits.
pub struct Service {
    pub(crate) info: ServiceInfo,
    pub(crate) health_json: Option<String>,
    pub(crate) info_json: Option<String>,
    pub(crate) ephemeral: P256Pair,
    pub(crate) quorum: P256Pair,
    pub(crate) master_seed: Zeroizing<[u8; MASTER_SEED_LEN]>,
    pub(crate) boot_proof: Option<String>,
    pub(crate) clock: EnclaveClock,
    pub(crate) limits: InFlightLimiter,
}

impl Service {
    #[cfg(any(feature = "local-dev", test))]
    pub(crate) fn new(info: ServiceInfo, ephemeral: P256Pair, quorum: P256Pair) -> Self {
        let master_seed = keys::master_seed(&quorum);
        let health_json = jcs_serialize(&HealthResponse {
            status: HealthStatus::Healthy,
        })
        .ok();
        let info_json = jcs_serialize(&info).ok();
        Self {
            info,
            health_json,
            info_json,
            ephemeral,
            quorum,
            master_seed,
            boot_proof: None,
            clock: EnclaveClock::system(),
            limits: InFlightLimiter::new(ConcurrencyLimits::default()),
        }
    }

    #[cfg(feature = "local-dev")]
    pub(crate) fn new_local(info: ServiceInfo, ephemeral: P256Pair, quorum: P256Pair) -> Self {
        let mut service = Self::new(info, ephemeral, quorum);
        service.boot_proof = Some("null".to_owned());
        service
    }

    #[cfg(test)]
    pub(crate) fn with_test_boot_proof(mut self) -> Self {
        self.boot_proof = Some("null".to_owned());
        self
    }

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

    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: EnclaveClock) -> Self {
        self.clock = clock;
        self
    }

    /// Loads the QOS keys from canonical paths, binds discovery to the approved
    /// manifest, requests this replica's Nitro Boot Proof from `/dev/nsm`, and
    /// anchors the enclave clock to NSM.
    ///
    /// `argv` is `std::env::args().skip(1)` and must equal the manifest's pivot arguments.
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

        let info = release.service_info(manifest_digest, manifest.pivot.hash, &quorum);
        let health_json = jcs_serialize(&HealthResponse {
            status: HealthStatus::Healthy,
        })
        .ok();
        let info_json = jcs_serialize(&info).ok();
        let master_seed = keys::master_seed(&quorum);
        Ok(Self {
            info,
            health_json,
            info_json,
            ephemeral,
            quorum,
            master_seed,
            boot_proof: Some(boot_proof.json),
            clock: EnclaveClock::nsm(clock),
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
