//! NSM-anchored monotonic clock for `ViewGrant` window enforcement.
//!
//! Nitro enclaves run `kvm-clock` without an NTP daemon, so `SystemTime` can
//! drift across long-lived replicas. Production instances anchor wall time to
//! Nitro Secure Module hypervisor timestamps and advance via `Instant`,
//! refreshing in the background and failing closed if refreshes stall.

use std::io;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
#[cfg(any(feature = "local-dev", test))]
use std::time::{SystemTime, UNIX_EPOCH};

use qos_nsm::NsmProvider;

use crate::error::OperationError;

/// How often the background task re-anchors the enclave clock against `/dev/nsm`.
pub(crate) const NSM_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Maximum time since the last valid NSM anchor before time-sensitive operations
/// fail closed with `503 Service Unavailable`.
pub(crate) const NSM_MAX_STALENESS: Duration = Duration::from_secs(5 * 60);

const NSM_SAMPLE_COUNT: usize = 3;
const MAX_NSM_SAMPLE_RTT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
struct Anchor {
    nsm_ms: u64,
    captured_at: Instant,
}

pub(crate) struct NsmClock {
    anchor: RwLock<Anchor>,
    max_staleness: Duration,
    nsm: Arc<dyn NsmProvider>,
}

impl NsmClock {
    pub(crate) fn new(
        nsm: Arc<dyn NsmProvider>,
        initial_nsm_ms: u64,
        captured_at: Instant,
        max_staleness: Duration,
    ) -> io::Result<Self> {
        if initial_nsm_ms == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NSM returned a zero timestamp",
            ));
        }
        Ok(Self {
            anchor: RwLock::new(Anchor {
                nsm_ms: initial_nsm_ms,
                captured_at,
            }),
            max_staleness,
            nsm,
        })
    }

    /// Current wall time in Unix milliseconds, or `OperationError::Unavailable`
    /// if the NSM anchor is stale or cannot be advanced safely.
    pub(crate) fn now_ms(&self) -> Result<u64, OperationError> {
        let anchor = *self
            .anchor
            .read()
            .map_err(|_| OperationError::Unavailable)?;
        let elapsed = anchor.captured_at.elapsed();
        if elapsed > self.max_staleness {
            return Err(OperationError::Unavailable);
        }
        let elapsed_ms =
            u64::try_from(elapsed.as_millis()).map_err(|_| OperationError::Unavailable)?;
        anchor
            .nsm_ms
            .checked_add(elapsed_ms)
            .ok_or(OperationError::Unavailable)
    }

    /// Queries NSM up to [`NSM_SAMPLE_COUNT`] times and updates the anchor with
    /// the shortest-RTT valid sample. Leaves the previous anchor intact on error.
    pub(crate) fn refresh_once(&self) -> Result<u64, ()> {
        let sample = sample_nsm_anchor(self.nsm.as_ref()).ok_or(())?;
        let mut anchor = self.anchor.write().map_err(|_| ())?;
        *anchor = sample;
        Ok(sample.nsm_ms)
    }
}

fn sample_nsm_anchor(nsm: &dyn NsmProvider) -> Option<Anchor> {
    let mut best: Option<(Duration, Anchor)> = None;
    for _ in 0..NSM_SAMPLE_COUNT {
        let before = Instant::now();
        let Ok(nsm_ms) = nsm.timestamp_ms() else {
            continue;
        };
        let rtt = before.elapsed();
        if nsm_ms == 0 || rtt > MAX_NSM_SAMPLE_RTT {
            continue;
        }
        // Anchor to the midpoint of the ioctl round-trip to minimize skew.
        let captured_at = before + rtt / 2;
        if best.is_none_or(|(best_rtt, _)| rtt < best_rtt) {
            best = Some((
                rtt,
                Anchor {
                    nsm_ms,
                    captured_at,
                },
            ));
        }
    }
    best.map(|(_, anchor)| anchor)
}

#[derive(Clone)]
pub(crate) enum EnclaveClock {
    Nsm(Arc<NsmClock>),
    /// Unattested local development and non-NSM unit tests only.
    #[cfg(any(feature = "local-dev", test))]
    System,
}

impl EnclaveClock {
    pub(crate) fn nsm(clock: Arc<NsmClock>) -> Self {
        Self::Nsm(clock)
    }

    #[cfg(any(feature = "local-dev", test))]
    pub(crate) fn system() -> Self {
        Self::System
    }

    pub(crate) fn nsm_clock(&self) -> Option<Arc<NsmClock>> {
        match self {
            Self::Nsm(clock) => Some(Arc::clone(clock)),
            #[cfg(any(feature = "local-dev", test))]
            Self::System => None,
        }
    }

    pub(crate) fn now_ms(&self) -> Result<u64, OperationError> {
        match self {
            Self::Nsm(clock) => clock.now_ms(),
            #[cfg(any(feature = "local-dev", test))]
            Self::System => system_now_ms(),
        }
    }
}

#[cfg(any(feature = "local-dev", test))]
fn system_now_ms() -> Result<u64, OperationError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| OperationError::Unavailable)?;
    u64::try_from(elapsed.as_millis()).map_err(|_| OperationError::Unavailable)
}
