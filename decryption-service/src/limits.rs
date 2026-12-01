//! Global and per-project in-flight request admission limits.
//!
//! Protects fixed-RAM Nitro enclaves from memory exhaustion (10 MiB request
//! bodies) and prevents a single Helius project from starving others when
//! traffic arrives through the Helius edge proxy (`x-helius-project-id`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::http::HeaderMap;

/// Header set by the Helius edge proxy identifying the caller's project.
pub const PROJECT_ID_HEADER: &str = "x-helius-project-id";

/// Default maximum concurrent requests across the entire enclave instance.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 256;

/// Default maximum concurrent requests per `x-helius-project-id`.
pub const DEFAULT_MAX_IN_FLIGHT_PER_PROJECT: usize = 16;

const MAX_PROJECT_ID_LEN: usize = 64;

/// Configuration for in-flight concurrency backpressure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConcurrencyLimits {
    pub max_in_flight: usize,
    pub max_in_flight_per_project: usize,
}

impl Default for ConcurrencyLimits {
    fn default() -> Self {
        Self {
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_in_flight_per_project: DEFAULT_MAX_IN_FLIGHT_PER_PROJECT,
        }
    }
}

/// Extracts and validates the optional `x-helius-project-id` header.
///
/// Returns `Ok(None)` when absent, `Ok(Some(id))` when valid (`1..=64` ASCII
/// alphanumeric characters or `-`), and `Err(())` when duplicated or malformed.
pub(crate) fn extract_project_id(headers: &HeaderMap) -> Result<Option<&str>, ()> {
    let mut values = headers.get_all(PROJECT_ID_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let value = first.to_str().map_err(|_| ())?;
    if !is_valid_project_id(value) {
        return Err(());
    }
    Ok(Some(value))
}

fn is_valid_project_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PROJECT_ID_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

struct LimiterState {
    global: usize,
    by_project: HashMap<Box<str>, usize>,
}

/// Bounded-memory global + per-project in-flight concurrency guard.
///
/// Because every map entry has count >= 1 and is removed when its count hits 0,
/// `by_project.len()` can never exceed `max_in_flight`.
pub(crate) struct InFlightLimiter {
    limits: ConcurrencyLimits,
    state: Arc<Mutex<LimiterState>>,
}

impl InFlightLimiter {
    pub(crate) fn new(limits: ConcurrencyLimits) -> Self {
        Self {
            limits,
            state: Arc::new(Mutex::new(LimiterState {
                global: 0,
                by_project: HashMap::new(),
            })),
        }
    }

    pub(crate) fn try_acquire(&self, project: Option<&str>) -> Option<InFlightPermit> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.global >= self.limits.max_in_flight {
            return None;
        }
        let owned_project = if let Some(project_id) = project {
            let current = state.by_project.get(project_id).copied().unwrap_or(0);
            if current >= self.limits.max_in_flight_per_project {
                return None;
            }
            if let Some(slot) = state.by_project.get_mut(project_id) {
                *slot += 1;
            } else {
                state.by_project.insert(Box::from(project_id), 1);
            }
            Some(Box::from(project_id))
        } else {
            None
        };
        state.global += 1;
        Some(InFlightPermit {
            state: Arc::clone(&self.state),
            project: owned_project,
        })
    }
}

/// Releases one global (and optional per-project) in-flight slot on drop.
pub(crate) struct InFlightPermit {
    state: Arc<Mutex<LimiterState>>,
    project: Option<Box<str>>,
}

impl Drop for InFlightPermit {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.global = state.global.saturating_sub(1);
        if let Some(project_id) = self.project.take() {
            if let Some(slot) = state.by_project.get_mut(project_id.as_ref()) {
                if *slot <= 1 {
                    state.by_project.remove(project_id.as_ref());
                } else {
                    *slot -= 1;
                }
            }
        }
    }
}
