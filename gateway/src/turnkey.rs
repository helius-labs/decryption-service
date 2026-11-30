use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::http::{HeaderValue, StatusCode, header};
use bytes::{Bytes, BytesMut};
use cadence_macros::{statsd_count, statsd_time};
use reqwest::redirect::Policy;
use serde::Deserialize;
use spr_tvc_wire::constants::{QOS_P256_PUBLIC_LEN, SEC1_COMPRESSED_LEN, SHA256_LEN};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit, watch};
use turnkey_client::generated::services::coordinator::public::v1::GetBootProofRequest;
use turnkey_client::{TurnkeyClient, TurnkeyClientError, TurnkeyP256ApiKey};

use crate::config::{Config, SelfHostedBootProofConfig, TurnkeyApiKey, TurnkeyConfig};
use crate::error::ApiError;
use crate::limits::InFlightLimiter;
use crate::project::ProjectId;

const TURNKEY_TIMEOUT: Duration = Duration::from_secs(15);
const SELF_HOSTED_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const JSON: HeaderValue = HeaderValue::from_static("application/json");
/// Both Turnkey keys are shared by every project, so their call rate is too.
const MAX_CONCURRENT_TURNKEY_CALLS: usize = 32;
/// One project's share of those calls, so no project can take them all.
const MAX_CONCURRENT_TURNKEY_CALLS_PER_PROJECT: u32 = 8;
const BOOT_PROOF_CACHE_CAPACITY: usize = 256;
/// A replica's ephemeral key, which signs its answers and names its Boot
/// Proof: 130 bytes, lowercase hex.
const EPHEMERAL_KEY_HEX_LEN: usize = QOS_P256_PUBLIC_LEN * 2;
const TURNKEY_PRIVATE_KEY_HEX_LEN: usize = SHA256_LEN * 2;
const TURNKEY_PUBLIC_KEY_HEX_LEN: usize = SEC1_COMPRESSED_LEN * 2;

/// Which limits a Boot Proof call counts against.
#[derive(Debug, Clone, Copy)]
pub enum CallShare<'a> {
    /// The project's share and the shared bound: a call before any work.
    Project(&'a ProjectId),
    /// The shared bound only: a lookup that completes work the enclave
    /// already did, which the project's share must not waste.
    Shared,
}

/// One Boot Proof lookup in flight: what it answered, once it has.
type BootProofFlight = watch::Receiver<Option<Result<Bytes, ApiError>>>;

enum BootProofBackend {
    Turnkey {
        tvc_organization_id: String,
        boot_proofs: TurnkeyClient<TurnkeyP256ApiKey>,
    },
    SelfHosted {
        http: reqwest::Client,
        base_url: String,
        auth_header: Option<HeaderValue>,
        timeout: Duration,
        max_body_bytes: usize,
    },
}

/// Minimal structural check on a self-hosted Boot Proof before caching it:
/// prevents a misrouted or malformed upstream answer from poisoning the cache.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SelfHostedBootProofEnvelope {
    ephemeral_public_key_hex: String,
    aws_attestation_doc_b64: String,
    qos_manifest_envelope_b64: String,
}

pub struct Turnkey {
    backend: BootProofBackend,
    boot_proof_cache: Mutex<HashMap<String, Bytes>>,
    /// At most one Boot Proof lookup per ephemeral key at a time; concurrent
    /// callers for the same key share its answer.
    boot_proof_flights: Mutex<HashMap<String, BootProofFlight>>,
    calls: Semaphore,
    project_calls: InFlightLimiter,
}

/// One Boot Proof call's slots: the project's own, unless the call is exempt
/// from its share, and a shared one.
type CallPermit<'a> = (Option<OwnedSemaphorePermit>, SemaphorePermit<'a>);

impl Turnkey {
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        if let Some(self_hosted) = &config.self_hosted_boot_proof {
            Self::new_self_hosted(self_hosted)
        } else {
            Self::new(&config.turnkey)
        }
    }

    pub fn new(config: &TurnkeyConfig) -> anyhow::Result<Self> {
        let key = config
            .boot_proof_api_key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("turnkey.boot_proof_api_key must be configured"))?;
        Ok(Self {
            backend: BootProofBackend::Turnkey {
                tvc_organization_id: config.tvc_organization_id.clone(),
                boot_proofs: client(&config.api_base_url, "boot_proof_api_key", key)?,
            },
            boot_proof_cache: Mutex::new(HashMap::new()),
            boot_proof_flights: Mutex::new(HashMap::new()),
            calls: Semaphore::new(MAX_CONCURRENT_TURNKEY_CALLS),
            project_calls: project_calls(),
        })
    }

    pub fn new_self_hosted(config: &SelfHostedBootProofConfig) -> anyhow::Result<Self> {
        let auth_header = config
            .auth_header
            .as_deref()
            .map(HeaderValue::from_str)
            .transpose()
            .map_err(|error| {
                anyhow::anyhow!(
                    "self_hosted_boot_proof.auth_header is not a valid HTTP header: {error}"
                )
            })?;
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(SELF_HOSTED_CONNECT_TIMEOUT)
            .build()?;
        Ok(Self {
            backend: BootProofBackend::SelfHosted {
                http,
                base_url: config.base_url.clone(),
                auth_header,
                timeout: Duration::from_millis(config.request_timeout_ms),
                max_body_bytes: config.max_body_bytes,
            },
            boot_proof_cache: Mutex::new(HashMap::new()),
            boot_proof_flights: Mutex::new(HashMap::new()),
            calls: Semaphore::new(MAX_CONCURRENT_TURNKEY_CALLS),
            project_calls: project_calls(),
        })
    }

    /// The Boot Proof JSON for the replica whose ephemeral key is
    /// `ephemeral_key`, counted against `share`. A replica's proof never
    /// changes, so it is cached, and concurrent lookups of one key, such as a
    /// burst after a deploy, make one Turnkey call and share its answer.
    pub async fn boot_proof(
        &self,
        ephemeral_key: &str,
        share: CallShare<'_>,
    ) -> Result<Bytes, ApiError> {
        if !is_lower_hex(ephemeral_key, EPHEMERAL_KEY_HEX_LEN) {
            return Err(ApiError::InvalidEnclaveAnswer);
        }
        loop {
            if let Some(cached) = self.cached_boot_proof(ephemeral_key) {
                statsd_count!("boot_proof.cache_hit", 1);
                return Ok(cached);
            }
            if let Some(mut flight) = self.boot_proof_flight(ephemeral_key) {
                statsd_count!("boot_proof.shared_lookup", 1);
                // An error: the caller looking it up left before Turnkey
                // answered, so look again.
                if let Ok(answer) = flight.wait_for(Option::is_some).await
                    && let Some(answer) = answer.as_ref()
                {
                    return answer.clone();
                }
                continue;
            }
            // A refused slot is this caller's own answer, never shared.
            let _call = self.call_permit(share)?;
            let (answer, flight) = watch::channel(None);
            {
                let mut flights = self
                    .boot_proof_flights
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if flights.contains_key(ephemeral_key) {
                    continue;
                }
                flights.insert(ephemeral_key.to_owned(), flight.clone());
            }
            let _landed = FlightLanding {
                flights: &self.boot_proof_flights,
                ephemeral_key,
                flight,
            };
            let looked_up = self.fetch_boot_proof(ephemeral_key).await;
            if let Ok(body) = &looked_up {
                self.cache_boot_proof(ephemeral_key, body);
            }
            answer.send_replace(Some(looked_up.clone()));
            return looked_up;
        }
    }

    fn boot_proof_flight(&self, ephemeral_key: &str) -> Option<BootProofFlight> {
        self.boot_proof_flights
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(ephemeral_key)
            .cloned()
    }

    async fn fetch_boot_proof(&self, ephemeral_key: &str) -> Result<Bytes, ApiError> {
        match &self.backend {
            BootProofBackend::Turnkey {
                tvc_organization_id,
                boot_proofs,
            } => {
                let response = boot_proofs
                    .get_boot_proof(GetBootProofRequest {
                        organization_id: tvc_organization_id.clone(),
                        ephemeral_key: ephemeral_key.to_owned(),
                    })
                    .await
                    .map_err(|error| {
                        turnkey_failure("get_boot_proof", &error, ApiError::BootProofUnavailable)
                    })?;
                let boot_proof = response.boot_proof.ok_or(ApiError::BootProofUnavailable)?;
                let body = serde_json::to_vec(&boot_proof).map_err(|error| {
                    tracing::error!(%error, "boot proof did not serialize");
                    ApiError::BootProofUnavailable
                })?;
                Ok(Bytes::from(body))
            }
            BootProofBackend::SelfHosted {
                http,
                base_url,
                auth_header,
                timeout,
                max_body_bytes,
            } => {
                fetch_self_hosted_boot_proof(
                    http,
                    base_url,
                    auth_header.as_ref(),
                    *timeout,
                    *max_body_bytes,
                    ephemeral_key,
                )
                .await
            }
        }
    }

    /// Slots for one call: one of the project's own unless `share` exempts
    /// it, then one of the shared ones. Neither waits.
    fn call_permit(&self, share: CallShare<'_>) -> Result<CallPermit<'_>, ApiError> {
        let own = match share {
            CallShare::Project(project) => Some(self.project_calls.try_acquire(project)?),
            CallShare::Shared => None,
        };
        let shared = self.calls.try_acquire().map_err(|_| {
            statsd_count!("turnkey.concurrency_rejected", 1);
            ApiError::TooManyInFlight
        })?;
        Ok((own, shared))
    }

    fn cached_boot_proof(&self, ephemeral_key: &str) -> Option<Bytes> {
        self.boot_proof_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(ephemeral_key)
            .cloned()
    }

    fn cache_boot_proof(&self, ephemeral_key: &str, body: &Bytes) {
        let mut cache = self
            .boot_proof_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= BOOT_PROOF_CACHE_CAPACITY {
            cache.clear();
        }
        cache.insert(ephemeral_key.to_owned(), body.clone());
    }
}

/// Takes a finished or abandoned lookup out of the flights, so the next
/// caller looks up again or reads the cache.
struct FlightLanding<'a> {
    flights: &'a Mutex<HashMap<String, BootProofFlight>>,
    ephemeral_key: &'a str,
    flight: BootProofFlight,
}

impl Drop for FlightLanding<'_> {
    fn drop(&mut self) {
        let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
        if flights
            .get(self.ephemeral_key)
            .is_some_and(|flight| flight.same_channel(&self.flight))
        {
            flights.remove(self.ephemeral_key);
        }
    }
}

fn project_calls() -> InFlightLimiter {
    InFlightLimiter::new(
        MAX_CONCURRENT_TURNKEY_CALLS_PER_PROJECT,
        "turnkey.project_concurrency_rejected",
    )
}

/// `name` identifies the key in errors. The key is checked for shape first:
/// `TurnkeyP256ApiKey` panics on a private key of the wrong length.
fn client(
    base_url: &str,
    name: &str,
    key: &TurnkeyApiKey,
) -> anyhow::Result<TurnkeyClient<TurnkeyP256ApiKey>> {
    anyhow::ensure!(
        is_lower_or_upper_hex(&key.private_key, TURNKEY_PRIVATE_KEY_HEX_LEN),
        "turnkey.{name}.private_key must be 32 bytes of hex"
    );
    anyhow::ensure!(
        is_lower_or_upper_hex(&key.public_key, TURNKEY_PUBLIC_KEY_HEX_LEN),
        "turnkey.{name}.public_key must be a 33-byte compressed P-256 key in hex"
    );
    let api_key = TurnkeyP256ApiKey::from_strings(&key.private_key, Some(&key.public_key))
        .map_err(|error| anyhow::anyhow!("turnkey.{name} is not a valid key pair: {error}"))?;
    Ok(TurnkeyClient::builder()
        .api_key(api_key)
        .base_url(base_url)
        .timeout(TURNKEY_TIMEOUT)
        .build()?)
}

/// A 400, 403 or 404 is the caller's claim failing: `rejected` for the call.
/// A 401 is this gateway's key, a 429 Turnkey's limit, and anything else an
/// outage; all three are 424s.
fn turnkey_failure(call: &'static str, error: &TurnkeyClientError, rejected: ApiError) -> ApiError {
    let status = if let TurnkeyClientError::UnexpectedHttpStatus(status, _) = error {
        Some(*status)
    } else {
        None
    };
    let mapped = turnkey_status(status, rejected);
    if mapped.status() == StatusCode::FAILED_DEPENDENCY {
        let code = mapped.code();
        tracing::warn!(call, code, error = %error, "turnkey call failed");
        statsd_count!("turnkey.failed", 1, "call" => call, "code" => code);
    } else {
        statsd_count!("turnkey.rejected", 1, "call" => call);
    }
    mapped
}

fn turnkey_status(status: Option<u16>, rejected: ApiError) -> ApiError {
    match status.and_then(|code| StatusCode::from_u16(code).ok()) {
        Some(StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND) => rejected,
        Some(StatusCode::UNAUTHORIZED) => ApiError::TurnkeyUnauthorized,
        Some(StatusCode::TOO_MANY_REQUESTS) => ApiError::TurnkeyRateLimited,
        Some(_) | None => ApiError::TurnkeyUnavailable,
    }
}

async fn fetch_self_hosted_boot_proof(
    http: &reqwest::Client,
    base_url: &str,
    auth_header: Option<&HeaderValue>,
    timeout: Duration,
    max_body_bytes: usize,
    ephemeral_key: &str,
) -> Result<Bytes, ApiError> {
    let url = format!("{base_url}/internal/boot-proof/{ephemeral_key}");
    let mut request = http.get(url).header(header::ACCEPT, JSON).timeout(timeout);
    if let Some(auth) = auth_header {
        request = request.header(header::AUTHORIZATION, auth.clone());
    }
    let started = Instant::now();
    let mut response = request.send().await.map_err(|error| {
        tracing::warn!(%error, "self-hosted boot proof lookup failed");
        statsd_count!("boot_proof.self_hosted_failed", 1, "reason" => "transport");
        ApiError::BootProofUnavailable
    })?;
    let status = response.status();
    statsd_time!("boot_proof.self_hosted_latency", started.elapsed(), "status" => status.as_str());
    if status != StatusCode::OK {
        let reason = match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => "unauthorized",
            StatusCode::NOT_FOUND => "not_found",
            _ => "http_status",
        };
        tracing::warn!(%status, reason, "self-hosted boot proof endpoint rejected lookup");
        statsd_count!("boot_proof.self_hosted_failed", 1, "reason" => reason);
        return Err(ApiError::BootProofUnavailable);
    }

    if response
        .content_length()
        .is_some_and(|len| len > max_body_bytes as u64)
    {
        tracing::warn!(
            limit = max_body_bytes,
            "self-hosted boot proof exceeded body limit"
        );
        statsd_count!("boot_proof.self_hosted_failed", 1, "reason" => "body_too_large");
        return Err(ApiError::BootProofUnavailable);
    }

    let mut body = BytesMut::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        tracing::warn!(%error, "self-hosted boot proof body read failed");
        statsd_count!("boot_proof.self_hosted_failed", 1, "reason" => "body_read");
        ApiError::BootProofUnavailable
    })? {
        if body.len().saturating_add(chunk.len()) > max_body_bytes {
            tracing::warn!(
                limit = max_body_bytes,
                "self-hosted boot proof exceeded body limit"
            );
            statsd_count!("boot_proof.self_hosted_failed", 1, "reason" => "body_too_large");
            return Err(ApiError::BootProofUnavailable);
        }
        body.extend_from_slice(&chunk);
    }
    let body = body.freeze();

    // Ensure the upstream answer matches the requested replica key and carries
    // both required attestation payloads before caching it.
    let envelope: SelfHostedBootProofEnvelope = serde_json::from_slice(&body).map_err(|error| {
        tracing::warn!(%error, "self-hosted boot proof JSON invalid");
        statsd_count!("boot_proof.self_hosted_failed", 1, "reason" => "invalid_json");
        ApiError::BootProofUnavailable
    })?;
    if envelope.ephemeral_public_key_hex != ephemeral_key
        || envelope.aws_attestation_doc_b64.is_empty()
        || envelope.qos_manifest_envelope_b64.is_empty()
    {
        tracing::warn!(
            expected = ephemeral_key,
            got = %envelope.ephemeral_public_key_hex,
            "self-hosted boot proof key mismatch or incomplete payload"
        );
        statsd_count!("boot_proof.self_hosted_failed", 1, "reason" => "key_mismatch");
        return Err(ApiError::BootProofUnavailable);
    }

    Ok(body)
}

#[inline]
fn is_lower_or_upper_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[inline]
fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
#[path = "../tests/unit/turnkey_boundary.rs"]
mod tests;
