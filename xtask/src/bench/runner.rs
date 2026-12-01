//! Sequential baseline runner, open-loop paced scenario runner, and two-phase
//! max-sustained-RPS ceiling finder.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use super::payload::{truncate_preview, OpKind, RequestAuth, WorkloadPool};
use super::RouteKind;

/// Scenario workloads for Part B throughput and sustained-capacity benchmarks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ScenarioKind {
    GetPubkey,
    Mixed,
    Decrypt10,
    Decrypt100,
    Decrypt1000,
    Decrypt10000,
}

impl ScenarioKind {
    pub(crate) const ALL: [Self; 6] = [
        Self::GetPubkey,
        Self::Mixed,
        Self::Decrypt10,
        Self::Decrypt100,
        Self::Decrypt1000,
        Self::Decrypt10000,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::GetPubkey => "get-pubkey",
            Self::Mixed => "mixed",
            Self::Decrypt10 => "decrypt-10",
            Self::Decrypt100 => "decrypt-100",
            Self::Decrypt1000 => "decrypt-1000",
            Self::Decrypt10000 => "decrypt-10000",
        }
    }

    pub(crate) fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "get-pubkey" | "pubkey" => Ok(Self::GetPubkey),
            "mixed" => Ok(Self::Mixed),
            "decrypt-10" | "10" => Ok(Self::Decrypt10),
            "decrypt-100" | "100" => Ok(Self::Decrypt100),
            "decrypt-1000" | "decrypt-1k" | "1000" => Ok(Self::Decrypt1000),
            "decrypt-10000" | "decrypt-10k" | "10000" => Ok(Self::Decrypt10000),
            other => bail!("unknown scenario '{other}'"),
        }
    }

    pub(crate) fn required_ops(self) -> &'static [OpKind] {
        match self {
            Self::GetPubkey => &[OpKind::GetPubkey],
            Self::Mixed => &[
                OpKind::GetPubkey,
                OpKind::Decrypt1,
                OpKind::Decrypt10,
                OpKind::Decrypt100,
                OpKind::Decrypt1000,
            ],
            Self::Decrypt10 => &[OpKind::Decrypt10],
            Self::Decrypt100 => &[OpKind::Decrypt100],
            Self::Decrypt1000 => &[OpKind::Decrypt1000],
            Self::Decrypt10000 => &[OpKind::Decrypt10000],
        }
    }

    pub(crate) const fn default_slo_p99_ms(self) -> f64 {
        match self {
            Self::GetPubkey | Self::Mixed | Self::Decrypt10 | Self::Decrypt100 => 2_000.0,
            Self::Decrypt1000 => 5_000.0,
            Self::Decrypt10000 => 15_000.0,
        }
    }

    pub(crate) const fn default_max_probe_rps(self) -> f64 {
        match self {
            Self::GetPubkey => 5_000.0,
            Self::Mixed | Self::Decrypt10 | Self::Decrypt100 => 2_000.0,
            Self::Decrypt1000 => 500.0,
            Self::Decrypt10000 => 100.0,
        }
    }

    /// Average UTXOs per request for this scenario (used in pricing math).
    pub(crate) const fn avg_utxos_per_request(self) -> f64 {
        match self {
            Self::GetPubkey => 0.0,
            // 0.50*0 + 0.10*1 + 0.10*10 + 0.20*100 + 0.10*1000 = 121.1
            Self::Mixed => 121.1,
            Self::Decrypt10 => 10.0,
            Self::Decrypt100 => 100.0,
            Self::Decrypt1000 => 1_000.0,
            Self::Decrypt10000 => 10_000.0,
        }
    }

    /// Deterministic request schedule cycled across open-loop ticks.
    pub(crate) fn schedule(self) -> Vec<OpKind> {
        match self {
            Self::GetPubkey => vec![OpKind::GetPubkey],
            Self::Decrypt10 => vec![OpKind::Decrypt10],
            Self::Decrypt100 => vec![OpKind::Decrypt100],
            Self::Decrypt1000 => vec![OpKind::Decrypt1000],
            Self::Decrypt10000 => vec![OpKind::Decrypt10000],
            Self::Mixed => build_mixed_schedule(),
        }
    }
}

/// Builds a 100-slot deterministic shuffled schedule with exact weights:
/// 50% `get_pubkey`, 10% `decrypt_1`, 10% `decrypt_10`, 20% `decrypt_100`, 10% `decrypt_1000`.
pub(crate) fn build_mixed_schedule() -> Vec<OpKind> {
    let mut slots = Vec::with_capacity(100);
    slots.extend(std::iter::repeat_n(OpKind::GetPubkey, 50));
    slots.extend(std::iter::repeat_n(OpKind::Decrypt1, 10));
    slots.extend(std::iter::repeat_n(OpKind::Decrypt10, 10));
    slots.extend(std::iter::repeat_n(OpKind::Decrypt100, 20));
    slots.extend(std::iter::repeat_n(OpKind::Decrypt1000, 10));

    // Fixed-seed xorshift64 Fisher-Yates shuffle so heavy batches spread evenly.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for i in (1..slots.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let j = (state as usize) % (i + 1);
        slots.swap(i, j);
    }
    slots
}

/// Summary latency statistics in milliseconds computed from exact microsecond samples.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LatencyStats {
    pub(crate) count: usize,
    pub(crate) min_ms: f64,
    pub(crate) mean_ms: f64,
    pub(crate) p50_ms: f64,
    pub(crate) p95_ms: f64,
    pub(crate) p99_ms: f64,
    pub(crate) max_ms: f64,
}

impl LatencyStats {
    pub(crate) fn from_micros(samples: &[u64]) -> Self {
        if samples.is_empty() {
            return Self {
                count: 0,
                min_ms: 0.0,
                mean_ms: 0.0,
                p50_ms: 0.0,
                p95_ms: 0.0,
                p99_ms: 0.0,
                max_ms: 0.0,
            };
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let sum: u128 = sorted.iter().map(|&v| u128::from(v)).sum();
        let mean_ms = (sum as f64 / sorted.len() as f64) / 1_000.0;
        Self {
            count: sorted.len(),
            min_ms: sorted[0] as f64 / 1_000.0,
            mean_ms,
            p50_ms: percentile_micros(&sorted, 0.50) as f64 / 1_000.0,
            p95_ms: percentile_micros(&sorted, 0.95) as f64 / 1_000.0,
            p99_ms: percentile_micros(&sorted, 0.99) as f64 / 1_000.0,
            max_ms: *sorted.last().unwrap_or(&0) as f64 / 1_000.0,
        }
    }
}

/// Nearest-rank percentile over a non-empty sorted slice.
fn percentile_micros(sorted: &[u64], q: f64) -> u64 {
    debug_assert!(!sorted.is_empty());
    let rank = ((sorted.len() as f64) * q).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Detailed failure taxonomy distinguishing enclave admission control, edge limits,
/// enclave crashes/OOMs, and network/client timeouts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct OutcomeCounts {
    pub(crate) ok_200: u64,
    pub(crate) enclave_429: u64,
    pub(crate) edge_429: u64,
    pub(crate) http_4xx: u64,
    pub(crate) http_5xx: u64,
    pub(crate) timeout: u64,
    pub(crate) transport_err: u64,
    pub(crate) client_backpressure: u64,
    pub(crate) status_counts: BTreeMap<u16, u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) sample_errors: Vec<String>,
}

impl OutcomeCounts {
    pub(crate) fn total_sent(&self) -> u64 {
        self.ok_200 + self.total_failures()
    }

    pub(crate) fn total_failures(&self) -> u64 {
        self.enclave_429
            + self.edge_429
            + self.http_4xx
            + self.http_5xx
            + self.timeout
            + self.transport_err
            + self.client_backpressure
    }

    pub(crate) fn record_http(&mut self, status: u16, body_preview: &str) {
        *self.status_counts.entry(status).or_insert(0) += 1;
        match status {
            200 => self.ok_200 += 1,
            429 => {
                if is_enclave_rate_limited(body_preview) {
                    self.enclave_429 += 1;
                    self.push_sample(format!("HTTP 429 (enclave): {body_preview}"));
                } else {
                    self.edge_429 += 1;
                    self.push_sample(format!("HTTP 429 (edge): {body_preview}"));
                }
            }
            400..=499 => {
                self.http_4xx += 1;
                self.push_sample(format!("HTTP {status}: {body_preview}"));
            }
            _ => {
                self.http_5xx += 1;
                self.push_sample(format!("HTTP {status}: {body_preview}"));
            }
        }
    }

    pub(crate) fn record_transport(&mut self, is_timeout: bool, message: String) {
        if is_timeout {
            self.timeout += 1;
            self.push_sample(format!("timeout: {message}"));
        } else {
            self.transport_err += 1;
            self.push_sample(format!("transport: {message}"));
        }
    }

    pub(crate) fn record_backpressure(&mut self) {
        self.client_backpressure += 1;
        self.push_sample("client max-in-flight reached (server saturated)".to_owned());
    }

    fn push_sample(&mut self, sample: String) {
        const MAX_SAMPLES: usize = 3;
        if self.sample_errors.len() < MAX_SAMPLES && !self.sample_errors.contains(&sample) {
            self.sample_errors.push(sample);
        }
    }
}

pub(crate) fn is_enclave_rate_limited(body: &str) -> bool {
    body.contains("\"RateLimited\"")
}

/// Result of one sequential operation benchmark (Part A).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BaseOpResult {
    pub(crate) op: OpKind,
    pub(crate) utxos: usize,
    pub(crate) request_bytes: usize,
    pub(crate) response_bytes: usize,
    pub(crate) warmup: usize,
    pub(crate) requests: usize,
    pub(crate) outcomes: OutcomeCounts,
    pub(crate) latency: LatencyStats,
    /// Estimated server-side compute (`max(0, op.p50 - health.p50)`).
    pub(crate) est_compute_p50_ms: Option<f64>,
    /// `est_compute_p50_ms / utxos` for decrypt operations.
    pub(crate) ms_per_utxo: Option<f64>,
}

/// Configuration for running sequential Part A measurements.
pub(crate) struct BaseRunConfig {
    pub(crate) route: RouteKind,
    pub(crate) ops: Vec<OpKind>,
    pub(crate) warmup: usize,
    pub(crate) requests: usize,
    pub(crate) auth: RequestAuth,
}

impl BaseRunConfig {
    pub(crate) async fn run(
        self,
        client: &Client,
        pool: &WorkloadPool,
    ) -> Result<Vec<BaseOpResult>> {
        let mut results = Vec::with_capacity(self.ops.len());
        let mut health_p50_ms: Option<f64> = None;

        for op in self.ops {
            let prepared = pool.get(op)?;
            let url = if op.is_get() {
                format!("{}/health", pool.target.endpoint)
            } else {
                format!("{}{}", pool.target.endpoint, self.route.path())
            };

            // Warmup on the persistent keep-alive connection.
            for _ in 0..self.warmup {
                let _ = send_once(client, &url, op, prepared.body.clone(), &self.auth, None).await;
            }

            let mut ok_micros = Vec::with_capacity(self.requests);
            let mut outcomes = OutcomeCounts::default();
            let mut last_resp_bytes = 0usize;

            for _ in 0..self.requests {
                let outcome =
                    send_once(client, &url, op, prepared.body.clone(), &self.auth, None).await;
                match outcome {
                    SingleOutcome::Http {
                        status,
                        latency_us,
                        response_bytes,
                        body_preview,
                    } => {
                        outcomes.record_http(status, &body_preview);
                        if status == 200 {
                            ok_micros.push(latency_us);
                            last_resp_bytes = response_bytes;
                        }
                    }
                    SingleOutcome::Transport {
                        is_timeout,
                        message,
                    } => {
                        outcomes.record_transport(is_timeout, message);
                    }
                }
            }

            let latency = LatencyStats::from_micros(&ok_micros);
            if op == OpKind::Health && outcomes.ok_200 > 0 {
                health_p50_ms = Some(latency.p50_ms);
            }
            let est_compute_p50_ms = if op == OpKind::Health {
                Some(0.0)
            } else {
                health_p50_ms.map(|h| (latency.p50_ms - h).max(0.0))
            };
            let utxos = op.utxo_count();
            let ms_per_utxo = if utxos > 0 {
                est_compute_p50_ms.map(|c| c / utxos as f64)
            } else {
                None
            };

            eprintln!(
                "  [base] {:<13} ok={}/{} p50={:>7.2}ms p95={:>7.2}ms p99={:>7.2}ms req={}B resp={}B",
                op.as_str(),
                outcomes.ok_200,
                self.requests,
                latency.p50_ms,
                latency.p95_ms,
                latency.p99_ms,
                prepared.request_bytes,
                last_resp_bytes,
            );

            results.push(BaseOpResult {
                op,
                utxos,
                request_bytes: prepared.request_bytes,
                response_bytes: last_resp_bytes,
                warmup: self.warmup,
                requests: self.requests,
                outcomes,
                latency,
                est_compute_p50_ms,
                ms_per_utxo,
            });
        }

        Ok(results)
    }
}

/// Result of one open-loop scenario execution (Part B).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ScenarioResult {
    pub(crate) scenario: ScenarioKind,
    pub(crate) target_rps: f64,
    pub(crate) duration_secs: f64,
    pub(crate) dispatch_secs: f64,
    pub(crate) drain_secs: f64,
    pub(crate) elapsed_secs: f64,
    pub(crate) achieved_rps: f64,
    pub(crate) achieved_ok_rps: f64,
    pub(crate) utxos_per_sec: f64,
    pub(crate) tx_mbps: f64,
    pub(crate) rx_mbps: f64,
    pub(crate) peak_in_flight: usize,
    pub(crate) outcomes: OutcomeCounts,
    pub(crate) latency: LatencyStats,
    pub(crate) per_op_latency: BTreeMap<String, LatencyStats>,
    pub(crate) slo_p99_ms: f64,
    pub(crate) zero_failures: bool,
    /// True when completion rate lagged offered RPS or latency grew monotonically
    /// across the window (unstable M/G/c queue, arrival rate > service rate).
    pub(crate) queue_diverging: bool,
    pub(crate) slo_passed: bool,
}

/// Configuration for one open-loop paced load run.
#[derive(Clone)]
pub(crate) struct ScenarioRunConfig {
    pub(crate) route: RouteKind,
    pub(crate) scenario: ScenarioKind,
    pub(crate) target_rps: f64,
    pub(crate) duration_secs: u64,
    pub(crate) warmup_secs: u64,
    pub(crate) max_requests: Option<u64>,
    pub(crate) max_in_flight: usize,
    pub(crate) project_ids: usize,
    pub(crate) slo_p99_ms: f64,
    pub(crate) auth: RequestAuth,
}

impl ScenarioRunConfig {
    pub(crate) async fn run(self, client: &Client, pool: &WorkloadPool) -> Result<ScenarioResult> {
        ensure!(self.target_rps > 0.0, "target_rps must be positive");
        ensure!(
            self.duration_secs > 0 || self.max_requests.is_some(),
            "specify positive duration_secs or max_requests"
        );
        ensure!(self.max_in_flight > 0, "max_in_flight must be positive");

        let url = Arc::new(format!("{}{}", pool.target.endpoint, self.route.path()));
        let schedule = self.scenario.schedule();

        // Warmup phase (opens TLS keep-alive connections without recording samples).
        if self.warmup_secs > 0 {
            let mut warmup = self.clone();
            warmup.duration_secs = self.warmup_secs;
            warmup.warmup_secs = 0;
            warmup.max_requests = None;
            let _ = warmup.execute_window(client, pool, &url, &schedule).await?;
        }

        self.execute_window(client, pool, &url, &schedule).await
    }

    async fn execute_window(
        &self,
        client: &Client,
        pool: &WorkloadPool,
        url: &Arc<String>,
        schedule: &[OpKind],
    ) -> Result<ScenarioResult> {
        let semaphore = Arc::new(Semaphore::new(self.max_in_flight));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_in_flight = Arc::new(AtomicUsize::new(0));
        let auth = Arc::new(self.auth.clone());

        let start = Instant::now();
        let deadline = if self.duration_secs > 0 {
            Some(start + Duration::from_secs(self.duration_secs))
        } else {
            None
        };

        let mut handles = Vec::new();
        let mut backpressure_count = 0u64;
        let mut seq = 0u64;

        loop {
            if let Some(max_req) = self.max_requests {
                if seq >= max_req {
                    break;
                }
            }
            let scheduled = start + Duration::from_secs_f64(seq as f64 / self.target_rps);
            if let Some(end) = deadline {
                if scheduled >= end {
                    break;
                }
            }
            let now = Instant::now();
            if scheduled > now {
                tokio::time::sleep(scheduled - now).await;
            }
            if let Some(end) = deadline {
                if Instant::now() >= end {
                    break;
                }
            }

            let op = schedule[(seq as usize) % schedule.len()];
            let prepared = pool.get(op)?;
            let project_id = if self.project_ids > 0 {
                Some(format!(
                    "bench-project-{:03}",
                    (seq as usize) % self.project_ids
                ))
            } else {
                None
            };
            seq += 1;

            let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                backpressure_count += 1;
                continue;
            };

            let current = in_flight.fetch_add(1, Ordering::Relaxed) + 1;
            peak_in_flight.fetch_max(current, Ordering::Relaxed);

            let client = client.clone();
            let url = Arc::clone(url);
            let body = prepared.body.clone();
            let request_bytes = prepared.request_bytes;
            let expected_utxos = prepared.expected_utxos;
            let auth = Arc::clone(&auth);
            let in_flight_ref = Arc::clone(&in_flight);

            handles.push(tokio::spawn(async move {
                let outcome =
                    send_once(&client, &url, op, body, &auth, project_id.as_deref()).await;
                in_flight_ref.fetch_sub(1, Ordering::Relaxed);
                drop(permit);
                TaskReport {
                    op,
                    request_bytes,
                    expected_utxos,
                    outcome,
                }
            }));
        }

        let dispatch_elapsed = start.elapsed().as_secs_f64().max(1e-6);

        let mut outcomes = OutcomeCounts::default();
        for _ in 0..backpressure_count {
            outcomes.record_backpressure();
        }

        let mut all_ok_micros = Vec::with_capacity(handles.len());
        let mut per_op_micros: BTreeMap<OpKind, Vec<u64>> = BTreeMap::new();
        let mut total_tx_bytes: u128 = 0;
        let mut total_rx_bytes: u128 = 0;
        let mut total_ok_utxos: u128 = 0;

        for handle in handles {
            let report = handle.await.context("load task panicked")?;
            total_tx_bytes += report.request_bytes as u128;
            match report.outcome {
                SingleOutcome::Http {
                    status,
                    latency_us,
                    response_bytes,
                    body_preview,
                } => {
                    total_rx_bytes += response_bytes as u128;
                    outcomes.record_http(status, &body_preview);
                    if status == 200 {
                        all_ok_micros.push(latency_us);
                        per_op_micros.entry(report.op).or_default().push(latency_us);
                        total_ok_utxos += report.expected_utxos as u128;
                    }
                }
                SingleOutcome::Transport {
                    is_timeout,
                    message,
                } => {
                    outcomes.record_transport(is_timeout, message);
                }
            }
        }

        let total_elapsed = start.elapsed().as_secs_f64().max(1e-6);
        let drain_secs = (total_elapsed - dispatch_elapsed).max(0.0);
        let achieved_ok_rps = outcomes.ok_200 as f64 / total_elapsed;

        let latency = LatencyStats::from_micros(&all_ok_micros);
        let per_op_latency = per_op_micros
            .into_iter()
            .map(|(op, samples)| (op.as_str().to_owned(), LatencyStats::from_micros(&samples)))
            .collect();

        let zero_failures = outcomes.total_failures() == 0 && outcomes.ok_200 > 0;
        let queue_diverging = is_queue_diverging(
            &all_ok_micros,
            self.target_rps,
            achieved_ok_rps,
            dispatch_elapsed,
            drain_secs,
        );
        let slo_passed = zero_failures && !queue_diverging && latency.p99_ms <= self.slo_p99_ms;

        Ok(ScenarioResult {
            scenario: self.scenario,
            target_rps: self.target_rps,
            duration_secs: self.duration_secs as f64,
            dispatch_secs: dispatch_elapsed,
            drain_secs,
            elapsed_secs: total_elapsed,
            achieved_rps: outcomes.total_sent() as f64 / dispatch_elapsed,
            achieved_ok_rps,
            utxos_per_sec: total_ok_utxos as f64 / total_elapsed,
            tx_mbps: (total_tx_bytes as f64 * 8.0) / (total_elapsed * 1_000_000.0),
            rx_mbps: (total_rx_bytes as f64 * 8.0) / (total_elapsed * 1_000_000.0),
            peak_in_flight: peak_in_flight.load(Ordering::Relaxed),
            outcomes,
            latency,
            per_op_latency,
            slo_p99_ms: self.slo_p99_ms,
            zero_failures,
            queue_diverging,
            slo_passed,
        })
    }
}

/// Result of automatic two-phase max-sustained-RPS discovery for one scenario.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct FindMaxResult {
    pub(crate) scenario: ScenarioKind,
    /// Highest verified 0-failure steady-state result (held for `hold_secs`).
    pub(crate) verified_zero_failure: Option<ScenarioResult>,
    /// Highest probed RPS that passed both 0 failures and `p99 <= slo_p99_ms`.
    pub(crate) max_slo_rps: Option<f64>,
    /// First failing probe point (documents the failure mode: 429 vs 5xx vs timeout).
    pub(crate) first_failure_probe: Option<ScenarioResult>,
    /// Full sequence of probes executed during ramp + binary search.
    pub(crate) probes: Vec<ScenarioResult>,
}

/// Configuration for the two-phase ceiling finder (`find-max` and `suite`).
pub(crate) struct FindMaxConfig {
    pub(crate) route: RouteKind,
    pub(crate) scenario: ScenarioKind,
    pub(crate) start_rps: f64,
    pub(crate) max_rps: f64,
    pub(crate) probe_secs: u64,
    pub(crate) hold_secs: u64,
    pub(crate) warmup_secs: u64,
    pub(crate) cooldown_secs: u64,
    pub(crate) precision: f64,
    pub(crate) max_in_flight: usize,
    pub(crate) project_ids: usize,
    pub(crate) slo_p99_ms: f64,
    pub(crate) auth: RequestAuth,
}

impl FindMaxConfig {
    pub(crate) async fn run(self, client: &Client, pool: &WorkloadPool) -> Result<FindMaxResult> {
        const MIN_RPS: f64 = 0.25;
        const MAX_BINARY_STEPS: usize = 8;
        const MAX_HOLD_RETRIES: usize = 5;

        let mut probes = Vec::new();
        let mut best_zero_fail: Option<f64> = None;
        let mut best_slo_rps: Option<f64> = None;
        let mut first_fail: Option<ScenarioResult> = None;
        let mut low: Option<f64> = None;
        let mut high: Option<f64> = None;

        let run_probe = |rps: f64, duration_secs: u64, warmup_secs: u64| ScenarioRunConfig {
            route: self.route,
            scenario: self.scenario,
            target_rps: round_rps(rps),
            duration_secs,
            warmup_secs,
            max_requests: None,
            max_in_flight: self.max_in_flight,
            project_ids: self.project_ids,
            slo_p99_ms: self.slo_p99_ms,
            auth: self.auth.clone(),
        };

        let record_slo = |best: &mut Option<f64>, res: &ScenarioResult| {
            if res.slo_passed {
                let effective = res.achieved_ok_rps.min(res.target_rps);
                *best = Some(best.map_or(effective, |v| v.max(effective)));
            }
        };

        let mut current = round_rps(self.start_rps.clamp(MIN_RPS, self.max_rps));

        // Phase 1a: If initial seed fails, halve down until we find a passing floor.
        loop {
            let res = run_probe(current, self.probe_secs, self.warmup_secs.min(3))
                .run(client, pool)
                .await?;
            log_probe("probe", &res);
            let passed = res.zero_failures && !res.queue_diverging;
            record_slo(&mut best_slo_rps, &res);
            probes.push(res.clone());
            if passed {
                low = Some(res.target_rps);
                best_zero_fail = Some(res.target_rps);
                break;
            }
            high = Some(res.target_rps);
            first_fail = Some(res);
            if current <= MIN_RPS {
                break;
            }
            current = round_rps((current * 0.5).max(MIN_RPS));
            cooldown(self.cooldown_secs).await;
        }

        // Phase 1b: Exponential ramp up (1.5x) until first failure or max_rps ceiling.
        if let Some(mut pass_rps) = low {
            while high.is_none() && pass_rps < self.max_rps {
                cooldown(self.cooldown_secs).await;
                let next = round_rps((pass_rps * 1.5).min(self.max_rps));
                if (next - pass_rps).abs() < 0.05 {
                    break;
                }
                let res = run_probe(next, self.probe_secs, self.warmup_secs.min(3))
                    .run(client, pool)
                    .await?;
                log_probe("ramp", &res);
                record_slo(&mut best_slo_rps, &res);
                let passed = res.zero_failures && !res.queue_diverging;
                probes.push(res.clone());
                if passed {
                    pass_rps = res.target_rps;
                    low = Some(pass_rps);
                    best_zero_fail = Some(pass_rps);
                } else {
                    high = Some(res.target_rps);
                    first_fail = Some(res);
                }
            }
        }

        // Phase 1c: Binary search inside [low, high] to converge within `precision`.
        if let (Some(mut lo), Some(mut hi)) = (low, high) {
            for _ in 0..MAX_BINARY_STEPS {
                if hi <= lo || (hi - lo) / lo <= self.precision || (hi - lo) <= 0.25 {
                    break;
                }
                cooldown(self.cooldown_secs).await;
                let mid = round_rps((lo + hi) * 0.5);
                if mid <= lo || mid >= hi {
                    break;
                }
                let res = run_probe(mid, self.probe_secs, self.warmup_secs.min(3))
                    .run(client, pool)
                    .await?;
                log_probe("bisect", &res);
                record_slo(&mut best_slo_rps, &res);
                let passed = res.zero_failures && !res.queue_diverging;
                probes.push(res.clone());
                if passed {
                    lo = res.target_rps;
                    best_zero_fail = Some(lo);
                } else {
                    hi = res.target_rps;
                    first_fail = Some(res);
                }
            }
        }

        // Phase 2: Full steady-state 60s verification hold (backing off 10% on failure).
        let mut verified_zero_failure = None;
        if let Some(mut candidate) = best_zero_fail {
            for attempt in 0..=MAX_HOLD_RETRIES {
                cooldown(self.cooldown_secs).await;
                let res = run_probe(candidate, self.hold_secs, self.warmup_secs)
                    .run(client, pool)
                    .await?;
                log_probe("hold60s", &res);
                record_slo(&mut best_slo_rps, &res);
                if res.zero_failures && !res.queue_diverging {
                    let verified_cap = res.achieved_ok_rps.min(res.target_rps);
                    best_slo_rps = best_slo_rps.map(|v| v.min(verified_cap));
                    verified_zero_failure = Some(res);
                    break;
                }
                if first_fail.is_none() {
                    first_fail = Some(res);
                }
                if attempt == MAX_HOLD_RETRIES || candidate <= MIN_RPS {
                    break;
                }
                candidate = round_rps((candidate * 0.90).max(MIN_RPS));
            }
        }

        Ok(FindMaxResult {
            scenario: self.scenario,
            verified_zero_failure,
            max_slo_rps: best_slo_rps,
            first_failure_probe: first_fail,
            probes,
        })
    }
}

/// Estimates a conservative starting probe RPS from sequential latency and tier vCPUs.
pub(crate) fn estimate_start_rps(
    scenario: ScenarioKind,
    vcpus: u32,
    base_results: &[BaseOpResult],
) -> f64 {
    let lookup_p50 = |op: OpKind| -> Option<f64> {
        base_results
            .iter()
            .find(|r| r.op == op && r.outcomes.ok_200 > 0)
            .map(|r| r.latency.p50_ms.max(1.0))
    };

    let est_ms = match scenario {
        ScenarioKind::GetPubkey => lookup_p50(OpKind::GetPubkey).unwrap_or(10.0),
        ScenarioKind::Decrypt10 => lookup_p50(OpKind::Decrypt10).unwrap_or(15.0),
        ScenarioKind::Decrypt100 => lookup_p50(OpKind::Decrypt100).unwrap_or(25.0),
        ScenarioKind::Decrypt1000 => lookup_p50(OpKind::Decrypt1000).unwrap_or(80.0),
        ScenarioKind::Decrypt10000 => lookup_p50(OpKind::Decrypt10000).unwrap_or(600.0),
        ScenarioKind::Mixed => {
            0.50 * lookup_p50(OpKind::GetPubkey).unwrap_or(10.0)
                + 0.10 * lookup_p50(OpKind::Decrypt1).unwrap_or(12.0)
                + 0.10 * lookup_p50(OpKind::Decrypt10).unwrap_or(15.0)
                + 0.20 * lookup_p50(OpKind::Decrypt100).unwrap_or(25.0)
                + 0.10 * lookup_p50(OpKind::Decrypt1000).unwrap_or(80.0)
        }
    };

    // Start at ~40% of naive vCPU-linear throughput so ramp-up reaches the knee in 3–5 steps.
    let seed = (f64::from(vcpus) * 400.0) / est_ms.max(1.0);
    round_rps(seed.clamp(0.5, scenario.default_max_probe_rps() * 0.25))
}

fn round_rps(rps: f64) -> f64 {
    if rps < 5.0 {
        (rps * 4.0).round() / 4.0
    } else if rps < 50.0 {
        rps.round()
    } else {
        (rps / 5.0).round() * 5.0
    }
}

async fn cooldown(secs: u64) {
    if secs > 0 {
        tokio::time::sleep(Duration::from_secs(secs)).await;
    }
}

/// Detects unstable queueing (arrival rate exceeding service rate) even before
/// timeouts or 429s trigger during shorter probe windows.
pub(crate) fn is_queue_diverging(
    ordered_ok_micros: &[u64],
    target_rps: f64,
    achieved_ok_rps: f64,
    dispatch_secs: f64,
    drain_secs: f64,
) -> bool {
    // 1. Severe backlog after dispatch ends: completion rate falls materially below offered RPS.
    if drain_secs > 2.0 && drain_secs > dispatch_secs * 0.35 && achieved_ok_rps < target_rps * 0.80
    {
        return true;
    }
    // 2. Monotonic latency drift across the window (last quarter median > 2x first quarter).
    if ordered_ok_micros.len() >= 8 {
        let q = (ordered_ok_micros.len() / 4).max(2);
        let first_p50_ms = LatencyStats::from_micros(&ordered_ok_micros[..q]).p50_ms;
        let last_p50_ms =
            LatencyStats::from_micros(&ordered_ok_micros[ordered_ok_micros.len() - q..]).p50_ms;
        if last_p50_ms > 500.0 && last_p50_ms > first_p50_ms * 2.0 + 250.0 {
            return true;
        }
    }
    false
}

fn log_probe(phase: &str, res: &ScenarioResult) {
    let mut extras = String::new();
    if res.outcomes.http_4xx > 0 {
        extras.push_str(&format!(" 4xx={}", res.outcomes.http_4xx));
    }
    if res.outcomes.transport_err > 0 {
        extras.push_str(&format!(" net={}", res.outcomes.transport_err));
    }
    if res.outcomes.client_backpressure > 0 {
        extras.push_str(&format!(" bp={}", res.outcomes.client_backpressure));
    }
    if res.queue_diverging {
        extras.push_str(" QUEUE_DIVERGING");
    }
    eprintln!(
        "  [{phase:<7}] {:<13} target={:>6.2} ok_rps={:>6.2} ok={:>6} fail={:<4} (enc429={} edge429={} 5xx={} to={}{extras}) p50={:>7.1}ms p99={:>7.1}ms drain={:.1}s inflight={}",
        res.scenario.as_str(),
        res.target_rps,
        res.achieved_ok_rps,
        res.outcomes.ok_200,
        res.outcomes.total_failures(),
        res.outcomes.enclave_429,
        res.outcomes.edge_429,
        res.outcomes.http_5xx,
        res.outcomes.timeout,
        res.latency.p50_ms,
        res.latency.p99_ms,
        res.drain_secs,
        res.peak_in_flight,
    );
}

struct TaskReport {
    op: OpKind,
    request_bytes: usize,
    expected_utxos: usize,
    outcome: SingleOutcome,
}

enum SingleOutcome {
    Http {
        status: u16,
        latency_us: u64,
        response_bytes: usize,
        body_preview: String,
    },
    Transport {
        is_timeout: bool,
        message: String,
    },
}

async fn send_once(
    client: &Client,
    url: &str,
    op: OpKind,
    body: bytes::Bytes,
    auth: &RequestAuth,
    project_id: Option<&str>,
) -> SingleOutcome {
    let req = if op.is_get() {
        let mut r = client.get(url);
        if let Some(key) = &auth.api_key {
            r = r.header("x-api-key", key);
        }
        r
    } else {
        let headers = match auth.headers(project_id) {
            Ok(h) => h,
            Err(err) => {
                return SingleOutcome::Transport {
                    is_timeout: false,
                    message: err.to_string(),
                };
            }
        };
        client.post(url).headers(headers).body(body)
    };

    let started = Instant::now();
    match req.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            match resp.bytes().await {
                Ok(raw) => {
                    let latency_us = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                    let response_bytes = raw.len();
                    let body_preview = if status == 200 {
                        String::new()
                    } else {
                        truncate_preview(&String::from_utf8_lossy(&raw))
                    };
                    SingleOutcome::Http {
                        status,
                        latency_us,
                        response_bytes,
                        body_preview,
                    }
                }
                Err(err) => SingleOutcome::Transport {
                    is_timeout: err.is_timeout(),
                    message: err.to_string(),
                },
            }
        }
        Err(err) => SingleOutcome::Transport {
            is_timeout: err.is_timeout(),
            message: err.to_string(),
        },
    }
}
