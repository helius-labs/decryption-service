//! TVC instance sizing & Helius credit pricing benchmark CLI (`cargo xtask bench`).

mod payload;
mod pricing;
mod runner;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use reqwest::Client;
use serde::{Deserialize, Serialize};

use payload::{build_verified_pool, discover_target, OpKind, RequestAuth, TargetMetadata};
use pricing::{compute_pricing, render_pricing_markdown, PricingParams};
use runner::{
    estimate_start_rps, BaseOpResult, BaseRunConfig, FindMaxConfig, FindMaxResult, ScenarioKind,
    ScenarioResult, ScenarioRunConfig,
};

/// Turnkey TVC enclave instance tiers (verified against `tvc` CLI deployment schema).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Tier {
    /// 2 vCPU, 1 GiB RAM (`instanceSizeCpus: 2, instanceSizeRam: 1`).
    Small,
    /// 6 vCPU, 24 GiB RAM (`instanceSizeCpus: 6, instanceSizeRam: 24`).
    Medium,
    /// 14 vCPU, 48 GiB RAM (`instanceSizeCpus: 14, instanceSizeRam: 48`).
    Large,
}

impl Tier {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Medium => "medium",
            Self::Large => "large",
        }
    }

    pub(crate) const fn vcpus(self) -> u32 {
        match self {
            Self::Small => 2,
            Self::Medium => 6,
            Self::Large => 14,
        }
    }

    pub(crate) const fn ram_gib(self) -> u32 {
        match self {
            Self::Small => 1,
            Self::Medium => 24,
            Self::Large => 48,
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "small" | "sm" => Ok(Self::Small),
            "medium" | "mid" | "md" => Ok(Self::Medium),
            "large" | "lg" => Ok(Self::Large),
            other => bail!("unknown tier '{other}' (expected small, medium, or large)"),
        }
    }
}

/// Enclave HTTP operation route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum RouteKind {
    /// Production route (`POST /v1/decryption/operations`, includes Nitro Boot Proof).
    DecryptionOperations,
    /// Direct enclave route (`POST /v1/operations`, omits Boot Proof; works with `local-dev`).
    Operations,
}

impl RouteKind {
    pub(crate) const fn path(self) -> &'static str {
        match self {
            Self::DecryptionOperations => "/v1/decryption/operations",
            Self::Operations => "/v1/operations",
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum BenchCommand {
    /// Part A: sequential latency baseline over N requests (health, get_pubkey, decrypt 1..10000).
    Base(BaseArgs),
    /// Part B: fixed-RPS open-loop scenario run (60s window and/or fixed request count soak).
    Scenario(ScenarioArgs),
    /// Part B: automatically locate max sustained 0-failure RPS and verify it for 60s.
    FindMax(FindMaxArgs),
    /// Run full Part A + all 6 Part B max-sustained scenarios for one TVC tier.
    Suite(SuiteArgs),
    /// Compute parameterized Helius credit pricing across saved `suite` JSON reports.
    Price(PriceArgs),
}

#[derive(Args, Clone)]
pub(crate) struct TargetArgs {
    /// Base URL of the TVC enclave (e.g. `https://app-<id>.app.turnkey.cloud`) or Gatekeeper.
    #[arg(long)]
    pub(crate) endpoint: String,
    /// Operation route to benchmark.
    #[arg(long, value_enum, default_value_t = RouteKind::DecryptionOperations)]
    pub(crate) route: RouteKind,
    /// Optional policy JSON (`SignedReleasePolicy` or `DevnetReleasePin`) when `/v1/info` is hidden.
    #[arg(long)]
    pub(crate) policy: Option<PathBuf>,
    /// Optional `x-api-key` header (only needed when measuring through Helius Gatekeeper).
    #[arg(long)]
    pub(crate) api_key: Option<String>,
    /// Per-request HTTP timeout in seconds.
    #[arg(long, default_value_t = 30)]
    pub(crate) timeout_secs: u64,
    /// TVC tier label recorded in output metadata.
    #[arg(long, value_enum, default_value_t = Tier::Small)]
    pub(crate) tier: Tier,
    /// Replica count recorded in output metadata (use 1 for single-instance sizing).
    #[arg(long, default_value_t = 1)]
    pub(crate) replicas: u32,
}

#[derive(Args)]
pub(crate) struct BaseArgs {
    #[command(flatten)]
    pub(crate) target: TargetArgs,
    /// Measured sequential requests per operation.
    #[arg(long, default_value_t = 100)]
    pub(crate) requests: usize,
    /// Unmeasured warmup requests per operation.
    #[arg(long, default_value_t = 5)]
    pub(crate) warmup: usize,
    /// Comma-separated subset of ops (defaults to all 9: health,get_pubkey,decrypt_1..10000).
    #[arg(long, value_delimiter = ',')]
    pub(crate) ops: Option<Vec<String>>,
    /// Optional path to save JSON results.
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct ScenarioArgs {
    #[command(flatten)]
    pub(crate) target: TargetArgs,
    /// Scenario workload (`get-pubkey`, `mixed`, `decrypt-10`, `decrypt-100`, `decrypt-1000`, `decrypt-10000`).
    #[arg(long)]
    pub(crate) scenario: String,
    /// Open-loop target arrival rate in requests/second.
    #[arg(long)]
    pub(crate) rps: f64,
    /// Steady-state measurement window in seconds (`0` allowed when `--max-requests` is set).
    #[arg(long, default_value_t = 60)]
    pub(crate) duration_secs: u64,
    /// Unmeasured warmup window in seconds before recording samples.
    #[arg(long, default_value_t = 5)]
    pub(crate) warmup_secs: u64,
    /// Optional request count cap (e.g. `10000` for a 10k-request soak).
    #[arg(long)]
    pub(crate) max_requests: Option<u64>,
    /// Client-side in-flight request guard (prevents client OOM under server stalls).
    #[arg(long, default_value_t = 512)]
    pub(crate) max_in_flight: usize,
    /// Rotate synthetic `x-helius-project-id` headers across N projects (`0` = omit header).
    #[arg(long, default_value_t = 0)]
    pub(crate) project_ids: usize,
    /// Optional p99 latency SLO threshold in ms (defaults per scenario).
    #[arg(long)]
    pub(crate) slo_p99_ms: Option<f64>,
    /// Optional path to save JSON results.
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct FindMaxArgs {
    #[command(flatten)]
    pub(crate) target: TargetArgs,
    /// Scenario workload (`get-pubkey`, `mixed`, `decrypt-10`, `decrypt-100`, `decrypt-1000`, `decrypt-10000`).
    #[arg(long)]
    pub(crate) scenario: String,
    /// Initial probe RPS (auto-estimated if omitted).
    #[arg(long)]
    pub(crate) start_rps: Option<f64>,
    /// Upper probe RPS cap.
    #[arg(long)]
    pub(crate) max_rps: Option<f64>,
    /// Duration of each ramp/bisect probe step in seconds.
    #[arg(long, default_value_t = 15)]
    pub(crate) probe_secs: u64,
    /// Duration of the final steady-state zero-failure verification hold in seconds.
    #[arg(long, default_value_t = 60)]
    pub(crate) hold_secs: u64,
    /// Warmup seconds before the steady-state hold.
    #[arg(long, default_value_t = 5)]
    pub(crate) warmup_secs: u64,
    /// Cooldown pause between steps in seconds.
    #[arg(long, default_value_t = 5)]
    pub(crate) cooldown_secs: u64,
    /// Relative binary-search stopping tolerance (e.g. `0.10` = 10%).
    #[arg(long, default_value_t = 0.10)]
    pub(crate) precision: f64,
    /// Client-side in-flight request guard.
    #[arg(long, default_value_t = 512)]
    pub(crate) max_in_flight: usize,
    /// Rotate synthetic `x-helius-project-id` headers across N projects (`0` = omit header).
    #[arg(long, default_value_t = 0)]
    pub(crate) project_ids: usize,
    /// Optional p99 latency SLO threshold in ms.
    #[arg(long)]
    pub(crate) slo_p99_ms: Option<f64>,
    /// Optional path to save JSON results.
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct SuiteArgs {
    #[command(flatten)]
    pub(crate) target: TargetArgs,
    /// Sequential requests per op in Part A.
    #[arg(long, default_value_t = 100)]
    pub(crate) base_requests: usize,
    /// Warmup requests per op in Part A.
    #[arg(long, default_value_t = 5)]
    pub(crate) base_warmup: usize,
    /// Comma-separated subset of scenarios (defaults to all 6).
    #[arg(long, value_delimiter = ',')]
    pub(crate) scenarios: Option<Vec<String>>,
    /// Duration of each ramp/bisect probe step in seconds.
    #[arg(long, default_value_t = 15)]
    pub(crate) probe_secs: u64,
    /// Duration of each final steady-state verification hold in seconds.
    #[arg(long, default_value_t = 60)]
    pub(crate) hold_secs: u64,
    /// Warmup seconds before each steady-state hold.
    #[arg(long, default_value_t = 5)]
    pub(crate) warmup_secs: u64,
    /// Cooldown pause between steps in seconds.
    #[arg(long, default_value_t = 5)]
    pub(crate) cooldown_secs: u64,
    /// Relative binary-search stopping tolerance.
    #[arg(long, default_value_t = 0.10)]
    pub(crate) precision: f64,
    /// Client-side in-flight request guard.
    #[arg(long, default_value_t = 512)]
    pub(crate) max_in_flight: usize,
    /// Rotate synthetic `x-helius-project-id` headers across N projects (`0` = omit header).
    #[arg(long, default_value_t = 0)]
    pub(crate) project_ids: usize,
    /// Optional path to write the full JSON suite report (required as input to `bench price`).
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct PriceArgs {
    /// One or more JSON suite reports written by `bench suite --out ...`.
    #[arg(required = true)]
    pub(crate) reports: Vec<PathBuf>,
    /// Monthly Turnkey TVC cost per 1 replica as `<tier>=<usd>` (repeatable, e.g. `--monthly-cost small=993.46 --monthly-cost medium=2980.38 --monthly-cost large=6954.22`).
    #[arg(long = "monthly-cost", required = true)]
    pub(crate) monthly_costs: Vec<String>,
    /// Average fleet utilization in `(0, 1]`.
    #[arg(long, default_value_t = 0.35)]
    pub(crate) utilization: f64,
    /// HA redundancy multiplier (`>= 1.0`, e.g. `1.5` for N+1 / multi-AZ headroom).
    #[arg(long, default_value_t = 1.5)]
    pub(crate) ha_overhead: f64,
    /// Target gross margin in `[0, 1)`.
    #[arg(long, default_value_t = 0.70)]
    pub(crate) gross_margin: f64,
    /// Blended Helius revenue per 1,000,000 credits (`$/1M credits`; v4 standard plans are `$5/1M`).
    #[arg(long, default_value_t = 5.0)]
    pub(crate) usd_per_million_credits: f64,
    /// Current Helius credit price for `DECRYPTION_OPERATIONS`.
    #[arg(long, default_value_t = 200.0)]
    pub(crate) current_credits: f64,
    /// Compute pricing from SLO-bounded RPS rather than raw 0-failure RPS.
    #[arg(long)]
    pub(crate) use_slo_rps: bool,
    /// Optional path to write structured pricing JSON.
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
}

/// Complete serializable output of `bench suite`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SuiteReport {
    pub(crate) timestamp_unix_secs: u64,
    pub(crate) tier: Tier,
    pub(crate) vcpus: u32,
    pub(crate) ram_gib: u32,
    pub(crate) replicas: u32,
    pub(crate) target: TargetMetadata,
    pub(crate) preflight_pubkey_response_bytes: usize,
    pub(crate) preflight_decrypt_response_bytes: usize,
    pub(crate) base: Vec<BaseOpResult>,
    pub(crate) scenarios: Vec<FindMaxResult>,
}

pub(crate) fn validate(cmd: &BenchCommand) -> Result<()> {
    match cmd {
        BenchCommand::Base(args) => {
            validate_target(&args.target)?;
            ensure!(args.requests > 0, "--requests must be positive");
            if let Some(ops) = &args.ops {
                ensure!(!ops.is_empty(), "--ops must not be empty");
                for op in ops {
                    OpKind::parse(op)?;
                }
            }
        }
        BenchCommand::Scenario(args) => {
            validate_target(&args.target)?;
            ScenarioKind::parse(&args.scenario)?;
            ensure!(args.rps > 0.0, "--rps must be positive");
            ensure!(
                args.duration_secs > 0 || args.max_requests.is_some(),
                "specify --duration-secs > 0 or --max-requests"
            );
            ensure!(args.max_in_flight > 0, "--max-in-flight must be positive");
        }
        BenchCommand::FindMax(args) => {
            validate_target(&args.target)?;
            ScenarioKind::parse(&args.scenario)?;
            ensure!(args.probe_secs > 0, "--probe-secs must be positive");
            ensure!(args.hold_secs > 0, "--hold-secs must be positive");
            ensure!(
                args.precision > 0.0 && args.precision < 1.0,
                "--precision must be in (0, 1)"
            );
            ensure!(args.max_in_flight > 0, "--max-in-flight must be positive");
        }
        BenchCommand::Suite(args) => {
            validate_target(&args.target)?;
            ensure!(args.base_requests > 0, "--base-requests must be positive");
            ensure!(args.probe_secs > 0, "--probe-secs must be positive");
            ensure!(args.hold_secs > 0, "--hold-secs must be positive");
            ensure!(
                args.precision > 0.0 && args.precision < 1.0,
                "--precision must be in (0, 1)"
            );
            ensure!(args.max_in_flight > 0, "--max-in-flight must be positive");
            if let Some(scenarios) = &args.scenarios {
                ensure!(!scenarios.is_empty(), "--scenarios must not be empty");
                for s in scenarios {
                    ScenarioKind::parse(s)?;
                }
            }
        }
        BenchCommand::Price(args) => {
            ensure!(
                !args.reports.is_empty(),
                "provide at least one suite JSON report"
            );
            let params = parse_pricing_params(args)?;
            params.validate()?;
        }
    }
    Ok(())
}

fn validate_target(args: &TargetArgs) -> Result<()> {
    let ep = args.endpoint.trim();
    ensure!(
        ep.starts_with("https://") || ep.starts_with("http://"),
        "--endpoint must start with http:// or https://"
    );
    ensure!(args.timeout_secs > 0, "--timeout-secs must be positive");
    ensure!(args.replicas > 0, "--replicas must be positive");
    Ok(())
}

pub(crate) fn absolutize_paths(cmd: &mut BenchCommand) -> Result<()> {
    let abs = |path: &mut Option<PathBuf>| -> Result<()> {
        if let Some(value) = path.take() {
            *path = Some(std::path::absolute(value)?);
        }
        Ok(())
    };
    match cmd {
        BenchCommand::Base(args) => {
            abs(&mut args.target.policy)?;
            abs(&mut args.out)?;
        }
        BenchCommand::Scenario(args) => {
            abs(&mut args.target.policy)?;
            abs(&mut args.out)?;
        }
        BenchCommand::FindMax(args) => {
            abs(&mut args.target.policy)?;
            abs(&mut args.out)?;
        }
        BenchCommand::Suite(args) => {
            abs(&mut args.target.policy)?;
            abs(&mut args.out)?;
        }
        BenchCommand::Price(args) => {
            for path in &mut args.reports {
                *path = std::path::absolute(&*path)?;
            }
            abs(&mut args.out)?;
        }
    }
    Ok(())
}

pub(crate) fn run(cmd: BenchCommand) -> Result<()> {
    validate(&cmd)?;
    if let BenchCommand::Price(args) = cmd {
        return run_price(args);
    }
    if cfg!(debug_assertions) {
        eprintln!(
            "warning: running bench in debug build; use `cargo run --release --locked -p xtask -- bench ...` on EC2 for accurate high-RPS measurements"
        );
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?;
    rt.block_on(run_async(cmd))
}

async fn run_async(cmd: BenchCommand) -> Result<()> {
    match cmd {
        BenchCommand::Base(args) => run_base_cmd(args).await,
        BenchCommand::Scenario(args) => run_scenario_cmd(args).await,
        BenchCommand::FindMax(args) => run_find_max_cmd(args).await,
        BenchCommand::Suite(args) => run_suite_cmd(args).await,
        BenchCommand::Price(_) => unreachable!(),
    }
}

fn build_http_client(timeout_secs: u64, pool_size: usize) -> Result<Client> {
    Client::builder()
        .pool_max_idle_per_host(pool_size)
        .pool_idle_timeout(Duration::from_secs(90))
        .tcp_nodelay(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("building HTTP client")
}

async fn run_base_cmd(args: BaseArgs) -> Result<()> {
    let ops = match args.ops {
        Some(list) => list
            .iter()
            .map(|s| OpKind::parse(s))
            .collect::<Result<Vec<_>>>()?,
        None => OpKind::ALL_BASE.to_vec(),
    };
    let client = build_http_client(args.target.timeout_secs, 8)?;
    let auth = RequestAuth {
        api_key: args.target.api_key.clone(),
    };
    let target = discover_target(
        &client,
        &args.target.endpoint,
        args.target.route,
        args.target.policy.as_deref(),
        &auth,
    )
    .await?;
    eprintln!(
        "Target: {} ({}, route={}, quorum_key_id={}, epoch={})",
        target.endpoint,
        target.network,
        target.route,
        target.quorum_key_id,
        target.quorum_key_epoch
    );
    eprintln!("Running pre-flight E2E crypto verification & preparing payloads...");
    let pool = build_verified_pool(&client, target, args.target.route, &auth, &ops).await?;
    eprintln!(
        "Pre-flight OK (PublicKeys={}B, Decrypt(1)={}B).",
        pool.preflight_pubkey_response_bytes, pool.preflight_decrypt_response_bytes
    );

    let results = BaseRunConfig {
        route: args.target.route,
        ops,
        warmup: args.warmup,
        requests: args.requests,
        auth,
    }
    .run(&client, &pool)
    .await?;

    println!(
        "{}",
        render_base_markdown(args.target.tier, args.target.replicas, &results)
    );
    if let Some(out) = args.out {
        write_json(&out, &results)?;
        eprintln!("Wrote base report to {}", out.display());
    }
    Ok(())
}

async fn run_scenario_cmd(args: ScenarioArgs) -> Result<()> {
    let scenario = ScenarioKind::parse(&args.scenario)?;
    let client = build_http_client(args.target.timeout_secs, args.max_in_flight)?;
    let auth = RequestAuth {
        api_key: args.target.api_key.clone(),
    };
    let target = discover_target(
        &client,
        &args.target.endpoint,
        args.target.route,
        args.target.policy.as_deref(),
        &auth,
    )
    .await?;
    eprintln!("Running pre-flight E2E crypto verification & preparing payloads...");
    let pool = build_verified_pool(
        &client,
        target,
        args.target.route,
        &auth,
        scenario.required_ops(),
    )
    .await?;
    eprintln!("Pre-flight OK.");

    let res = ScenarioRunConfig {
        route: args.target.route,
        scenario,
        target_rps: args.rps,
        duration_secs: args.duration_secs,
        warmup_secs: args.warmup_secs,
        max_requests: args.max_requests,
        max_in_flight: args.max_in_flight,
        project_ids: args.project_ids,
        slo_p99_ms: args
            .slo_p99_ms
            .unwrap_or_else(|| scenario.default_slo_p99_ms()),
        auth,
    }
    .run(&client, &pool)
    .await?;

    println!("{}", render_scenario_markdown(&res));
    if let Some(out) = args.out {
        write_json(&out, &res)?;
        eprintln!("Wrote scenario report to {}", out.display());
    }
    Ok(())
}

async fn run_find_max_cmd(args: FindMaxArgs) -> Result<()> {
    let scenario = ScenarioKind::parse(&args.scenario)?;
    let client = build_http_client(args.target.timeout_secs, args.max_in_flight)?;
    let auth = RequestAuth {
        api_key: args.target.api_key.clone(),
    };
    let target = discover_target(
        &client,
        &args.target.endpoint,
        args.target.route,
        args.target.policy.as_deref(),
        &auth,
    )
    .await?;
    eprintln!("Running pre-flight E2E crypto verification & preparing payloads...");
    let pool = build_verified_pool(
        &client,
        target,
        args.target.route,
        &auth,
        scenario.required_ops(),
    )
    .await?;
    eprintln!("Pre-flight OK.");

    let start_rps = args
        .start_rps
        .unwrap_or_else(|| estimate_start_rps(scenario, args.target.tier.vcpus(), &[]));
    let max_rps = args
        .max_rps
        .unwrap_or_else(|| scenario.default_max_probe_rps());

    let res = FindMaxConfig {
        route: args.target.route,
        scenario,
        start_rps,
        max_rps,
        probe_secs: args.probe_secs,
        hold_secs: args.hold_secs,
        warmup_secs: args.warmup_secs,
        cooldown_secs: args.cooldown_secs,
        precision: args.precision,
        max_in_flight: args.max_in_flight,
        project_ids: args.project_ids,
        slo_p99_ms: args
            .slo_p99_ms
            .unwrap_or_else(|| scenario.default_slo_p99_ms()),
        auth,
    }
    .run(&client, &pool)
    .await?;

    println!(
        "{}",
        render_find_max_table(
            args.target.tier,
            args.target.replicas,
            std::slice::from_ref(&res)
        )
    );
    if let Some(out) = args.out {
        write_json(&out, &res)?;
        eprintln!("Wrote find-max report to {}", out.display());
    }
    Ok(())
}

async fn run_suite_cmd(args: SuiteArgs) -> Result<()> {
    let scenarios = match args.scenarios {
        Some(list) => list
            .iter()
            .map(|s| ScenarioKind::parse(s))
            .collect::<Result<Vec<_>>>()?,
        None => ScenarioKind::ALL.to_vec(),
    };
    let client = build_http_client(args.target.timeout_secs, args.max_in_flight)?;
    let auth = RequestAuth {
        api_key: args.target.api_key.clone(),
    };
    let target = discover_target(
        &client,
        &args.target.endpoint,
        args.target.route,
        args.target.policy.as_deref(),
        &auth,
    )
    .await?;
    eprintln!(
        "=== TVC Benchmark Suite: tier={} ({} vCPU, {} GiB, {} replica) endpoint={} ===",
        args.target.tier.as_str(),
        args.target.tier.vcpus(),
        args.target.tier.ram_gib(),
        args.target.replicas,
        target.endpoint,
    );
    eprintln!("Running pre-flight E2E crypto verification & preparing all 9 payload sizes...");
    let pool =
        build_verified_pool(&client, target, args.target.route, &auth, &OpKind::ALL_BASE).await?;
    eprintln!(
        "Pre-flight OK (PublicKeys={}B, Decrypt(1)={}B).",
        pool.preflight_pubkey_response_bytes, pool.preflight_decrypt_response_bytes
    );

    eprintln!(
        "\n--- Part A: Sequential Baseline ({} requests/op) ---",
        args.base_requests
    );
    let base = BaseRunConfig {
        route: args.target.route,
        ops: OpKind::ALL_BASE.to_vec(),
        warmup: args.base_warmup,
        requests: args.base_requests,
        auth: auth.clone(),
    }
    .run(&client, &pool)
    .await?;

    eprintln!(
        "\n--- Part B: Sustained Capacity Scenarios ({}s steady-state hold) ---",
        args.hold_secs
    );
    let mut scenario_results = Vec::with_capacity(scenarios.len());
    for scenario in scenarios {
        let start_rps = estimate_start_rps(scenario, args.target.tier.vcpus(), &base);
        let max_rps = scenario.default_max_probe_rps();
        eprintln!(
            "\n>> Scenario '{}' (seed={:.2} RPS, cap={:.0} RPS, SLO p99<={:.0}ms)",
            scenario.as_str(),
            start_rps,
            max_rps,
            scenario.default_slo_p99_ms(),
        );
        let max_res = FindMaxConfig {
            route: args.target.route,
            scenario,
            start_rps,
            max_rps,
            probe_secs: args.probe_secs,
            hold_secs: args.hold_secs,
            warmup_secs: args.warmup_secs,
            cooldown_secs: args.cooldown_secs,
            precision: args.precision,
            max_in_flight: args.max_in_flight,
            project_ids: args.project_ids,
            slo_p99_ms: scenario.default_slo_p99_ms(),
            auth: auth.clone(),
        }
        .run(&client, &pool)
        .await?;
        scenario_results.push(max_res);
    }

    let report = SuiteReport {
        timestamp_unix_secs: now_unix_secs(),
        tier: args.target.tier,
        vcpus: args.target.tier.vcpus(),
        ram_gib: args.target.tier.ram_gib(),
        replicas: args.target.replicas,
        target: pool.target.clone(),
        preflight_pubkey_response_bytes: pool.preflight_pubkey_response_bytes,
        preflight_decrypt_response_bytes: pool.preflight_decrypt_response_bytes,
        base: base.clone(),
        scenarios: scenario_results.clone(),
    };

    println!();
    println!(
        "{}",
        render_base_markdown(report.tier, report.replicas, &report.base)
    );
    println!(
        "{}",
        render_find_max_table(report.tier, report.replicas, &report.scenarios)
    );

    if let Some(out) = args.out {
        write_json(&out, &report)?;
        eprintln!("Wrote complete suite report to {}", out.display());
    }
    Ok(())
}

fn run_price(args: PriceArgs) -> Result<()> {
    let params = parse_pricing_params(&args)?;
    let mut reports = Vec::with_capacity(args.reports.len());
    for path in &args.reports {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading suite report {}", path.display()))?;
        let report: SuiteReport = serde_json::from_str(&raw)
            .with_context(|| format!("parsing suite report {}", path.display()))?;
        reports.push(report);
    }
    let pricing_report = compute_pricing(&reports, params)?;
    println!("{}", render_pricing_markdown(&pricing_report));
    if let Some(out) = args.out {
        write_json(&out, &pricing_report)?;
        eprintln!("Wrote pricing JSON to {}", out.display());
    }
    Ok(())
}

fn parse_pricing_params(args: &PriceArgs) -> Result<PricingParams> {
    let mut monthly_cost_usd = BTreeMap::new();
    for entry in &args.monthly_costs {
        let (tier_str, cost_str) = entry
            .split_once('=')
            .with_context(|| format!("invalid --monthly-cost '{entry}' (expected <tier>=<usd>)"))?;
        let tier = Tier::parse(tier_str)?;
        let cost: f64 = cost_str
            .trim()
            .parse()
            .with_context(|| format!("invalid USD value in --monthly-cost '{entry}'"))?;
        monthly_cost_usd.insert(tier, cost);
    }
    Ok(PricingParams {
        monthly_cost_usd,
        utilization: args.utilization,
        ha_overhead: args.ha_overhead,
        gross_margin: args.gross_margin,
        usd_per_million_credits: args.usd_per_million_credits,
        current_credits: args.current_credits,
        use_slo_rps: args.use_slo_rps,
    })
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating parent dir {}", parent.display()))?;
        }
    }
    let json = serde_json::to_string_pretty(value).context("serializing JSON report")?;
    fs::write(path, format!("{json}\n")).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn render_base_markdown(tier: Tier, replicas: u32, rows: &[BaseOpResult]) -> String {
    let mut out = format!(
        "### Part A — Sequential Baseline (`{}`, {} vCPU / {} GiB, {} replica)\n\n",
        tier.as_str(),
        tier.vcpus(),
        tier.ram_gib(),
        replicas,
    );
    out.push_str("| Op | UTXOs | Req Bytes | Resp Bytes | OK/N | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Est Compute p50 (ms) | ms / UTXO |\n");
    out.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n");
    for r in rows {
        let compute = r
            .est_compute_p50_ms
            .map_or_else(|| "-".to_owned(), |v| format!("{v:.2}"));
        let per_utxo = r
            .ms_per_utxo
            .map_or_else(|| "-".to_owned(), |v| format!("{v:.4}"));
        out.push_str(&format!(
            "| `{}` | {} | {} | {} | {}/{} | {:.2} | {:.2} | {:.2} | {:.2} | {} | {} |\n",
            r.op.as_str(),
            r.utxos,
            r.request_bytes,
            r.response_bytes,
            r.outcomes.ok_200,
            r.requests,
            r.latency.mean_ms,
            r.latency.p50_ms,
            r.latency.p95_ms,
            r.latency.p99_ms,
            compute,
            per_utxo,
        ));
    }
    out
}

fn render_scenario_markdown(r: &ScenarioResult) -> String {
    let mut out = format!(
        "### Scenario `{}` @ {:.2} RPS ({:.1}s)\n\n",
        r.scenario.as_str(),
        r.target_rps,
        r.elapsed_secs
    );
    out.push_str("| Metric | Value |\n|---|---:|\n");
    out.push_str(&format!("| Target RPS | {:.2} |\n", r.target_rps));
    out.push_str(&format!("| Achieved OK RPS | {:.2} |\n", r.achieved_ok_rps));
    out.push_str(&format!("| UTXOs / sec | {:.0} |\n", r.utxos_per_sec));
    out.push_str(&format!(
        "| OK / Total | {} / {} |\n",
        r.outcomes.ok_200,
        r.outcomes.total_sent()
    ));
    out.push_str(&format!(
        "| Failures (enc429 / edge429 / 4xx / 5xx / timeout / net / bp) | {} ({}/{}/{}/{}/{}/{}/{}) |\n",
        r.outcomes.total_failures(),
        r.outcomes.enclave_429,
        r.outcomes.edge_429,
        r.outcomes.http_4xx,
        r.outcomes.http_5xx,
        r.outcomes.timeout,
        r.outcomes.transport_err,
        r.outcomes.client_backpressure,
    ));
    out.push_str(&format!(
        "| p50 / p95 / p99 / max (ms) | {:.2} / {:.2} / {:.2} / {:.2} |\n",
        r.latency.p50_ms, r.latency.p95_ms, r.latency.p99_ms, r.latency.max_ms
    ));
    out.push_str(&format!("| Peak In-Flight | {} |\n", r.peak_in_flight));
    out.push_str(&format!(
        "| Bandwidth TX / RX (Mbps) | {:.1} / {:.1} |\n",
        r.tx_mbps, r.rx_mbps
    ));
    out.push_str(&format!(
        "| Zero-Failure / SLO Passed | {} / {} |\n",
        r.zero_failures, r.slo_passed
    ));

    if r.per_op_latency.len() > 1 {
        out.push_str("\n#### Per-Op Latency Breakdown\n\n");
        out.push_str("| Op | Count | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |\n");
        out.push_str("|---|---:|---:|---:|---:|---:|\n");
        for (op, stats) in &r.per_op_latency {
            out.push_str(&format!(
                "| `{op}` | {} | {:.2} | {:.2} | {:.2} | {:.2} |\n",
                stats.count, stats.p50_ms, stats.p95_ms, stats.p99_ms, stats.max_ms
            ));
        }
    }
    if !r.outcomes.sample_errors.is_empty() {
        out.push_str("\n#### Sample Errors\n");
        for sample in &r.outcomes.sample_errors {
            out.push_str(&format!("- `{sample}`\n"));
        }
    }
    out
}

fn render_find_max_table(tier: Tier, replicas: u32, rows: &[FindMaxResult]) -> String {
    let mut out = format!(
        "### Part B — Max Sustained 0-Failure RPS (60s Hold, `{}`, {} vCPU / {} GiB, {} replica)\n\n",
        tier.as_str(),
        tier.vcpus(),
        tier.ram_gib(),
        replicas,
    );
    out.push_str("| Scenario | Max 0-Fail RPS | SLO RPS | UTXOs/s | p50 (ms) | p99 (ms) | Peak In-Flight | TX/RX (Mbps) | First Failure Mode |\n");
    out.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---|\n");
    for r in rows {
        let slo_rps = r
            .max_slo_rps
            .map_or_else(|| "-".to_owned(), |v| format!("{v:.2}"));
        let fail_note = match &r.first_failure_probe {
            Some(f) => {
                let mut reason = format!(
                    "@ {:.2} RPS (enc429={} edge429={} 5xx={} to={} bp={}",
                    f.target_rps,
                    f.outcomes.enclave_429,
                    f.outcomes.edge_429,
                    f.outcomes.http_5xx,
                    f.outcomes.timeout,
                    f.outcomes.client_backpressure,
                );
                if f.queue_diverging {
                    reason.push_str(" queue_div");
                }
                reason.push(')');
                reason
            }
            None => "cap reached".to_owned(),
        };
        match &r.verified_zero_failure {
            Some(v) => out.push_str(&format!(
                "| `{}` | **{:.2}** | {} | {:.0} | {:.1} | {:.1} | {} | {:.1} / {:.1} | {} |\n",
                r.scenario.as_str(),
                v.achieved_ok_rps.min(v.target_rps),
                slo_rps,
                v.utxos_per_sec,
                v.latency.p50_ms,
                v.latency.p99_ms,
                v.peak_in_flight,
                v.tx_mbps,
                v.rx_mbps,
                fail_note,
            )),
            None => out.push_str(&format!(
                "| `{}` | **FAIL** | {} | - | - | - | - | - | {} |\n",
                r.scenario.as_str(),
                slo_rps,
                fail_note,
            )),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::payload::OpKind;
    use super::pricing::{fit_linear, price_row, PricingParams, SECONDS_PER_MONTH};
    use super::runner::{
        build_mixed_schedule, is_enclave_rate_limited, is_queue_diverging, LatencyStats,
        OutcomeCounts, ScenarioKind,
    };
    use super::Tier;
    use std::collections::BTreeMap;

    #[test]
    fn mixed_schedule_has_exact_50_10_10_20_10_weights() {
        let schedule = build_mixed_schedule();
        assert_eq!(schedule.len(), 100);
        let count = |op: OpKind| schedule.iter().filter(|&&x| x == op).count();
        assert_eq!(count(OpKind::GetPubkey), 50);
        assert_eq!(count(OpKind::Decrypt1), 10);
        assert_eq!(count(OpKind::Decrypt10), 10);
        assert_eq!(count(OpKind::Decrypt100), 20);
        assert_eq!(count(OpKind::Decrypt1000), 10);
    }

    #[test]
    fn latency_stats_computes_exact_nearest_rank_percentiles() {
        let samples: Vec<u64> = (1..=100).map(|i| i * 1_000).collect();
        let stats = LatencyStats::from_micros(&samples);
        assert_eq!(stats.count, 100);
        assert!((stats.min_ms - 1.0).abs() < 1e-6);
        assert!((stats.p50_ms - 50.0).abs() < 1e-6);
        assert!((stats.p95_ms - 95.0).abs() < 1e-6);
        assert!((stats.p99_ms - 99.0).abs() < 1e-6);
        assert!((stats.max_ms - 100.0).abs() < 1e-6);
        assert!((stats.mean_ms - 50.5).abs() < 1e-6);
    }

    #[test]
    fn outcome_counts_distinguishes_enclave_and_edge_429() {
        assert!(is_enclave_rate_limited("{\"error\":\"RateLimited\"}"));
        assert!(!is_enclave_rate_limited("error code: 1015"));

        let mut counts = OutcomeCounts::default();
        counts.record_http(200, "");
        counts.record_http(429, "{\"error\":\"RateLimited\"}");
        counts.record_http(429, "Cloudflare rate limit");
        counts.record_http(502, "Bad Gateway");
        counts.record_transport(true, "deadline elapsed".into());
        assert_eq!(counts.ok_200, 1);
        assert_eq!(counts.enclave_429, 1);
        assert_eq!(counts.edge_429, 1);
        assert_eq!(counts.http_5xx, 1);
        assert_eq!(counts.timeout, 1);
        assert_eq!(counts.total_failures(), 4);
        assert_eq!(counts.total_sent(), 5);
    }

    #[test]
    fn pricing_formula_and_linear_fit_match_closed_form() {
        let mut costs = BTreeMap::new();
        costs.insert(Tier::Medium, 400.0);
        let params = PricingParams {
            monthly_cost_usd: costs,
            utilization: 0.50,
            ha_overhead: 1.0,
            gross_margin: 0.50,
            usd_per_million_credits: 10.0,
            current_credits: 200.0,
            use_slo_rps: false,
        };
        let row = price_row(Tier::Medium, ScenarioKind::Mixed, 100.0, 400.0, &params);
        let expected_eff_reqs = 50.0 * SECONDS_PER_MONTH;
        let expected_infra_per_m = (400.0 / expected_eff_reqs) * 1_000_000.0;
        let expected_sell_per_m = expected_infra_per_m / 0.50;
        let expected_credits = expected_sell_per_m / 10.0;
        assert!((row.implied_credits - expected_credits).abs() < 1e-9);

        let fit = fit_linear(
            Tier::Medium,
            vec![
                (10.0, 2.0 + 0.05 * 10.0),
                (100.0, 2.0 + 0.05 * 100.0),
                (1_000.0, 2.0 + 0.05 * 1_000.0),
                (10_000.0, 2.0 + 0.05 * 10_000.0),
            ],
        )
        .expect("linear fit");
        assert!((fit.fixed_credits - 2.0).abs() < 1e-6);
        assert!((fit.per_utxo_credits - 0.05).abs() < 1e-6);
        assert!((fit.r_squared - 1.0).abs() < 1e-9);
    }

    #[test]
    fn queue_divergence_catches_backlog_and_latency_drift_without_false_positives() {
        // Stable high-throughput run: flat ~25ms latencies, tiny drain.
        let flat: Vec<u64> = vec![25_000; 40];
        assert!(!is_queue_diverging(&flat, 100.0, 99.0, 15.0, 0.2));

        // Unstable queue: latency climbs from 500ms to 3000ms across the window.
        let drifting: Vec<u64> = (0..40).map(|i| 500_000 + i * 70_000).collect();
        assert!(is_queue_diverging(&drifting, 50.0, 48.0, 15.0, 1.0));

        // Unstable backlog: 23s drain after 2s dispatch, completion rate 3.4 RPS vs 39 RPS offered.
        let backlog: Vec<u64> = vec![20_000_000; 8];
        assert!(is_queue_diverging(&backlog, 39.0, 3.4, 2.0, 21.0));
    }
}
