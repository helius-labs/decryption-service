//! Parameterized Helius credit pricing calculator over measured TVC benchmark reports.

use std::collections::BTreeMap;

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

use super::runner::ScenarioKind;
use super::{SuiteReport, Tier};

/// Average calendar month length (`365.25 / 12 * 86_400`).
pub(crate) const SECONDS_PER_MONTH: f64 = 2_629_746.0;

/// Parameterized business & infrastructure inputs for credit estimation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PricingParams {
    /// Monthly Turnkey TVC price per 1 replica (`$/month`), keyed by tier.
    pub(crate) monthly_cost_usd: BTreeMap<Tier, f64>,
    /// Average fleet utilization across peak/trough cycles (`(0, 1]`, e.g. `0.35`).
    pub(crate) utilization: f64,
    /// HA redundancy multiplier (`>= 1.0`, e.g. `1.5` for N+1 / multi-AZ headroom).
    pub(crate) ha_overhead: f64,
    /// Target gross margin (`[0, 1)`, e.g. `0.70` -> sell price = infra / 0.30).
    pub(crate) gross_margin: f64,
    /// Blended Helius revenue per 1,000,000 credits (`$/1M credits`).
    pub(crate) usd_per_million_credits: f64,
    /// Current Helius credit price for `DECRYPTION_OPERATIONS` (for delta comparison).
    pub(crate) current_credits: f64,
    /// Use SLO-bounded RPS instead of raw 0-failure RPS when available.
    pub(crate) use_slo_rps: bool,
}

impl PricingParams {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.utilization > 0.0 && self.utilization <= 1.0,
            "--utilization must be in (0, 1]"
        );
        ensure!(self.ha_overhead >= 1.0, "--ha-overhead must be >= 1.0");
        ensure!(
            (0.0..1.0).contains(&self.gross_margin),
            "--gross-margin must be in [0, 1)"
        );
        ensure!(
            self.usd_per_million_credits > 0.0,
            "--usd-per-million-credits must be positive"
        );
        ensure!(
            self.current_credits > 0.0,
            "--current-credits must be positive"
        );
        for (tier, cost) in &self.monthly_cost_usd {
            ensure!(
                *cost > 0.0,
                "monthly cost for tier '{}' must be positive",
                tier.as_str()
            );
        }
        Ok(())
    }
}

/// Pricing estimate for one `(tier, scenario)` pair.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TierScenarioPrice {
    pub(crate) tier: Tier,
    pub(crate) scenario: ScenarioKind,
    pub(crate) measured_rps: f64,
    pub(crate) effective_rps: f64,
    pub(crate) monthly_cost_usd: f64,
    pub(crate) rps_per_100_usd: f64,
    pub(crate) infra_usd_per_million_reqs: f64,
    pub(crate) sell_usd_per_million_reqs: f64,
    pub(crate) implied_credits: f64,
    pub(crate) ratio_vs_current: f64,
}

/// Ordinary least squares linear fit `credits(N) = fixed_credits + per_utxo_credits * N`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LinearCreditFit {
    pub(crate) tier: Tier,
    pub(crate) fixed_credits: f64,
    pub(crate) per_utxo_credits: f64,
    pub(crate) r_squared: f64,
    pub(crate) sample_points: Vec<(f64, f64)>,
}

/// Complete cross-tier pricing output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PricingReport {
    pub(crate) params: PricingParams,
    pub(crate) rows: Vec<TierScenarioPrice>,
    pub(crate) best_tier_by_scenario: BTreeMap<ScenarioKind, TierScenarioPrice>,
    pub(crate) linear_fits: Vec<LinearCreditFit>,
}

/// Computes implied Helius credits for every `(tier, scenario)` that has both a
/// measured sustained RPS and a supplied monthly cost.
pub(crate) fn compute_pricing(
    reports: &[SuiteReport],
    params: PricingParams,
) -> Result<PricingReport> {
    params.validate()?;

    let mut rows = Vec::new();
    let mut best_tier_by_scenario: BTreeMap<ScenarioKind, TierScenarioPrice> = BTreeMap::new();
    let mut decrypt_points_by_tier: BTreeMap<Tier, Vec<(f64, f64)>> = BTreeMap::new();

    for report in reports {
        let Some(&monthly_cost_usd) = params.monthly_cost_usd.get(&report.tier) else {
            continue;
        };
        for max_res in &report.scenarios {
            let rps = if params.use_slo_rps {
                max_res.max_slo_rps.or_else(|| {
                    max_res
                        .verified_zero_failure
                        .as_ref()
                        .map(|r| r.achieved_ok_rps.min(r.target_rps))
                })
            } else {
                max_res
                    .verified_zero_failure
                    .as_ref()
                    .map(|r| r.achieved_ok_rps.min(r.target_rps))
            };
            let Some(measured_rps) = rps.filter(|&v| v > 0.0) else {
                continue;
            };

            let row = price_row(
                report.tier,
                max_res.scenario,
                measured_rps,
                monthly_cost_usd,
                &params,
            );
            if matches!(
                max_res.scenario,
                ScenarioKind::Decrypt10
                    | ScenarioKind::Decrypt100
                    | ScenarioKind::Decrypt1000
                    | ScenarioKind::Decrypt10000
            ) {
                decrypt_points_by_tier
                    .entry(report.tier)
                    .or_default()
                    .push((
                        max_res.scenario.avg_utxos_per_request(),
                        row.implied_credits,
                    ));
            }

            let replace = best_tier_by_scenario
                .get(&max_res.scenario)
                .is_none_or(|existing| row.implied_credits < existing.implied_credits);
            if replace {
                best_tier_by_scenario.insert(max_res.scenario, row.clone());
            }
            rows.push(row);
        }
    }

    let linear_fits = decrypt_points_by_tier
        .into_iter()
        .filter_map(|(tier, points)| fit_linear(tier, points))
        .collect();

    Ok(PricingReport {
        params,
        rows,
        best_tier_by_scenario,
        linear_fits,
    })
}

pub(crate) fn price_row(
    tier: Tier,
    scenario: ScenarioKind,
    measured_rps: f64,
    monthly_cost_usd: f64,
    params: &PricingParams,
) -> TierScenarioPrice {
    let effective_rps = (measured_rps * params.utilization) / params.ha_overhead;
    let monthly_effective_reqs = effective_rps * SECONDS_PER_MONTH;
    let infra_usd_per_req = monthly_cost_usd / monthly_effective_reqs;
    let sell_usd_per_req = infra_usd_per_req / (1.0 - params.gross_margin);
    let usd_per_credit = params.usd_per_million_credits / 1_000_000.0;
    let implied_credits = sell_usd_per_req / usd_per_credit;
    TierScenarioPrice {
        tier,
        scenario,
        measured_rps,
        effective_rps,
        monthly_cost_usd,
        rps_per_100_usd: measured_rps / (monthly_cost_usd / 100.0),
        infra_usd_per_million_reqs: infra_usd_per_req * 1_000_000.0,
        sell_usd_per_million_reqs: sell_usd_per_req * 1_000_000.0,
        implied_credits,
        ratio_vs_current: implied_credits / params.current_credits,
    }
}

/// Fits `y = a + b * x` via OLS when at least 2 distinct `x` points exist.
pub(crate) fn fit_linear(tier: Tier, mut points: Vec<(f64, f64)>) -> Option<LinearCreditFit> {
    points.sort_by(|a, b| a.0.total_cmp(&b.0));
    if points.len() < 2 {
        return None;
    }
    let n = points.len() as f64;
    let mean_x = points.iter().map(|(x, _)| *x).sum::<f64>() / n;
    let mean_y = points.iter().map(|(_, y)| *y).sum::<f64>() / n;
    let sxx: f64 = points.iter().map(|(x, _)| (x - mean_x).powi(2)).sum();
    if sxx <= f64::EPSILON {
        return None;
    }
    let sxy: f64 = points
        .iter()
        .map(|(x, y)| (x - mean_x) * (y - mean_y))
        .sum();
    let slope = sxy / sxx;
    let intercept = mean_y - slope * mean_x;

    let ss_tot: f64 = points.iter().map(|(_, y)| (y - mean_y).powi(2)).sum();
    let ss_res: f64 = points
        .iter()
        .map(|(x, y)| {
            let pred = intercept + slope * x;
            (y - pred).powi(2)
        })
        .sum();
    let r_squared = if ss_tot <= f64::EPSILON {
        1.0
    } else {
        (1.0 - ss_res / ss_tot).clamp(0.0, 1.0)
    };

    Some(LinearCreditFit {
        tier,
        fixed_credits: intercept,
        per_utxo_credits: slope,
        r_squared,
        sample_points: points,
    })
}

/// Formats the cross-tier pricing analysis as copy-pasteable Markdown.
pub(crate) fn render_pricing_markdown(report: &PricingReport) -> String {
    let p = &report.params;
    let mut out = String::new();
    out.push_str("## Helius Credit Pricing Analysis\n\n");
    out.push_str(&format!(
        "- Utilization: `{:.0}%`, HA overhead: `{:.2}x`, Target gross margin: `{:.0}%`\n",
        p.utilization * 100.0,
        p.ha_overhead,
        p.gross_margin * 100.0,
    ));
    out.push_str(&format!(
        "- Credit price: `${:.2} / 1M credits` (`${:.6} / credit`), Current price: `{:.0} credits`\n",
        p.usd_per_million_credits,
        p.usd_per_million_credits / 1_000_000.0,
        p.current_credits,
    ));
    out.push_str(&format!(
        "- Capacity basis: `{}`\n\n",
        if p.use_slo_rps {
            "SLO-bounded RPS"
        } else {
            "Max 0-failure sustained RPS (60s)"
        }
    ));

    out.push_str("| Tier | Scenario | Sustained RPS | Eff. RPS | $/mo | RPS / $100 | Infra $/1M | Sell $/1M | Implied Credits | vs Current |\n");
    out.push_str("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
    for r in &report.rows {
        out.push_str(&format!(
            "| {} | {} | {:.2} | {:.2} | ${:.2} | {:.2} | ${:.2} | ${:.2} | **{:.2}** | {:.2}x |\n",
            r.tier.as_str(),
            r.scenario.as_str(),
            r.measured_rps,
            r.effective_rps,
            r.monthly_cost_usd,
            r.rps_per_100_usd,
            r.infra_usd_per_million_reqs,
            r.sell_usd_per_million_reqs,
            r.implied_credits,
            r.ratio_vs_current,
        ));
    }

    if !report.best_tier_by_scenario.is_empty() {
        out.push_str("\n### Lowest-Cost Tier per Workload\n\n");
        out.push_str(&format!(
            "| Scenario | Optimal Tier | Sustained RPS | Implied Credits | vs Current ({:.0}) |\n",
            p.current_credits
        ));
        out.push_str("|---|---|---:|---:|---:|\n");
        for row in report.best_tier_by_scenario.values() {
            out.push_str(&format!(
                "| {} | **{}** | {:.2} | **{:.2}** | {:.2}x |\n",
                row.scenario.as_str(),
                row.tier.as_str(),
                row.measured_rps,
                row.implied_credits,
                row.ratio_vs_current,
            ));
        }
    }

    if !report.linear_fits.is_empty() {
        out.push_str("\n### Linear Decrypt Cost Model (`credits(N) = a + b * N`)\n\n");
        out.push_str("| Tier | Fixed `a` (credits/req) | Marginal `b` (credits/UTXO) | `R²` | Est `decrypt 100` | Est `decrypt 1000` | Est `decrypt 10000` |\n");
        out.push_str("|---|---:|---:|---:|---:|---:|---:|\n");
        for fit in &report.linear_fits {
            let est = |n: f64| fit.fixed_credits + fit.per_utxo_credits * n;
            out.push_str(&format!(
                "| {} | {:.3} | {:.5} | {:.4} | {:.2} | {:.2} | {:.2} |\n",
                fit.tier.as_str(),
                fit.fixed_credits,
                fit.per_utxo_credits,
                fit.r_squared,
                est(100.0),
                est(1_000.0),
                est(10_000.0),
            ));
        }
    }

    out
}
