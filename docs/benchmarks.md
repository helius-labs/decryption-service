# TVC Instance Sizing & Helius Credit Pricing Benchmarks

This document defines the benchmark methodology, Turnkey Verifiable Cloud (TVC) deployment runbook, load-generator commands, and parameterized Helius credit pricing model for `decryption-service`.

## 1. Problem Statement

Helius currently prices `POST /v1/decryption/operations` (`DECRYPTION_OPERATIONS`) at a flat **`200` credits/request**. To verify whether `200` credits is accurate — or whether pricing should be adjusted or tiered by payload size — we measure true single-replica throughput and latency across all three Turnkey TVC instance tiers (**`small`**, **`medium`**, **`large`**) under controlled sequential and sustained-load workloads.

## 2. Turnkey TVC Instance Tiers & Enclave Constraints

Verified from the Turnkey `tvc` CLI deployment schema (`tvc deploy init` / `tvc deploy create`):

| Tier | `instanceSizeCpus` | `instanceSizeRam` (GiB) | Replicas (Bench) | Notes |
|---|---:|---:|---:|---|
| `small` | 2 | 1 | 1 | Same tier currently running on devnet (3 replicas). Tight RAM ceiling for `decrypt_10000`. |
| `medium` | 6 | 24 | 1 | 3x vCPU, 24x RAM vs `small`. Eliminates OOM risk at `MAX_IN_FLIGHT = 256`. |
| `large` | 14 | 48 | 1 | 7x vCPU, 48x RAM vs `small`. Highest per-instance concurrency ceiling. |

### Architectural Factors That Affect Measurements

1. **Enclave admission limits (`decryption-service/src/limits.rs`):**
   - `DEFAULT_MAX_IN_FLIGHT = 256` global across the enclave replica (`HTTP 429` with `{"error":"RateLimited"}`).
   - `DEFAULT_MAX_IN_FLIGHT_PER_PROJECT = 16` when the `x-helius-project-id` header is present.
   - **Rule:** Benchmark directly against the TVC app URL (`https://app-<bench-app-id>.app.turnkey.cloud`) **without** `x-helius-project-id` (or with `--project-ids 32+`) so measurements reflect true enclave capacity rather than the per-project cap. Run a separate low-RPS check through Gatekeeper to measure proxy RTT delta.
2. **Memory risk on `small` (1 GiB RAM) under `decrypt-10000`:**
   - Each `decrypt(10000)` request carries a `~6.36 MB` encrypted HTTP request body (canonical 50-byte `Transfer` ciphertexts, `EMPTY_RECIPIENT_CIPHERTEXT_LEN = 50`, well under the `10 MiB` body cap) and returns a `~2.07 MB` encrypted response (+ `~10 KB` Nitro Boot Proof on `/v1/decryption/operations`).
   - Peak working set per in-flight `decrypt(10000)` request (HTTP buffer + hex-decoded ciphertext + decrypted UTF-8 plaintext + `serde_json::Value` tree + response buffer) is ~15–20 MiB. On `small` (1 GiB RAM), heavy concurrent `decrypt-10000` load may trigger enclave OOM/restart (`502`/`503`) well below `256` in-flight. The harness explicitly separates `enclave_429`, `edge_429`, `5xx`, `timeout`, and `transport_err` so OOM ceilings are immediately visible.
3. **Sequential per-request decryption:**
   - Each request executes inside `tokio::task::spawn_blocking`, and `open_ciphertexts` decrypts items sequentially (1x X25519 DH + HKDF-SHA256 + AES-256-CTR per item, no auth tag).
   - `PublicKeys` performs HKDF derivation + Ed25519 decompress + X25519 basepoint multiply + 1x Poseidon hash. `Decrypt` performs 1x Ed25519 signature verification + HKDF derivation + `N` item decryptions (no Poseidon hash).
4. **Why pre-encrypted request pools are valid:**
   - `decryption-service` is stateless (no replay cache on `request_id`).
   - Before timing starts, `xtask bench` executes live E2E pre-flight verification: fetches `/v1/info`, calls `PublicKeys` to get the enclave's real X25519 viewing key for a synthetic owner, encrypts a canonical 50-byte `Transfer` note, calls `Decrypt(1)`, verifies the enclave's P-256 `AppProof` signature and payload bindings, decrypts the response with the client P-256 response key, and asserts the exact 50-byte plaintext round-trips.
   - During the timed window, zero-copy `Bytes` clones of the verified encrypted payloads are sent so the client never becomes CPU-bound while the enclave executes 100% of real crypto, canonical JSON parsing, and App Proof signing on every request.
5. **Network bandwidth sizing on the load generator:**
   - `decrypt-10000` transmits `~6.4 MB` up + `~2.1 MB` down per request (`~68 Mbit/req`). At `30 RPS`, that is `~2.0 Gbps` sustained. Always run from a **US-East EC2 instance** (`us-east-1`) with a `>= 10 Gbps` NIC (e.g., `c7i.4xlarge`: 16 vCPU, 32 GiB RAM, up to 12.5 Gbps) and **always build `--release`**.

---

## 3. Benchmark Matrix

All measurements target `POST /v1/decryption/operations` (the production route including the Nitro Boot Proof) with `EMPTY_RECIPIENT_CIPHERTEXT_LEN = 50` byte ciphertexts.

### Part A — Base Sequential Latency (`100` requests after `5` warmup, persistent keep-alive)

Measures `mean`, `p50`, `p95`, `p99`, `est_compute_p50 = max(0, op_p50 - health_p50)`, `ms / UTXO`, and exact request/response byte sizes:

1. `health` (`GET /health` — network/TLS/ingress RTT baseline)
2. `get_pubkey` (`PublicKeys`)
3. `decrypt_1` (`Decrypt`, 1 UTXO)
4. `decrypt_10` (`Decrypt`, 10 UTXOs)
5. `decrypt_100` (`Decrypt`, 100 UTXOs)
6. `decrypt_500` (`Decrypt`, 500 UTXOs)
7. `decrypt_1000` (`Decrypt`, 1,000 UTXOs — 1 full indexer page)
8. `decrypt_5000` (`Decrypt`, 5,000 UTXOs)
9. `decrypt_10000` (`Decrypt`, 10,000 UTXOs — ~6.4 MiB wire body)

### Part B — Sustained Capacity Scenarios (Open-Loop Paced RPS, `60s` Steady-State Hold)

For each workload below, the harness runs a two-phase ceiling search:
- **Phase 1 (Ramp + Bisect):** `15s` open-loop probes stepping up by `1.5x` until first failure, then binary-searching `[last_pass, first_fail]` to `10%` relative precision.
- **Phase 2 (60s Verification Hold):** `5s` cooldown + `5s` warmup + `60s` steady-state hold at the candidate max zero-failure RPS (backing off `10%` and re-verifying if any failure occurs).

Workloads:

| Scenario | Traffic Mix | Avg UTXOs / Req | Default SLO `p99` |
|---|---|---:|---:|
| `get-pubkey` | 100% `get_pubkey` (fixed per-call cost floor) | 0 | 2,000 ms |
| `mixed` | 50% `get_pubkey`, 10% `decrypt_1`, 10% `decrypt_10`, 20% `decrypt_100`, 10% `decrypt_1000` | 121.1 | 2,000 ms |
| `decrypt-10` | 100% `decrypt_10` | 10 | 2,000 ms |
| `decrypt-100` | 100% `decrypt_100` | 100 | 2,000 ms |
| `decrypt-1000` | 100% `decrypt_1000` | 1,000 | 5,000 ms |
| `decrypt-10000` | 100% `decrypt_10000` | 10,000 | 15,000 ms |

*(Optional soak check: pass `--max-requests 10000 --duration-secs 0` to `bench scenario` at the verified max RPS to confirm stability over 10,000 consecutive requests.)*

---

## 4. TVC 1-Replica Deployment Runbook (Dedicated Bench App)

Use a **dedicated throwaway TVC app** so live devnet (`c138b8e2-fc69-4f58-901e-bbed3ac17463`) is never touched.

### Step 1 — Create One Throwaway Bench App

Create a single 1-of-1 throwaway app (e.g. `decryption-service-bench`) with `tvc app init` + `tvc app create`, and note its `<BENCH_APP_ID>` and public endpoint `https://app-<BENCH_APP_ID>.app.turnkey.cloud`.

### Step 2 — Deploy 1 Replica per Tier (`small` -> `medium` -> `large`)

Seed a deployment config from the current production image digest (`tvc deploy init --from-deployment <LIVE_DEVNET_DEPLOY_ID> -o bench-deploy.json`), update `"appId": "<BENCH_APP_ID>"`, set `"replicas": 1`, and set the tier's CPU/RAM pair:

- **Small (2 vCPU, 1 GiB):**
  ```json
  "replicas": 1,
  "instanceSizeCpus": 2,
  "instanceSizeRam": 1
  ```
- **Medium (6 vCPU, 24 GiB):**
  ```json
  "replicas": 1,
  "instanceSizeCpus": 6,
  "instanceSizeRam": 24
  ```
- **Large (14 vCPU, 48 GiB):**
  ```json
  "replicas": 1,
  "instanceSizeCpus": 14,
  "instanceSizeRam": 48
  ```

For each tier:
1. Create, approve, provision, wait until `replicas.ready == 1` (`tvc deploy get-status --deploy-id <DEPLOY_ID>`), and set live (`tvc app set-live-deploy --app-id <BENCH_APP_ID> --deploy-id <DEPLOY_ID>`).
2. Confirm `GET https://app-<BENCH_APP_ID>.app.turnkey.cloud/health` returns `{"status":"healthy"}`.
3. Run the EC2 benchmark suite below for that tier.
4. Repeat for the next tier.

### Step 3 — Cleanup

After recording all three JSON reports, delete the throwaway app (`tvc app delete --app-id <BENCH_APP_ID>`) so Turnkey stops billing the bench instance.

---

## 5. US-East EC2 Runner Commands

Provision an EC2 instance in `us-east-1` (recommended: `c7i.4xlarge`, Ubuntu 24.04), install Rust matching `rust-toolchain.toml`, check out this repo, and build the release CLI once:

```bash
cargo build --release --locked -p xtask
mkdir -p bench-results
```

### Run Full Suite per Tier (Part A + All 6 Part B Scenarios)

```bash
export BENCH_ENDPOINT="https://app-<BENCH_APP_ID>.app.turnkey.cloud"

# 1. After deploying 1x small (2 vCPU, 1 GiB):
just tvc-bench suite \
  --endpoint "$BENCH_ENDPOINT" \
  --tier small \
  --replicas 1 \
  --out bench-results/small.json

# 2. After redeploying 1x medium (6 vCPU, 24 GiB):
just tvc-bench suite \
  --endpoint "$BENCH_ENDPOINT" \
  --tier medium \
  --replicas 1 \
  --out bench-results/medium.json

# 3. After redeploying 1x large (14 vCPU, 48 GiB):
just tvc-bench suite \
  --endpoint "$BENCH_ENDPOINT" \
  --tier large \
  --replicas 1 \
  --out bench-results/large.json
```

### Optional Additional Runs

```bash
# 10,000-request fixed soak at a chosen steady-state RPS (e.g. mixed @ 150 RPS):
just tvc-bench scenario \
  --endpoint "$BENCH_ENDPOINT" \
  --tier medium \
  --scenario mixed \
  --rps 150 \
  --duration-secs 0 \
  --max-requests 10000 \
  --out bench-results/medium-mixed-10k.json

# Gatekeeper end-to-end RTT overhead check (sequential only, low volume):
just tvc-bench base \
  --endpoint https://devnet.helius-rpc.com \
  --policy client/sdk/releases/devnet.json \
  --api-key "$HELIUS_API_KEY" \
  --requests 30 \
  --ops get_pubkey,decrypt_1,decrypt_100,decrypt_1000 \
  --out bench-results/gatekeeper-rtt.json
```

---

## 6. Parameterized Helius Credit Pricing Model

All business parameters are left configurable so Turnkey quotes and Helius credit economics can be updated without re-running benchmarks.

### Formulas

Let:
- \(R_{\max}\) = verified max sustained 0-failure RPS (or SLO-bounded RPS) for 1 replica of a tier
- \(C_{\text{mo}}\) = Turnkey TVC monthly price per 1 replica (`$/month`)
- \(u \in (0, 1]\) = average fleet utilization across diurnal peaks/troughs (default `0.35`)
- \(h \ge 1.0\) = HA redundancy multiplier (default `1.5` for N+1 / multi-AZ headroom; set `1.0` if folded into \(u\))
- \(m \in [0, 1)\) = target gross margin (default `0.70`)
- \(P_{1\text{M}}\) = Helius blended revenue per 1,000,000 credits (`$/1M credits`)
- \(S_{\text{mo}} = 2{,}629{,}746\text{ s}\) = average seconds per calendar month (`365.25 / 12 * 86,400`)

Then:

\[
R_{\text{eff}} = \frac{R_{\max} \cdot u}{h}
\qquad
\text{InfraCost}_{\$/\text{req}} = \frac{C_{\text{mo}}}{R_{\text{eff}} \cdot S_{\text{mo}}}
\]

\[
\text{SellPrice}_{\$/\text{req}} = \frac{\text{InfraCost}_{\$/\text{req}}}{1 - m}
\qquad
\text{ImpliedCredits}_{\text{req}} = \frac{\text{SellPrice}_{\$/\text{req}} \cdot 10^6}{P_{1\text{M}}}
\]

### Generating the Cross-Tier Pricing Table Automatically

Once `bench-results/{small,medium,large}.json` exist, run:

```bash
just tvc-bench price \
  bench-results/small.json \
  bench-results/medium.json \
  bench-results/large.json \
  --monthly-cost small=<SMALL_USD_MO> \
  --monthly-cost medium=<MEDIUM_USD_MO> \
  --monthly-cost large=<LARGE_USD_MO> \
  --utilization 0.35 \
  --ha-overhead 1.5 \
  --gross-margin 0.70 \
  --usd-per-million-credits <HELIUS_USD_PER_1M_CREDITS> \
  --current-credits 200 \
  --out bench-results/pricing.json
```

Add `--use-slo-rps` to compute pricing from SLO-bounded RPS rather than raw 0-failure RPS.

### Pricing Structure Options (Important Proxy Constraint)

Because `POST /v1/decryption/operations` carries a QOS-encrypted JSON payload (`EncryptedRequest`), Helius Gatekeeper **cannot inspect** `operation.type` or `items.len()` inside the ciphertext. The measured numbers support three concrete pricing options:

1. **Flat credit price per request:** Calibrated on `mixed` (and verified that worst-case `decrypt-10000` abuse cannot produce negative margin or starve the fleet).
2. **Request-size-tiered pricing at Gatekeeper (zero enclave/protocol changes):** Because `EncryptedRequest` length scales linearly with `items.len()` (`~1.1 KB` for `get_pubkey`, `~7.8 KB` for `decrypt_10`, `~65 KB` for `decrypt_100`, `~637 KB` for `decrypt_1000`, `~6.4 MB` for `decrypt_10000`), Gatekeeper can bill by outer `Content-Length` bucket (e.g., `<= 16 KB` base tier, `<= 1 MiB` page tier, `> 1 MiB` bulk tier) using the linear fit \(\text{credits}(N) = a + b \cdot N\) emitted by `bench price`.
3. **Separate routes per operation type:** Exposing distinct routes for `PublicKeys` vs `Decrypt` (note: outer body length already distinguishes them at the edge).

---

## 7. Benchmark Results (Fill After EC2 Run)

### Run Environment

- **Date:** _TBD_
- **Commit / Image Digest:** _TBD_
- **EC2 Runner:** _TBD (e.g. `c7i.4xlarge`, `us-east-1`)_
- **Bench TVC App ID:** _TBD_
- **Turnkey Monthly Quotes (`$/mo` per replica):** `small = $TBD`, `medium = $TBD`, `large = $TBD`

### Part A — Sequential Baseline (`100` requests, `ms`)

| Op | UTXOs | Req Bytes | Resp Bytes | `small` p50 / p99 | `medium` p50 / p99 | `large` p50 / p99 |
|---|---:|---:|---:|---:|---:|---:|
| `health` | 0 | 0 | 20 | _TBD_ | _TBD_ | _TBD_ |
| `get_pubkey` | 0 | 1,108 | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| `decrypt_1` | 1 | 2,042 | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| `decrypt_10` | 10 | 7,766 | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| `decrypt_100` | 100 | 65,006 | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| `decrypt_500` | 500 | 319,406 | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| `decrypt_1000` | 1,000 | 637,406 | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| `decrypt_5000` | 5,000 | 3,181,406 | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| `decrypt_10000` | 10,000 | 6,361,406 | _TBD_ | _TBD_ | _TBD_ | _TBD_ |

### Part B — Max Sustained 0-Failure RPS (`60s` Hold, 1 Replica)

| Scenario | `small` Max RPS (p50 / p99) | `medium` Max RPS (p50 / p99) | `large` Max RPS (p50 / p99) | Dominant Failure Mode at Ceiling |
|---|---:|---:|---:|---|
| `get-pubkey` | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| `mixed` (50/10/10/20/10) | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| `decrypt-10` | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| `decrypt-100` | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| `decrypt-1000` | _TBD_ | _TBD_ | _TBD_ | _TBD_ |
| `decrypt-10000` | _TBD_ | _TBD_ | _TBD_ | _TBD_ |

### Credit Pricing Decision Summary (Paste `bench price` Output)

_Run `just tvc-bench price ...` after all three tiers complete and paste the generated tables and recommended credit tier here._
