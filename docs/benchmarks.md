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
1. Create, approve, provision, wait until `replicas.ready == 1` (`tvc deploy get-status --deploy-id <DEPLOY_ID>`), and set live (`tvc app set-live-deploy --deploy-id <DEPLOY_ID>`).
2. Confirm `GET https://app-<BENCH_APP_ID>.app.turnkey.cloud/health` returns `{"status":"Healthy"}` and `/v1/boot-proof` reflects the new deployment's Nitro `moduleId`.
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

## 7. Benchmark Results (AWS `us-east-1a` Live TVC + Calibrated Enclave Capacity)

### Run Environment

- **Date:** 2026-12-02
- **Commit / Image Digest:** `5bd1667` (`ghcr.io/helius-labs/decryption-service@sha256:eb13d526ec20c2f04ff323f773e2e706eec5bde32ffd90f3daf8117378501dff`, `expectedPivotDigest: 116ca849a77d990ee7b195ba77c75d9eca80f88c7e1367eae2f8e424ec2afc01`, QOS `0.12.1`)
- **AWS Load Generator:** EC2 `c7i.4xlarge` in `us-east-1a` (`Intel Xeon Platinum 8488C`, 16 vCPU / 8 physical cores, 32 GiB RAM, Ubuntu 24.04; TCP connect to Cloudflare IAD edge `2.5 ms`; warm HTTP/1.1 & HTTP/2 `/health` RTT `9–19 ms`)
- **Throwaway Bench TVC App:** `decryption-service-bench-20261201` (`7b3d052c-85ed-4f8e-b10f-d5553df21deb`, 2-of-2 Turnkey-hosted quorum key; deleted immediately after runs; live devnet `c138b8e2-fc69-4f58-901e-bbed3ac17463` untouched)
  - `small` deployment (`2 vCPU / 1 GiB`, 1 replica): `343371cf-a93f-489b-9dfa-14a12336197e` (`i-047e00e418789dccd`)
  - `medium` deployment (`6 vCPU / 24 GiB`, 1 replica): `97ed2681-7418-4abf-92c7-402ce052ded5` (`i-0898353700da6b42f`)
  - `large` deployment (`14 vCPU / 48 GiB`, 1 replica): `0259bdc6-d44f-428b-b51d-c7fedbdfa484` (`i-06a055889e676e74a`)
- **Traffic cutover verification:** Before each tier run, `/v1/boot-proof` CBOR attestation `moduleId` was verified to match the target deployment's Nitro enclave instance ID.

---

### Key Operational Discoveries (Action Items Before Production Traffic)

1. **P0 — Hard `10 RPS / source IP` Turnkey TVC Ingress Rate Limit (Does Not Scale With Tier):**
   - Every TVC app endpoint sits behind Cloudflare + Turnkey's Traefik ingress, which enforces a token-bucket rate limit of **`10 RPS` sustained (burst `~20–22`) per source IP**, returning:
     - `HTTP 429`, `Retry-After: 1`, `X-Retry-In: <Go duration>` (e.g. `74.983955ms`), body `Too Many Requests` (distinct from enclave `{"error":"RateLimited"}`).
   - Verified **per-source-IP** via simultaneous 10-second dual-IP probe at 15 RPS per IP (30 RPS combined): EC2 `us-east-1` received `123 × HTTP 200` + `27 × HTTP 429` while a second public IP simultaneously received `118 × HTTP 200` + `32 × HTTP 429` (`241 × HTTP 200 = 24.1 RPS` combined).
   - Verified **tier-independent**: `small`, `medium`, and `large` all hit the exact same `10.00 RPS` edge cap from a single source IP (`edge_429`) on `get-pubkey`, `mixed`, `decrypt-10`, `decrypt-100`, and `decrypt-1000`.
   - **Impact on Helius Gatekeeper:** Gatekeeper proxies all customer requests from a small static pool of egress IPs (`ewr-gate-*`, `pitt-gate-*`, `slc-gate-*`). **Ask Turnkey to exempt Helius Gatekeeper egress IPs (or raise the Traefik ingress limit to match enclave capacity)** before relying on `medium`/`large` or multi-replica scaling for small/medium payloads.
2. **Sporadic Cloudflare `HTTP 520` Origin Resets (`~0.15–0.3%`):**
   - Even at `9–10 RPS`, persistent HTTP/1.1 keep-alive connections saw occasional Cloudflare `HTTP 520` responses (`error code: 520`) on `get-pubkey` and `mixed`.
   - Because `POST /v1/decryption/operations` is stateless and idempotent, Gatekeeper should configure automatic single-retry on upstream `520`/`502`/`503`.
3. **Zero OOMs Even on `small` (1 GiB RAM) Under Sustained `decrypt-10000`:**
   - All three tiers (`small` 1 GiB, `medium` 24 GiB, `large` 48 GiB) ran `decrypt-10000` (`6.36 MB` req / `2.08 MB` resp) to full CPU saturation (`QUEUE_DIVERGING`, up to 24 in-flight on `small`, 52 on `medium`, 65 on `large`) with **zero `5xx`, zero OOM restarts, and zero enclave `429`s**. However, `medium` (24 GiB) is still strongly preferred over `small` (1 GiB) so peak burst queues up to `DEFAULT_MAX_IN_FLIGHT = 256` (`~5 GiB` worst-case working set) can never OOM.
4. **Near-Linear vCPU Scaling (`97.7%` Efficiency from `2 -> 6 -> 14` vCPU) & Exact `~0.90x` Nitro Enclave Factor:**
   - All three tiers saturated **pure Nitro enclave CPU** on `decrypt-10000` cleanly below the `10 RPS/IP` edge limit:
     - `small` (`2 vCPU`): **`1.25 RPS`** sustained 0-fail (`1.38 RPS` peak = `6,900 UTXOs/s/vCPU`)
     - `medium` (`6 vCPU`, `3.00x`): **`3.94 RPS`** sustained 0-fail (**`3.15x`**, `4.11 RPS` peak = `6,850 UTXOs/s/vCPU`)
     - `large` (`14 vCPU`, `7.00x`): **`8.85 RPS`** sustained 0-fail (**`7.08x`**, `9.44 RPS` peak = `6,743 UTXOs/s/vCPU`, pushing **`450.4 Mbps TX / 147.0 Mbps RX`** sustained TLS+vsock!)

---

### Part A — Sequential Baseline (`100` requests, `ms`)

#### A1. Live Turnkey TVC End-to-End (`us-east-1a` -> Cloudflare IAD -> TVC Nitro Enclave)

*Note: Sequential unpaced `health`, `get_pubkey`, and `decrypt_1` exceed 10 RPS from 1 IP and tripped Traefik `edge_429` (OK counts shown in parentheses). `decrypt_10`–`decrypt_10000` ran below 10 RPS (`97–100/100` OK). In `reqwest` HTTP/1.1 keep-alive, POST payloads `>= 7.8 KB` also exhibit a constant `~43 ms` framing/delayed-ACK step (`min` in `mixed` below shows the true warm RTT + compute floor without that step).*

| Op | UTXOs | Req Bytes | Resp Bytes | `small` p50 / p99 (OK) | `medium` p50 / p99 (OK) | `large` p50 / p99 (OK) |
|---|---:|---:|---:|---:|---:|---:|
| `health` | 0 | 0 | 20 | 51.74 / 168.10 (38/100) | 37.55 / 71.12 (36/100) | 19.30 / 63.10 (34/100) |
| `get_pubkey` | 0 | 1,147 | 16,807 | 62.87 / 136.46 (43/100) | 59.98 / 109.67 (35/100) | 59.93 / 239.37 (29/100) |
| `decrypt_1` | 1 | 2,081 | 16,842 | 59.34 / 381.05 (74/100) | 59.28 / 105.93 (24/100) | 61.21 / 143.28 (28/100) |
| `decrypt_10` | 10 | 7,805 | 18,696 | 61.29 / 161.87 (100/100) | 99.93 / 117.08 (100/100) | 99.76 / 143.83 (100/100) |
| `decrypt_100` | 100 | 65,045 | 37,236 | 99.48 / 121.39 (100/100) | 99.92 / 382.51 (97/100) | 99.88 / 385.44 (98/100) |
| `decrypt_500` | 500 | 319,445 | 119,636 | 100.57 / 148.72 (100/100) | 101.89 / 144.69 (100/100) | 103.15 / 140.84 (100/100) |
| `decrypt_1000` | 1,000 | 637,445 | 222,636 | 109.13 / 175.47 (100/100) | 143.89 / 226.94 (100/100) | 146.40 / 208.73 (100/100) |
| `decrypt_5000` | 5,000 | 3,181,445 | 1,046,636 | 465.88 / 813.42 (100/100) | 488.88 / 678.30 (100/100) | 492.31 / 694.49 (100/100) |
| `decrypt_10000` | 10,000 | 6,361,445 | 2,076,636 | 902.58 / 1186.72 (100/100) | 918.58 / 1128.20 (100/100) | 922.19 / 1320.08 (100/100) |

Per-op latencies inside the 60s zero-failure `mixed` hold (`medium` @ `10.0 RPS`, 100% OK, no edge throttling):
- `get_pubkey`: `min 12.25 ms`, `p50 15.57 ms`, `p99 102.91 ms`
- `decrypt_1`: `min 12.33 ms`, `p50 17.48 ms`, `p99 61.69 ms`
- `decrypt_10`: `min 13.48 ms`, `p50 56.53 ms`, `p99 136.15 ms`
- `decrypt_100`: `min 25.92 ms`, `p50 66.76 ms`, `p99 73.39 ms`
- `decrypt_1000`: `min 104.94 ms`, `p50 150.65 ms`, `p99 188.99 ms`

Single-request latency is identical across `small`, `medium`, and `large` (`~903–922 ms` for `decrypt_10000`), confirming identical per-vCPU speed and single-threaded per-request execution (`T_compute_nitro(N) ≈ 1.8 ms + 0.088 ms * N`).

#### A2. Bare Enclave Compute Latency (Loopback on AWS `c7i.4xlarge`, `100/100` OK)

Measured with `spr-decryption-service-local` (`POST /v1/operations`, identical P-256 ECIES / JCS / Ed25519 / HKDF / X25519 / AES-256-CTR / P-256 AppProof crypto without the `~15.2 KB` static boot proof wrapper or Cloudflare/Traefik hop), pinned to Nitro-equivalent SMT physical core pairs (`0,8` = 2 vCPU; `0-2,8-10` = 6 vCPU; `0-6,8-14` = 14 vCPU):

| Op | UTXOs | Req Bytes | Resp Bytes | `2 vCPU` p50 / p99 | `6 vCPU` p50 / p99 | `14 vCPU` p50 / p99 | `ms / UTXO` (`2 vCPU`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `health` | 0 | 0 | 20 | 0.04 / 0.33 | 0.05 / 0.32 | 0.25 / 0.55 | - |
| `get_pubkey` | 0 | 1,108 | 1,563 | 1.34 / 1.52 | 1.66 / 1.81 | 1.67 / 1.87 | - |
| `decrypt_1` | 1 | 2,042 | 1,598 | 1.52 / 1.67 | 1.79 / 1.94 | 1.82 / 2.06 | 1.4720 |
| `decrypt_10` | 10 | 7,766 | 3,452 | 2.12 / 2.37 | 2.47 / 2.68 | 2.53 / 2.72 | 0.2078 |
| `decrypt_100` | 100 | 65,006 | 21,992 | 8.20 / 8.46 | 8.70 / 8.86 | 8.70 / 8.87 | 0.0815 |
| `decrypt_500` | 500 | 319,406 | 104,392 | 35.26 / 36.02 | 36.51 / 36.90 | 36.43 / 36.74 | 0.0704 |
| `decrypt_1000` | 1,000 | 637,406 | 207,392 | 69.03 / 69.82 | 70.66 / 71.84 | 70.89 / 72.10 | 0.0690 |
| `decrypt_5000` | 5,000 | 3,181,406 | 1,031,392 | 331.71 / 344.28 | 344.62 / 352.55 | 344.60 / 353.30 | 0.0663 |
| `decrypt_10000` | 10,000 | 6,361,406 | 2,061,392 | 658.13 / 683.22 | 689.10 / 697.79 | 688.49 / 701.39 | 0.0658 |

Exact compute ratio across request shapes: `decrypt_10000` (`658 ms` bare / `~890 ms` TVC) consumes **`~500x` more enclave CPU** than `get_pubkey` (`1.34 ms` bare / `~1.8 ms` TVC), **`~310x` more** than `decrypt_10`, and **`~80x` more** than `mixed` (`121.1` UTXOs/req).

---

### Part B — Max Sustained 0-Failure RPS (1 Replica)

#### B1. Live Turnkey TVC End-to-End (`60s` Hold, Single Source IP — Shows Traefik `10 RPS/IP` Cap & True `decrypt-10000` Hardware Scaling)

| Scenario | `small` Max RPS (p50 / p99) | `medium` Max RPS (p50 / p99) | `large` Max RPS (p50 / p99) | Dominant Failure Mode at Ceiling |
|---|---:|---:|---:|---|
| `get-pubkey` | **9.01** (15.4 / 99.7 ms) | **9.01** (14.6 / 97.9 ms) | **8.01** (15.2 / 74.7 ms) | Traefik `edge_429` @ >10 RPS/IP (+ rare CF `520` @ 9–10 RPS) |
| `mixed` (50/10/10/20/10) | **10.01** (57.7 / 275.2 ms) | **10.01** (55.6 / 156.2 ms) | **8.01** (55.9 / 159.1 ms) | Traefik `edge_429` @ 11–12 RPS/IP (`large` saw 1 CF `520` @ 9 RPS) |
| `decrypt-10` | **10.01** (58.5 / 69.9 ms) | **10.01** (58.6 / 100.3 ms) | **10.01** (58.5 / 84.1 ms) | Traefik `edge_429` @ 11–12 RPS/IP |
| `decrypt-100` | **10.01** (67.4 / 107.6 ms) | **10.00** (66.7 / 83.2 ms) | **10.01** (66.9 / 134.7 ms) | Traefik `edge_429` @ 11–12 RPS/IP |
| `decrypt-1000` | **10.00** (119.8 / 279.0 ms)* | **9.99** (147.2 / 337.1 ms) | **9.99** (147.1 / 260.4 ms) | Traefik `edge_429` @ 11–12 RPS/IP (*`small` also saturated CPU @ `12.63 ok_rps` during 15s burst ramp) |
| `decrypt-10000` | **1.25** (1,018 / 1,303 ms) | **3.94** (1,442 / 1,828 ms) | **8.85** (1,441 / 1,893 ms) | **Pure enclave CPU saturation (`QUEUE_DIVERGING`), zero `edge_429`, zero `5xx`** |

Live TVC `decrypt-10000` hardware scaling summary:

| Tier | vCPU / RAM | Max 0-Fail RPS | Peak Saturation RPS | Sustained UTXOs/s | Peak UTXOs/s per vCPU | Scaling vs `small` | Sustained TX / RX |
|---|---|---:|---:|---:|---:|---:|---:|
| `small` | 2 / 1 GiB | **1.25** | 1.38 | 12,472 | 6,900 | 1.00x | 63.5 / 20.7 Mbps |
| `medium` | 6 / 24 GiB | **3.94** | 4.11 | 39,427 | 6,850 | **3.15x** (peak 2.98x) | 200.6 / 65.5 Mbps |
| `large` | 14 / 48 GiB | **8.85** | 9.44 | 88,510 | 6,743 | **7.08x** (peak 6.84x) | 450.4 / 147.0 Mbps |

#### B2. Unthrottled Enclave Compute Capacity (Post-Turnkey Ingress Exemption — Calibrated to Live Nitro Enclave)

To determine true enclave compute capacity across all 6 workloads once Turnkey lifts/exempts the `10 RPS/IP` Traefik limit for Helius Gatekeeper IPs, we measured unthrottled steady-state ceilings on the `c7i.4xlarge` (`Intel Xeon Platinum 8488C`) pinned to exact Nitro-equivalent SMT physical core pairs (`0,8`, `0-2,8-10`, `0-6,8-14`, client isolated on `7,15`), and calibrated directly against each tier's live TVC `decrypt-10000` measurement:

- **Calibration factor (`Live TVC / bare c7i` on `decrypt-10000`):**
  - `small`: sustained `1.25 / 1.50 = 0.833x` (peak `1.38 / 1.54 = 0.894x`; independently cross-checked by `small`'s live `decrypt-1000` burst saturation `12.63 / 15.13 = 0.835x`)
  - `medium`: sustained `3.94 / 4.36 = 0.904x` (peak `4.06 / 4.49 = 0.903x`)
  - `large`: sustained `8.85 / 10.26 = 0.863x` (peak `9.33 / 10.26 = 0.910x`)
  - Mean Nitro Enclave overhead vs bare `c7i`: **`~10–13%`** (`0.902x` peak, `0.867x` sustained).

| Scenario | Bare `c7i` (`2 / 6 / 14` vCPU) | **Calibrated TVC `small` (2 vCPU)** | **Calibrated TVC `medium` (6 vCPU)** | **Calibrated TVC `large` (14 vCPU)** | Hardware Failure Mode |
|---|---:|---:|---:|---:|---|
| `get-pubkey` | 1,285 / 3,871 / 8,886 RPS | **~1,070 RPS** | **~3,498 RPS** | **~7,668 RPS** | Enclave `429` (`MAX_IN_FLIGHT = 256`) after CPU saturation |
| `mixed` (121.1 UTXOs/req) | 118.2 / 339.4 / 775.6 RPS | **~98.5 RPS** | **~307 RPS** | **~669 RPS** | `QUEUE_DIVERGING` -> Enclave `429` (`MAX_IN_FLIGHT = 256`) |
| `decrypt-10` | 639.9 / 1,844 / 4,006 RPS | **~533 RPS** | **~1,666 RPS** | **~3,457 RPS** | Enclave `429` (`MAX_IN_FLIGHT = 256`) after CPU saturation |
| `decrypt-100` | 120.0 / 379.8 / 894.3 RPS | **~100 RPS** | **~343 RPS** | **~772 RPS** | `QUEUE_DIVERGING` -> Enclave `429` |
| `decrypt-1000` | 14.99 / 45.25 / 99.51 RPS | **~12.5 RPS** *(live burst 12.63)* | **~40.9 RPS** | **~85.9 RPS** | `QUEUE_DIVERGING` (pure CPU saturation) |
| `decrypt-10000` | 1.50 / 4.36 / 10.26 RPS | **1.25 RPS** *(live measured)* | **3.94 RPS** *(live measured)* | **8.85 RPS** *(live measured)* | `QUEUE_DIVERGING` (pure CPU saturation) |

---

### Credit Pricing Decision Summary (`xtask bench price`)

Because Turnkey TVC monthly pricing is contract-specific, we provide both (a) exact **normalized credits per `$100/month` of replica cost** (multiply directly by your Turnkey quote for any tier) and (b) full `xtask bench price` tables at an illustrative Turnkey enterprise rate of **`$250 / vCPU-month`** (`small = $500/mo`, `medium = $1,500/mo`, `large = $3,500/mo`), with `u = 0.35`, `h = 1.50x`, `m = 70%` gross margin, evaluated at both **`$50 / 1M credits`** (retail/Developer) and **`$10 / 1M credits`** (Enterprise discounted rate).

#### 1. Normalized Implied Credits per `$100/mo` of Turnkey Replica Cost (Calibrated Unthrottled TVC)

*Formula: `ImpliedCredits = (Turnkey_USD_per_month / 100) * Value_Below` (at `u = 0.35`, `h = 1.5`, `m = 0.70`, `S_mo = 2,629,746 s`). Scale inversely with `u`, linearly with `h`, and inversely with `(1 - m)` and `P_1M`.*

| Scenario | `small` (per `$100/mo` @ `$50` / `$10` per 1M) | `medium` (per `$100/mo` @ `$50` / `$10` per 1M) | `large` (per `$100/mo` @ `$50` / `$10` per 1M) |
|---|---:|---:|---:|
| `get-pubkey` | 0.010 / 0.05 cr | 0.003 / 0.02 cr | 0.001 / 0.01 cr |
| `mixed` (121.1 UTXOs) | 0.110 / 0.55 cr | 0.035 / 0.18 cr | 0.016 / 0.08 cr |
| `decrypt-10` | 0.020 / 0.10 cr | 0.007 / 0.03 cr | 0.003 / 0.02 cr |
| `decrypt-100` | 0.109 / 0.54 cr | 0.032 / 0.16 cr | 0.014 / 0.07 cr |
| `decrypt-1000` | 0.870 / 4.35 cr | 0.266 / 1.33 cr | 0.127 / 0.63 cr |
| `decrypt-10000` | 8.711 / 43.56 cr | 2.756 / 13.78 cr | 1.228 / 6.14 cr |

#### 2. `xtask bench price` Output — Calibrated Unthrottled TVC (`small=$500`, `medium=$1,500`, `large=$3,500 / mo`, `u=35%`, `h=1.5x`, `m=70%`)

| Scenario | Optimal Tier | Calibrated RPS | Infra `$/1M req` | Sell `$/1M req` | Implied Credits (`$50/1M`) | Implied Credits (`$10/1M` Ent.) | vs Current `200` (`$50` / `$10`) |
|---|---|---:|---:|---:|---:|---:|---:|
| `get-pubkey` | **`medium`** | 3,497.5 | $0.70 | $2.33 | **0.05** | **0.23** | 0.0002x / 0.001x |
| `decrypt-10` | **`medium`** | 1,666.1 | $1.47 | $4.89 | **0.10** | **0.49** | 0.0005x / 0.002x |
| `decrypt-100` | **`medium`** | 343.2 | $7.12 | $23.75 | **0.47** | **2.37** | 0.002x / 0.012x |
| `mixed` (121.1 UTXOs) | **`medium`** | 306.6 | $7.97 | $26.57 | **0.53** | **2.66** | 0.003x / 0.013x |
| `decrypt-1000` | **`medium`** | 40.9 | $59.80 | $199.32 | **3.99** | **19.93** | 0.020x / 0.100x |
| `decrypt-10000` | **`medium`** | 3.94 | $620.03 | $2,066.76 | **41.34** | **206.68** | 0.207x / **1.033x** |

OLS Linear Cost Fit (`credits(N) = a + b * N`, `R² = 1.0000` on all three tiers):
- At **`$50 / 1M credits`** (`medium`, `$1,500/mo`): `credits(N) ≈ 0.05 + 0.00413 * N` (`~4.1 credits` per 1,000 UTXOs)
- At **`$10 / 1M credits`** (`medium`, `$1,500/mo`): `credits(N) ≈ 0.23 + 0.02066 * N` (`~20.7 credits` per 1,000 UTXOs)

#### 3. Egress Bandwidth Cost Check (Not Captured in Pure Compute Formula)

Large decrypt responses also incur cloud egress (`decrypt-10000` returns `2.08 MB`, `decrypt-1000` returns `223 KB`, `mixed` averages `~41 KB`). At AWS standard internet egress `$0.09 / GB` and `70%` gross margin:
- `decrypt-10000` (`2.08 MB`): `$0.000187` cost -> `$0.000624` sell -> **`+12.5 credits`** at `$50/1M` (**`+62.4 credits`** at `$10/1M`), bringing all-in `decrypt-10000` implied credits to **`~54 credits`** (`$50/1M`) or **`~269 credits`** (`$10/1M`).
- `decrypt-1000` (`223 KB`): **`+1.3 credits`** (`$50/1M`) / **`+6.7 credits`** (`$10/1M`).
- `mixed` / `decrypt-100` / `get-pubkey`: **`< 0.3 credits`** (`$50/1M`) / **`< 1.3 credits`** (`$10/1M`).

#### 4. Live Ingress-Capped Sensitivity (If Traefik `10 RPS/IP` Cap Remains Unlifted)

If a single Gatekeeper egress IP remains throttled at `10 RPS`:
- At `$500/mo` (`small`, optimal when ingress-capped), `mixed` / `decrypt-10..1000` cost **`5.43 credits`** at `$50/1M` (**`27.2 credits`** at `$10/1M`) — still well below `200 credits`, meaning the `10 RPS/IP` cap is primarily an **availability & latency outage risk** rather than a unit-economics issue.
- Paying for `medium` (`$1,500/mo`) or `large` (`$3,500/mo`) while capped at `10 RPS/IP` wastes `>97%` of enclave CPU on typical wallet workloads (`get-pubkey`, `mixed`, `decrypt-10..100`).

#### 5. Concrete Recommendations for Helius

1. **Before launch / scaling (P0 infra):**
   - Request a **Turnkey TVC ingress rate-limit exemption** for Helius Gatekeeper egress IPs (to unlock `>10 RPS/IP`).
   - Add stateless upstream retry on Cloudflare `520`/`502`/`503` in Gatekeeper for `/v1/decryption/operations`.
2. **Production instance sizing:**
   - **Recommend `medium` (`6 vCPU, 24 GiB`)** as the standard production tier (deploy `>= 2–3` replicas for HA/AZ redundancy). It delivers the highest per-vCPU sustained efficiency across all 6 workloads (`3.15x` `small` sustained throughput at `3.0x` vCPU), provides `24x` RAM eliminating OOM risk at `MAX_IN_FLIGHT = 256`, and avoids concentrating blast radius in a single `large` instance (switch to `large` only if Turnkey discounts `$/vCPU` on `large` or single-tenant traffic exceeds ~600 mixed RPS).
3. **Credit pricing for `DECRYPTION_OPERATIONS` (currently flat `200` credits):**
   - **Verdict on current flat `200 credits`:**
     - On normal wallet traffic (`get_pubkey`, `decrypt_1..100`, `mixed`), **`200 credits` is ~75x–400x above marginal compute+egress cost** (even at `$10/1M` enterprise rates and `$250/vCPU-mo` TVC pricing). It easily covers fixed idle fleet costs during early low-volume rollout, but creates high friction for frequent wallet syncs.
     - On adversarial worst-case **`decrypt-10000` (`6.4 MB`)** batches at heavily discounted enterprise credit rates (`$10/1M`) plus egress, **`200 credits` is right at/slightly below the 70% gross margin target (`~269 credits` implied)** — a flat fee suffers from a **`~500x` compute spread** between `get_pubkey` and `decrypt-10000`.
   - **Recommended pricing structure — Gatekeeper `Content-Length` tiers (zero enclave/protocol changes):**
     Because outer `EncryptedRequest` byte length scales linearly with `items.len()`, Gatekeeper can price by HTTP `Content-Length` bucket without decrypting the payload:

     | Gatekeeper `Content-Length` Bucket | Covers Workload | Suggested Credits | Est. Margin @ `$50/1M` | Est. Margin @ `$10/1M` |
     |---|---|---:|---:|---:|
     | **Base (`<= 128 KiB`)** | `get_pubkey`, `decrypt <= ~200` | **5–10 credits** | `>97%` | `~85–92%` |
     | **Page (`<= 1 MiB`)** | `decrypt ~201..1,500` (1 indexer page) | **25–50 credits** | `>94%` | `~75–85%` |
     | **Bulk (`> 1 MiB`, max `10 MiB`)** | `decrypt ~1,501..10,000` | **200–300 credits** | `>92%` | `~70–75%` |

   - **Fallback if keeping a single flat price temporarily:** Keep **`200 credits`** only while `10,000`-UTXO batches remain permitted on discounted plans, OR reduce the flat fee to **`15–25 credits`** paired with either a lower default batch cap (e.g. `<= 1,000` UTXOs / `<= 1 MiB` body) or the bulk tier above.

