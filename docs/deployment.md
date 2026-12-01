# Deployment Requirements and Design

> **Implementation status:** All four rollout phases ([Rollout plan](#rollout-plan)) are implemented on `main`. See [xtask/README.md](../xtask/README.md) for the live operator runbook.

## Contents

- [Lifecycle separation](#lifecycle-separation)
- [Trust boundaries](#trust-boundaries)
- [R1. Single reproducible enclave artifact](#r1-single-reproducible-enclave-artifact)
- [R2. Devnet flow](#r2-devnet-flow)
- [R3. Mainnet enclave upgrade](#r3-mainnet-enclave-upgrade)
- [R4. Dynamic signed release policy](#r4-dynamic-signed-release-policy)
- [Zero-downtime QOS runtime upgrade](#zero-downtime-qos-runtime-upgrade)
- [Disaster recovery and rotation](#disaster-recovery-and-rotation)
- [Pre-implementation checks](#pre-implementation-checks)
- [Rollout plan](#rollout-plan)

[Protocol spec](spec.md) · [Wire encodings](../wire/README.md) · [Test invariants](../tests/README.md)

## Lifecycle separation

Deployment separates three independent cadences so routine code releases never require policy ceremonies or wallet SDK updates:

| Track | Frequency | What changes | Operator Quorum ceremony? | Release Authority signatures? | Client SDK release? |
| --- | --- | --- | --- | --- | --- |
| **A. Enclave image build** | Every merge to `main` | OCI image + SLSA provenance | No | No | No |
| **B. Enclave code upgrade** | Frequent | `/tvc_app` binary on existing Turnkey app | **Yes** (approve manifest + forward Quorum shares) | No | No |
| **C. Policy ceremony** | Periodic / incident | Expiry renewal, `minimumManifestNonce`, `allowedQosIdentityPcrs`, `manifestSet`, `revocationEpoch` | No (read-only live check) | **Yes** (threshold `>= 2`) | No (bundled fallback updated asynchronously) |

Only a change to the **immutable trust root** (Quorum public key, security domain, AWS Nitro root CA, or Release Authority key set) requires a client SDK release.

## Trust boundaries

```mermaid
flowchart TB
  CI["GitHub Actions (untrusted builder)<br/>Builds OCI image + SLSA provenance<br/>Zero Turnkey secrets"]
  GHCR["GHCR (public)<br/>Immutable @sha256 image"]
  Ops["Operators (local CLI + Turnkey-hosted operators)<br/>Verify provenance / reproducible hash + ManifestV2<br/>Approve manifest, provision hosted shares, promote"]
  Auth["Release Authorities (offline / hardware keys)<br/>Sign ReleasePolicy (threshold >= 2)"]
  CDN["Static Public CDN (S3+CloudFront / R2)<br/>Serves signed ReleasePolicy JSON<br/>Zero Gatekeeper changes"]
  TVC["Turnkey TVC (one app per network)<br/>Hosts Nitro enclave replicas<br/>Self-serves Boot Proof via /dev/nsm"]
  Edge["Helius Edge Proxy (Gatekeeper)<br/>Authenticates API keys, meters, forwards /v1/decryption/operations"]
  SDK["Wallet SDK (Rust / TS)<br/>Pins immutable MainnetTrust + bundled fallback<br/>Verifies policy, Boot Proof, App Proof"]

  CI --> GHCR
  GHCR --> TVC
  GHCR -. verified by .-> Ops
  Ops -->|stage / approve / provision / promote| TVC
  Auth -->|signed ReleasePolicy JSON| CDN
  CDN --> SDK
  TVC --> Edge
  Edge --> SDK
```

Core security invariants:

1. **CI is untrusted for enclave code and keys.** GitHub Actions holds no Turnkey write credentials, no operator approval keys, no Quorum shares, and no Release Authority signing keys. A compromised CI runner or cache cannot push unreviewed code into production or weaken client verification.
2. **Operators verify what they approve.** Operators never blindly approve a `deploy_id` pasted from CI. Each operator runs a local verification CLI that fetches `ManifestV2` from Turnkey, checks SLSA provenance (and optionally reproduces `/tvc_app` locally), verifies every manifest invariant, and diffs against the live deployment before approving through their Turnkey-hosted operator identity.
3. **Turnkey-hosted threshold custody.** Operator identities (`tvc operator create --kind hosted`) and the Shamir-split Quorum key (`tvc keys create-quorum-key --threshold T`) live inside Turnkey's HSM/enclave infrastructure rather than on operator laptops or YubiKeys. Mainnet requires `manifestSet.threshold >= 2` and `shareSet.threshold >= 2` with distinct Turnkey wallets gated by Turnkey organization consensus policies.
4. **CDN and edge proxy are untrusted for policy and enclave identity.** A static CDN serves the public signed `ReleasePolicy` JSON, and the Helius edge proxy authenticates API keys and relays encrypted operations + enclave self-served Boot Proofs, while wallets verify every signature, PCR, manifest approval, and policy bound offline against their pinned trust root.
5. **One Turnkey app per network.** The edge proxy's upstream enclave origin is static per network (`devnet` and `mainnet`), eliminating coordinated URL cutovers during routine enclave upgrades.

## R1. Single reproducible enclave artifact

- **Network-agnostic binary.** `--network devnet|mainnet` is a measured launch argument in `ManifestV2` (`pivot.args`), alongside `--security-domain-id`, `--release-id`, `--quorum-key-id`, and `--quorum-key-epoch`. Compile-time `SPR_NETWORK` is removed from `decryption-service`.
  - Every commit on `main` produces **one** `linux/amd64` static musl OCI image (`@sha256:...`) and **one** `/tvc_app` SHA-256.
  - The exact binary digest verified live on devnet is what gets promoted to mainnet.
  - QOS verifies `pivot.args` against the operator-signed manifest at boot, and the enclave refuses to start if `argv` differs; devnet and mainnet remain cryptographically separated by `--network`, `--security-domain-id`, Quorum key, and operator manifest set.
- **Deterministic build.** `decryption-service/Dockerfile` pins exact base-image digests, Rust toolchain version, `--locked`, `SOURCE_DATE_EPOCH`, and path remapping (`--remap-path-prefix`) so independent local builds from a git commit produce the identical `/tvc_app` SHA-256.
- **Zero-cache SLSA provenance.** `.github/workflows/publish-enclave-image.yml`:
  - runs with zero Turnkey secrets and no GitHub Actions build cache,
  - builds one single-arch `linux/amd64` manifest without embedded OCI attestations (required by Turnkey's puller),
  - pushes to public GHCR (`ghcr.io/helius-labs/decryption-service:<12-char-sha>@sha256:<digest>`),
  - publishes a GitHub SLSA v1 provenance attestation (`actions/attest`) bound to `refs/heads/main` and the full 40-hex commit SHA,
  - records the commit SHA, immutable image reference, and `/tvc_app` SHA-256 in the run summary.

## R2. Devnet flow

Devnet optimizes for fast developer feedback while exercising the real non-debug attestation path:

- Uses a single devnet Turnkey app (`appId` pinned in declarative config) in non-debug QOS mode.
- Any push to `main` (or manual dispatch from a feature branch) publishes an immutable image.
- Devnet promotion is a single lightweight command (`stage -> approve/provision -> promote`) followed immediately by an automated live verification suite against the hosted devnet endpoint:
  1. Boot Proof verification against the devnet policy and Nitro root CA,
  2. `/v1/info` and `/v1/ping` check matching the promoted manifest digest,
  3. end-to-end synthetic `PublicKeys` and `Decrypt` round-trip through the hosted devnet endpoint.
- Routine devnet code upgrades open **no** pull requests and commit **no** release files to git.

## R3. Mainnet enclave upgrade

Because a single Turnkey app routes traffic only to its active deployment, pre-mainnet runtime confidence comes from verifying the exact same image digest live on devnet first, and operator verification is the production gate.

All four commands live in the local operator CLI (`cargo xtask`) and authenticate directly to Turnkey via the operator's local `tvc` profile (`tvc login` or `TVC_*` env vars) to drive Turnkey-hosted operators:

### 0. One-time Turnkey-hosted app bootstrap (per network)

Each network (`devnet` and `mainnet`) is provisioned once with `N` Turnkey-hosted operators (2-of-3 recommended), each backed by its own Turnkey wallet, and a Turnkey-hosted threshold Quorum key:

1. Create `N` hosted operators: `tvc operator create --kind hosted --name decryption-service-<network>-operator-<i> --wallet-name decryption-service-<network>-operator-<i>`. On mainnet, attach separate Turnkey organization consensus policies to each operator wallet.
2. Create the hosted threshold Quorum key encrypted to those operator IDs: `tvc keys create-quorum-key --threshold 2 --operator-ids <op1>,<op2>,<op3>`.
3. Wire those `existingOperatorIds` into both `manifestSetParams` and `shareSetParams` (threshold `2`, `enableEgress: false`, `dangerousEnableDebugModeDeployments: false`) in `decryption-service/deploy/<network>/decryption-service-<network>.app.json`, and run `tvc app create --config-file ...`.
4. Record `appId`, `endpoint` (from `tvc app list`), `securityDomainId`, `quorumKeyId`, `quorumThreshold`, and `hostedOperators` in `decryption-service/deploy/release.json`.

### 1. Stage candidate deployment

```sh
cargo xtask stage --network mainnet --commit <40-hex-sha> [--reproduce]
```

- Verifies SLSA provenance from `refs/heads/main` for `<commit>` and resolves the immutable `@sha256:` image reference.
- Measures `/tvc_app` SHA-256 from the image (and when `--reproduce` is set, rebuilds locally from `<commit>` and asserts identical SHA-256).
- Builds the Turnkey deployment descriptor from declarative mainnet config (`app_id`, `qos_version`, exact `pivot_args` with `--network mainnet`, `expected_pivot_digest`, `dangerous_deploy_debug_mode = false`, `env = {}`).
- Calls `tvc deploy create` on the **existing** mainnet Turnkey app. Live traffic on the current deployment is untouched.
- Emits the candidate `deploy_id`.

### 2. Operator review, approval, and hosted share provisioning

Each operator runs `review` locally using their Turnkey credentials:

```sh
cargo xtask review --network mainnet --deploy-id <id> --commit <40-hex-sha> [--reproduce]
```

Before requesting any approval, `review` locally performs every check:

1. Fetches the Turnkey deployment and decodes `ManifestV2` directly from Turnkey.
2. Verifies SLSA provenance for `--commit` (and optionally local reproducible build hash).
3. Verifies every production invariant:
   - `app_id`, `organization_id`, and `qos_version` match declarative mainnet config,
   - `debug_mode == false`, `delete == false`, and `manifest.pivot.env.is_empty()`,
   - `manifest.pivot.args` matches the declarative launch args verbatim,
   - `manifest.pivot.hash == expected_pivot_digest`,
   - `manifest.namespace.quorum_key == pinned_mainnet_quorum_public_key`,
   - `manifest.manifest_set.threshold >= 2` and `manifest.share_set.threshold >= 2`,
   - `manifest.namespace.nonce >= current_live_nonce` (and `>= active_policy.minimum_manifest_nonce`).
4. Prints a concise diff against the currently live deployment (commit SHA, `/tvc_app` SHA-256, manifest nonce, QOS version, launch args).
5. On explicit operator confirmation:
   - Each approving operator runs `cargo xtask review --network mainnet --deploy-id <id> --commit <40-hex-sha> --approve --operator-id <operator-uuid>` (`tvc deploy approve --operator-id`).
   - Once manifest approval reaches threshold, each operator runs `cargo xtask review --network mainnet --deploy-id <id> --commit <40-hex-sha> --provision --operator-id <operator-uuid>` (`tvc deploy provision --operator-id`) to provision their Turnkey-hosted Quorum share into the enclave.

### 3. Promote and verify live

Once `tvc deploy get-status --deploy-id <id>` reports `READY`:

```sh
cargo xtask promote --network mainnet --deploy-id <id>
```

1. Queries and prints the current `live_deployment_id` (saved as the rollback target).
2. Verifies `<id>`'s manifest digest and `READY` status, and confirms the active signed policy accepts `<id>`'s QOS PCRs, manifest set, and nonce.
3. Calls `tvc app set-live-deploy --deploy-id <id>`.
4. Immediately runs the live post-cutover verification gate against the live mainnet enclave:
   - Boot Proof verification against pinned `MainnetTrust` and active `SignedReleasePolicy`,
   - confirmation that the serving replica's `manifest_digest` equals `<id>`'s approved manifest digest,
   - `/v1/ping` and synthetic operation verification.
5. Fails loudly with the exact rollback command if any live check fails.

### 4. Rollback

```sh
cargo xtask rollback --network mainnet --deploy-id <previous_id>
```

- Re-points `tvc app set-live-deploy` to `<previous_id>` and re-runs the live verification gate.
- Works without re-running a policy ceremony as long as `previous_id`'s manifest nonce is `>= minimumManifestNonce` and its QOS PCRs remain in `allowedQosIdentityPcrs`.

Routine mainnet enclave code upgrades require **zero** Release Authority signatures, **zero** edge-proxy changes, and **zero** SDK releases.

## R4. Dynamic signed release policy

Dynamic policy delivery separates the **immutable trust root** compiled into the SDK from the **short-lived authority-signed policy** served over a static public CDN (S3 + CloudFront or Cloudflare R2).

### Immutable SDK trust root (`MainnetTrust`)

Pinned statically inside both the Rust and TypeScript SDKs (`client/sdk/trust/mainnet.json`):

| Field | Purpose |
| --- | --- |
| `network` | Bound to `mainnet` (never cross-network). |
| `securityDomainId` | 32-byte domain separating mainnet from devnet and other apps. |
| `quorumPublicKey` | The enclave's pinned 130-byte QOS Quorum public key. |
| `turnkeyTrustRootId` | Expected Nitro trust root (`aws-nitro-root-g1`), paired with the compiled-in AWS Nitro root certificate SHA-256. |
| `releaseAuthorities` | `authoritySetId`, `threshold >= 2`, distinct uncompressed P-256 public keys, and baseline `minimumRevocationEpoch`. |
| `maximumPolicyLifetimeMs` | Hard upper bound on `expiresAtMs - validFromMs` (recommended **14–30 days** for mainnet). Bounds the maximum freeze/replay window if the network or CDN is adversarial. |

Each SDK release also bundles a verified **fallback `SignedReleasePolicy`** (`client/sdk/releases/mainnet.json`) that serves as the bootstrap policy and baseline monotonicity floor.

### Signed `ReleasePolicy` payload

Signed by a threshold (`>= 2`) of distinct keys from `releaseAuthorities` over `RELEASE_POLICY_DOMAIN || 0x00 || JCS(policy)` using raw 64-byte low-S P-256 signatures:

- `version`, `network`, `securityDomainId`, `quorumKeyId`, `quorumKeyEpoch`, `quorumPublicKey`, `turnkeyTrustRootId`
- `namespace`, `manifestSet` (approved operator keys and threshold), `minimumManifestNonce`
- **`allowedQosIdentityPcrs`**: non-empty list of **1 to 2** exact `IdentityPcrs` tuples (`PCR0–3`). Moving PCRs into the authority-signed policy allows QOS runtime upgrades without forcing downstream wallets to upgrade their SDK; allowing up to 2 tuples enables zero-downtime transitions ([Zero-downtime QOS runtime upgrade](#zero-downtime-qos-runtime-upgrade)).
- `allowedOperations`, `maxEncryptedRequestBytes`, `maxEncryptedResponseBytes`
- `validFromMs`, `expiresAtMs`, `revocationEpoch`

### Static CDN hosting

- Published as a static public HTTPS JSON object per network on the proving-keys CloudFront distribution (`s3://zolana-proving-keys/decryption-policy/` in `helius-labs/zolana-infra`):
  - Devnet: `https://d3gbdb0egjwcw9.cloudfront.net/decryption-policy/devnet.json`
  - Mainnet: `https://d3gbdb0egjwcw9.cloudfront.net/decryption-policy/mainnet.json`
- Requires **zero** changes to Gatekeeper, Cloudflare `helius-router`, or metering/billing.
- Served with `Content-Type: application/json`, `ETag`, CORS `*` + `Cross-Origin-Resource-Policy: cross-origin`, and short edge/client cache (`Cache-Control: public, max-age=300`, honoring origin `Cache-Control: no-cache` for urgent revocations), with no Helius API key required (and SDKs never send `x-api-key` to the policy CDN origin).
- Mainnet clients default to `defaultPolicyUrl("mainnet")` (`default_policy_url(Network::Mainnet)` in Rust via `OperationsClient::connect_dynamic`) when no explicit `release` override is supplied (overridable for tests/mirrors or disabled with `policyUrl: null`) and verify every byte offline against `MainnetTrust`. Devnet clients use their bundled/supplied `DevnetReleasePin` statically unless `policyUrl: defaultPolicyUrl("devnet")` is passed explicitly, because `--devnet-sign` generates a fresh ephemeral authority key per pin.

### Client verification, monotonicity, and refresh (Rust and TS SDKs)

1. **Bounded transport:** Policy fetches enforce strict transport invariants (`INV-28`: HTTPS-only origin, strict timeout, no HTTP redirects, `<= 64 KiB` response cap, and never attaching `x-api-key`).
2. **Offline verification:** Every fetched policy is verified completely offline against `MainnetTrust`:
   - `version`, `network`, `securityDomainId`, `quorumPublicKey`, and `turnkeyTrustRootId` match `MainnetTrust`,
   - `allowedQosIdentityPcrs` has length `1..=2` with well-formed 48-byte `PCR0–3` values and no duplicates,
   - `validFromMs > 0`, `validFromMs <= now <= expiresAtMs`, and `expiresAtMs - validFromMs <= maximumPolicyLifetimeMs`,
   - `revocationEpoch >= releaseAuthorities.minimumRevocationEpoch`,
   - at least `threshold` distinct valid low-S P-256 signatures from `releaseAuthorities`.
3. **Strict monotonicity:** Let `best` be the highest valid policy accepted so far (initialized from the bundled fallback policy). The client rejects any fetched policy where:
   - `fetched.revocationEpoch < best.revocationEpoch`, or
   - `fetched.minimumManifestNonce < best.minimumManifestNonce`.
   Within the same `(revocationEpoch, minimumManifestNonce)`, a policy with a later `expiresAtMs` (routine renewal) replaces `best`.
4. **Fallback and fail-closed expiry:** If fetching the policy URL fails transiently, the client continues using `best` **only while `now <= best.expiresAtMs`**. Once `now > best.expiresAtMs`, all operations fail closed.
5. **Reactive refresh on Boot Proof mismatch:** If an operation reply carries a Boot Proof whose `PCR0–3` or `manifestSet` fails the cached policy, the client performs **one** rate-limited refresh from the policy URL and re-verifies the Boot Proof against the newly verified policy before failing. This eliminates stale-cache errors during QOS or operator-set transitions without adding latency on the normal path.

### Dynamic policy threat model

| Threat | Mitigation |
| --- | --- |
| Compromised CDN, bucket, or MITM serves forged policy | Rejected offline: requires `>= 2` valid signatures from pinned `releaseAuthorities` in `MainnetTrust`. |
| Adversarial CDN or MITM replays an old signed policy to bypass a `minimumManifestNonce` revocation (freeze/downgrade attack) | Bounded by `maximumPolicyLifetimeMs` (14–30 days), local monotonicity against bundled/seen policy, and shutting down the revoked Turnkey deployment so no enclave serves the old manifest. |
| Single compromised Release Authority key | Cannot mint a valid policy alone (`threshold >= 2` distinct keys required). |
| Compromised CI builder or Turnkey deploy API key | Cannot approve a `ManifestV2`, forward Quorum shares, or sign a `ReleasePolicy`. |
| Policy expires due to missed renewal | Monitoring alerts at `expiresAtMs - 14d` and `expiresAtMs - 7d`; renewal takes one Release Authority ceremony and a static JSON upload to the CDN with zero edge-proxy or SDK release. |

### Policy ceremony CLI

Run only for Day-0 bootstrap, scheduled renewal before `expiresAtMs`, nonce-floor revocation, QOS PCR transition, or `manifestSet` rotation:

1. `cargo xtask policy propose --network mainnet [--minimum-manifest-nonce N] [--valid-days D] [--extra-qos-pcrs <file>]` — builds the canonical `ReleasePolicy` + signing digest validated against `MainnetTrust` and the live enclave.
2. `cargo xtask policy sign <proposal.json>` — each Release Authority signs the canonical digest locally (hardware key / KMS / offline signer) and outputs a detached `{ keyId, signature }` fragment.
3. `cargo xtask policy assemble <proposal.json> <sig1.json> <sig2.json> ...` — assembles `SignedReleasePolicy`, verifies threshold signatures, bounds, monotonicity, and live Boot Proof compatibility, and writes the signed JSON for upload to the policy CDN and archival as the SDK bundled fallback.

## Zero-downtime QOS runtime upgrade

When Turnkey releases a new QOS version that changes `PCR0–3`:

1. **Publish transition policy:** Release Authorities sign a policy with `allowedQosIdentityPcrs: [old_pcrs, new_pcrs]` and upload it to the policy CDN. Wait at least one cache TTL (clients also reactively refresh on PCR mismatch).
2. **Stage, review, and promote enclave:** Operators stage a new deployment on the mainnet app targeting the new `qos_version`, verify `ManifestV2` + shares, and run `promote` (`tvc app set-live-deploy`). Both old and new replicas pass Boot Proof verification during cutover.
3. **Retire old PCRs:** Once the new QOS deployment is stable, Release Authorities sign and upload the steady-state policy with `allowedQosIdentityPcrs: [new_pcrs]`.

## Disaster recovery and rotation

- **Quorum key restore:** Turnkey holds the hosted operator wallets and Shamir-split Quorum key shares inside Turnkey's HSM/enclave infrastructure (eliminating physical share-loss risk). Rehearse provisioning the existing hosted Quorum key onto a fresh deployment and verify that a note encrypted prior to the reprovisioning can still be claimed and swept.
- **Operator (`manifestSet`) rotation:** Perform as a two-step transition to avoid downtime: (1) add the new operator key in a signed policy while maintaining threshold, approve a new manifest with the updated set, and promote; (2) publish a follow-up policy removing the retired operator key.
- **Emergency binary revocation:** Shut down or replace the affected Turnkey deployment immediately via `promote`, then publish a signed policy raising `minimumManifestNonce` above the revoked manifest's nonce so no client will accept a Boot Proof from that manifest even if replayed.
- **Emergency authority / epoch revocation:** Bump `minimumRevocationEpoch` in `MainnetTrust` and publish an SDK update when rotating the Release Authority set or invalidating all prior policies.
- **Quorum key rotation:** Rotating the Quorum key changes derived viewing keys for all addresses; keep the previous enclave service available while recipients sweep existing notes.

## Pre-implementation checks

Before implementing PR 3 and PR 4, verify two empirical behaviors on devnet / local Docker:

1. **Turnkey `set-live-deploy` rollback behavior:** Deploy candidates `A` and `B` on the devnet Turnkey app, promote `A -> B`, and verify whether `tvc app set-live-deploy --deploy-id A` switches back immediately (warm rollback) or if Turnkey tears down `A` on promotion (in which case rollback uses `tvc deploy restore` or fast re-stage of the previous image digest).
2. **Docker `/tvc_app` build reproducibility:** Verify two clean builds of `decryption-service/Dockerfile` on distinct hosts/timestamps yield identical `sha256sum /tvc_app` once deterministic build flags are added in PR 2.

## Rollout plan

1. **PR 1 — Requirements & Spec (this PR):** Add `docs/deployment.md` and align `docs/spec.md` and `README.md`.
2. **PR 2 — Single Reproducible Enclave Image:** Move `--network` into measured QOS launch args in `decryption-service`, make `decryption-service/Dockerfile` reproducible, and simplify `.github/workflows/publish-enclave-image.yml` to publish one network-agnostic image per commit.
3. **PR 3 — Dynamic Signed Policy (Wire + Rust/TS SDKs):** Add `allowedQosIdentityPcrs` (`1..=2`) to `ReleasePolicy`, remove `qosIdentityPcrs` from `MainnetTrust`, and implement verified static-CDN policy fetch + monotonicity + reactive refresh + bundled fallback in both SDKs with conformance and `INV-*` tests (zero Gatekeeper changes).
4. **PR 4 — Operator Deploy CLI & Devnet Flow:** Replace the current `xtask` subcommands with `stage`, `review`, `promote`, `rollback`, and `policy propose|sign|assemble`, wire the lightweight devnet flow, and update `xtask/README.md` and `tests/README.md`.
