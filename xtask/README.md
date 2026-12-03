# Enclave Releases & Dynamic Policy Ceremony

Operator runbook for the `cargo xtask` deployment CLI. See
[docs/deployment.md](../docs/deployment.md) for the full trust model and
lifecycle separation across enclave image builds, enclave code upgrades, and
dynamic policy ceremonies.

## Prerequisites

1. Authenticate `tvc` locally (`tvc login`) with your Turnkey organization
   profile, or set `TVC_ORG_ID`, `TVC_API_KEY_PUBLIC`, and
   `TVC_API_KEY_PRIVATE`. Operator keys and Quorum shares are Turnkey-hosted
   (`hostedOperators` and `quorumThreshold` in
   [release.json](../decryption-service/deploy/release.json)).
2. Have Docker (for measuring `/tvc_app` and `--reproduce`) and `gh` (for SLSA
   v1 provenance verification on mainnet) installed.

GitHub Actions builds and attests the single reproducible enclave image
([publish-enclave-image.yml](../.github/workflows/publish-enclave-image.yml))
with zero Turnkey secrets. All deployment approvals, Quorum share forwarding,
cutovers, and Release Authority policy signatures happen locally from operator
and authority machines.

---

## Mainnet Enclave Upgrade

Routine enclave code upgrades on the existing mainnet Turnkey app require
**zero** Release Authority signatures, **zero** edge-proxy changes, and
**zero** SDK releases.

### 1. Stage a candidate deployment

```sh
cargo xtask stage --network mainnet --commit "$commit" [--reproduce]
```

- Resolves the immutable `@sha256:` image reference for `--commit` (pass
  `--image <repo>:<sha12>@sha256:<digest>` to skip registry tag lookup).
- Verifies GitHub SLSA v1 provenance from `refs/heads/main` bound to `--commit`.
- Measures `/tvc_app` SHA-256 in an isolated container (and with `--reproduce`,
  rebuilds cleanly from git `<commit>` and asserts byte-identical SHA-256).
- Calls `tvc deploy create` on the existing mainnet Turnkey app without touching
  live traffic, verifies the Turnkey `ManifestV2`, and prints `deploy_id=<id>`.
- Writes no release files to git.

### 2. Operator review, approval, and share provisioning

Each Quorum operator independently runs:

```sh
cargo xtask review --network mainnet --deploy-id "$id" --commit "$commit" [--reproduce]
```

`review` fetches `ManifestV2` directly from Turnkey, checks SLSA provenance (and
optional local build reproducibility), verifies every production invariant
(app/org/QOS version, non-debug, empty pivot env, exact `--network mainnet`
launch args, `/tvc_app` SHA-256, pinned Quorum key, threshold `>= 2`, nonce
monotonicity against live deployment and active policy), and prints a diff
against the live deployment.

To approve the manifest interactively after reviewing the diff (mainnet always
requires explicit interactive `approve <deploy_id>` confirmation):

```sh
cargo xtask review --network mainnet --deploy-id "$id" --commit "$commit" \
  --approve --operator-id "$operator_uuid"
```

Once manifest approval reaches the configured threshold (`quorumThreshold`),
each operator provisions their Turnkey-hosted Quorum share into the enclave:

```sh
cargo xtask review --network mainnet --deploy-id "$id" --commit "$commit" \
  --provision --operator-id "$operator_uuid"
```

`--operator-id` accepts either the Turnkey operator UUID or the configured
operator `name` from [release.json](../decryption-service/deploy/release.json).

### 3. Promote and verify live

Once `tvc deploy get-status --deploy-id "$id"` reports `READY`:

```sh
cargo xtask promote --network mainnet --deploy-id "$id" [--policy "$active_policy_json"]
```

- Prints the current `live_deployment_id` as the rollback target.
- Confirms `READY` status, verifies the deployment's `ManifestV2` invariants,
  and confirms the active signed policy accepts the deployment's `namespace`,
  `manifestSet`, `minimumManifestNonce`, and QOS `PCR0–3` tuple (pass
  `--allow-bootstrap` on Day-0 before the first policy ceremony).
- Calls `tvc app set-live-deploy --deploy-id "$id"`.
- Immediately posts an encrypted `PublicKeys` check to `POST /v1/decryption/operations`
  and verifies the App Proof, decrypted response, self-served `ManifestV2`, and AWS
  Nitro Boot Proof matching `$id`'s manifest digest. Fails loudly with the exact
  `rollback` command if any live check fails.

### 4. Rollback

```sh
cargo xtask rollback --network mainnet --deploy-id "$previous_id" [--policy "$active_policy_json"]
```

Confirms `$previous_id` is still accepted by the active signed policy, switches
`tvc app set-live-deploy` back to `$previous_id`, and re-runs the live
post-cutover verification gate.

---

## Devnet Flow

Devnet uses one lightweight command (`stage -> approve -> provision -> wait READY -> promote -> live verification`) with no PRs and no committed release files:

```sh
cargo xtask devnet --commit "$commit" [--operator-id "$op1" --operator-id "$op2"] \
  [--endpoint "https://devnet.helius-rpc.com" --api-key-env SPR_E2E_API_KEY]
```

When `--operator-id` is omitted, `devnet` automatically uses the first
`quorumThreshold` Turnkey-hosted operators from
[release.json](../decryption-service/deploy/release.json), approves the
manifest, and provisions their hosted Quorum shares before waiting for `READY`.

When `--endpoint` (or `SPR_E2E_ENDPOINT`) and its API key env var are set
alongside a devnet policy pin, `devnet` also runs the synthetic `PublicKeys` +
`Decrypt` round-trip (`hosted_operations`) against the hosted devnet endpoint.

---

## Dynamic Signed Release Policy Ceremony

Run only for Day-0 bootstrap, scheduled renewal before `expiresAtMs`, emergency
`minimumManifestNonce` revocation, zero-downtime QOS PCR transitions, or
operator `manifestSet` rotation.

### 1. Propose

```sh
cargo xtask policy propose --network mainnet \
  [--minimum-manifest-nonce N] \
  [--revocation-epoch E] \
  [--valid-days 30] \
  [--extra-qos-pcrs next-qos-pcrs.json] \
  [--previous-policy current-mainnet.json] \
  --out policy-proposal.json
```

Verifies live attestation over `POST /v1/decryption/operations` (App Proof,
self-served `ManifestV2`, and AWS Nitro Boot Proof) on the live enclave,
checks `MainnetTrust` bounds and strict monotonicity against the previous
policy, and emits `policy-proposal.json` with the canonical signing digest.

(For devnet Day-0 or PCR refresh, add `--devnet-sign` to sign with a one-time
devnet authority and write `client/sdk/releases/devnet.json`.)

### 2. Offline Authority Signing (threshold `>= 2`)

Each Release Authority independently verifies `policy-proposal.json` and signs
offline with their hardware/KMS signer or via `policy sign` (reading the 32-byte
hex P-256 private scalar from an env var or file, never CLI argv):

```sh
cargo xtask policy sign policy-proposal.json \
  --key-id release-1 \
  --secret-key-env RELEASE_AUTHORITY_1_KEY \
  --out release-1.sig.json
```

External HSM/KMS signers may produce minimal `{ "keyId": "...", "signature": "<64-byte-lower-hex-low-s>" }` JSON fragments directly.

### 3. Assemble & Publish to Static HTTPS CDN

```sh
cargo xtask policy assemble policy-proposal.json release-1.sig.json release-2.sig.json \
  [--previous-policy current-mainnet.json] \
  --verify-live \
  --out mainnet-policy.json \
  [--write-bundled-fallback]
```

- Verifies proposal digest, fragment bindings, distinct threshold signatures,
  `MainnetTrust` bounds, strict monotonicity, and (with `--verify-live`) live
  enclave compatibility.
- Upload `mainnet-policy.json` to the static public HTTPS policy CDN
  (`https://d3gbdb0egjwcw9.cloudfront.net/decryption-policy/mainnet.json`, backed
  by `s3://zolana-proving-keys/decryption-policy/` in `helius-labs/zolana-infra`):

  ```sh
  aws s3 cp mainnet-policy.json s3://zolana-proving-keys/decryption-policy/mainnet.json \
    --content-type application/json \
    --cache-control "public, max-age=300"
  ```

  For urgent revocations, pass `--cache-control "no-cache"` (CloudFront's
  `zolana-decryption-policy` cache policy uses `min_ttl = 0` and respects origin
  `Cache-Control`).
- Pass `--write-bundled-fallback` when also archiving the signed policy into
  `client/sdk/releases/mainnet.json` for future SDK releases.

### 4. Verify & Monitor Expiry

```sh
cargo xtask policy verify mainnet-policy.json --network mainnet \
  [--previous-policy previous-mainnet.json] \
  [--verify-live]
```

Reports remaining lifetime and warning/critical status (`< 14d` warning,
`< 7d` critical).

---

## Zero-Downtime QOS Runtime Upgrade

1. Run `policy propose --network mainnet --extra-qos-pcrs new-qos-pcrs.json`,
   sign, assemble, and upload the 2-PCR transition policy to the policy CDN.
2. Wait at least one cache TTL (clients also reactively refresh on PCR mismatch).
3. Update `qosVersion` and `qosIdentityPcrs` in
   [release.json](../decryption-service/deploy/release.json), then run `stage`,
   `review`, and `promote` for the new QOS deployment.
4. Once stable, run `policy propose --network mainnet` (without
   `--extra-qos-pcrs`), sign, assemble, and upload the steady-state 1-PCR policy.

---

## Timeouts & Limits

- Turnkey API queries (`get_tvc_deployment`) forbid redirects, cap responses at
  4 MiB, and time out after 60 seconds.
- Live attestation checks (`POST /v1/decryption/operations`) enforce HTTPS,
  forbid redirects, and bound response sizes and timeouts via `spr-decryption-client`.
- Subprocess release checks (`gh attestation verify`, `tvc app list`,
  `tvc deploy get-status`) are capped at 4 MiB output and killed and reaped
  after 60 seconds.
- Interactive `tvc deploy approve` and `--reproduce` local Docker builds inherit
  stdio without the 60-second check cap.

---

## Module layout

- `src/main.rs` & `src/cli.rs` — Clap CLI definition, input validation, path resolution, and command dispatch.
- `src/config.rs` — Declarative `release.json` / `*.app.json` loading, `ReleaseContext`, and JSON/hex helpers.
- `src/deploy/` — OCI image & SLSA provenance (`image.rs`), Turnkey `tvc` CLI state machine (`tvc.rs`), `ManifestV2` + live enclave verification (`manifest.rs`), and `stage`/`review`/`promote`/`rollback`/`devnet` commands (`commands.rs`).
- `src/policy/` — Policy file loading & compatibility gates (`store.rs`), offline proposal/signing/assembly/expiry (`ceremony.rs`), and `policy` commands (`commands.rs`).
- `src/tools.rs` — Bounded, timeout-reaped subprocess runners and pure-Rust P-256 `X-Stamp` Turnkey API queries.
