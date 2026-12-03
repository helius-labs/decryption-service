# Deployment Design

[Protocol spec](spec.md) · [Operator runbook](../xtask/README.md) · [Wire encodings](../wire/README.md) · [Test invariants](../tests/README.md)

## Trust boundaries

```mermaid
flowchart TB
  CI["GitHub Actions (untrusted builder)<br/>Builds OCI image + SLSA provenance<br/>Zero Turnkey secrets"]
  GHCR["GHCR (public)<br/>Immutable @sha256 image"]
  Ops["Operators (local CLI + Turnkey-hosted operators)<br/>Verify provenance / reproducible hash + ManifestV2<br/>Approve manifest, provision hosted shares, promote"]
  Auth["Release Authorities (offline / hardware keys)<br/>Sign ReleasePolicy (threshold >= 2)"]
  CDN["Static Public CDN (S3 + CloudFront)<br/>Serves signed ReleasePolicy JSON<br/>Zero Gatekeeper changes"]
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

Core invariants:

1. **CI is untrusted.** GitHub Actions holds no Turnkey write credentials, operator keys, Quorum shares, or Release Authority keys.
2. **Operators verify locally before approving.** Each operator runs `cargo xtask` locally to check SLSA provenance (and optionally reproduce `/tvc_app`), verify `ManifestV2` invariants, and diff against the live deployment before approving.
3. **Turnkey-hosted threshold custody.** Operator identities (`tvc operator create --kind hosted`) and Shamir-split Quorum shares (`tvc keys create-quorum-key --threshold T`) live inside Turnkey HSM/enclave custody. Mainnet enforces `manifestSet.threshold >= 2` and `shareSet.threshold >= 2` across distinct Turnkey wallets with Turnkey consensus policies.
4. **CDN and edge proxy are untrusted for identity.** The static CDN serves public signed `ReleasePolicy` JSON, and the edge proxy relays encrypted operations + Boot Proofs; wallets verify all signatures, PCRs, manifest approvals, and policy bounds offline against `MainnetTrust`.
5. **One Turnkey app per network.** Static upstream origins for `devnet` and `mainnet` avoid edge-proxy URL cutovers during routine upgrades.

See [Lifecycle separation](spec.md#lifecycle-separation) for how image builds, enclave upgrades, policy ceremonies, and trust-root rotations are decoupled.

## Single reproducible enclave artifact

- **Network-agnostic binary.** `--network devnet|mainnet` is a measured `ManifestV2` launch argument (`pivot.args`) alongside `--security-domain-id`, `--release-id`, `--quorum-key-id`, and `--quorum-key-epoch`. Every commit on `main` builds one `linux/amd64` static musl OCI image (`@sha256:...`) and one `/tvc_app` SHA-256; the exact binary verified live on devnet is promoted to mainnet.
- **Deterministic build.** `decryption-service/Dockerfile` pins base-image digests, Rust toolchain, `--locked`, `SOURCE_DATE_EPOCH`, and `--remap-path-prefix` so local rebuilds (`--reproduce`) produce the identical `/tvc_app` SHA-256.
- **Zero-cache SLSA provenance.** `.github/workflows/publish-enclave-image.yml` builds without GitHub build cache or embedded OCI attestations (required by Turnkey's puller), pushes to `ghcr.io/helius-labs/decryption-service:<12-char-sha>@sha256:<digest>`, and publishes a GitHub SLSA v1 provenance attestation (`actions/attest`) bound to `refs/heads/main` and the 40-hex commit SHA.

## App bootstrap and upgrade gates

### One-time Turnkey app bootstrap (per network)

1. Create `N` hosted operators (2-of-3 recommended): `tvc operator create --kind hosted --name decryption-service-<network>-operator-<i> --wallet-name decryption-service-<network>-operator-<i>`. On mainnet, attach separate Turnkey organization consensus policies to each operator wallet.
2. Create the hosted threshold Quorum key: `tvc keys create-quorum-key --threshold 2 --operator-ids <op1>,<op2>,<op3>`.
3. Wire those `existingOperatorIds` into `manifestSetParams` and `shareSetParams` (`threshold: 2`, `enableEgress: false`, `dangerousEnableDebugModeDeployments: false`) in `decryption-service/deploy/<network>/decryption-service-<network>.app.json`, and run `tvc app create --config-file ...`.
4. Record `appId`, `endpoint`, `securityDomainId`, `quorumKeyId`, `quorumThreshold`, and `hostedOperators` in `decryption-service/deploy/release.json`.

### Production invariants enforced at stage, review, promote, and rollback

Every mainnet `ManifestV2` verified by `cargo xtask` must satisfy:

- `app_id`, `organization_id`, and `qos_version` match `decryption-service/deploy/release.json`,
- `debug_mode == false`, `delete == false`, and `manifest.pivot.env.is_empty()`,
- `manifest.pivot.args` matches declarative launch args verbatim,
- `manifest.pivot.hash == expected_pivot_digest` (verified against SLSA provenance and optionally `--reproduce`),
- `manifest.namespace.quorum_key == pinned_mainnet_quorum_public_key`,
- `manifest.manifest_set.threshold >= 2` and `manifest.share_set.threshold >= 2`,
- `manifest.namespace.nonce >= current_live_nonce` and `>= active_policy.minimum_manifest_nonce`.

Live cutover (`promote` / `rollback`) confirms `READY` status and active-policy compatibility before calling `tvc app set-live-deploy`, then posts an encrypted `PublicKeys` check directly to `POST /v1/decryption/operations` and verifies the App Proof, decrypted response, self-served `ManifestV2`, and AWS Nitro Boot Proof matching the promoted manifest digest.

Devnet uses the same non-debug QOS attestation path in one command (`cargo xtask devnet`) followed by live verification and synthetic `PublicKeys` + `Decrypt` checks. Neither devnet nor mainnet upgrades open PRs or commit release files to git. See [xtask/README.md](../xtask/README.md) for all commands.

## Dynamic signed release policy

`MainnetTrust` (`client/sdk/trust/mainnet.json`, compiled into both SDKs) pins the immutable trust root (`network`, `securityDomainId`, `quorumPublicKey`, `turnkeyTrustRootId`, `releaseAuthorities`, and `maximumPolicyLifetimeMs` of 14–30 days). Each SDK also bundles a verified fallback `SignedReleasePolicy` (`client/sdk/releases/mainnet.json`).

Short-lived signed policies are hosted as public HTTPS JSON on the proving-keys CloudFront distribution (`s3://zolana-proving-keys/decryption-policy/` in `helius-labs/zolana-infra`), requiring zero Gatekeeper or router changes:

- Devnet: `https://d3gbdb0egjwcw9.cloudfront.net/decryption-policy/devnet.json`
- Mainnet: `https://d3gbdb0egjwcw9.cloudfront.net/decryption-policy/mainnet.json`

Served with `Content-Type: application/json`, `ETag`, CORS `*`, `Cross-Origin-Resource-Policy: cross-origin`, `Cache-Control: public, max-age=300` (or `no-cache` for urgent revocations), and no API key (SDKs never send `x-api-key` to the policy CDN). See [Client verification](spec.md#client-verification) for exact offline verification, monotonicity, expiry, and reactive refresh rules.

### Threat model

| Threat | Mitigation |
| --- | --- |
| Compromised CDN, bucket, or MITM serves forged policy | Rejected offline: requires `>= 2` valid low-S P-256 signatures from pinned `releaseAuthorities` in `MainnetTrust`. |
| Adversarial CDN or MITM replays an old policy to bypass a `minimumManifestNonce` revocation | Bounded by `maximumPolicyLifetimeMs` (14–30 days), local monotonicity against bundled/seen policy, and shutting down the revoked Turnkey deployment. |
| Single compromised Release Authority key | Cannot mint a valid policy alone (`threshold >= 2` distinct keys required). |
| Compromised CI builder or Turnkey deploy API key | Cannot approve a `ManifestV2`, forward Quorum shares, or sign a `ReleasePolicy`. |
| Missed policy renewal | Monitoring alerts at `< 14d` and `< 7d`; renewal requires one ceremony (`cargo xtask policy`) and a static JSON upload with zero edge-proxy or SDK release. |

## Zero-downtime QOS runtime upgrade

1. **Publish transition policy:** Sign and upload a `ReleasePolicy` with `allowedQosIdentityPcrs: [old_pcrs, new_pcrs]`. Wait at least one cache TTL (clients also reactively refresh on PCR mismatch).
2. **Stage, review, and promote enclave:** Update `qosVersion` / `qosIdentityPcrs` in `release.json`, stage and approve the new QOS deployment, and run `promote`. Both old and new replicas verify during cutover.
3. **Retire old PCRs:** Sign and upload the steady-state policy with `allowedQosIdentityPcrs: [new_pcrs]`.

## Disaster recovery and rotation

- **Quorum key restore:** Rehearse provisioning the Turnkey-hosted Quorum key onto a fresh deployment and verify a previously encrypted UTXO still claims and sweeps.
- **Operator (`manifestSet`) rotation:** Two-step transition — first publish a policy adding the new operator key, approve and promote a manifest with the updated set, then publish a follow-up policy removing the retired key.
- **Emergency binary revocation:** Replace or shut down the affected Turnkey deployment immediately, then publish a signed policy raising `minimumManifestNonce` above the revoked manifest's nonce.
- **Emergency authority / epoch revocation:** Bump `minimumRevocationEpoch` in `MainnetTrust` and publish an SDK release to rotate the Release Authority set or invalidate all prior policies.
- **Quorum key rotation:** Changes derived viewing keys for all addresses; keep the previous enclave service running while recipients sweep existing UTXOs.
