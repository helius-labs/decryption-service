# Deployment Design

[Protocol spec](spec.md) · [Operator runbook](../xtask/README.md) · [Wire encodings](../wire/README.md) · [Test invariants](../tests/README.md)

## Trust boundaries

```mermaid
flowchart TB
  CI["GitHub Actions (untrusted builder)<br/>Builds OCI image + SLSA provenance<br/>Zero Turnkey secrets"]
  GHCR["GHCR (public)<br/>Immutable @sha256 image"]
  Ops["Operators (local CLI + Turnkey-hosted operators)<br/>Verify provenance / reproducible hash + ManifestV2<br/>Approve manifest, provision hosted shares, promote"]
  TVC["Turnkey TVC (one app per network)<br/>Hosts Nitro enclave replicas<br/>Self-serves Boot Proof via /dev/nsm"]
  Edge["Helius Edge Proxy (Gatekeeper)<br/>Authenticates API keys, meters, forwards /v1/decryption/operations"]
  SDK["Wallet SDK (Rust / TS)<br/>Pins NetworkTrust (operator set, namespace, Quorum key, request key)<br/>Verifies manifest approvals, Boot Proof, App Proof"]

  CI --> GHCR
  GHCR --> TVC
  GHCR -. verified by .-> Ops
  Ops -->|stage / approve / provision / promote| TVC
  TVC --> Edge
  Edge --> SDK
```

Core invariants:

1. **CI is untrusted.** GitHub Actions holds no Turnkey write credentials, operator keys, or Quorum shares.
2. **Operators verify locally before approving.** Each operator runs `cargo xtask review` to check provenance, the `ManifestV2` invariants below, and the diff against the live deployment.
3. **Turnkey-hosted threshold custody.** Operator identities (`tvc operator create --kind hosted`) and Shamir-split Quorum shares (`tvc keys create-quorum-key --threshold T`) live inside Turnkey HSM/enclave custody. Mainnet enforces `manifestSet.threshold >= 2` and `shareSet.threshold >= 2` across distinct Turnkey wallets with Turnkey consensus policies.
4. **The edge proxy is untrusted for identity.** It relays encrypted operations and Boot Proofs; wallets verify the manifest approvals, the Nitro attestation, and the App Proof offline against the `NetworkTrust` compiled into the SDK (`wire/trust/<network>.json`).
5. **One Turnkey app per network.** Static upstream origins for `devnet` and `mainnet` avoid edge-proxy URL cutovers during routine upgrades.

See [Release tracks](spec.md#release-tracks) for which changes need an SDK release.

## Single reproducible enclave artifact

- **Network-agnostic binary.** `--network devnet|mainnet` is a measured `ManifestV2` launch argument (`pivot.args`) alongside `--security-domain-id` and `--release-id`, followed by `--request-key-hash` once the network is pinned. Every commit on `main` builds one `linux/amd64` static musl OCI image (`@sha256:...`) and one `/tvc_app` SHA-256; the exact binary verified live on devnet is promoted to mainnet.
- **Deterministic build.** `decryption-service/Dockerfile` pins base-image digests, Rust toolchain, `--locked`, `SOURCE_DATE_EPOCH`, and `--remap-path-prefix` so local rebuilds (`--reproduce`) produce the identical `/tvc_app` SHA-256.
- **Zero-cache SLSA provenance.** `.github/workflows/publish-enclave-image.yml` builds without GitHub build cache or embedded OCI attestations (required by Turnkey's puller), pushes to `ghcr.io/helius-labs/decryption-service:<12-char-sha>@sha256:<digest>`, and publishes a GitHub SLSA v1 provenance attestation (`actions/attest`) bound to `refs/heads/main` and the 40-hex commit SHA.

## App bootstrap and upgrade gates

### One-time Turnkey app bootstrap (per network)

1. Create `N` hosted operators (2-of-3 recommended): `tvc operator create --kind hosted --name decryption-service-<network>-operator-<i> --wallet-name decryption-service-<network>-operator-<i>`. On mainnet, attach separate Turnkey organization consensus policies to each operator wallet.
2. Create the hosted threshold Quorum key: `tvc keys create-quorum-key --threshold 2 --operator-ids <op1>,<op2>,<op3>`.
3. Wire those `existingOperatorIds` into `manifestSetParams` and `shareSetParams` (`threshold: 2`, `enableEgress: false`, `dangerousEnableDebugModeDeployments: false`) in `decryption-service/deploy/<network>/decryption-service-<network>.app.json`, and run `tvc app create --config-file ...`.
4. Record `appId`, `endpoint`, `securityDomainId`, `quorumThreshold`, and `hostedOperators` in `decryption-service/deploy/release.json`. Optionally set `replicas`, the number of enclave replicas a deployment requests: devnet runs 1, mainnet needs at least 2, and Turnkey's default applies when it is absent. The count is fixed per deployment, so changing it means deploying again.
5. After the first deployment is approved and live, run `cargo xtask trust <network> --deploy-id <id>` to write `wire/trust/<network>.json`, and release the SDKs. The command requires the deployment to be `READY` and its manifest set to match `release.json` (threshold `quorumThreshold`, aliases the `hostedOperators` names). It takes the request key from the live replica, verified against that deployment's manifest. A network's file is `null` until then, so its clients fail closed with `TrustNotPinned`.

### Invariants enforced by the release commands

`stage`, `review`, and `promote` each verify the deployment's `ManifestV2` as fetched from Turnkey:

- `app_id` and `qos_version` match `decryption-service/deploy/release.json`, and `organization_id` is the operator's Turnkey organization,
- `debug_mode == false`, `delete == false`, and `manifest.pivot.env.is_empty()`,
- `manifest.pivot.args` matches the declarative launch args verbatim, except that `--request-key-hash` is optional,
- the image is a `@sha256:` reference in the configured repository,
- `manifest.namespace.quorum_key` equals the Quorum public key in the network's `.app.json`,
- on mainnet, `manifest.manifest_set.threshold >= 2` and `manifest.share_set.threshold >= 2`.

`stage` and `review` also require the image tag to name the reviewed commit and `manifest.pivot.hash` to equal the `/tvc_app` SHA-256 measured from the published image (SLSA-verified on mainnet, optionally rebuilt with `--reproduce`). `review` requires `manifest.namespace.nonce >= current_live_nonce`. `promote` also requires the manifest's namespace, `manifestSet`, and Quorum key to equal the network's `NetworkTrust`, and `--request-key-hash` to be the hash of its request key, so a deployment that shipped clients would refuse never goes live; `stage` and `review` only warn, because a rotation must stage the new deployment before `trust` can pin it. After cutover they verify the live enclave against `NetworkTrust` and require its manifest hash to be the target's. Both checks are skipped with a note while the network has no trust file.

A push to `main` that changes the enclave deploys it to devnet from CI; mainnet upgrades are always run by operators. Neither devnet nor mainnet upgrades open PRs or commit release files. The commands are in [xtask/README.md](../xtask/README.md).

## Enclave HTTP server and ingress

The enclave runs its own `hyper` HTTP/1 server (`decryption-service/src/http/mod.rs`), so these limits are ours to keep in step with the Turnkey ingress in front of it:

| Setting | Value | Why |
| --- | --- | --- |
| Protocol | HTTP/1 only | Turnkey public ingress does not support HTTP/2. |
| Keep-alive | off (`Connection: close`) | `hyper` closes a connection that sends no request headers for `30 s`, idle keep-alive connections included. Turnkey does not publish the ingress idle timeout, and an ingress that reuses a connection the enclave has just closed returns `502`. |
| Header read timeout | `30 s` | Bounds connections that never send a request. |
| Body read timeout | `60 s` | A stalled upload returns `400` and releases its in-flight permit. |
| Connection lifetime | `120 s` | A peer that never reads its response cannot keep it in memory. |
| Graceful drain | `10 s` | In-flight requests finish on `SIGTERM` before a replica stops. |

Keep-alive can be turned back on once Turnkey confirms the ingress idle timeout: set the header read timeout above it, since the side that closes idle connections first must be the ingress.

## Upgrades, recovery and rotation

- **Enclave or QOS runtime upgrade:** Approve and promote the new deployment. Clients take PCR0–3 from the approved manifest, so a new QOS image needs no client change.
- **Quorum key restore:** Rehearse provisioning the Turnkey-hosted Quorum key onto a fresh deployment and verify a previously encrypted UTXO still claims and sweeps.
- **Operator (`manifestSet`) rotation:** Needs a new trust file and an SDK release. Update `hostedOperators` and `quorumThreshold` in `release.json` first, or `trust` refuses. Old clients refuse the new set and new clients refuse the old one, so cut over the deployment when the new SDKs are out.
- **Emergency binary revocation:** Shut the affected Turnkey deployment down and do not provision it again. Clients cannot refuse an approved build on their own; a hard cut needs a Quorum key rotation.
- **Quorum key rotation:** Changes the request key and the derived keys of all addresses, and needs a new trust file; keep the previous enclave service running while recipients sweep existing UTXOs.
