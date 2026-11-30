# Self-Hosted QuorumOS (`qos-host`) Operator Runbook

This document covers operating `spr-tvc-decryption-service` on Helius-managed AWS
Nitro Enclaves running deterministic `tkhq/qos` (`v0.16.3`) without any runtime
dependency on Turnkey's hosted TVC control plane.

Unmodified Rust (`spr-tvc-client`) and TypeScript (`@heliuslabs/spr-decryption-service`)
SDKs verify the enclave fleet against **real AWS Nitro Root G1** (`PCR0–3`, `PCR17`,
`ManifestSet` approvals, and `AppProof`) with zero client changes.

---

## Architecture & Trust Boundaries

Each Nitro EC2 host runs `spr-qos-hostd` alongside a production-mode (`Flags: NONE`,
no `--debug-mode`) `tkhq/qos` Nitro Enclave (`CID 16`):

| Listener | Default Port | Exposed To | Purpose |
|---|---|---|---|
| **App data plane** (`app_proxy`) | `:3000` | Internal ALB (`tvc-gateway` SG) | Async HTTP/1.1 reverse proxy over `AF_VSOCK` `16:3000`. Gates `/health` (`503` until verified Boot Proof is cached AND enclave app `/health` returns `200`). |
| **Read-only Boot Proof plane** | `:3001` | Internal ALB (`tvc-gateway` SG) | Authenticated (`Authorization` header, constant-time) `GET /internal/boot-proof[/{ephemeral_key_hex}]`. Verifies `LiveAttestationDocResponse` against real AWS Nitro Root G1 before caching. **Never** exposes control operations. |
| **Internal control plane** | `:3002` | Fleet SG-self + SSM bastion only | Authenticated (`Authorization` header, constant-time) `GET /control/status` and `POST /control/message` (`BootStandard`, `Provision`, `BootKeyForward`, `ExportKey`, `InjectKey`). |

### Critical IAM Invariant (`PCR3`)

AWS Nitro sets `PCR3 = SHA384(0^48 || iam_role_arn)`.

- Every Nitro host across all AZs (and multi-region DR) **must share one single
  global IAM role** (e.g., `arn:aws:iam::<account>:role/zolnet-<env>-qos-host`)
  so `PCR3` is identical across the fleet and `ExportKey` succeeds cross-AZ.
- That IAM role requires **zero KMS permissions** — only CloudWatch Logs,
  EC2 instance discovery (scoped to VPC + host SG + `QosFleet` tag),
  Secrets Manager read for the two fleet bearer tokens, and read-only access to
  the immutable artifact S3 bucket (`enable_ssm` is `false` by default and
  opt-in for break-glass debugging only).
- **Never delete/recreate or rename the role** without a planned `ReleasePolicy`
  `allowed_qos_identity_pcrs` transition (`PR #84`).

---

## 1. Split-Custody Operator Ceremony (Initial Setup)

No single host should hold multiple operator private keys or Shamir shares in
production.

### Step 1A — Each operator generates their own P-256 keypair

On each operator's own machine (or air-gapped signing workstation):

```bash
spr-qos-ops operator-keygen \
  --alias helius-op-1 \
  --out-private ~/qos-keys/op-1.priv.json \
  --out-public  ~/qos-keys/op-1.pub.json
```

Operators share **only** `op-*.pub.json` with the build coordinator.

### Step 1B — Build reproducible artifacts & unsigned `ManifestV2`

1. Build deterministic `tkhq/qos` `nitro.eif` and record `PCR0`, `PCR1`, `PCR2`
   from `nitro-cli describe-eif --eif-path nitro.eif`.
2. Build deterministic `/tvc_app` via `just image-reproducible` (`decryption-service/Dockerfile`).
3. Build the unsigned `ManifestV2`:

```bash
spr-qos-ops build-manifest \
  --pivot ./tvc_app \
  --pcr0 "$PCR0" --pcr1 "$PCR1" --pcr2 "$PCR2" \
  --iam-role-arn "$QOS_HOST_ROLE_ARN" \
  --quorum-public-key "$QUORUM_PUBLIC_KEY_HEX" \
  --operator-pub op-1.pub.json --operator-pub op-2.pub.json --operator-pub op-3.pub.json \
  --threshold 2 \
  --namespace spr-decryption-mainnet \
  --nonce 1 \
  --network mainnet \
  --release-id spr-mainnet-v1 \
  --security-domain-id "$SECURITY_DOMAIN_ID" \
  --quorum-key-id spr-self-hosted-quorum-v1 \
  --quorum-key-epoch 1 \
  --out manifest-v1.unsigned.json
```

### Step 1C — Independent k-of-n manifest approvals

Each operator independently verifies `pivot_sha256`, `PCR0–3`, `nonce`, and
launch args, then signs **only** their own approval:

```bash
spr-qos-ops sign-manifest-approval \
  --manifest manifest-v1.unsigned.json \
  --operator-key ~/qos-keys/op-1.priv.json \
  --out-approval approval-op-1.json
```

Assemble and verify the envelope:

```bash
spr-qos-ops assemble-manifest \
  --manifest manifest-v1.unsigned.json \
  --approval approval-op-1.json \
  --approval approval-op-2.json \
  --out-envelope manifest-v1.envelope.json
```

---

## 2. Cold Boot & Disaster Recovery (Full Fleet Wipe)

Required only for initial cluster genesis or if **all** live replicas are lost
simultaneously (alerted immediately when `HealthyHostCount < 2`):

1. **Boot Seed Replica (Node 1)** and capture its verified AWS Nitro Root G1
   setup attestation:
   ```bash
   spr-qos-ops boot-standard \
     --control-url http://<node1-ip>:3002 \
     --envelope manifest-v1.envelope.json \
     --pivot ./tvc_app \
     --out-setup-attestation setup-attestation.json
   ```
2. **Each of `k` operators independently** verifies `setup-attestation.json`
   against AWS Nitro Root G1 + `manifest-v1.envelope.json`, encrypts only their
   own Shamir share, and submits it:
   ```bash
   spr-qos-ops provision-share \
     --control-url http://<node1-ip>:3002 \
     --envelope manifest-v1.envelope.json \
     --setup-attestation setup-attestation.json \
     --operator-key ~/qos-keys/op-1.priv.json \
     --share ~/qos-keys/share-op-1.json
   ```
   Once the `k`-th share is accepted (`reconstructed=true`), Node 1 enters
   `QuorumKeyProvisioned`, caches its verified `WireBootProof`, and flips
   `/health` to `200 OK`.
3. **Remaining replicas join automatically** via `spr-qos-hostd auto-join`
   (`systemd` `zolana-qos-auto-join.service`) using zero Shamir shares.

---

## 3. Zero-Downtime Rolling Upgrades (`v1 → v2`) & Scale-Out

1. Build new `tvc_app` `v2`, assemble `manifest-v2.envelope.json` with
   `nonce = previous_nonce + 1` (signed by `k`-of-`n` operators).
2. Publish `tvc_app` `v2` + `manifest-v2.envelope.json` to the versioned S3
   artifact prefix and roll the ASG (`min_healthy_percentage = 100`, keeping
   all existing `v1` peers online until `v2` replacements finish auto-join and
   pass `/health`).
3. Each new `v2` instance runs `spr-qos-hostd auto-join`:
   - Verifies `sha256(tvc_app_v2)` against `manifest-v2.envelope.json`.
   - Sends `BootKeyForwardRequest` locally and verifies its real AWS Nitro Root G1 setup attestation.
   - Requests `ExportKeyRequest` from a live `v1` peer (the live enclave itself verifies the `v2` target's Nitro attestation, `PCR0–3`, 2-of-3 approvals, and `nonce=2 > 1`).
   - Calls `InjectKeyRequest`, caches its verified `WireBootProof`, and enters the ALB target group (`GET /health → 200`).
4. Once `v2` is fully rolled out, publish a new `SignedReleasePolicy` raising
   `minimum_manifest_nonce` to `2` to prevent rollback to `v1`.
