# `cargo xtask` operator CLI

Command reference for enclave releases and release-policy ceremonies. The
trust model, app bootstrap, the invariants each command enforces, and disaster
recovery are in [docs/deployment.md](../docs/deployment.md).

## Prerequisites

- `tvc`, logged in (`tvc login`), or `TVC_ORG_ID`, `TVC_API_KEY_PUBLIC`, and
  `TVC_API_KEY_PRIVATE` set (all three or none).
- Docker, to measure `/tvc_app` and for `--reproduce`.
- `gh`, to verify SLSA provenance on mainnet.

Apps, endpoints, hosted operators, and `quorumThreshold` come from
[release.json](../decryption-service/deploy/release.json). `--operator-id`
takes an operator UUID or its `name` from that file. No command writes release
files to git.

## Enclave upgrade

### `stage`

```sh
cargo xtask stage --network mainnet --commit "$commit" [--reproduce] [--image "$ref"] [--deploy-id "$id"]
```

- Resolves the image for the 40-hex `--commit` to `<repo>:<sha12>@sha256:<digest>`
  by pulling the commit tag. `--image` supplies the reference instead.
- On mainnet, verifies GitHub SLSA v1 provenance for that digest, bound to
  `refs/heads/main` and `--commit`.
- Measures the `/tvc_app` SHA-256 in a container without network. `--reproduce`
  also rebuilds from a clean export of `--commit` and requires the same hash.
- Runs `tvc deploy create` on the existing app (live traffic is untouched),
  verifies the returned `ManifestV2`, and prints `deploy_id=<id>`.
  `--deploy-id` verifies an existing candidate instead of creating one.

### `review`

```sh
cargo xtask review --network mainnet --deploy-id "$id" --commit "$commit" [--reproduce] [--image "$ref"] [--policy "$policy_json"]
```

Each operator runs this independently. It repeats the image, provenance, and
`ManifestV2` checks of `stage` against the deployment fetched from Turnkey,
checks the manifest nonce against the live deployment and the active policy,
prints a diff against the live deployment, and reports whether the active
policy already accepts the candidate.

Add one or both of these with `--operator-id` to act after the diff:

```sh
cargo xtask review ... --approve --operator-id "$operator"    # tvc deploy approve
cargo xtask review ... --provision --operator-id "$operator"  # tvc deploy provision
```

Both ask you to type `approve <deploy_id>` first. `--yes` skips the prompt and
is rejected on mainnet. Provision once approvals reach `quorumThreshold`.

### `promote`

```sh
cargo xtask promote --network mainnet --deploy-id "$id" [--policy "$policy_json"] [--allow-bootstrap]
```

Run once `tvc deploy get-status --deploy-id "$id"` reports `READY`.

- Prints the current live deployment ID, which is the rollback target.
- Requires `READY`, re-verifies the `ManifestV2`, and requires the active
  signed policy (`--policy`, default `client/sdk/releases/<network>.json`) to
  accept the deployment. Mainnet fails without a policy unless
  `--allow-bootstrap` is passed (Day-0, before the first ceremony).
- Runs `tvc app set-live-deploy`, unless `$id` is already live.
- Sends an encrypted `PublicKeys` request to the app endpoint and verifies the
  App Proof, the decrypted result, the served `ManifestV2`, and the Nitro Boot
  Proof against `$id`'s manifest digest, retrying for 30 seconds. On failure it
  prints the `rollback` command.

### `rollback`

```sh
cargo xtask rollback --network mainnet --deploy-id "$previous_id" [--policy "$policy_json"]
```

Requires `$previous_id` to be `READY` and accepted by the active signed policy,
sets it live, and runs the same live verification as `promote`.

### `devnet`

```sh
cargo xtask devnet --commit "$commit" [--operator-id "$op1" --operator-id "$op2"] \
  [--reproduce] [--image "$ref"] [--deploy-id "$id"] [--policy "$pin_json"] [--endpoint "https://devnet.helius-rpc.com"]
```

Stages, approves, provisions, waits up to 5 minutes for `READY`, promotes, and
verifies live, in one command. Without `--operator-id` it uses the first
`quorumThreshold` operators from `release.json`. If it times out, re-run with
`--deploy-id` to resume.

With `--endpoint` (or `SPR_E2E_ENDPOINT`) it then runs the `hosted_operations`
`PublicKeys` + `Decrypt` round-trip against that endpoint. This needs
`SPR_E2E_API_KEY` and a devnet policy pin (`--policy`, default
`client/sdk/releases/devnet.json`).

## Release policy ceremony

Needed for Day-0 bootstrap, renewal before `expiresAtMs`, raising
`minimumManifestNonce`, a QOS PCR transition, or `manifestSet` rotation.

### `policy propose`

```sh
cargo xtask policy propose --network mainnet \
  [--minimum-manifest-nonce N] [--revocation-epoch E] [--valid-days D] \
  [--extra-qos-pcrs next-qos-pcrs.json] [--previous-policy current-mainnet.json] \
  [--out policy-proposal.json]
```

Verifies the live enclave as `promote` does, builds a policy from the live
deployment and `release.json`, checks `MainnetTrust` bounds and monotonicity
against the previous policy (`--previous-policy`, default the bundled one), and
writes the policy with its signing digest. Unset floors default to the previous
policy's; `--valid-days` defaults to the trust root's maximum lifetime
(`policyValidityDays` from `release.json` on devnet).

On devnet, `--devnet-sign` signs with a one-time authority key and writes a
release pin to `client/sdk/releases/devnet.json` instead.

### `policy sign`

```sh
cargo xtask policy sign policy-proposal.json --key-id release-1 \
  (--secret-key-env RELEASE_AUTHORITY_1_KEY | --secret-key-file key.hex) [--out release-1.sig.json]
```

Each Release Authority checks the proposal and signs its digest offline. The
key is a 32-byte hex P-256 scalar read from an env var or a file, never from
argv. An HSM or KMS signer can instead produce the fragment directly:
`{ "keyId": "...", "signature": "<64-byte lower-hex low-S>" }`.

### `policy assemble`

```sh
cargo xtask policy assemble policy-proposal.json release-1.sig.json release-2.sig.json \
  [--previous-policy current-mainnet.json] [--verify-live] [--out mainnet-policy.json] [--write-bundled-fallback]
```

Mainnet only. Verifies the proposal digest, fragment bindings, the signature
threshold, `MainnetTrust` bounds, and monotonicity. `--verify-live` also checks
the live enclave against the policy. `--write-bundled-fallback` also writes
`client/sdk/releases/mainnet.json` for the next SDK release.

It prints the upload command for the policy CDN
([URLs and headers](../docs/deployment.md#dynamic-signed-release-policy)):

```sh
aws s3 cp mainnet-policy.json s3://zolana-proving-keys/decryption-policy/mainnet.json \
  --content-type application/json --cache-control "public, max-age=300"
```

For an urgent revocation use `--cache-control "no-cache"`.

### `policy verify`

```sh
cargo xtask policy verify mainnet-policy.json --network mainnet [--previous-policy previous.json] [--verify-live]
```

Verifies a signed policy (a release pin on devnet) and reports its remaining
lifetime: warning under 14 days, critical under 7.

## Zero-downtime QOS runtime upgrade

1. `policy propose --network mainnet --extra-qos-pcrs new-qos-pcrs.json`, sign,
   assemble, and upload the two-PCR transition policy.
2. Wait at least one client cache TTL (5 minutes).
3. Update `qosVersion` and `qosIdentityPcrs` in `release.json`, then `stage`,
   `review`, and `promote` the new deployment.
4. Once stable, propose, sign, assemble, and upload a policy without
   `--extra-qos-pcrs`.
