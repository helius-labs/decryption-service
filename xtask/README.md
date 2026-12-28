# `cargo xtask` operator CLI

Command reference for enclave releases and the pinned network trust. The
trust model, app bootstrap, the invariants each command enforces, and disaster
recovery are in [docs/deployment.md](../docs/deployment.md).

## Prerequisites

- `tvc` 0.21.0 or later (`cargo install tvc --version 0.21.0 --locked`),
  logged in (`tvc login`). From 0.21.0 it verifies that hosted operator and
  Quorum key creation ran in Turnkey's Signer enclave. `TVC_ORG_ID`,
  `TVC_API_KEY_PUBLIC`, and `TVC_API_KEY_PRIVATE` (all three or none) replace
  the login for `stage`, `promote`, and `trust` only: to approve or provision,
  `tvc` needs a profile that lists the hosted operators.
- Docker, to measure `/tvc_app` and for `--reproduce`.
- `gh`, to verify SLSA provenance on mainnet.

Apps, endpoints, hosted operators, `quorumThreshold`, and the optional
`replicas` count come from
[release.json](../decryption-service/deploy/release.json). `--operator-id`
takes an operator UUID or its `name` from that file. No command writes release
files to git.

`wire/trust/<network>.json` is the trust both clients compile in: the QOS
namespace, the manifest set, the Quorum key, and the request key. `stage` and
`review` report whether a deployment matches it; `promote` refuses one that does
not, because pinned clients would reject its replies. While the file is `null`
(no deployment pinned yet) the commands print a note and skip the trust gate
and the live check.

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
- Runs `tvc deploy create` on the existing app (live traffic is untouched), with
  `--request-key-hash` of the pinned request key in the launch args, verifies the returned `ManifestV2`, and prints `deploy_id=<id>`.
  `--deploy-id` verifies an existing candidate instead of creating one.

### `review`

```sh
cargo xtask review --network mainnet --deploy-id "$id" --commit "$commit" [--reproduce] [--image "$ref"]
```

Each operator runs this independently. It repeats the image, provenance, and
`ManifestV2` checks of `stage` against the deployment fetched from Turnkey,
requires a manifest nonce no lower than the live deployment's, prints a diff
against the live deployment, and reports whether the candidate matches the
pinned trust.

Add one or both of these with `--operator-id` to act after the diff:

```sh
cargo xtask review ... --approve --operator-id "$operator"    # tvc deploy approve
cargo xtask review ... --provision --operator-id "$operator"  # tvc deploy provision
```

Both ask you to type `approve <deploy_id>` first, and `tvc` then shows the
manifest and asks again. `--yes` skips both prompts and is rejected
on mainnet. Provision once approvals reach `quorumThreshold`.

### `promote`

```sh
cargo xtask promote --network mainnet --deploy-id "$id"
```

Run once `tvc deploy get-status --deploy-id "$id"` reports `READY`.

- Prints the current live deployment ID.
- Requires `READY`, re-verifies the `ManifestV2`, and requires its namespace,
  manifest set, and Quorum public key to equal the pinned trust, and its
  `--request-key-hash` to be the hash of the pinned request key. Manifest-set
  members are compared as a set, so their order does not matter.
- Runs `tvc app set-live-deploy`, unless `$id` is already live.
- Sends an `EncryptionKeys` request, encrypted to the pinned request key, to the
  app endpoint, verifies the reply as a pinned client does (Boot Proof, App
  Proof, decrypted result), and requires the replica's manifest hash to be
  `$id`'s, retrying for 3 minutes while replicas roll over.
  On failure it deletes nothing and prints the `tvc app set-live-deploy`
  command for the previous deployment.
- Once the live check passes, runs `tvc deploy delete` on every other
  deployment of the app, because Turnkey allows three per app. It deletes
  nothing when `$id` was already live (a staged candidate may be waiting for
  review) or when the network has no pinned trust (the live check did not run).

There is no `rollback` command. A bad release is replaced by deploying a good
one; `tvc deploy restore` brings back a deployment marked for deletion.

### `devnet`

```sh
cargo xtask devnet --commit "$commit" [--operator-id "$op1" --operator-id "$op2"] \
  [--reproduce] [--image "$ref"] [--deploy-id "$id"] [--endpoint "https://devnet.helius-rpc.com"]
```

Stages, approves, provisions, waits up to 5 minutes for `READY`, promotes, and
verifies live, in one command. Without `--operator-id` it uses the first
`quorumThreshold` operators from `release.json`. If it times out, re-run with
`--deploy-id` to resume.

With `--endpoint` (or `SPR_E2E_ENDPOINT`) it then runs the `hosted_operations`
`EncryptionKeys` + `Decrypt` + `Export` round-trip against that endpoint, with
the API key in `HELIUS_API_KEY`. It skips the round-trip while devnet has no pinned trust.

CI runs this command for every push to `main` that changes the enclave: the
`deploy-devnet` job of `publish-enclave-image.yml` follows the image build and
takes `TVC_ORG_ID`, `TVC_API_KEY_PUBLIC`, `TVC_API_KEY_PRIVATE`, and
`HELIUS_API_KEY` from the `devnet-deploy` environment. It writes a `tvc`
profile from
[tvc.ci.config.toml](../decryption-service/deploy/devnet/tvc.ci.config.toml),
which lists the devnet hosted operators and must follow `release.json`. Devnet is unavailable
for a moment at each cutover while it runs one replica. Mainnet is never
deployed from CI.

A QOS runtime upgrade is the same procedure: update `qosVersion` in
`release.json`, then `stage`, `review` (approve and provision), and `promote`.
Clients take the expected PCRs from the approved manifest, so it needs no
client change.

## Trust pin

```sh
cargo xtask trust mainnet --deploy-id "$id"
```

Requires `$id` to be `READY`, verifies its `ManifestV2` as `promote` does, and
requires its manifest set to be the one `release.json` names: the threshold is
`quorumThreshold` and the member aliases are the `hostedOperators` names. It
then fetches the request key from the app endpoint's
`/v1/decryption/request-key`, verifies its Boot Proof and App Proof against that
manifest, and requires the replica to run `$id`'s manifest, so `$id` must be the
live deployment. It writes `wire/trust/<network>.json` from the manifest's
namespace, manifest set, and Quorum public key, and that request key.

Run it after the first deployment of a network is live, and whenever the
operator set, its threshold, the Quorum key, or the request key changes. Commit
the file and release both SDKs: clients accept the deployment only once they ship it, and
clients on the old pin stop accepting the network when the new deployment goes
live.
