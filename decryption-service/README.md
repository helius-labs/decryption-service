# Decryption enclave

This process derives a viewing key and a nullifier key for a Solana address, opens notes for an owner who signed the batch, seals the reply to the wallet's response key, and attaches its own Nitro Boot Proof (attested via `/dev/nsm` at startup) to `/v1/decryption/operations` replies. It starts only after Quorum OS has loaded an approved manifest, the configured Quorum key, and a live Nitro attestation document.

Production callers reach it through the public Helius edge proxy. The [spec](../docs/spec.md) is that path and the trust assumptions. [Wire](../wire/README.md) is the byte layout.

## Module layout

- `src/enclave/` — QOS manifest verification, `Service::load`, `/dev/nsm` Boot Proof generation, NSM-anchored clock, and release CLI args.
- `src/http/` — Minimal HTTP/1 `hyper` server, route dispatch, `x-helius-project-id` in-flight limiter, `/v1/ping`, response framing, and graceful shutdown (`serve`).
- `src/ops/` — Transport-free protocol core: QOS envelope open/seal, low-S ephemeral signing, Ed25519 + `ViewGrant` authorization, HKDF key derivation, and SPR note decryption.
- `src/error.rs` — Shared internal (`OperationError`) and generic HTTP (`PublicError`) error types.
- `src/local.rs` & `src/bin/local.rs` — Feature-gated (`local-dev`) unattested loopback server, never linked into enclave builds.

```sh
cargo test --locked -p spr-decryption-service
just decryption-e2e
```
