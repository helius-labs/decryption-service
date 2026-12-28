# Decryption enclave

This process derives the keys of a Solana address from the Quorum seed, issues senders a fresh AES key per recipient and transaction, opens UTXOs for an owner who signed the batch, exports user seeds to their owner, encrypts the reply to the client's ML-KEM-1024 response key, and attaches its own Nitro Boot Proof (attested via `/dev/nsm` at startup) to `/v1/decryption/operations` replies. It starts only after Quorum OS has loaded an approved manifest, the configured Quorum key, and a live Nitro attestation document.

Production callers reach it through the public Helius edge proxy. The [spec](../docs/spec.md) is that path and the trust assumptions. [Wire](../wire/README.md) is the byte layout.

## Module layout

- `src/enclave/` — QOS manifest verification, `Service::load`, `/dev/nsm` Boot Proof generation, NSM-anchored clock, and release CLI args.
- `src/http/` — Minimal 3-route HTTP/1 `hyper` server (`GET /health`, `POST /v1/decryption/operations`, `GET /v1/decryption/request-key`), `x-helius-project-id` in-flight limiter, response framing, and graceful shutdown (`serve`).
- `src/ops/` — Transport-free protocol core: ML-KEM-1024 frame open/seal, low-S ephemeral signing, Ed25519 + `ViewGrant` authorization, HKDF-SHA3-512 key derivation, UTXO key issuance and export, and SPR UTXO decryption.
- `src/error.rs` — Shared internal (`OperationError`) and generic HTTP (`PublicError`) error types.

```sh
cargo test --locked -p spr-decryption-service
```
