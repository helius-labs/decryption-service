# spr-decryption-client

The Rust client of the decryption service. `OperationsClient` posts to `/v1/decryption/operations` and checks the Boot Proof in the reply. `DecryptionClient` dials an enclave URL and fetches Boot Proofs itself. The [spec](../../docs/spec.md) is the path and the trust assumptions.

## Module layout

- `src/attestation/` — AWS Nitro COSE_Sign1/X.509 Boot Proof verification, strict deterministic CBOR decoder, QOS `ManifestV2` validation, and `PolicyStore` (static CDN fetch, monotonicity, reactive refresh).
- `src/connection/` — Authenticated `Session`, verified boot-key cache, bounded HTTPS transport, and `local-dev` loopback/ping helpers.
- `src/client/` — Request/reply `ExchangeBackend`, `OperationsClient`, `DecryptionClient`, `ServiceKeys` batching, and `SignViewGrant`.
- `src/error.rs` — `ClientError` and `OwnerSigner`.

```sh
cargo test --locked -p spr-decryption-client
```

[Examples](../../examples/rust)
