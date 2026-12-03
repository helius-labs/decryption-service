# spr-decryption-client

The Rust client of the decryption service. `OperationsClient` posts to `/v1/decryption/operations` and checks the Boot Proof in each reply before opening the result. The [spec](../../docs/spec.md) is the path and the trust assumptions.

## Module layout

- `src/attestation/` — AWS Nitro COSE_Sign1/X.509 Boot Proof verification, strict deterministic CBOR decoder, QOS `ManifestV2` validation, and `PolicyStore` (static CDN fetch, monotonicity, reactive refresh).
- `src/connection/` — Authenticated `Session`, verified boot-key cache, and bounded HTTPS transport.
- `src/client/` — `OperationsClient`, encrypted request/reply exchange, `ServiceKeys` batching, and `SignViewGrant`.
- `src/operator.rs` — Feature-gated (`operator`) live replica attestation check for `xtask`.
- `src/error.rs` — `ClientError` and `OwnerSigner`.

```sh
cargo test --locked -p spr-decryption-client
```

[Examples](../../examples/rust)
