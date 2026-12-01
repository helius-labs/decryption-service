# spr-decryption-client

The Rust client of the decryption service. `OperationsClient` posts to `/v1/decryption/operations` and checks the Boot Proof in the reply. `DecryptionClient` dials an enclave URL and fetches Boot Proofs itself. The [spec](../../docs/spec.md) is the path and the trust assumptions.

```sh
cargo test --locked -p spr-decryption-client
```

[Examples](../../examples/rust)
