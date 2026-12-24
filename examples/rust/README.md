# Rust client

These programs run against a hosted devnet endpoint. Set `SPR_E2E_ENDPOINT` and `HELIUS_API_KEY` or `API_KEY`. The client verifies the endpoint against the devnet trust compiled into it. The [spec](../../docs/spec.md) describes how the deployed service works.

`open_utxo` encrypts one UTXO to a Solana address with a key the service issued, and opens it. `open_batch` opens two, in order. `export_user_seed` opens one with the exported seed, without the service. `nullifier_secret` fetches the spend secret without opening UTXOs.

```sh
cargo run -p decryption-service-rust-example --example open_utxo
```
