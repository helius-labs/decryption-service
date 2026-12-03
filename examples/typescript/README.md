# TypeScript client

These programs run against a hosted devnet endpoint. Set `SPR_E2E_ENDPOINT`, `HELIUS_API_KEY` or `API_KEY`, and `SPR_E2E_RELEASE_PIN` to a signed release pin JSON file. The [spec](../../docs/spec.md) describes how the deployed service works.

`service_address` asks for the shielded address a sender pays. `open_utxo` opens one UTXO. `open_batch` opens two, in order. `nullifier_secret` fetches the spend secret without opening UTXOs.

```sh
pnpm --filter decryption-service-typescript-sdk-example example examples/open_utxo.ts
```
