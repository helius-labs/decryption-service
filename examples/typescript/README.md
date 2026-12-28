# TypeScript client

These programs run against a hosted devnet endpoint. Set `SPR_E2E_ENDPOINT` and `HELIUS_API_KEY` or `API_KEY`. They trust the SDK's devnet pin; set `SPR_E2E_TRUST` to a `NetworkTrust` JSON file to run against another deployment. The [spec](../../docs/spec.md) describes how the deployed service works.

`encryption_keys` asks for the keys a sender encrypts with. `open_utxo` opens one UTXO. `open_batch` opens two, in order. `nullifier_secret` fetches the spend secrets without opening UTXOs. `export_user_seed` exports a throwaway owner's seeds and opens a UTXO with one locally.

```sh
pnpm --filter decryption-service-typescript-sdk-example example examples/open_utxo.ts
```
