# Receive and decrypt with Turnkey

A Turnkey-managed Solana account approves decryption. The example asks the
service for an encryption key for the account's address, as a sender does,
encrypts a UTXO locally, then opens it and reads the nullifier secrets under one
approval the account signs through Turnkey. The [spec](../../docs/spec.md) is that service.

Nothing goes on chain. The released SPR SDK builds outputs for viewing keys, not
for the keys this service issues, so the deposit, transfer, and sweep return
when an SPR SDK supports them.

## Devnet

**The SDK has no devnet pin until devnet is redeployed with a request key.**
Until then the example needs the `NetworkTrust` file of the enclave it runs
against, and fails with `TrustNotPinned` without one.

1. Create or select a Turnkey Solana account. It needs no funds.
2. Copy [`client.env.example`](client.env.example) to `.env` in this directory.
   Fill in the account's Turnkey credentials and set `DECRYPTION_SERVICE_URL`
   and `API_KEY` or `DECRYPTION_SERVICE_API_KEY`.
3. Set `DECRYPTION_SERVICE_TRUST` to the path of the `NetworkTrust` JSON file.

Run from the repository root.

```sh
just setup build-ts
npx --yes pnpm@9.15.0 --filter decryption-service-typescript-client-example example
```

The signer uses Turnkey raw Ed25519 signing for approvals and Turnkey Solana
transaction signing for transactions, which this flow does not send. It verifies
each signature against the expected account and bytes.
