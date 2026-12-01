# Decryption enclave

This process derives a viewing key and a nullifier key for a Solana address, opens notes for an owner who signed the batch, seals the reply to the wallet's response key, and attaches its own Nitro Boot Proof (attested via `/dev/nsm` at startup) to `/v1/decryption/operations` replies. It starts only after Quorum OS has loaded an approved manifest, the configured Quorum key, and a live Nitro attestation document.

Production callers reach it through the public Helius edge proxy. The [spec](../docs/spec.md) is that path and the trust assumptions. [Wire](../wire/README.md) is the byte layout.

```sh
cargo test --locked -p spr-tvc-decryption-service
just decryption-e2e
```
