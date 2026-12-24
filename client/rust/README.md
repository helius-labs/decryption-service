# spr-decryption-client

The Rust client of the decryption service. `OperationsClient` posts to `/v1/decryption/operations` and checks the Boot Proof in each reply before opening the result. The [spec](../../docs/spec.md) is the path and the trust assumptions.

```rust
let client = OperationsClient::connect(Network::Devnet, endpoint, api_key, ReqwestTransport::new()?)?;

// A sender: keys to encrypt one transaction's UTXOs to a Solana address.
let send = client.encryption_keys(&[Recipient { address, tag }])?;
let ciphertext = send.keys[0].utxo_key.encrypt(&plaintext, &send.salt, slot_index);

// The owner: opens UTXOs, or exports the seed that opens them without the service.
let mut keys = client.keys(&owner);
let plaintexts = keys.decrypt(&utxos)?;
let seed = client.export_user_seed(&owner)?;
```

`connect` trusts the `NetworkTrust` compiled in from `wire/trust/<network>.json` (namespace, manifest set, Quorum key, request key); `connect_with_trust` takes one explicitly. A network whose file is `null` fails with `TrustNotPinned`.

## Module layout

- `src/attestation/` — Boot Proof verification: the QOS `ManifestV2` envelope against the pinned trust (ours), then the AWS Nitro attestation through Turnkey's `qos_nsm`.
- `src/connection/` — `Session` (pinned trust, verified Boot Proof cache) and the bounded HTTPS transport.
- `src/client/` — `OperationsClient`, encrypted request/reply exchange, `SendKeys`, `ServiceKeys` batching, and `SignViewGrant`.
- `src/operator.rs` — Feature-gated (`operator`) live endpoint check and request-key fetch for `xtask`.
- `src/error.rs` — `ClientError` and `OwnerSigner`.

```sh
cargo test --locked -p spr-decryption-client --all-features
```

[Examples](../../examples/rust)
