# Decryption wire v1

`spr-decryption-wire` holds the wire structs, codecs, digests, the encrypted
frame, the user keys, and the `NetworkTrust` pin shared by the enclave, the Rust
client, and `xtask`. Types, routes, checks, and limits are in the
[spec](../docs/spec.md#service-specification). This file covers the byte-level
details the spec leaves to the crate.

## Encoding

The general JSON rules are in the [spec](../docs/spec.md#encoding). P-256 public
keys are 65-byte uncompressed SEC1 points. P-256 signatures are 64-byte raw
low-S `r || s`. An ML-KEM-1024 encapsulation key is the 1568 bytes of FIPS 203,
and a key that fails its section 7.2 check is refused. A QOS public key is
`encryption_sec1[65] || signing_sec1[65]`; only the signing half is used.

`H(domain, payload) = SHA3-256(domain || 0x00 || payload)`.

| Domain | Payload |
| --- | --- |
| `SPR_DECRYPTION_SERVICE_REQUEST_V1` | `JCS(request)` with `operation.signature` omitted |
| `SPR_DECRYPTION_SERVICE_RESULT_V1` | Encrypted result bytes |
| `SPR_DECRYPTION_SERVICE_VIEW_GRANT_V1` | `JCS(grant)` with `signature` omitted |

## Encrypted frames

A request is encrypted to the pinned request key, and a reply to the client's
one-time response key. The key schedule is in the
[spec](../docs/spec.md#encoding).

```text
frame = kem_ciphertext[1568] || ciphertext || tag[16]
```

The AES-256-GCM associated data is empty, and the ciphertext is as long as the
plaintext, so a frame adds 1584 bytes. [`src/frame.rs`](src/frame.rs) and
`client/sdk/src/crypto/frame.ts` are the only modules that name the KEM.

## Signed messages

`Decrypt`, `Export` and `ViewGrant` signatures are 65 bytes: the scheme byte `0x00`,
then an Ed25519 signature over a Solana off-chain message v0, format 0, with one
signer. The application domains and payload strings are in the
[spec](../docs/spec.md#types). The App Proof signature is
P-256/SHA-256 over the exact UTF-8 bytes of `proof_payload`.

## UTXO cipher

The derivation table and the cipher are in the spec under
[Key derivation](../docs/spec.md#key-derivation) and [UTXO cipher](../docs/spec.md#utxo-cipher).
[`src/keys.rs`](src/keys.rs) derives the keys below the user seed and implements
SPR's `ConfidentialAes`, which the pinned `spr-keypair` does not include yet:

```text
okm = HKDF-SHA3-512(hkdf_salt = empty, ikm = utxo_key, info = "TSPP/aes/tx" || salt[16] || slot_index:u32be, 44)
ciphertext = AES-256-CTR(key = okm[0..32], counter block = okm[32..44] || 2:u32be, plaintext)
```

There is no authentication tag. The wallet compares each plaintext with its UTXO
commitment.

## Fixtures

`just regenerate-wire-fixtures` updates the shared byte vectors in
[`fixtures/`](fixtures) and their [SHA-256 manifest](fixtures/MANIFEST.json).
Rust and TypeScript check the committed bytes.

## Trust pins

[`trust/<network>.json`](trust) holds each network's `NetworkTrust`. Both clients
compile these files in, and `cargo xtask trust` writes them. `null` means the
network is not pinned yet. Devnet is `null` until its enclave serves a request key.
