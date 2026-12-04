# Decryption wire v1

`spr-decryption-wire` holds the wire structs, codecs, digests, QOS frame
sizing, and the `NetworkTrust` pin shared by the enclave, the Rust
client, and `xtask`. Types, routes, checks, and limits are in the
[spec](../docs/spec.md#service-specification). This file covers the byte-level
details the spec leaves to the crate.

## Encoding

The general JSON rules are in the [spec](../docs/spec.md#encoding). P-256 public
keys are 65-byte uncompressed SEC1 points. P-256 signatures are 64-byte raw
low-S `r || s`. A viewing public key is `0x04 || u`, with a canonical 32-byte
little-endian X25519 coordinate `u`.

`H(domain, payload) = SHA256(domain || 0x00 || payload)`.

| Domain | Payload |
| --- | --- |
| `SPR_DECRYPTION_SERVICE_REQUEST_V1` | `JCS(request)` with `operation.signature` omitted |
| `SPR_DECRYPTION_SERVICE_RESULT_V1` | Encrypted result bytes |
| `SPR_DECRYPTION_SERVICE_VIEW_GRANT_V1` | `JCS(grant)` with `signature` omitted |

## QOS request and reply envelopes

A QOS public key is `encryption_sec1[65] || signing_sec1[65]`. Each envelope
uses a fresh sender P-256 key pair and a random 12-byte nonce. The receiver
uses its encryption private key. In the frame below, `E` and `R` are the
uncompressed sender and receiver public keys. `X` is the 32-byte P-256 ECDH
x-coordinate.

```text
key = HMAC-SHA512(key = E || R || X, msg = "qos_encryption_hmac_message")[0..32]
aad = E || 0x41 || R || 0x41
frame = nonce[12] || E[65] || sealed_len:u32le || ciphertext || tag[16]
```

AES-256-GCM uses `key`, `nonce`, and `aad`. The Borsh length
`sealed_len` includes the tag. The request receiver is the pinned Quorum
key. The reply receiver is the client's one-time response key.

## Signed messages

`Decrypt` and `ViewGrant` signatures are 64-byte Ed25519 signatures over a
Solana off-chain message v0, format 0, with one signer. The application domains
and payload strings are in the
[spec](../docs/spec.md#types). The App Proof signature is
P-256/SHA-256 over the exact UTF-8 bytes of `proof_payload`.

## SPR UTXO cipher

The derivation table and key schedule are in the spec under
[Key derivation](../docs/spec.md#key-derivation) and [UTXO cipher](../docs/spec.md#utxo-cipher). The cipher matches the
[pinned SPR implementation](https://github.com/helius-labs/zolana/blob/c5297afa13e8bfb6edadf6408304ef3fc2f8c676/sdk-libs/keypair/src/encryption.rs).

## Fixtures

`just regenerate-wire-fixtures` updates the shared byte vectors in
[`fixtures/`](fixtures) and their [SHA-256 manifest](fixtures/MANIFEST.json).
Rust and TypeScript check the committed bytes.

## Trust pins

[`trust/<network>.json`](trust) holds each network's `NetworkTrust`. Both clients
compile these files in, and `cargo xtask trust` writes them. `null` means the
network is not pinned yet.
