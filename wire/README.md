# Decryption wire v2

`spr-decryption-wire` holds the wire structs, codecs, digests, HPKE/AES-GCM
frame sizing, and the `NetworkTrust` pin shared by the enclave, the Rust
client, and `xtask`. Types, routes, checks, and limits are in the
[spec](../docs/spec.md#service-specification). This file covers the byte-level
details the spec leaves to the crate.

## Encoding

The general JSON rules are in the [spec](../docs/spec.md#encoding). P-256 public
keys are 65-byte uncompressed SEC1 points. A QOS public key is
`encryption_sec1[65] || signing_sec1[65]` (130 bytes). P-256 signatures are
64-byte raw low-S `r || s`. An X-Wing public key is 1,216 bytes
(`ML-KEM-768 ek[1184] || X25519 pk[32]`). An X-Wing encapsulated key `enc` is
1,120 bytes (`ML-KEM-768 ct[1088] || X25519 eph_pk[32]`).

`H(domain, payload) = SHA256(domain || 0x00 || payload)`.

| Domain | Payload |
| --- | --- |
| `SPR_DECRYPTION_SERVICE_ENC_V2` | Raw 1,120-byte `enc` |
| `SPR_DECRYPTION_SERVICE_REQUEST_V2` | `JCS(request)` with `operation.signature` omitted |
| `SPR_DECRYPTION_SERVICE_RESULT_V2` | Raw `encrypted_result` bytes |
| `SPR_DECRYPTION_SERVICE_RESPONSE_AAD_V2` | `request_digest[32] \|\| enc_digest[32]` |
| `SPR_DECRYPTION_SERVICE_VIEW_GRANT_V1` | `JCS(grant)` with `signature` omitted |

## X-Wing HPKE request and AES-256-GCM reply envelopes

Requests use RFC 9180 HPKE Base Mode (`mode_base = 0x00`) matching `spr-prover-tee`
v2:

- **KEM:** X-Wing (`KEM ID = 0x647a`, ML-KEM-768 + X25519). Decapsulation rejects
  a non-contributory (all-zero) X25519 shared secret (`XWingRejectNonContrib` in
  Rust `hpke`, `@hpke/hybridkem-x-wing` in TypeScript).
- **KDF:** `HKDF-SHA256` (`0x0001`).
- **AEAD:** `AES-256-GCM` (`0x0002`).

```text
// Request (client -> enclave)
(enc[1120], ctx) = HPKE::setup_sender(Base, hpke_public_key, info = "TSPP/decryption-service/hpke/operations/v2")
enc_digest       = H("SPR_DECRYPTION_SERVICE_ENC_V2", enc)
ciphertext       = ctx.seal(JCS(ServiceRequest), aad = "POST /v2/decryption/operations")
response_key[32] = ctx.export("TSPP/decryption-service/hpke/response/v2", 32)

// Reply (enclave -> client)
response_aad     = H("SPR_DECRYPTION_SERVICE_RESPONSE_AAD_V2", request_digest || enc_digest)
nonce[12]        = CSPRNG(12)
encrypted_result = nonce[12] || AES-256-GCM(key = response_key, nonce, aad = response_aad, JCS(ServiceResult))
```

The client computes `enc` and `enc_digest` before signing `ServiceRequest`, so
`request_digest` commits to `enc_digest` without placing any secret inside
`ServiceRequest`. The enclave checks `request.enc_digest == H("SPR_DECRYPTION_SERVICE_ENC_V2", enc)`
before running the operation, exports `response_key`, encrypts with a fresh
12-byte random nonce, and wipes plaintext and `response_key`.

## Signed messages

`Decrypt` and `ViewGrant` signatures are 64-byte Ed25519 signatures over a
Solana off-chain message v0, format 0, with one signer. The application domains
and payload strings are in the [spec](../docs/spec.md#types). The App Proof
signature is P-256/SHA-256 over the exact UTF-8 bytes of `proof_payload`.

## SPR UTXO cipher

The derivation table and key schedule are in the spec under
[Key derivation](../docs/spec.md#key-derivation) and
[UTXO cipher](../docs/spec.md#utxo-cipher). Each UTXO is encrypted with SPR's
`ConfidentialAes` schedule (`HKDF-SHA3-512`, `info = "TSPP/aes/tx" || salt[16] || slot:u32be`,
AES-256-CTR starting at `nonce || 0x00000002`), using the enclave-derived
32-byte `utxo_key` in place of `tx_key`.

## Fixtures

`just regenerate-wire-fixtures` updates the shared byte vectors in
[`fixtures/`](fixtures) and their [SHA-256 manifest](fixtures/MANIFEST.json),
including deterministic X-Wing `DeriveKeyPair` parity and cross-language Rust ↔
TypeScript HPKE request / AES-256-GCM response vectors. Rust and TypeScript
check the committed bytes.

## Trust pins

[`trust/<network>.json`](trust) holds each network's `NetworkTrust`, including
`quorumPublicKey` and the 1,216-byte `hpkePublicKey`. Both clients compile
these files in, and `cargo xtask trust` writes them. `null` means the network
is not pinned yet.
