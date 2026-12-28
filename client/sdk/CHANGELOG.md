# Changelog

## Unreleased

Requests and replies are encrypted with ML-KEM-1024 and AES-256-GCM instead of the P-256 QOS envelope. `NetworkTrust` carries the enclave's `requestPublicKey`, and a key that FIPS 203 refuses is `TrustInvalid`. Each request carries a fresh ML-KEM response key. The deployed devnet enclave has no request key, so devnet has no pin until it is redeployed: `network: "devnet"` without `trust` fails with `TrustNotPinned`, as mainnet does.

UTXOs are encrypted under AES keys the enclave issues instead of a viewing key. `encryptionKeys(recipients)` replaces `address` and returns a salt and, per (address, tag), the UTXO key and the nullifier public key; a bad recipient list is `InvalidRecipients`. `encryptUtxo` and `decryptUtxo` are the UTXO cipher. `exportUserSeeds(owner)` returns a `UserSeed` per seed version, which derives the address's keys without the service. `keys(signer)` returns without a request and is no longer a promise; an invalid grant throws. Its result has `decrypt`, `nullifierSecrets`, and `destroy`: `address`, `viewingPublicKeys`, `derive`, and `transactionKeys` are removed. `decrypt` takes `EncryptedUtxo` (`ciphertext`, `tag`, `salt`, `slotIndex`); a malformed one is `InvalidUtxo`. The `DecryptItem` and `DecryptLabel` types and the `@heliuslabs/spr` peer dependency are removed, so the keys no longer plug into the SPR wallet and transaction builders.

An owner or grant signature is 65 bytes: a scheme byte, `00` for Ed25519, then the signature. A view grant signed by an earlier version is refused.

The signed release policy is gone. Each network has a pinned `NetworkTrust` (namespace, manifest set, Quorum key, request key) compiled in from `wire/trust/<network>.json`; a network whose file is `null` fails with `TrustNotPinned`. `pinnedTrust(network)` returns it. `createDecryptionService` takes `network`, `endpoint`, `apiKey`, and optionally `trust`, `transport`, and `requestTimeoutMs`. The `release`, `policyUrl`, `policyCacheTtlMs`, `policyRefreshCooldownMs`, and `nowMs` options are removed, with `defaultPolicyUrl`, the `DEFAULT_*_POLICY_URL` constants, `DECRYPTION_SERVICE_RELEASES`, and the policy and request wire types.

The Nitro attestation is verified by `verifyWithQosPolicy` from `@turnkey/crypto` against the hash and PCR0-3 of the manifest the pinned set approved; the hand-written CBOR, COSE, and X.509 code and the `cborg` and `@peculiar/x509` dependencies are removed. The App Proof payload must carry `timestampMs`. The body caps are fixed at 10 MiB. Error code `ReleasePolicyInvalid` is now `TrustInvalid`, `ReleaseBindingMismatch` is now `ReplyBindingMismatch`, `DiscoveryUntrusted` no longer occurs, and errors carry no `detail`.

A reply or `bootProof` with an unknown field is `UnknownJsonField`. A reply whose `bootProof` is absent, null, or not canonical base64 is `BootProofUnverified`; one that is missing a field or has a non-string field is `InvalidCanonicalJson`. An App Proof payload that is not a canonical operation proof payload is `TurnkeyEvidenceInvalid`.

The wire format is trimmed. The encrypted request is only `ciphertext`; the sealed request drops `request_id`, `quorum_key_id`, and `quorum_key_epoch`; a decrypt item drops `kdf`, and the `KdfMode` type is removed; the reply and the App Proof payload drop `version` and `request_id`. A reply is tied to its request by `request_digest`, which covers the fresh response key. A reply in the earlier format is `UnknownJsonField`. A view grant and the trust pin no longer carry the Quorum key ID and epoch: `signViewGrant` takes neither, `NetworkTrust` has no `quorumKeyId` or `quorumKeyEpoch`, and `QuorumKeyEpochMismatch` no longer occurs.

## 0.2.0-alpha.0

`createDecryptionService` posts `keys` and `decrypt` to `/v1/decryption/operations`. The request names the Quorum key in the signed pin. Each reply carries the Boot Proof of the replica that signed it. The client requires the pinned manifest set to have approved that manifest, then checks the Nitro document, PCR0–3, PCR17, and the App Proof before opening the result. An image upgrade on the same Quorum key, PCRs, and manifest set needs no client release. The Nitro certificate chain check enforces `pathLenConstraint`, refuses an unprocessed critical extension, and requires `serverAuth` when an extended key usage is present.

One owner signature covers an indexer page. The body cap is 10 MiB, and the client splits a decrypt only when a batch would exceed it. `keys` returns the shielded keys. The first decrypt of UTXOs also returns the nullifier secret. A view grant lasts at most 30 minutes and names the Quorum key. Shared wire types are exported from the package root. The package is AGPL-3.0-only.

## 0.1.0-alpha.0

Standalone SPR decryption client with direct enclave transport, signed
release policy and attestation verification, and an SPR wallet-key adapter.
