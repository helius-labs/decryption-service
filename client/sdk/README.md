# @heliuslabs/spr-decryption-service

Client for the attested Solana Privacy Rings decryption service. The [spec](../../docs/spec.md) defines what the client verifies before it opens a result, and the trust assumptions.

```ts
import { createDecryptionService, encryptUtxo } from "@heliuslabs/spr-decryption-service";

const service = createDecryptionService({
  network: "devnet",
  endpoint: new URL("https://devnet.helius-rpc.com"),
  apiKey,
  trust, // Required until the network has a pin; see Trust.
});

// Sender: one key per recipient address and tag. The operation needs no signature.
const tag = crypto.getRandomValues(new Uint8Array(32));
const { salt, keys: [issued] } = await service.encryptionKeys([{ address: recipientAddress, tag }]);
const ciphertext = encryptUtxo(plaintext, { utxoKey: issued.utxoKey, salt, slotIndex: 0 });

// Recipient: `owner` signs each decrypt.
const keys = service.keys(owner);
const [opened] = await keys.decrypt([{ ciphertext, tag, salt, slotIndex: 0 }]);
const nullifierSecrets = await keys.nullifierSecrets();
keys.destroy();
```

`encryptionKeys` takes 1 to 16 distinct (address, tag) pairs and refuses any other list with `InvalidRecipients` before it sends anything. It returns one salt for the call and, per recipient, the UTXO key and the nullifier public key. The recipient needs no registration. Give every ciphertext under one key and salt its own `slotIndex`: two under the same one share a keystream. The UTXO cipher is AES-CTR without a tag, so `decryptUtxo` and `keys.decrypt` return bytes for any input, and a wallet checks each plaintext against its on-chain commitment.

`keys` sends nothing. `keys.decrypt` opens UTXOs in order, and the first call also fetches the nullifier secrets, one per seed version, so `nullifierSecrets()` afterwards sends nothing. The first byte of a UTXO's `salt` names its seed version. An unknown version opens to an empty plaintext. A grantee passes the grant the owner made with `signViewGrant` as `service.keys(grantee, { grant })`. Call `keys.destroy()` when finished.

`exportUserSeeds(owner)` returns the address's `UserSeed` of each seed version, which derives the nullifier secret and every UTXO key of that version without the service. The owner signs a separate export message; a grantee cannot export. An exported seed cannot be revoked, so store it as you would a wallet key and call `destroy()` on the copy in memory.

Requests are encrypted to the ML-KEM-1024 request key in the pinned trust, and each reply to an ML-KEM-1024 key the client generates for that request. `@noble/post-quantum` supplies ML-KEM. JavaScript cannot promise constant-time arithmetic or that wiped keys leave no copies.

## Trust

The client is built from a network, which selects a pinned `NetworkTrust` compiled into the package: the QOS namespace, the manifest set (operator keys and threshold), the Quorum key, and the ML-KEM request key.

**Neither network is pinned in this version.** The devnet deployment predates the request key, so [wire/trust/devnet.json](../../wire/trust/devnet.json) stays `null` until devnet is redeployed, and [wire/trust/mainnet.json](../../wire/trust/mainnet.json) is `null` until mainnet is bootstrapped. Without a pin, `createDecryptionService` and `pinnedTrust(network)` fail with `TrustNotPinned`. Pass `trust` to use your own `NetworkTrust`; it must be for the same `network`.

There is no policy URL and nothing is fetched besides the operation itself. Before opening a reply the client checks that a threshold of the pinned operators approved the replica's QOS manifest for the pinned namespace and Quorum key, then has `verifyWithQosPolicy` from `@turnkey/crypto` check the AWS Nitro attestation against that manifest's hash and PCR0-3, then checks that the App Proof binds this request and result. Any Boot Proof failure is `BootProofUnverified`.

Limits: changing the operator set, the Quorum key, or the request key needs a new SDK release. The client cannot refuse an older approved build that still holds the Quorum key. Certificate-chain checking is Turnkey's: signatures up to the pinned AWS root, without validity, CA, or path-length checks on intermediates and without an attestation freshness check.

[Examples](../../examples/typescript) · [Turnkey flow](../../examples/turnkey)
