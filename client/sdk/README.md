# @heliuslabs/spr-decryption-service

Client for the attested Solana Privacy Rings decryption service. The [spec](../../docs/spec.md) defines what the client verifies before it opens a result, and the trust assumptions.

```ts
import { createDecryptionService } from "@heliuslabs/spr-decryption-service";

const service = createDecryptionService({
  network: "devnet",
  endpoint: new URL("https://devnet.helius-rpc.com"),
  apiKey,
});

const recipient = await service.address(recipientAddress);
const keys = await service.keys(owner);
```

`address` is the destination for an owner who has not registered a wallet; pass it to the SPR transfer builder. `keys` fetches the shielded keys and does not decrypt. `keys.decrypt` opens UTXOs and returns the nullifier secret with the plaintexts. A spend that has not opened UTXOs calls `nullifierSecret()` once and passes that secret to the SPR prover. Call `keys.destroy()` when finished.

## Trust

The client is built from a network, which selects a pinned `NetworkTrust` compiled into the package: the QOS namespace, the manifest set (operator keys and threshold), and the Quorum key. Devnet is pinned in [wire/trust/devnet.json](../../wire/trust/devnet.json). Mainnet is not pinned yet ([wire/trust/mainnet.json](../../wire/trust/mainnet.json) is `null`), so `network: "mainnet"` fails with `TrustNotPinned`. Pass `trust` to use another `NetworkTrust` for a test or custom deployment; it must be for the same `network`. `pinnedTrust(network)` returns the pinned trust, whose `quorumKeyId` and `quorumKeyEpoch` are what `signViewGrant` takes.

There is no policy URL and nothing is fetched besides the operation itself. Before opening a reply the client checks that a threshold of the pinned operators approved the replica's QOS manifest for the pinned namespace and Quorum key, then has `verifyWithQosPolicy` from `@turnkey/crypto` check the AWS Nitro attestation against that manifest's hash and PCR0-3, then checks that the App Proof binds this request and result. Any Boot Proof failure is `BootProofUnverified`.

Limits: changing the operator set or the Quorum key needs a new SDK release. The client cannot refuse an older approved build that still holds the Quorum key. Certificate-chain checking is Turnkey's: signatures up to the pinned AWS root, without validity, CA, or path-length checks on intermediates and without an attestation freshness check.

[Examples](../../examples/typescript) · [Turnkey flow](../../examples/turnkey)
