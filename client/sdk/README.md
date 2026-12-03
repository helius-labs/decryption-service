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

Devnet uses the release bundled in [releases/devnet.json](releases/devnet.json); pass `release` to use another. Mainnet trust anchors are compiled in from [trust/mainnet.json](trust/mainnet.json) and a supplied `release` cannot replace them. None ship yet, so `network: "mainnet"` fails with `ReleaseNotPinned`.

[Examples](../../examples/typescript) · [Turnkey flow](../../examples/turnkey)
