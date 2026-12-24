import { decryptUtxo } from "@heliuslabs/spr-decryption-service";

import { hostedService, owner, sameBytes, utxosFor } from "../src/lib.js";

const service = hostedService();
const signer = await owner();
const plaintext = new TextEncoder().encode("ten usdc");
const [utxo] = await utxosFor(service, signer.address, [plaintext]);
const seed = await service.exportUserSeed(signer);
try {
  const { ciphertext, tag, salt, slotIndex } = utxo!;
  const opened = decryptUtxo(ciphertext, { utxoKey: seed.utxoKey(tag, salt), salt, slotIndex });
  if (!sameBytes(opened, plaintext)) process.exit(1);
  console.log(`ok plaintext=${new TextDecoder().decode(opened)}`);
} finally {
  seed.destroy();
}
