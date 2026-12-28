import { decryptUtxo } from "@heliuslabs/spr-decryption-service";

import { hostedService, owner, sameBytes, utxosFor } from "../src/lib.js";

const service = hostedService();
const signer = await owner();
const plaintext = new TextEncoder().encode("ten usdc");
const [utxo] = await utxosFor(service, signer.address, [plaintext]);
const seeds = await service.exportUserSeeds(signer);
try {
  const { ciphertext, tag, salt, slotIndex } = utxo!;
  const seed = seeds.find(({ seedVersion }) => seedVersion === salt[0])!;
  const opened = decryptUtxo(ciphertext, { utxoKey: seed.utxoKey(tag, salt), salt, slotIndex });
  if (!sameBytes(opened, plaintext)) process.exit(1);
  console.log(`ok plaintext=${new TextDecoder().decode(opened)}`);
} finally {
  seeds.forEach((seed) => seed.destroy());
}
