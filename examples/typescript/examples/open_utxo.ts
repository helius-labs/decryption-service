import { hostedService, owner, sameBytes, utxoFor } from "../src/lib.js";

const service = hostedService();
const keys = await service.keys(await owner());
try {
  const plaintext = new TextEncoder().encode("ten usdc");
  const opened = await keys.decrypt([utxoFor(keys.address().viewingPublicKey, plaintext, 0)]);
  const utxo = opened[0];
  if (utxo === undefined || !sameBytes(utxo, plaintext)) process.exit(1);
  console.log(`ok plaintext=${new TextDecoder().decode(utxo)}`);
} finally {
  keys.destroy();
}
