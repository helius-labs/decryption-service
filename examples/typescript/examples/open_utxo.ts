import { hostedService, owner, sameBytes, utxosFor } from "../src/lib.js";

const service = hostedService();
const signer = await owner();
const keys = service.keys(signer);
try {
  const plaintext = new TextEncoder().encode("ten usdc");
  const [utxo] = await keys.decrypt(await utxosFor(service, signer.address, [plaintext]));
  if (utxo === undefined || !sameBytes(utxo, plaintext)) process.exit(1);
  console.log(`ok plaintext=${new TextDecoder().decode(utxo)}`);
} finally {
  keys.destroy();
}
