import { hostedService, owner, sameBytes, utxosFor } from "../src/lib.js";

const service = hostedService();
const signer = await owner();
const keys = service.keys(signer);
try {
  const first = new TextEncoder().encode("ten usdc");
  const second = new TextEncoder().encode("two sol");
  const opened = await keys.decrypt(await utxosFor(service, signer.address, [first, second]));
  const [openedFirst, openedSecond] = opened;
  if (
    openedFirst === undefined ||
    openedSecond === undefined ||
    !sameBytes(openedFirst, first) ||
    !sameBytes(openedSecond, second)
  ) {
    process.exit(1);
  }
  console.log(
    `ok plaintexts=${new TextDecoder().decode(openedFirst)},${new TextDecoder().decode(openedSecond)}`,
  );
} finally {
  keys.destroy();
}
