import { hostedService, owner } from "../src/lib.js";

const keys = hostedService().keys(await owner());
try {
  const secret = await keys.nullifierSecret();
  console.log(`ok nullifier_secret_len=${secret.length}`);
  secret.fill(0);
} finally {
  keys.destroy();
}
