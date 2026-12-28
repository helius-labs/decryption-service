import { hostedService, owner } from "../src/lib.js";

const keys = hostedService().keys(await owner());
try {
  for (const { seedVersion, nullifierSecret } of await keys.nullifierSecrets()) {
    console.log(`ok seed_version=${seedVersion} nullifier_secret_len=${nullifierSecret.length}`);
    nullifierSecret.fill(0);
  }
} finally {
  keys.destroy();
}
