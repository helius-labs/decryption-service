import { encryptUtxo } from "@heliuslabs/spr-decryption-service";

import { setup } from "./setup.js";

async function main(): Promise<void> {
  const { service, owner } = await setup();

  // The sender's side: a key for the owner's address, which needs no signature from the owner.
  const plaintext = new TextEncoder().encode("ten usdc");
  const tag = crypto.getRandomValues(new Uint8Array(32));
  const { salt, keys: issued } = await service.encryptionKeys([{ address: owner.address, tag }]);
  const { utxoKey } = issued[0]!;
  const ciphertext = encryptUtxo(plaintext, { utxoKey, salt, slotIndex: 0 });
  utxoKey.fill(0);

  // The owner's side: Turnkey signs one decrypt approval, which also yields the nullifier secrets.
  const keys = service.keys(owner);
  try {
    const [opened] = await keys.decrypt([{ ciphertext, tag, salt, slotIndex: 0 }]);
    if (opened === undefined || !Buffer.from(opened).equals(plaintext)) {
      throw new Error("the service returned a different plaintext");
    }
    const secrets = await keys.nullifierSecrets();
    console.log(
      `ok owner=${owner.address} plaintext=${new TextDecoder().decode(opened)} nullifier_secrets=${secrets.length}`,
    );
    for (const { nullifierSecret } of secrets) nullifierSecret.fill(0);
  } finally {
    keys.destroy();
  }
}

await main();
