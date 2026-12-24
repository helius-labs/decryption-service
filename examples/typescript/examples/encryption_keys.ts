import { encodeLowerHex } from "@heliuslabs/spr-decryption-service";

import { hostedService, owner } from "../src/lib.js";

const service = hostedService();
const recipient = (await owner()).address;
const tag = crypto.getRandomValues(new Uint8Array(32));
const { salt, keys } = await service.encryptionKeys([{ address: recipient, tag }]);
console.log(`ok salt=${encodeLowerHex(salt)} nullifier_public_key=${encodeLowerHex(keys[0]!.nullifierPublicKey)}`);
