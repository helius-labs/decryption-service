import { encodeLowerHex } from "@heliuslabs/spr-decryption-service";

import { hostedService, owner } from "../src/lib.js";

const service = hostedService();
const recipient = await service.address((await owner()).address);
console.log(`ok viewing_public_key=${encodeLowerHex(recipient.viewingPublicKey.toBytes())}`);
