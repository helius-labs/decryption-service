// Covers INV-12 (QOS 130-byte public key split).

import { p256 } from "@noble/curves/p256";
import { expect, it } from "vitest";

import { parseQosP256Public } from "../../src/crypto/p256.js";
import { encodeLowerHex } from "../../src/wire/encoding.js";
import { secret } from "../support/p256.js";

it("splits the 130-byte QOS public key into distinct encryption and signing keys", () => {
  const encryption = p256.getPublicKey(secret("enc"), false);
  const signing = p256.getPublicKey(secret("sig"), false);
  const parsed = parseQosP256Public(Uint8Array.from([...encryption, ...signing]));
  expect(encodeLowerHex(parsed.encryption)).toBe(encodeLowerHex(encryption));
  expect(encodeLowerHex(parsed.signing)).toBe(encodeLowerHex(signing));
  expect(() => parseQosP256Public(encryption)).toThrowError("InvalidPublicKey");
});
