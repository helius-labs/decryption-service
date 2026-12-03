import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";

import { encodeLowerHex } from "../../src/wire/encoding.js";

/** A deterministic 32-byte test secret. */
export function secret(label: string): Uint8Array {
  return sha256(new TextEncoder().encode(label));
}

/** The hex QOS public key (encryption then signing point) for two secrets. */
export function qosPublic(encryptionSecret: Uint8Array, signingSecret: Uint8Array): string {
  return encodeLowerHex(Uint8Array.from([
    ...p256.getPublicKey(encryptionSecret, false),
    ...p256.getPublicKey(signingSecret, false),
  ]));
}

export function signP256Prehash(secret: Uint8Array, digest: Uint8Array): Uint8Array {
  const sig = p256.sign(digest, secret, { lowS: true, prehash: false });
  return sig.toCompactRawBytes();
}

export function signP256Message(secret: Uint8Array, message: Uint8Array): Uint8Array {
  return signP256Prehash(secret, sha256(message));
}
