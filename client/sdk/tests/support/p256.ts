import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";

export function signP256Prehash(secret: Uint8Array, digest: Uint8Array): Uint8Array {
  const sig = p256.sign(digest, secret, { lowS: true, prehash: false });
  return sig.toCompactRawBytes();
}

export function signP256Message(secret: Uint8Array, message: Uint8Array): Uint8Array {
  return signP256Prehash(secret, sha256(message));
}
