import { sha512 } from "@noble/hashes/sha2";

import { generateFrameKeyPair, type FrameKeyPair } from "../../src/crypto/frame.js";

/** A deterministic frame key pair, by the rule of `frame_key_seed` in `wire/tests/fixtures/mod.rs`. */
export function frameKeyPair(label: string): FrameKeyPair {
  return generateFrameKeyPair(sha512(new TextEncoder().encode(label)));
}
