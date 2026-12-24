import { gcm } from "@noble/ciphers/aes";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";

import {
  FRAME_OVERHEAD,
  FRAME_PUBLIC_KEY_LEN,
  KEM_CIPHERTEXT_LEN,
} from "../wire/constants.js";
import { DecryptionServiceError } from "../wire/error.js";
import { hkdfSha3 } from "./user-keys.js";

// The encrypted frame requests and replies travel in. This module is the only one that names the
// KEM; `wire/src/frame.rs` is the Rust side.
//
//   (kem_ciphertext, shared_secret) = ML-KEM-1024.Encaps(public_key)
//   okm   = HKDF-SHA3-512(hkdf_salt = empty, ikm = shared_secret, info = domain, 44)
//   frame = kem_ciphertext || AES-256-GCM(key = okm[0..32], nonce = okm[32..44], plaintext)
//
// Every shared secret encrypts one frame, so the derived nonce never repeats under its key.

const te = new TextEncoder();
/** A frame sealed for one direction does not open as the other. */
const DOMAINS = {
  request: te.encode("TSPP/decryption-service/request/v1"),
  response: te.encode("TSPP/decryption-service/response/v1"),
} as const;

export type FrameDomain = keyof typeof DOMAINS;

const KEY_SEED_LEN = 64;
const ENCAPSULATION_RANDOMNESS_LEN = 32;
const AES_KEY_LEN = 32;
const NONCE_LEN = 12;
const ML_KEM_MODULUS = 3329;
/** Four polynomials of 256 coefficients, 12 bits each. The matrix seed follows them. */
const ENCODED_COEFFICIENTS_LEN = 4 * 384;

/** A frame key pair. The holder wipes `secretKey`. */
export type FrameKeyPair = {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
};

/** The key pair of a 64-byte `d || z` seed of FIPS 203. */
export function frameKeyPairFromSeed(seed: Uint8Array): FrameKeyPair {
  const { publicKey, secretKey } = ml_kem1024.keygen(seed);
  return { publicKey, secretKey };
}

export function generateFrameKeyPair(): FrameKeyPair {
  const seed = crypto.getRandomValues(new Uint8Array(KEY_SEED_LEN));
  try {
    return frameKeyPairFromSeed(seed);
  } finally {
    seed.fill(0);
  }
}

/** The encapsulation key check of FIPS 203, section 7.2: the length, and every coefficient below the modulus. */
export function requireFramePublicKey(bytes: Uint8Array): Uint8Array {
  if (bytes.length !== FRAME_PUBLIC_KEY_LEN) throw new DecryptionServiceError("InvalidPublicKey");
  for (let i = 0; i < ENCODED_COEFFICIENTS_LEN; i += 3) {
    const middle = bytes[i + 1]!;
    const first = bytes[i]! | ((middle & 0x0f) << 8);
    const second = (middle >> 4) | (bytes[i + 2]! << 4);
    if (first >= ML_KEM_MODULUS || second >= ML_KEM_MODULUS) {
      throw new DecryptionServiceError("InvalidPublicKey");
    }
  }
  return bytes;
}

function withFrameCipher<T>(
  domain: FrameDomain,
  sharedSecret: Uint8Array,
  run: (cipher: ReturnType<typeof gcm>) => T,
): T {
  const okm = hkdfSha3(sharedSecret, DOMAINS[domain], AES_KEY_LEN + NONCE_LEN);
  try {
    return run(gcm(okm.subarray(0, AES_KEY_LEN), okm.subarray(AES_KEY_LEN)));
  } finally {
    okm.fill(0);
  }
}

/** Encrypts `plaintext` to `publicKey` under a fresh shared secret. */
export function sealFrame(
  domain: FrameDomain,
  publicKey: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  requireFramePublicKey(publicKey);
  const randomness = crypto.getRandomValues(new Uint8Array(ENCAPSULATION_RANDOMNESS_LEN));
  let sharedSecret: Uint8Array | undefined;
  try {
    const encapsulated = ml_kem1024.encapsulate(publicKey, randomness);
    sharedSecret = encapsulated.sharedSecret;
    const sealed = withFrameCipher(domain, sharedSecret, (cipher) => cipher.encrypt(plaintext));
    const frame = new Uint8Array(KEM_CIPHERTEXT_LEN + sealed.length);
    frame.set(encapsulated.cipherText);
    frame.set(sealed, KEM_CIPHERTEXT_LEN);
    return frame;
  } finally {
    randomness.fill(0);
    sharedSecret?.fill(0);
  }
}

/** Refuses a frame that is truncated, altered, sealed to another key, or sealed for the other direction. */
export function openFrame(
  domain: FrameDomain,
  secretKey: Uint8Array,
  frame: Uint8Array,
): Uint8Array {
  if (frame.length < FRAME_OVERHEAD) throw new DecryptionServiceError("InvalidEncryptedEnvelope");
  let sharedSecret: Uint8Array | undefined;
  try {
    sharedSecret = ml_kem1024.decapsulate(frame.slice(0, KEM_CIPHERTEXT_LEN), secretKey);
    return withFrameCipher(domain, sharedSecret, (cipher) =>
      cipher.decrypt(frame.subarray(KEM_CIPHERTEXT_LEN)),
    );
  } catch {
    throw new DecryptionServiceError("InvalidEncryptedEnvelope");
  } finally {
    sharedSecret?.fill(0);
  }
}
