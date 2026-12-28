import { gcm } from "@noble/ciphers/aes";
import { concatBytes } from "@noble/hashes/utils";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";

import { KEM_CIPHERTEXT_LEN } from "../wire/constants.js";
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

const AES_KEY_LEN = 32;
const NONCE_LEN = 12;

/** A frame key pair. The holder wipes `secretKey`. */
export type FrameKeyPair = {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
};

/** A fresh key pair, or the one of a 64-byte `d || z` seed of FIPS 203. */
export function generateFrameKeyPair(seed?: Uint8Array): FrameKeyPair {
  return ml_kem1024.keygen(seed);
}

/** Refuses a key that fails the encapsulation key check of FIPS 203, section 7.2. */
function encapsulate(publicKey: Uint8Array): ReturnType<typeof ml_kem1024.encapsulate> {
  try {
    return ml_kem1024.encapsulate(publicKey);
  } catch {
    throw new DecryptionServiceError("InvalidPublicKey");
  }
}

export function requireFramePublicKey(bytes: Uint8Array): void {
  encapsulate(bytes);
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
  const { cipherText, sharedSecret } = encapsulate(publicKey);
  try {
    return concatBytes(
      cipherText,
      withFrameCipher(domain, sharedSecret, (cipher) => cipher.encrypt(plaintext)),
    );
  } finally {
    sharedSecret.fill(0);
  }
}

/** Refuses a frame that is truncated, altered, sealed to another key, or sealed for the other direction. */
export function openFrame(
  domain: FrameDomain,
  secretKey: Uint8Array,
  frame: Uint8Array,
): Uint8Array {
  let sharedSecret: Uint8Array | undefined;
  try {
    sharedSecret = ml_kem1024.decapsulate(frame.subarray(0, KEM_CIPHERTEXT_LEN), secretKey);
    return withFrameCipher(domain, sharedSecret, (cipher) =>
      cipher.decrypt(frame.subarray(KEM_CIPHERTEXT_LEN)),
    );
  } catch {
    throw new DecryptionServiceError("InvalidEncryptedEnvelope");
  } finally {
    sharedSecret?.fill(0);
  }
}
