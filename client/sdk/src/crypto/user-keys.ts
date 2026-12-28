import { ctr } from "@noble/ciphers/aes";
import { hkdf } from "@noble/hashes/hkdf";
import { sha3_512 } from "@noble/hashes/sha3";
import { concatBytes } from "@noble/hashes/utils";

import {
  NULLIFIER_SECRET_LEN,
  SALT_LEN,
  TAG_LEN,
  USER_SEED_LEN,
  UTXO_KEY_LEN,
} from "../wire/constants.js";
import { DecryptionServiceError } from "../wire/error.js";

const te = new TextEncoder();
const NULLIFIER_KEY_LABEL = te.encode("TSPP/decryption-service/nf_key/v1");
const TAG_KEY_LABEL = te.encode("TSPP/decryption-service/tag_key/v1");
const UTXO_KEY_LABEL = te.encode("TSPP/decryption-service/utxo_key/v1");
/** SPR `ConfidentialAes`. */
const CONFIDENTIAL_AES_LABEL = te.encode("TSPP/aes/tx");

const AES_KEY_LEN = 32;
const NONCE_LEN = 12;
const MAX_U32 = 0xffff_ffff;

/** HKDF-SHA3-512 with an empty HKDF salt. */
export function hkdfSha3(ikm: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  return hkdf(sha3_512, ikm, undefined, info, length);
}

export function requireBytes(value: Uint8Array, length: number, code: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== length) throw new DecryptionServiceError(code);
  return value;
}

export function requireSlotIndex(slotIndex: number): number {
  if (!Number.isInteger(slotIndex) || slotIndex < 0 || slotIndex > MAX_U32) {
    throw new DecryptionServiceError("InvalidUtxo");
  }
  return slotIndex;
}

/** Spends the UTXOs of one address whose salt starts with `seedVersion`. */
export type NullifierSecret = {
  readonly seedVersion: number;
  /** 31 bytes. */
  readonly nullifierSecret: Uint8Array;
};

/**
 * The root of one address's keys, which an owner exports once. Whoever holds it reads every UTXO
 * encrypted to the address under its seed version, and it cannot be revoked.
 */
export class UserSeed {
  readonly seedVersion: number;
  readonly #seed: Uint8Array;
  #destroyed = false;

  private constructor(seedVersion: number, seed: Uint8Array) {
    this.seedVersion = seedVersion;
    this.#seed = seed;
  }

  /** Copies `bytes`; the caller wipes its own. */
  static fromBytes(seedVersion: number, bytes: Uint8Array): UserSeed {
    return new UserSeed(seedVersion, requireBytes(bytes, USER_SEED_LEN, "InvalidUserSeed").slice());
  }

  /** A copy of the seed, to store with `seedVersion`. The caller wipes it. */
  toBytes(): Uint8Array {
    return this.#live().slice();
  }

  /** The caller wipes it. */
  nullifierSecret(): NullifierSecret {
    return {
      seedVersion: this.seedVersion,
      nullifierSecret: hkdfSha3(this.#live(), NULLIFIER_KEY_LABEL, NULLIFIER_SECRET_LEN),
    };
  }

  /**
   * The key of the UTXOs sent to this address under `tag` in the transaction that publishes
   * `salt`. The caller wipes it. An owner that draws a salt for its own change sets the first byte
   * to `seedVersion`, or the service cannot open the change.
   */
  utxoKey(tag: Uint8Array, salt: Uint8Array): Uint8Array {
    const seed = this.#live();
    requireBytes(tag, TAG_LEN, "InvalidUtxo");
    requireBytes(salt, SALT_LEN, "InvalidUtxo");
    const tagKey = hkdfSha3(seed, concatBytes(TAG_KEY_LABEL, tag), 32);
    try {
      return hkdfSha3(tagKey, concatBytes(UTXO_KEY_LABEL, salt), UTXO_KEY_LEN);
    } finally {
      tagKey.fill(0);
    }
  }

  destroy(): void {
    this.#destroyed = true;
    this.#seed.fill(0);
  }

  #live(): Uint8Array {
    if (this.#destroyed) throw new Error("user seed is destroyed");
    return this.#seed;
  }
}

/** The SPR UTXO cipher under one UTXO key, in the transaction and slot that carry the output. */
export type UtxoCipherInput = {
  /** 32 bytes, from `encryptionKeys` or `UserSeed.utxoKey`. */
  readonly utxoKey: Uint8Array;
  /** The 16-byte salt the transaction publishes. */
  readonly salt: Uint8Array;
  readonly slotIndex: number;
};

/**
 * AES-256-CTR. The same key, salt and slot must not encrypt two different plaintexts: they fix the
 * keystream, so a sender that rebuilds a transaction requests new keys.
 */
export function encryptUtxo(plaintext: Uint8Array, input: UtxoCipherInput): Uint8Array {
  requireBytes(input.utxoKey, UTXO_KEY_LEN, "InvalidUtxo");
  requireBytes(input.salt, SALT_LEN, "InvalidUtxo");
  const slot = new Uint8Array(4);
  new DataView(slot.buffer).setUint32(0, requireSlotIndex(input.slotIndex), false);
  const okm = hkdfSha3(
    input.utxoKey,
    concatBytes(CONFIDENTIAL_AES_LABEL, input.salt, slot),
    AES_KEY_LEN + NONCE_LEN,
  );
  // The first counter block of AES-256-GCM's keystream, which SPR's AES-CTR starts at.
  const counter = new Uint8Array(16);
  counter.set(okm.subarray(AES_KEY_LEN));
  counter[15] = 2;
  try {
    return ctr(okm.subarray(0, AES_KEY_LEN), counter).encrypt(plaintext);
  } finally {
    okm.fill(0);
  }
}

/**
 * There is no authentication tag: a wrong key, salt or slot yields unrelated bytes, which the
 * wallet finds by recomputing the UTXO commitment.
 */
export function decryptUtxo(ciphertext: Uint8Array, input: UtxoCipherInput): Uint8Array {
  return encryptUtxo(ciphertext, input);
}
