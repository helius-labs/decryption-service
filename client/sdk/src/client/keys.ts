import type { Address } from "@solana/kit";

import { awaitWithSignal, type DecryptionServiceRequestOptions } from "../connection/http.js";
import { requireBytes, requireSlotIndex } from "../crypto/user-keys.js";
import { SALT_LEN, TAG_LEN } from "../wire/constants.js";
import { encodeLowerHex, requireHex } from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import type { DecryptItem } from "../wire/protocol.js";

/** One encrypted output of a transfer. */
export type EncryptedUtxo = {
  /** Without the tag that precedes it in a confidential output. */
  readonly ciphertext: Uint8Array;
  /** The 32-byte tag its key was requested with: the sender's owner tag, or an anonymous output's view tag. */
  readonly tag: Uint8Array;
  /** The 16-byte salt the transaction publishes. */
  readonly salt: Uint8Array;
  /** The output's slot index. */
  readonly slotIndex: number;
};

/** One UTXO on the wire's terms. The enclave would refuse a malformed one after the owner signed. */
function decryptItem(utxo: EncryptedUtxo): DecryptItem {
  return {
    ciphertext: encodeLowerHex(utxo.ciphertext),
    tag: encodeLowerHex(requireBytes(utxo.tag, TAG_LEN, "InvalidUtxo")),
    salt: encodeLowerHex(requireBytes(utxo.salt, SALT_LEN, "InvalidUtxo")),
    slot_index: String(requireSlotIndex(utxo.slotIndex)),
    label: "Transfer",
  };
}

/** Split when the serialized request would exceed the executor's byte budget. */
export async function batched<TItem, TAnswer>(
  items: readonly TItem[],
  call: (batch: readonly TItem[]) => Promise<readonly TAnswer[]>,
): Promise<readonly TAnswer[]> {
  const answers: TAnswer[] = [];
  const send = async (batch: readonly TItem[]): Promise<void> => {
    let answer: readonly TAnswer[];
    try {
      answer = await call(batch);
    } catch (error) {
      // RequestTooLarge is raised locally before signing or sending. A
      // single item that cannot fit must fail rather than retry forever.
      if (!(error instanceof DecryptionServiceError) || error.code !== "RequestTooLarge" || batch.length < 2) {
        throw error;
      }
      const middle = Math.floor(batch.length / 2);
      await send(batch.slice(0, middle));
      await send(batch.slice(middle));
      return;
    }
    answers.push(...answer);
  };
  if (items.length > 0) await send(items);
  return answers;
}

export function checkHexList(values: unknown, count: number): asserts values is string[] {
  if (!Array.isArray(values) || values.length !== count) {
    throw new DecryptionServiceError("ReplyBindingMismatch");
  }
  for (const value of values) requireHex(value);
}

/** One plaintext per item, plus the address's nullifier secret. The keys wipe `nullifierSecret`. */
export type OpenedUtxos = {
  readonly plaintexts: readonly Uint8Array[];
  readonly nullifierSecret: Uint8Array;
};

/** Opens items with the owner's keys. An empty list still returns the nullifier secret. */
type Decrypt = (
  items: readonly DecryptItem[],
  options?: DecryptionServiceRequestOptions,
) => Promise<OpenedUtxos>;

/** Reads the UTXOs of one address through the decryption service. */
export interface DecryptionServiceKeys {
  /** The address whose UTXOs these keys open: the signer, or the owner that granted it. */
  readonly owner: Address;
  /**
   * The plaintexts, in order. The cipher has no authentication tag, so recompute each UTXO
   * commitment and discard a plaintext that does not match.
   */
  decrypt(
    utxos: readonly EncryptedUtxo[],
    options?: DecryptionServiceRequestOptions,
  ): Promise<readonly Uint8Array[]>;
  /**
   * A copy of the 31-byte nullifier secret. The caller wipes it.
   * The first UTXO decrypt supplies it. A spend that has not opened UTXOs fetches it once.
   */
  nullifierSecret(options?: DecryptionServiceRequestOptions): Promise<Uint8Array>;
  destroy(): void;
}

/**
 * Delegates decryption to the service and keeps the nullifier secret.
 * The secret arrives with the first Decrypt. A concurrent read of it waits for that call
 * instead of sending an empty batch of its own.
 */
export class ServiceKeys implements DecryptionServiceKeys {
  readonly owner: Address;
  readonly #decrypt: Decrypt;
  #secret: Uint8Array | undefined;
  #opening: Promise<void> | undefined;
  #destroyed = false;

  constructor(owner: Address, decrypt: Decrypt) {
    this.owner = owner;
    this.#decrypt = decrypt;
  }

  async nullifierSecret(options?: DecryptionServiceRequestOptions): Promise<Uint8Array> {
    this.#checkLive();
    if (this.#secret === undefined && this.#opening === undefined) {
      // A UTXO decrypt started in this turn claims the secret. Wait for it
      // before sending an empty batch.
      await Promise.resolve();
      this.#checkLive();
      if (this.#secret === undefined && this.#opening === undefined) {
        this.#claim(this.#decrypt([], options));
      }
    }
    if (this.#secret === undefined) await awaitWithSignal(this.#opening!, options?.signal);
    this.#checkLive();
    if (this.#secret === undefined) throw new DecryptionServiceError("ReplyBindingMismatch");
    return this.#secret.slice();
  }

  async decrypt(
    utxos: readonly EncryptedUtxo[],
    options?: DecryptionServiceRequestOptions,
  ): Promise<readonly Uint8Array[]> {
    this.#checkLive();
    if (utxos.length === 0) return [];
    const job = this.#decrypt(utxos.map(decryptItem), options);
    const ownsSecret = this.#secret === undefined && this.#opening === undefined;
    if (ownsSecret) this.#claim(job);
    const opened = await job;
    if (!ownsSecret) opened.nullifierSecret.fill(0);
    return opened.plaintexts;
  }

  destroy(): void {
    this.#destroyed = true;
    this.#secret?.fill(0);
    this.#secret = undefined;
  }

  #claim(job: Promise<OpenedUtxos>): void {
    const ready = job.then((opened) => {
      this.#install(opened.nullifierSecret);
    });
    this.#opening = ready;
    void ready.catch(() => {
      if (this.#opening === ready) this.#opening = undefined;
    });
  }

  #install(secret: Uint8Array): void {
    if (!this.#destroyed && this.#secret === undefined) this.#secret = secret.slice();
    secret.fill(0);
  }

  #checkLive(): void {
    if (this.#destroyed) throw new Error("decryption service keys are destroyed");
  }
}
