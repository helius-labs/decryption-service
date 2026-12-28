import { awaitWithSignal, type DecryptionServiceRequestOptions } from "../connection/http.js";
import { requireBytes, requireSlotIndex, type NullifierSecret } from "../crypto/user-keys.js";
import { SALT_LEN, TAG_LEN } from "../wire/constants.js";
import { encodeLowerHex, requireHex } from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import type { DecryptItem } from "../wire/protocol.js";

/** One encrypted output of a transfer. */
export type EncryptedUtxo = {
  /** The output's ciphertext, without `sender_index` and `encrypted_utxo_key`. */
  readonly ciphertext: Uint8Array;
  /** The 32-byte tag its key was requested with: the sender's owner tag. */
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

/** One plaintext per item, plus the address's nullifier secrets, which the keys wipe. */
export type OpenedUtxos = {
  readonly plaintexts: readonly Uint8Array[];
  readonly nullifierSecrets: readonly NullifierSecret[];
};

export function wipe(secrets: readonly NullifierSecret[]): void {
  for (const { nullifierSecret } of secrets) nullifierSecret.fill(0);
}

/** Opens items with the owner's keys. An empty list still returns the nullifier secrets. */
type Decrypt = (
  items: readonly DecryptItem[],
  options?: DecryptionServiceRequestOptions,
) => Promise<OpenedUtxos>;

/** Reads the UTXOs of one address through the decryption service. */
export interface DecryptionServiceKeys {
  /**
   * The plaintexts, in order. A UTXO whose salt starts with a seed version the service does not
   * know opens to nothing. The cipher has no authentication tag, so recompute each UTXO commitment
   * and discard a plaintext that does not match.
   */
  decrypt(
    utxos: readonly EncryptedUtxo[],
    options?: DecryptionServiceRequestOptions,
  ): Promise<readonly Uint8Array[]>;
  /**
   * A copy of the nullifier secret of each seed version. A UTXO is spent with the one whose
   * version is the first byte of its salt. The caller wipes them.
   * The first UTXO decrypt supplies them. A spend that has not opened UTXOs fetches them once.
   */
  nullifierSecrets(options?: DecryptionServiceRequestOptions): Promise<readonly NullifierSecret[]>;
  destroy(): void;
}

/**
 * Delegates decryption to the service and keeps the nullifier secrets.
 * They arrive with the first Decrypt. A concurrent read of them waits for that call
 * instead of sending an empty batch of its own.
 */
export class ServiceKeys implements DecryptionServiceKeys {
  readonly #decrypt: Decrypt;
  #secrets: readonly NullifierSecret[] | undefined;
  #opening: Promise<void> | undefined;
  #destroyed = false;

  constructor(decrypt: Decrypt) {
    this.#decrypt = decrypt;
  }

  async nullifierSecrets(
    options?: DecryptionServiceRequestOptions,
  ): Promise<readonly NullifierSecret[]> {
    this.#checkLive();
    if (this.#secrets === undefined && this.#opening === undefined) {
      // A UTXO decrypt started in this turn claims the secrets. Wait for it
      // before sending an empty batch.
      await Promise.resolve();
      this.#checkLive();
      if (this.#secrets === undefined && this.#opening === undefined) {
        this.#claim(this.#decrypt([], options));
      }
    }
    if (this.#secrets === undefined) await awaitWithSignal(this.#opening!, options?.signal);
    this.#checkLive();
    return this.#secrets!.map(({ seedVersion, nullifierSecret }) => ({
      seedVersion,
      nullifierSecret: nullifierSecret.slice(),
    }));
  }

  async decrypt(
    utxos: readonly EncryptedUtxo[],
    options?: DecryptionServiceRequestOptions,
  ): Promise<readonly Uint8Array[]> {
    this.#checkLive();
    if (utxos.length === 0) return [];
    const job = this.#decrypt(utxos.map(decryptItem), options);
    const ownsSecrets = this.#secrets === undefined && this.#opening === undefined;
    if (ownsSecrets) this.#claim(job);
    const opened = await job;
    if (!ownsSecrets) wipe(opened.nullifierSecrets);
    return opened.plaintexts;
  }

  destroy(): void {
    this.#destroyed = true;
    wipe(this.#secrets ?? []);
    this.#secrets = undefined;
  }

  #claim(job: Promise<OpenedUtxos>): void {
    const ready = job.then((opened) => {
      if (this.#destroyed) wipe(opened.nullifierSecrets);
      else this.#secrets = opened.nullifierSecrets;
    });
    this.#opening = ready;
    void ready.catch(() => {
      if (this.#opening === ready) this.#opening = undefined;
    });
  }

  #checkLive(): void {
    if (this.#destroyed) throw new Error("decryption service keys are destroyed");
  }
}
