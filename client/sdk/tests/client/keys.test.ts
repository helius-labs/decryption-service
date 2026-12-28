// Covers INV-13 (shared decrypt calls, the nullifier secrets kept from the first, and destroy).

import { describe, expect, it, vi } from "vitest";

import { decodeLowerHex } from "../../src/wire/encoding.js";
import type { DecryptItem } from "../../src/wire/protocol.js";
import { ServiceKeys, type OpenedUtxos } from "../../src/client/keys.js";

const bytes = (fill: number, length = 32) => new Uint8Array(length).fill(fill);
const utxo = (fill: number) => ({
  ciphertext: bytes(fill, 50),
  tag: bytes(fill),
  salt: bytes(0, 16),
  slotIndex: fill,
});

const secrets = (fill: number) => [{ seedVersion: 1, nullifierSecret: bytes(fill, 31) }];

function opened(items: readonly DecryptItem[]): OpenedUtxos {
  return {
    plaintexts: items.map((item) => decodeLowerHex(item.ciphertext)),
    nullifierSecrets: secrets(5),
  };
}

function keys(decrypt = vi.fn(async (items: readonly DecryptItem[]) => opened(items))) {
  return { decrypt, keys: new ServiceKeys(decrypt) };
}

describe("the keys of an address under the service", () => {
  it("open outputs through the service, in order", async () => {
    const { decrypt, keys: held } = keys();
    expect(await held.decrypt([])).toEqual([]);
    expect(decrypt).not.toHaveBeenCalled();
    expect(await held.decrypt([utxo(7), utxo(8)])).toEqual([bytes(7, 50), bytes(8, 50)]);
    expect(decrypt.mock.calls[0]?.[0]).toEqual([7, 8].map((fill) => ({
      ciphertext: `0${fill}`.repeat(50),
      tag: `0${fill}`.repeat(32),
      salt: "00".repeat(16),
      slot_index: String(fill),
      label: "Transfer",
    })));
    expect(await held.nullifierSecrets()).toEqual(secrets(5));
    expect(decrypt).toHaveBeenCalledOnce();
  });

  it("refuse a malformed UTXO before the service is asked", async () => {
    const { decrypt, keys: held } = keys();
    for (const bad of [
      { tag: bytes(1, 31) },
      { salt: bytes(1, 32) },
      { slotIndex: -1 },
      { slotIndex: 1.5 },
      { slotIndex: 2 ** 32 },
    ]) {
      await expect(held.decrypt([utxo(7), { ...utxo(8), ...bad }])).rejects.toMatchObject({ code: "InvalidUtxo" });
    }
    expect(decrypt).not.toHaveBeenCalled();
  });

  it("share one decrypt when the nullifier secrets are read beside the UTXOs", async () => {
    const { decrypt, keys: held } = keys(vi.fn(async (items: readonly DecryptItem[]) => {
      await Promise.resolve();
      return opened(items);
    }));
    const [read, plaintexts] = await Promise.all([held.nullifierSecrets(), held.decrypt([utxo(7)])]);
    expect(plaintexts).toEqual([bytes(7, 50)]);
    expect(read).toEqual(secrets(5));
    expect(decrypt).toHaveBeenCalledOnce();
    expect(decrypt.mock.calls[0]?.[0]).toHaveLength(1);
  });

  it("fetch the nullifier secrets once, with an empty batch, and hand out copies", async () => {
    const { decrypt, keys: held } = keys();
    const [first, second] = await Promise.all([held.nullifierSecrets(), held.nullifierSecrets()]);
    first[0]!.nullifierSecret.fill(0);
    expect(second).toEqual(secrets(5));
    expect(await held.nullifierSecrets()).toEqual(secrets(5));
    expect(decrypt.mock.calls.map(([items]) => items)).toEqual([[]]);

    // A later decrypt returns the secrets again; the keys already hold them and wipe that copy.
    await held.decrypt([utxo(7)]);
    expect((await decrypt.mock.results[1]?.value as OpenedUtxos).nullifierSecrets).toEqual(secrets(0));
    expect(await held.nullifierSecrets()).toEqual(secrets(5));
  });

  it("ask again after a decrypt that failed", async () => {
    const { decrypt, keys: held } = keys();
    decrypt.mockRejectedValueOnce(new Error("unavailable"));
    await expect(held.nullifierSecrets()).rejects.toThrow("unavailable");
    expect(await held.nullifierSecrets()).toEqual(secrets(5));
    expect(decrypt).toHaveBeenCalledTimes(2);
  });

  it("wipe the nullifier secrets and refuse further calls after destroy", async () => {
    const { decrypt, keys: held } = keys();
    expect(await held.nullifierSecrets()).toEqual(secrets(5));
    held.destroy();
    expect((await decrypt.mock.results[0]?.value as OpenedUtxos).nullifierSecrets).toEqual(secrets(0));
    await expect(held.nullifierSecrets()).rejects.toThrow("destroyed");
    await expect(held.decrypt([])).rejects.toThrow("destroyed");
    await expect(held.decrypt([utxo(7)])).rejects.toThrow("destroyed");
    expect(decrypt).toHaveBeenCalledOnce();
  });

  it("wipe nullifier secrets that arrive after destroy", async () => {
    let arrive!: (opened: OpenedUtxos) => void;
    const { keys: held } = keys(vi.fn(() => new Promise<OpenedUtxos>((resolve) => { arrive = resolve; })));
    const pending = expect(held.nullifierSecrets()).rejects.toThrow("destroyed");
    await vi.waitFor(() => expect(arrive).toBeDefined());
    held.destroy();
    const late = opened([]);
    arrive(late);
    await pending;
    expect(late.nullifierSecrets).toEqual(secrets(0));
  });
});
