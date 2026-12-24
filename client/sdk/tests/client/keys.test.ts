// Covers INV-13 (shared decrypt calls, the nullifier secret kept from the first, and destroy).

import { address } from "@solana/kit";
import { describe, expect, it, vi } from "vitest";

import { decodeLowerHex } from "../../src/wire/encoding.js";
import type { DecryptItem } from "../../src/wire/protocol.js";
import { ServiceKeys, type OpenedUtxos } from "../../src/client/keys.js";

const bytes = (fill: number, length = 32) => new Uint8Array(length).fill(fill);
const owner = address("11111111111111111111111111111111");
const utxo = (fill: number) => ({
  ciphertext: bytes(fill, 50),
  tag: bytes(fill),
  salt: bytes(0, 16),
  slotIndex: fill,
});

function opened(secret: Uint8Array, items: readonly DecryptItem[]): OpenedUtxos {
  return {
    plaintexts: items.map((item) => decodeLowerHex(item.ciphertext)),
    nullifierSecret: secret.slice(),
  };
}

function keys(decrypt = vi.fn(async (items: readonly DecryptItem[]) => opened(bytes(5, 31), items))) {
  return { decrypt, keys: new ServiceKeys(owner, decrypt) };
}

describe("the keys of an address under the service", () => {
  it("name the owner and send nothing until used", () => {
    const { decrypt, keys: held } = keys();
    expect(held.owner).toBe(owner);
    expect(decrypt).not.toHaveBeenCalled();
  });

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
    expect(await held.nullifierSecret()).toEqual(bytes(5, 31));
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

  it("share one decrypt when the nullifier secret is read beside the UTXOs", async () => {
    const { decrypt, keys: held } = keys(vi.fn(async (items: readonly DecryptItem[]) => {
      await Promise.resolve();
      return opened(bytes(5, 31), items);
    }));
    const [secret, plaintexts] = await Promise.all([held.nullifierSecret(), held.decrypt([utxo(7)])]);
    expect(plaintexts).toEqual([bytes(7, 50)]);
    expect(secret).toEqual(bytes(5, 31));
    expect(decrypt).toHaveBeenCalledOnce();
    expect(decrypt.mock.calls[0]?.[0]).toHaveLength(1);
  });

  it("fetch the nullifier secret once, with an empty batch, and hand out copies", async () => {
    const { decrypt, keys: held } = keys();
    const [first, second] = await Promise.all([held.nullifierSecret(), held.nullifierSecret()]);
    first.fill(0);
    expect(second).toEqual(bytes(5, 31));
    expect(await held.nullifierSecret()).toEqual(bytes(5, 31));
    expect(decrypt.mock.calls.map(([items]) => items)).toEqual([[]]);

    // A later decrypt returns the secret again; the keys already hold it and wipe that copy.
    await held.decrypt([utxo(7)]);
    expect((await decrypt.mock.results[1]?.value as OpenedUtxos).nullifierSecret).toEqual(new Uint8Array(31));
    expect(await held.nullifierSecret()).toEqual(bytes(5, 31));
  });

  it("ask again after a decrypt that failed", async () => {
    const { decrypt, keys: held } = keys();
    decrypt.mockRejectedValueOnce(new Error("unavailable"));
    await expect(held.nullifierSecret()).rejects.toThrow("unavailable");
    expect(await held.nullifierSecret()).toEqual(bytes(5, 31));
    expect(decrypt).toHaveBeenCalledTimes(2);
  });

  it("wipe the nullifier secret and refuse further calls after destroy", async () => {
    const { decrypt, keys: held } = keys();
    const slice = vi.spyOn(Uint8Array.prototype, "slice");
    expect(await held.nullifierSecret()).toEqual(bytes(5, 31));
    // The first copy of the 31-byte secret after the service returned it is the one the keys hold.
    const copies = slice.mock.results.map(({ value }) => value as Uint8Array).filter((copy) => copy.length === 31);
    slice.mockRestore();
    const kept = copies[1]!;
    expect(kept).toEqual(bytes(5, 31));
    // The buffer the service call returned is wiped once its secret is kept.
    expect((await decrypt.mock.results[0]?.value as OpenedUtxos).nullifierSecret).toEqual(new Uint8Array(31));
    held.destroy();
    expect(kept).toEqual(new Uint8Array(31));
    await expect(held.nullifierSecret()).rejects.toThrow("destroyed");
    await expect(held.decrypt([])).rejects.toThrow("destroyed");
    await expect(held.decrypt([utxo(7)])).rejects.toThrow("destroyed");
    expect(decrypt).toHaveBeenCalledOnce();
  });

  it("wipe a nullifier secret that arrives after destroy without keeping it", async () => {
    let arrive!: (opened: OpenedUtxos) => void;
    const { keys: held } = keys(vi.fn(() => new Promise<OpenedUtxos>((resolve) => { arrive = resolve; })));
    const pending = expect(held.nullifierSecret()).rejects.toThrow("destroyed");
    await vi.waitFor(() => expect(arrive).toBeDefined());
    held.destroy();
    const late = opened(bytes(5, 31), []);
    arrive(late);
    await pending;
    expect(late.nullifierSecret).toEqual(new Uint8Array(31));
  });
});
