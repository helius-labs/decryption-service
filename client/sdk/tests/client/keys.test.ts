// Covers INV-13 (shared decrypt calls, deterministic per-nullifier transaction keys, and destroy).

import {
  LocalShieldedKeys,
  NullifierKey,
  ShieldedAddress,
  ShieldedPublicKey,
  initializePoseidon,
  type Bytes32,
} from "@heliuslabs/spr";
import { X25519Keypair, X25519PublicKey, type Bytes31 } from "@heliuslabs/spr/keypair";
import { beforeAll, describe, expect, it, vi } from "vitest";

import { decodeLowerHex, encodeLowerHex } from "../../src/wire/encoding.js";
import { InvalidDecryptItemError } from "../../src/wire/error.js";
import type { DecryptItem } from "../../src/wire/protocol.js";
import { ServiceKeys, type OpenedUtxos } from "../../src/client/keys.js";

const bytes = (fill: number, length = 32) => new Uint8Array(length).fill(fill);

beforeAll(() => initializePoseidon());

function opened(secret: Bytes31, items: readonly DecryptItem[]): OpenedUtxos {
  return {
    plaintexts: items.map((item) => decodeLowerHex(item.ciphertext)),
    nullifierSecret: new Uint8Array(secret) as Bytes31,
  };
}

function keys(secret: Bytes31, decrypt = vi.fn(async (items: readonly DecryptItem[]) => opened(secret, items))) {
  const nullifier = NullifierKey.fromSecret(secret);
  const address = ShieldedAddress.fromPublicKeys(
    ShieldedPublicKey.fromEd25519(bytes(1) as Bytes32),
    nullifier.publicKey(),
    X25519Keypair.generate().publicKey(),
  );
  return { address, nullifier, decrypt, keys: new ServiceKeys(address, decrypt) };
}

describe("the keys of an address under the service", () => {
  it("are the service's address, with nullifiers from the secret the service returned", async () => {
    const { address, nullifier, keys: held } = keys(bytes(5, 31) as Bytes31);
    expect(held.address()).toBe(address);
    expect(held.viewingPublicKeys()).toEqual([address.viewingPublicKey]);
    const request = { kind: "nullifier", utxoHash: bytes(2) as Bytes32, blinding: bytes(3) as Bytes32 } as const;
    expect(await held.derive([request])).toEqual([nullifier.nullifier(request.utxoHash, request.blinding)]);
  });

  it("mint one transaction key per first nullifier, the same in every session", async () => {
    const mint = async (secret: number, first: number) => {
      const { address, keys: held } = keys(bytes(secret, 31) as Bytes31);
      const [key] = await held.transactionKeys([
        { viewingPublicKey: address.viewingPublicKey, firstNullifier: bytes(first) as Bytes32 },
      ]);
      return encodeLowerHex(key!.publicKey().toBytes());
    };
    expect(await mint(5, 1)).toBe(await mint(5, 1));
    expect(await mint(5, 1)).not.toBe(await mint(5, 2));
    expect(await mint(5, 1)).not.toBe(await mint(6, 1));
  });

  it("open outputs through the service, in order", async () => {
    const { address, decrypt, keys: held } = keys(bytes(5, 31) as Bytes31);
    const request = (fill: number) => ({
      ciphertext: bytes(fill, 50),
      viewingPublicKey: address.viewingPublicKey,
      txViewingPublicKey: X25519Keypair.generate().publicKey(),
      salt: bytes(0, 16) as never,
      slotIndex: fill,
      label: "transfer",
    } as const);
    expect(await held.decrypt([request(7), request(8)])).toEqual([bytes(7, 50), bytes(8, 50)]);
    expect(decrypt.mock.calls[0]?.[0].map((item) => item.slot_index)).toEqual(["7", "8"]);
    expect(await held.nullifierSecret()).toEqual(bytes(5, 31));
    expect(decrypt).toHaveBeenCalledOnce();
  });

  it("shares one decrypt when a derive starts beside the UTXOs", async () => {
    const secret = bytes(5, 31) as Bytes31;
    const { address, nullifier, decrypt, keys: held } = keys(secret, vi.fn(async (items: readonly DecryptItem[]) => {
      await Promise.resolve();
      return opened(secret, items);
    }));
    const utxo = {
      ciphertext: bytes(7, 50),
      viewingPublicKey: address.viewingPublicKey,
      txViewingPublicKey: X25519Keypair.generate().publicKey(),
      salt: bytes(0, 16) as never,
      slotIndex: 7,
      label: "transfer",
    } as const;
    const derivation = { kind: "nullifier", utxoHash: bytes(2) as Bytes32, blinding: bytes(3) as Bytes32 } as const;
    const [nullifiers, openedUtxos] = await Promise.all([
      held.derive([derivation]),
      held.decrypt([utxo]),
    ]);
    expect(openedUtxos).toEqual([bytes(7, 50)]);
    expect(nullifiers).toEqual([nullifier.nullifier(derivation.utxoHash, derivation.blinding)]);
    expect(decrypt).toHaveBeenCalledOnce();
    expect(decrypt.mock.calls[0]?.[0]).toHaveLength(1);
  });

  it("wipes the nullifier secret and refuses further calls after destroy", async () => {
    const secret = bytes(5, 31) as Bytes31;
    const { address, decrypt, keys: held } = keys(secret);
    const install = vi.spyOn(LocalShieldedKeys, "fromKeys");
    expect(await held.nullifierSecret()).toEqual(bytes(5, 31));
    const local = install.mock.results[0]?.value as LocalShieldedKeys;
    install.mockRestore();
    // The buffer the service call returned is wiped once its key is installed.
    expect((await decrypt.mock.results[0]?.value as OpenedUtxos).nullifierSecret).toEqual(new Uint8Array(31));
    expect(local.withNullifierKey((key) => key.secretBytes())).toEqual(bytes(5, 31));
    held.destroy();
    expect(() => local.withNullifierKey((key) => key.secretBytes())).toThrow("KEYPAIR_INVALID_SECRET_KEY");
    await expect(held.nullifierSecret()).rejects.toThrow("destroyed");
    await expect(held.decrypt([])).rejects.toThrow("destroyed");
    await expect(
      held.derive([{ kind: "nullifier", utxoHash: bytes(2) as Bytes32, blinding: bytes(3) as Bytes32 }]),
    ).rejects.toThrow("destroyed");
    await expect(
      held.transactionKeys([{ viewingPublicKey: address.viewingPublicKey, firstNullifier: bytes(1) as Bytes32 }]),
    ).rejects.toThrow("destroyed");
  });

  it("wipes a nullifier secret that arrives after destroy without installing it", async () => {
    let arrive!: (opened: OpenedUtxos) => void;
    const { keys: held } = keys(
      bytes(5, 31) as Bytes31,
      vi.fn(() => new Promise<OpenedUtxos>((resolve) => { arrive = resolve; })),
    );
    const install = vi.spyOn(LocalShieldedKeys, "fromKeys");
    try {
      const pending = expect(held.nullifierSecret()).rejects.toThrow("destroyed");
      await vi.waitFor(() => expect(arrive).toBeDefined());
      held.destroy();
      const late = opened(bytes(5, 31) as Bytes31, []);
      arrive(late);
      await pending;
      expect(late.nullifierSecret).toEqual(new Uint8Array(31));
      expect(install).not.toHaveBeenCalled();
    } finally {
      install.mockRestore();
    }
  });

  it("validates each decrypt item before calling the service, including the five low-order X25519 points", async () => {
    const lowOrderU = [
      new Uint8Array(32),
      Uint8Array.of(1, ...new Uint8Array(31)),
      Uint8Array.of(
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
      ),
      Uint8Array.of(
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
      ),
      Uint8Array.of(
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
      ),
    ];
    const { address, decrypt, keys: held } = keys(bytes(5, 31) as Bytes31);
    const valid = () => ({
      ciphertext: bytes(7, 50),
      viewingPublicKey: address.viewingPublicKey,
      txViewingPublicKey: X25519Keypair.generate().publicKey(),
      salt: bytes(0, 16) as never,
      slotIndex: 0,
      label: "transfer" as const,
    });

    for (const u of lowOrderU) {
      const tagged = new Uint8Array(33);
      tagged[0] = 4;
      tagged.set(u, 1);
      const lowOrderKey = X25519PublicKey.fromBytes(tagged);
      await expect(
        held.decrypt([valid(), { ...valid(), txViewingPublicKey: lowOrderKey }]),
      ).rejects.toSatisfy(
        (error: unknown) =>
          error instanceof InvalidDecryptItemError &&
          error.code === "InvalidDecryptItem" &&
          error.index === 1,
      );
    }

    await expect(
      held.decrypt([{ ...valid(), salt: bytes(0, 15) as never }]),
    ).rejects.toSatisfy(
      (error: unknown) => error instanceof InvalidDecryptItemError && error.index === 0,
    );

    await expect(
      held.decrypt([valid(), { ...valid(), slotIndex: 0x1_0000_0000 }]),
    ).rejects.toSatisfy(
      (error: unknown) => error instanceof InvalidDecryptItemError && error.index === 1,
    );

    await expect(
      held.decrypt([{ ...valid(), label: "ringDeposit", slotIndex: 1 }]),
    ).rejects.toSatisfy(
      (error: unknown) => error instanceof InvalidDecryptItemError && error.index === 0,
    );

    expect(decrypt).not.toHaveBeenCalled();
  });
});
