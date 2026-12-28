// Covers INV-03 and INV-13 (the keys an exported user seed derives, and the UTXO cipher, against the vector the
// Rust clients and the enclave check).

import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

import { decryptUtxo, encryptUtxo, UserSeed } from "../../src/index.js";
import { decodeLowerHex, encodeLowerHex } from "../../src/wire/encoding.js";

const fixture = JSON.parse(
  readFileSync(new URL("../../../../wire/fixtures/user-keys.json", import.meta.url), "utf8"),
) as Record<string, string>;
const bytes = (name: string) => decodeLowerHex(fixture[name]!);
const seed = () => UserSeed.fromBytes(1, bytes("user_seed"));
const input = { utxoKey: bytes("utxo_key"), salt: bytes("salt"), slotIndex: Number(fixture.slot_index) };

it("derives the vector's nullifier secret and UTXO key", () => {
  expect(seed().nullifierSecret()).toEqual({ seedVersion: 1, nullifierSecret: bytes("nullifier_secret") });
  expect(encodeLowerHex(seed().utxoKey(bytes("tag"), bytes("salt")))).toBe(fixture.utxo_key);
  expect(encodeLowerHex(seed().toBytes())).toBe(fixture.user_seed);
});

it("encrypts and decrypts the vector's UTXO", () => {
  expect(encodeLowerHex(encryptUtxo(bytes("plaintext"), input))).toBe(fixture.ciphertext);
  expect(encodeLowerHex(decryptUtxo(bytes("ciphertext"), input))).toBe(fixture.plaintext);
});

it("separates keys by tag and salt, and keystreams by key, salt and slot", () => {
  const other = (length: number) => new Uint8Array(length).fill(9);
  expect(encodeLowerHex(seed().utxoKey(other(32), bytes("salt")))).not.toBe(fixture.utxo_key);
  expect(encodeLowerHex(seed().utxoKey(bytes("tag"), other(16)))).not.toBe(fixture.utxo_key);
  for (const changed of [{ utxoKey: other(32) }, { salt: other(16) }, { slotIndex: input.slotIndex + 1 }]) {
    expect(encodeLowerHex(decryptUtxo(bytes("ciphertext"), { ...input, ...changed }))).not.toBe(fixture.plaintext);
  }
});

it("refuses inputs of the wrong length and a slot outside u32", () => {
  const one = new Uint8Array(1);
  for (const length of [0, 31, 33]) {
    const wrong = new Uint8Array(length);
    expect(() => UserSeed.fromBytes(1, wrong)).toThrowError("InvalidUserSeed");
    expect(() => seed().utxoKey(wrong, bytes("salt"))).toThrowError("InvalidUtxo");
    expect(() => encryptUtxo(one, { ...input, utxoKey: wrong })).toThrowError("InvalidUtxo");
  }
  for (const length of [0, 15, 17]) {
    const wrong = new Uint8Array(length);
    expect(() => seed().utxoKey(bytes("tag"), wrong)).toThrowError("InvalidUtxo");
    expect(() => encryptUtxo(one, { ...input, salt: wrong })).toThrowError("InvalidUtxo");
  }
  for (const slotIndex of [-1, 0.5, NaN, 2 ** 32]) {
    expect(() => encryptUtxo(one, { ...input, slotIndex })).toThrowError("InvalidUtxo");
  }
  expect(() => encryptUtxo(one, { ...input, slotIndex: 2 ** 32 - 1 })).not.toThrow();
});

it("copies the seed in and out, wipes it on destroy, and does not print it", () => {
  const source = bytes("user_seed");
  const held = UserSeed.fromBytes(1, source);
  source.fill(0);
  held.toBytes().fill(0);
  expect(encodeLowerHex(held.toBytes())).toBe(fixture.user_seed);
  expect(JSON.stringify(held)).toBe('{"seedVersion":1}');
  held.destroy();
  for (const use of [
    () => held.toBytes(),
    () => held.nullifierSecret(),
    () => held.utxoKey(bytes("tag"), bytes("salt")),
  ]) {
    expect(use).toThrowError("destroyed");
  }
});
