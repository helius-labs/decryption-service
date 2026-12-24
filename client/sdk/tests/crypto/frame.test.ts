// Covers INV-12 (the ML-KEM-1024 frame: shared vector, direction, key, tag and length binding, buffer offset
// safety, the FIPS 203 encapsulation key check).

import { readFileSync } from "node:fs";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { describe, expect, it, vi } from "vitest";

import {
  frameKeyPairFromSeed,
  generateFrameKeyPair,
  openFrame,
  requireFramePublicKey,
  sealFrame,
} from "../../src/crypto/frame.js";
import { FRAME_OVERHEAD, FRAME_PUBLIC_KEY_LEN, KEM_CIPHERTEXT_LEN } from "../../src/wire/constants.js";
import { decodeLowerHex, encodeLowerHex } from "../../src/wire/encoding.js";
import { frameKeyPair } from "../support/frame.js";

const receiver = frameKeyPair("receiver");
const plaintext = new TextEncoder().encode("wallet operation");

describe("the shared vector", () => {
  const fixture = JSON.parse(
    readFileSync(new URL("../../../../wire/fixtures/mlkem-frame.json", import.meta.url), "utf8"),
  ) as Record<string, string>;
  const bytes = (name: string) => decodeLowerHex(fixture[name]!);
  const pair = frameKeyPairFromSeed(bytes("receiver_seed"));

  it("derives the Rust key from the seed", () => {
    expect(encodeLowerHex(pair.publicKey)).toBe(fixture.receiver_public_key);
  });

  it.each(["request", "response"] as const)("seals the %s frame byte for byte and opens it only as that", (domain) => {
    const frame = bytes(`${domain}_frame`);
    const random = vi.spyOn(crypto, "getRandomValues").mockImplementationOnce((into) => {
      (into as Uint8Array).set(bytes("encapsulation_randomness"));
      return into;
    });
    try {
      expect(encodeLowerHex(sealFrame(domain, pair.publicKey, bytes("plaintext")))).toBe(fixture[`${domain}_frame`]);
      // The randomness that yields the shared secret is wiped.
      expect(random.mock.calls[0]?.[0]).toEqual(new Uint8Array(32));
    } finally {
      random.mockRestore();
    }
    expect(encodeLowerHex(openFrame(domain, pair.secretKey, frame))).toBe(fixture.plaintext);
    const other = domain === "request" ? "response" : "request";
    expect(() => openFrame(other, pair.secretKey, frame)).toThrowError("InvalidEncryptedEnvelope");
    const wrong = frameKeyPairFromSeed(bytes("wrong_receiver_seed"));
    expect(() => openFrame(domain, wrong.secretKey, frame)).toThrowError("InvalidEncryptedEnvelope");
  });
});

describe("sealed frames", () => {
  it("round-trip at a buffer offset, each under its own shared secret", () => {
    const frame = sealFrame("request", receiver.publicKey, plaintext);
    expect(frame).toHaveLength(plaintext.length + FRAME_OVERHEAD);
    expect(sealFrame("request", receiver.publicKey, plaintext)).not.toEqual(frame);
    const backing = new Uint8Array(frame.length + 2);
    backing.set(frame, 1);
    expect(openFrame("request", receiver.secretKey, backing.subarray(1, -1))).toEqual(plaintext);
    const empty = sealFrame("request", receiver.publicKey, new Uint8Array());
    expect(openFrame("request", receiver.secretKey, empty)).toHaveLength(0);
  });

  it("do not open when truncated, including inside a larger buffer, or extended", () => {
    const frame = sealFrame("request", receiver.publicKey, plaintext);
    for (const length of [0, 12, KEM_CIPHERTEXT_LEN, FRAME_OVERHEAD - 1, FRAME_OVERHEAD, frame.length - 1]) {
      expect(() => openFrame("request", receiver.secretKey, frame.subarray(0, length)), String(length))
        .toThrowError("InvalidEncryptedEnvelope");
    }
    const extended = new Uint8Array(frame.length + 1);
    extended.set(frame);
    expect(() => openFrame("request", receiver.secretKey, extended)).toThrowError("InvalidEncryptedEnvelope");
  });

  it("do not open for another key or with any part altered", () => {
    const frame = sealFrame("request", receiver.publicKey, plaintext);
    const stranger = generateFrameKeyPair();
    expect(() => openFrame("request", stranger.secretKey, frame)).toThrowError("InvalidEncryptedEnvelope");
    for (const at of [0, KEM_CIPHERTEXT_LEN - 1, KEM_CIPHERTEXT_LEN, frame.length - 1]) {
      const tampered = frame.slice();
      tampered[at]! ^= 1;
      expect(() => openFrame("request", receiver.secretKey, tampered), String(at)).toThrowError(
        "InvalidEncryptedEnvelope",
      );
    }
  });
});

it("generates a fresh pair and wipes its seed", () => {
  const random = vi.spyOn(crypto, "getRandomValues");
  try {
    const pair = generateFrameKeyPair();
    expect(random.mock.calls[0]?.[0]).toEqual(new Uint8Array(64));
    expect(pair.publicKey).not.toEqual(generateFrameKeyPair().publicKey);
    expect(openFrame("response", pair.secretKey, sealFrame("response", pair.publicKey, plaintext))).toEqual(plaintext);
  } finally {
    random.mockRestore();
  }
});

it("refuses an encapsulation key FIPS 203 refuses, as noble's own check does", () => {
  const valid = receiver.publicKey;
  expect(() => requireFramePublicKey(valid)).not.toThrow();
  const nobleRefuses = (key: Uint8Array) => {
    try {
      ml_kem1024.encapsulate(key);
      return false;
    } catch {
      return true;
    }
  };
  // Two 12-bit coefficients per three bytes; the last 32 bytes are the matrix seed.
  const last = FRAME_PUBLIC_KEY_LEN - 32 - 3;
  const withCoefficient = (triple: number, second: boolean, value: number) => {
    const key = valid.slice();
    if (second) {
      key[triple + 1] = (key[triple + 1]! & 0x0f) | ((value & 0x0f) << 4);
      key[triple + 2] = value >> 4;
    } else {
      key[triple] = value & 0xff;
      key[triple + 1] = (key[triple + 1]! & 0xf0) | (value >> 8);
    }
    return key;
  };
  for (const triple of [0, last]) {
    for (const second of [false, true]) {
      const largest = withCoefficient(triple, second, 3328);
      expect(() => requireFramePublicKey(largest)).not.toThrow();
      expect(nobleRefuses(largest)).toBe(false);
      for (const value of [3329, 4095]) {
        const key = withCoefficient(triple, second, value);
        expect(() => requireFramePublicKey(key)).toThrowError("InvalidPublicKey");
        expect(() => sealFrame("request", key, plaintext)).toThrowError("InvalidPublicKey");
        expect(nobleRefuses(key)).toBe(true);
      }
    }
  }
  const seedOnly = valid.slice();
  seedOnly.fill(0xff, FRAME_PUBLIC_KEY_LEN - 32);
  expect(() => requireFramePublicKey(seedOnly)).not.toThrow();
  for (const length of [0, FRAME_PUBLIC_KEY_LEN - 1, FRAME_PUBLIC_KEY_LEN + 1]) {
    expect(() => requireFramePublicKey(new Uint8Array(length))).toThrowError("InvalidPublicKey");
  }
});
