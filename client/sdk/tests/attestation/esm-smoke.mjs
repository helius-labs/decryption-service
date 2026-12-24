// Native Node ESM smoke test against the built `dist/` bundle (no Vitest, Vite, or tsx).
// Catches CJS/ESM interop regressions that Vitest's transform can mask; importing `dist/` also
// loads `@turnkey/crypto` and its CommonJS dependencies.
/* global Response, TextEncoder */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { URL } from "node:url";

import { address } from "@solana/kit";

import {
  createDecryptionService,
  decodeLowerHex,
  DecryptionServiceError,
  encodeLowerHex,
} from "../../dist/index.js";

const OWNER = address("11111111111111111111111111111111");
const config = { endpoint: new URL("https://gate.example"), apiKey: "smoke-key" };
const hasCode = (code) => (error) => error instanceof DecryptionServiceError && error.code === code;

// The client takes the shared fixture trust and encrypts to its ML-KEM request key.
const { valid: trust } = JSON.parse(
  readFileSync(new URL("../../../../wire/fixtures/trust.json", import.meta.url), "utf8"),
);
const calls = [];
const client = createDecryptionService({
  ...config,
  network: trust.network,
  trust,
  transport: {
    async fetch(url, init) {
      calls.push({ method: init?.method ?? "GET", href: url.href, body: String(init?.body ?? "") });
      return new Response("stub", { status: 502 });
    },
  },
});

await assert.rejects(
  () => client.encryptionKeys([{ address: OWNER, tag: new Uint8Array(32) }]),
  hasCode("OperationUnavailable"),
);
assert.equal(calls.length, 1);
assert.equal(calls[0].method, "POST");
assert.equal(calls[0].href, "https://gate.example/v1/decryption/operations");
const encryptedRequest = JSON.parse(calls[0].body);
assert.deepEqual(Object.keys(encryptedRequest), ["ciphertext"]);
assert.match(encryptedRequest.ciphertext, /^[0-9a-f]+$/);
// Longer than an ML-KEM-1024 ciphertext in hex.
assert.ok(encryptedRequest.ciphertext.length > 2 * 1568);

// A network without a pin in `wire/trust` fails closed.
for (const network of ["devnet", "mainnet"]) {
  const pin = JSON.parse(readFileSync(new URL(`../../../../wire/trust/${network}.json`, import.meta.url), "utf8"));
  if (pin === null) {
    assert.throws(() => createDecryptionService({ ...config, network }), hasCode("TrustNotPinned"));
  }
}

assert.equal(encodeLowerHex(new TextEncoder().encode("ok")), "6f6b");
assert.deepEqual(decodeLowerHex("6f6b"), new Uint8Array([0x6f, 0x6b]));
