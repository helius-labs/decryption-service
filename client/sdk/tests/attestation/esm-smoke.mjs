// Native Node ESM smoke test against the built `dist/` bundle (no Vitest, Vite, or tsx).
// Catches CJS/ESM interop regressions that Vitest's transform can mask; importing `dist/` also
// loads `@turnkey/crypto` and its CommonJS dependencies.
/* global Response, TextEncoder */

import assert from "node:assert/strict";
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

// The devnet client uses the compiled-in trust and encrypts with our QOS envelope.
const calls = [];
const client = createDecryptionService({
  ...config,
  network: "devnet",
  transport: {
    async fetch(url, init) {
      calls.push({ method: init?.method ?? "GET", href: url.href, body: String(init?.body ?? "") });
      return new Response("stub", { status: 502 });
    },
  },
});

await assert.rejects(() => client.address(OWNER), hasCode("OperationUnavailable"));
assert.equal(calls.length, 1);
assert.equal(calls[0].method, "POST");
assert.equal(calls[0].href, "https://gate.example/v1/decryption/operations");
const encryptedRequest = JSON.parse(calls[0].body);
assert.equal(encryptedRequest.version, 1);
assert.match(encryptedRequest.quorum_key_id, /^[0-9a-f-]{36}$/);
assert.match(encryptedRequest.ciphertext, /^[0-9a-f]+$/);
assert.ok(encryptedRequest.ciphertext.length > 130);

// Mainnet has no pinned trust yet.
assert.throws(() => createDecryptionService({ ...config, network: "mainnet" }), hasCode("ReleaseNotPinned"));

assert.equal(encodeLowerHex(new TextEncoder().encode("ok")), "6f6b");
assert.deepEqual(decodeLowerHex("6f6b"), new Uint8Array([0x6f, 0x6b]));
