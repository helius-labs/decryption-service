// Native Node ESM smoke test against the built `dist/` bundle (no Vitest, Vite, or tsx).
// Catches CJS/ESM interop regressions that Vitest's bundler transform can mask.
/* global Headers, Response, TextEncoder */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, URL } from "node:url";

import { address } from "@solana/kit";

import {
  createDecryptionService,
  DecryptionServiceError,
  defaultPolicyUrl,
} from "../../dist/index.js";
import { decodeLowerHex, encodeLowerHex } from "../../dist/wire.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const DEVNET_PIN = JSON.parse(
  readFileSync(resolve(HERE, "../../releases/devnet.json"), "utf8"),
);
const PIN_NOW_MS = () => BigInt(DEVNET_PIN.releasePolicy.policy.validFromMs) + 1_000n;
const OWNER = address("11111111111111111111111111111111");

assert.equal(typeof createDecryptionService, "function");
assert.equal(typeof decodeLowerHex, "function");
assert.equal(typeof encodeLowerHex, "function");

// 1. Default devnet client uses the bundled pin statically, encrypts with our QOS
//    envelope cleanly under native Node ESM, and does not hit CloudFront.
const staticCalls = [];
const staticClient = createDecryptionService({
  network: "devnet",
  endpoint: new URL("https://gate.example"),
  apiKey: "smoke-key",
  nowMs: PIN_NOW_MS,
  transport: {
    async fetch(url, init) {
      staticCalls.push({ method: init?.method ?? "GET", href: url.href, body: String(init?.body ?? "") });
      return new Response("stub", { status: 502 });
    },
  },
});

await assert.rejects(
  () => staticClient.address(OWNER),
  (error) => error instanceof DecryptionServiceError && error.code === "OperationUnavailable",
);
assert.equal(staticCalls.length, 1);
assert.equal(staticCalls[0].method, "POST");
assert.equal(staticCalls[0].href, "https://gate.example/v1/decryption/operations");
const encryptedReq = JSON.parse(staticCalls[0].body);
assert.equal(encryptedReq.version, 1);
assert.match(encryptedReq.ciphertext, /^[0-9a-f]+$/);
assert.ok(encryptedReq.ciphertext.length > 130);

// 2. Explicit `policyUrl: defaultPolicyUrl("devnet")` opts into CDN fetching without `x-api-key`.
const cdnCalls = [];
const dynamicClient = createDecryptionService({
  network: "devnet",
  endpoint: new URL("https://gate.example"),
  apiKey: "smoke-key",
  policyUrl: defaultPolicyUrl("devnet"),
  nowMs: PIN_NOW_MS,
  transport: {
    async fetch(url, init) {
      cdnCalls.push(`${init?.method ?? "GET"} ${url.href}`);
      if (url.href === defaultPolicyUrl("devnet").href) {
        assert.equal(new Headers(init?.headers).get("x-api-key"), null);
        assert.equal(init?.redirect, "error");
        return new Response(JSON.stringify(DEVNET_PIN.releasePolicy), { status: 200 });
      }
      return new Response("stub", { status: 502 });
    },
  },
});

await assert.rejects(
  () => dynamicClient.address(OWNER),
  (error) => error instanceof DecryptionServiceError && error.code === "OperationUnavailable",
);
assert.deepEqual(cdnCalls, [
  `GET ${defaultPolicyUrl("devnet").href}`,
  "POST https://gate.example/v1/decryption/operations",
]);

// Keep TextEncoder/Uint8Array verified under native Node ESM as well.
assert.equal(encodeLowerHex(new TextEncoder().encode("ok")), "6f6b");
assert.deepEqual(decodeLowerHex("6f6b"), new Uint8Array([0x6f, 0x6b]));
