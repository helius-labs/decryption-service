// Covers INV-28 (HTTP status to OperationRejected / OperationRateLimited / OperationUnavailable error mapping).

import { describe, expect, it } from "vitest";
import { sendOperation, sendToEnclave } from "../../src/connection/backend.js";

describe("direct operations", () => {
  it.each([
    [400, "OperationRejected"],
    [429, "OperationRateLimited"],
    [503, "OperationUnavailable"],
  ])(
    "maps HTTP %s to %s",
    async (status, code) => {
      await expect(sendToEnclave(
        new URL("https://example.invalid"),
        { version: 1, quorum_key_id: "quorum", quorum_key_epoch: "1", ciphertext: "00" },
        { fetch: async () => new Response(null, { status, headers: { "retry-after": "5" } }) },
        1024n,
      )).rejects.toMatchObject({ code, status, retryAfter: "5" });
    },
  );
});

describe("gateway operations", () => {
  it.each([
    [400, "OperationRejected"],
    [429, "OperationRateLimited"],
    [503, "OperationUnavailable"],
  ])(
    "maps HTTP %s to %s with retryAfter preserved",
    async (status, code) => {
      await expect(sendOperation(
        { endpoint: new URL("https://example.invalid"), apiKey: "test-key" },
        { version: 1, quorum_key_id: "quorum", quorum_key_epoch: "1", ciphertext: "00" },
        { fetch: async () => new Response(null, { status, headers: { "retry-after": "1" } }) },
        1024n,
      )).rejects.toMatchObject({ code, status, retryAfter: "1" });
    },
  );
});
