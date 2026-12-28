// Covers INV-05, INV-13, INV-18 (live hosted operations: keys for a send, decryption, export; against the compiled-in
// devnet trust, or the `NetworkTrust` file named by SPR_E2E_TRUST; gated by SPR_E2E_ENDPOINT and an API key).

import { readFileSync } from "node:fs";
import { generateKeyPairSigner } from "@solana/kit";
import { expect, it } from "vitest";

import { createDecryptionService } from "../../src/client/decryption.js";
import type { DecryptionServiceTransport } from "../../src/connection/http.js";
import { generateFrameKeyPair, openFrame } from "../../src/crypto/frame.js";
import { encryptUtxo } from "../../src/crypto/user-keys.js";
import { decodeLowerHex } from "../../src/wire/encoding.js";
import type { NetworkTrust } from "../../src/wire/trust.js";

const endpoint = process.env["SPR_E2E_ENDPOINT"];
const apiKey = process.env["HELIUS_API_KEY"] ?? process.env["API_KEY"];
const trustPath = process.env["SPR_E2E_TRUST"];

it.skipIf(!endpoint || !apiKey)(
  "opens one UTXO for its owner, through the service and with the exported seed",
  async () => {
    const seen: { body: string; text: string }[] = [];
    const transport: DecryptionServiceTransport = {
      async fetch(url, init) {
        const response = await fetch(url, init);
        if (!url.pathname.endsWith("/v1/decryption/operations")) return response;
        const text = await response.text();
        seen.push({ body: String(init?.body), text });
        return new Response(text, { status: response.status, headers: response.headers });
      },
    };
    const service = createDecryptionService({
      network: "devnet",
      endpoint: new URL(endpoint!),
      apiKey: apiKey!,
      ...(trustPath ? { trust: JSON.parse(readFileSync(trustPath, "utf8")) as NetworkTrust } : {}),
      transport,
    });
    const owner = await generateKeyPairSigner();
    const other = await generateKeyPairSigner();
    const keys = service.keys(owner);
    try {
      const tag = crypto.getRandomValues(new Uint8Array(32));
      const { salt, keys: [issued] } = await service.encryptionKeys([{ address: owner.address, tag }]);
      const plaintext = new TextEncoder().encode("ten usdc");
      const request = {
        ciphertext: encryptUtxo(plaintext, { utxoKey: issued!.utxoKey, salt, slotIndex: 0 }),
        tag,
        salt,
        slotIndex: 0,
      };
      expect(await keys.decrypt([request])).toEqual([plaintext]);

      const decrypt = seen.at(-1)!;
      const again = await fetch(new URL("/v1/decryption/operations", endpoint), {
        method: "POST",
        headers: { "content-type": "application/json", "x-api-key": apiKey! },
        body: decrypt.body,
      });
      const againText = await again.text();
      const first = sealedResult(decrypt.text);
      const second = sealedResult(againText);
      expect(second.requestDigest).toEqual(first.requestDigest);
      const stranger = generateFrameKeyPair().secretKey;
      expect(() => openFrame("response", stranger, first.sealed)).toThrow();
      expect(() => openFrame("response", stranger, second.sealed)).toThrow();

      const seeds = await service.exportUserSeeds(owner);
      expect(seeds.map((seed) => seed.nullifierSecret())).toEqual(await keys.nullifierSecrets());
      const seed = seeds.find(({ seedVersion }) => seedVersion === salt[0])!;
      expect(seed.utxoKey(tag, salt)).toEqual(issued!.utxoKey);
      seeds.forEach((exported) => exported.destroy());

      const otherKeys = service.keys(other);
      try {
        const wrong = await otherKeys.decrypt([request]);
        expect(wrong).not.toEqual([plaintext]);
      } finally {
        otherKeys.destroy();
      }
    } finally {
      keys.destroy();
    }
  },
  60_000,
);

function sealedResult(text: string): { requestDigest: string; sealed: Uint8Array } {
  const body = JSON.parse(text) as {
    response: { encrypted_result: string; tvc_app_proof: { proof_payload: string } };
  };
  return {
    requestDigest: (JSON.parse(body.response.tvc_app_proof.proof_payload) as { request_digest: string }).request_digest,
    sealed: decodeLowerHex(body.response.encrypted_result),
  };
}
