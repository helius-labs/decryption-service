// Covers INV-04 (decrypt and export digest & Solana off-chain message parity) and INV-09 (view-grant digest & 30-minute window).

import { sha3_256 } from "@noble/hashes/sha3";
import { describe, expect, it } from "vitest";

import { canonicalizeJsonValue, encodeLowerHex } from "../../src/wire/encoding.js";
import {
  acceptViewGrantWindow,
  decryptMessage,
  encodeEd25519Signature,
  exportMessage,
  MAX_VIEW_GRANT_MS,
  serviceRequestDigest,
  serviceRequestDigestAndSignedLen,
  type ServiceRequest,
} from "../../src/wire/protocol.js";

// The same request and vectors as `wire/tests/unit/decryption_request_binding.rs`.
const request: ServiceRequest = {
  version: 1,
  client_response_public_key: "04".repeat(1568),
  operation: {
    type: "Decrypt",
    signer: "11111111111111111111111111111111",
    signature: "00".repeat(65),
    items: [{
      ciphertext: "010203",
      tag: "04".repeat(32),
      salt: "00".repeat(16),
      slot_index: "0",
      label: "Transfer",
    }],
  },
};
const DIGEST = "6ae76ddbe19cd745b4a56ba27a4969d8fd807c18e6d070aac832b84d456d0564";
const MESSAGE =
  "ff736f6c616e61206f6666636861696e009d7cd441e90dce0682bf6bc34361e970abdaecb3abf11d05c17262163d87d5d3000107070707070707070707070707070707070707070707070707070707070707076b00545350502f64656372797074696f6e2d736572766963652f646563727970742f76312f6d61696e6e65742f30393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039";

describe("the decryption service's request", () => {
  it("has the digest the enclave computes, whatever its signature", () => {
    expect(encodeLowerHex(serviceRequestDigest(request))).toBe(DIGEST);
    const signed = { ...request, operation: { ...request.operation, signature: "01".repeat(65) } };
    expect(encodeLowerHex(serviceRequestDigest(signed))).toBe(DIGEST);
  });

  it("is authorized by the off-chain message the enclave rebuilds", () => {
    const message = decryptMessage(new Uint8Array(32).fill(7), "mainnet", new Uint8Array(32).fill(9));
    expect(encodeLowerHex(message)).toBe(MESSAGE);
  });

  it("covers a view grant and keeps the owner's signature inside it", () => {
    const grant = {
      owner: "owner",
      grantee: "grantee",
      network: "devnet" as const,
      not_before_ms: "1000",
      expiry_ms: "2000",
      signature: "ab".repeat(65),
    };
    const withGrant = { ...request, operation: { ...request.operation, grant } };
    expect(encodeLowerHex(serviceRequestDigest(withGrant))).not.toBe(DIGEST);
    const resigned = { ...withGrant, operation: { ...withGrant.operation, grant: { ...grant, signature: "cd".repeat(65) } } };
    expect(encodeLowerHex(serviceRequestDigest(resigned))).not.toBe(encodeLowerHex(serviceRequestDigest(withGrant)));
  });

  it("accepts a half-open window of at most 30 minutes", () => {
    const now = 1_000_000n;
    expect(() => acceptViewGrantWindow(now, now + MAX_VIEW_GRANT_MS, now)).not.toThrow();
    expect(() => acceptViewGrantWindow(now, now + MAX_VIEW_GRANT_MS, now + MAX_VIEW_GRANT_MS)).toThrow(/ExpiredRequest/);
    expect(() => acceptViewGrantWindow(now, now + MAX_VIEW_GRANT_MS + 1n, now)).toThrow(/ExpiredRequest/);
  });

  it("binds the response key and rejects invalid Unicode before hashing", () => {
    const other = { ...request, client_response_public_key: "05".repeat(1568) };
    expect(encodeLowerHex(serviceRequestDigest(other))).not.toBe(DIGEST);
    const lone = { ...request, operation: { ...request.operation, signer: "\ud800" } };
    expect(() => serviceRequestDigest(lone)).toThrow("InvalidCanonicalJson");
  });

  it("has the enclave's Export digest, whatever its signature", () => {
    const exported = (owner: string, signature: string): ServiceRequest => ({
      ...request,
      operation: { type: "Export", owner, signature: signature.repeat(65) },
    });
    const digest = encodeLowerHex(serviceRequestDigest(exported("owner", "00")));
    expect(digest).toBe("23c34891b6498c8b29e045aaec722f2ab21d9736cdea6fc4f9aabe860d831bfc");
    expect(encodeLowerHex(serviceRequestDigest(exported("owner", "01")))).toBe(digest);
    expect(encodeLowerHex(serviceRequestDigest(exported("other", "00")))).not.toBe(digest);
  });

  it("signs an Export under its own label, after a warning", () => {
    const [signer, digest] = [new Uint8Array(32).fill(7), new Uint8Array(32).fill(9)];
    const label = "TSPP/decryption-service/export/v1";
    const te = new TextEncoder();
    const message = encodeLowerHex(exportMessage(signer, "devnet", digest));
    const prefix = Uint8Array.from([0xff, ...te.encode("solana offchain"), 0, ...sha3_256(te.encode(label))]);
    expect(message.startsWith(encodeLowerHex(prefix))).toBe(true);
    const payload =
      "WARNING: this exports the key to all past and future private payments to this address. " +
      "Whoever receives it can read them, and this cannot be undone. " +
      `${label}/devnet/${"09".repeat(32)}`;
    expect(message.endsWith(encodeLowerHex(te.encode(payload)))).toBe(true);
    expect(message).not.toBe(encodeLowerHex(decryptMessage(signer, "devnet", digest)));
    expect(message).not.toBe(encodeLowerHex(exportMessage(signer, "mainnet", digest)));
  });

  it("measures the signed request before anyone signs it", () => {
    const operations: ServiceRequest["operation"][] = [
      request.operation,
      { type: "Export", owner: "owner", signature: "00".repeat(65) },
      { type: "EncryptionKeys", recipients: [{ address: "address", tag: "04".repeat(32) }] },
    ];
    for (const operation of operations) {
      const each = { ...request, operation };
      expect(serviceRequestDigestAndSignedLen(each).signedInnerBytes).toBe(canonicalizeJsonValue(each).length);
    }
  });

  it("carries an Ed25519 signature behind its scheme byte", () => {
    expect(encodeEd25519Signature(new Uint8Array(64).fill(7))).toBe("00" + "07".repeat(64));
    for (const length of [0, 63, 65]) {
      expect(() => encodeEd25519Signature(new Uint8Array(length))).toThrow("InvalidSignature");
    }
  });
});
