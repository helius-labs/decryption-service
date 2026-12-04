// Covers INV-11 (lowercase hex on the wire), INV-18 (authenticated replica replies, request/ciphertext digest binding, App Proof & envelope verification)
// INV-23 (null bootProof rejection on attested endpoints), and INV-28 (HTTP status mapping).

import { p256 } from "@noble/curves/p256";
import { describe, expect, it, vi } from "vitest";

import { qosEncrypt } from "../../src/crypto/qos.js";
import {
  API_VERSION,
  MAX_ENCRYPTED_RESPONSE_BYTES,
  TVC_APP_PROOF_SCHEME,
} from "../../src/wire/constants.js";
import { canonicalizeJsonValue, encodeLowerHex } from "../../src/wire/encoding.js";
import { resultDigest, SERVICE_PROOF_TYPE } from "../../src/wire/protocol.js";
import type { DecryptionServiceSession } from "../../src/connection/session.js";
import { sealedExchangeJson, sendOperation, type Exchange } from "../../src/connection/operations.js";
import { signP256Message } from "../support/p256.js";

const bytes = (value: number) => new Uint8Array(32).fill(value);
const signing = bytes(1);
const publicKey = (secret: Uint8Array) => encodeLowerHex(p256.getPublicKey(secret, false));
const quorum = publicKey(bytes(2)) + publicKey(bytes(3));
const ephemeral = publicKey(bytes(4)) + publicKey(signing);
const requestId = "aa".repeat(32);
const text = new TextEncoder();
const sealedExchange = (session: DecryptionServiceSession, exchange: Exchange) =>
  sealedExchangeJson<{ type: string }>(session, exchange, ["type"]);

function fixture() {
  const exchange: Exchange = {
    request: { request_id: requestId },
    requestDigest: bytes(5),
    responseSecret: bytes(6),
    operation: "ServicePublicKeys",
  };
  const result = canonicalizeJsonValue({ type: "PublicKeys" });
  const receiver = p256.getPublicKey(exchange.responseSecret, false);
  const ciphertext = qosEncrypt(receiver, text.encode(result));
  const payload = {
    type: SERVICE_PROOF_TYPE,
    version: API_VERSION,
    request_id: requestId,
    request_digest: encodeLowerHex(exchange.requestDigest),
    result_digest: encodeLowerHex(resultDigest(ciphertext)),
    operation: exchange.operation,
    timestampMs: "1750000000000",
  };
  const proofPayload = canonicalizeJsonValue(payload);
  const proof = {
    scheme: TVC_APP_PROOF_SCHEME,
    public_key: ephemeral,
    proof_payload: proofPayload,
    signature: encodeLowerHex(signP256Message(signing, text.encode(proofPayload))),
  };
  const response = {
    version: API_VERSION,
    request_id: requestId,
    encrypted_result: encodeLowerHex(ciphertext),
    tvc_app_proof: proof,
  };
  const bootProof = {
    awsAttestationDocB64: "AA==",
    ephemeralPublicKeyHex: ephemeral,
    qosManifestEnvelopeB64: "AA==",
  };
  const verifyReplyTrust = vi.fn(async () => {});
  const session: DecryptionServiceSession = {
    endpoint: new URL("https://enclave.example"),
    apiKey: "test-key",
    transport: { fetch: async () => Response.json({ response, bootProof }) },
    trust: {
      network: "devnet",
      namespace: "fixture-namespace",
      manifestSet: { threshold: 1, members: [] },
      quorumKeyId: "quorum",
      quorumKeyEpoch: "1",
      quorumPublicKey: quorum,
    },
    verifyReplyTrust,
  };
  function sign(nextPayload: object) {
    const canonical = canonicalizeJsonValue(nextPayload);
    proof.proof_payload = canonical;
    proof.signature = encodeLowerHex(signP256Message(signing, text.encode(canonical)));
  }
  function replyWith(key: Uint8Array, plaintext: string) {
    const encrypted = qosEncrypt(key, text.encode(plaintext));
    response.encrypted_result = encodeLowerHex(encrypted);
    sign({ ...payload, result_digest: encodeLowerHex(resultDigest(encrypted)) });
  }
  return {
    session,
    exchange,
    result,
    response,
    bootProof,
    proof,
    payload,
    sign,
    receiver,
    replyWith,
    verifyReplyTrust,
  };
}

describe("operation transport", () => {
  it.each([
    [400, "OperationRejected"],
    [429, "OperationRateLimited"],
    [503, "OperationUnavailable"],
  ])("maps HTTP %s to %s with retryAfter preserved", async (status, code) => {
    await expect(
      sendOperation(
        { endpoint: new URL("https://example.invalid"), apiKey: "test-key" },
        "{}",
        { fetch: async () => new Response(null, { status, headers: { "retry-after": "1" } }) },
        1024,
      ),
    ).rejects.toMatchObject({ code, status, retryAfter: "1" });
  });

  it("rejects null bootProof on attested endpoints", async () => {
    await expect(
      sendOperation(
        { endpoint: new URL("https://example.invalid"), apiKey: "test-key" },
        "{}",
        { fetch: async () => Response.json({ response: {}, bootProof: null }) },
        1024,
      ),
    ).rejects.toMatchObject({ code: "BootProofUnverified" });
  });
});

describe("operation replies", () => {
  it("opens only a reply signed by the replica for this request and ciphertext", async () => {
    const f = fixture();
    await expect(sealedExchange(f.session, f.exchange)).resolves.toEqual({ type: "PublicKeys" });
    expect(f.verifyReplyTrust).toHaveBeenCalledWith(f.proof, f.bootProof, undefined);
  });

  it.each([
    ["type", "wrong"],
    ["version", API_VERSION + 1],
    ["request_id", "00".repeat(32)],
    ["request_digest", "00".repeat(32)],
    ["result_digest", "00".repeat(32)],
    ["operation", "ServiceDecrypt"],
  ])("rejects an attested proof with a wrong %s", async (field, value) => {
    const f = fixture();
    f.sign({ ...f.payload, [field]: value });
    await expect(sealedExchange(f.session, f.exchange)).rejects.toMatchObject({
      code: "ReleaseBindingMismatch",
    });
  });

  it("rejects a response from another request and an oversized encrypted result", async () => {
    const wrong = fixture();
    wrong.response.request_id = "00".repeat(32);
    await expect(sealedExchange(wrong.session, wrong.exchange)).rejects.toMatchObject({
      code: "ReleaseBindingMismatch",
    });
    expect(wrong.verifyReplyTrust).not.toHaveBeenCalled();

    const oversized = fixture();
    oversized.response.encrypted_result = "00".repeat(MAX_ENCRYPTED_RESPONSE_BYTES + 1);
    await expect(
      sealedExchange(oversized.session, oversized.exchange),
    ).rejects.toMatchObject({ code: "ResponseTooLarge" });
    expect(oversized.verifyReplyTrust).not.toHaveBeenCalled();
  });

  it("rejects unsupported reply versions, malformed proof JSON, and the wrong scheme", async () => {
    const old = fixture();
    Object.assign(old.response, { version: API_VERSION + 1 });
    await expect(sealedExchange(old.session, old.exchange)).rejects.toMatchObject({
      code: "ReleaseBindingMismatch",
    });

    const malformed = fixture();
    malformed.proof.proof_payload = " " + malformed.proof.proof_payload;
    await expect(
      sealedExchange(malformed.session, malformed.exchange),
    ).rejects.toMatchObject({ code: "TurnkeyEvidenceInvalid" });

    const wrong = fixture();
    Object.assign(wrong.proof, { scheme: "SIGNATURE_SCHEME_TK_API_P256" });
    await expect(sealedExchange(wrong.session, wrong.exchange)).rejects.toMatchObject({
      code: "TurnkeyEvidenceInvalid",
    });

    const extra = fixture();
    extra.sign({ ...extra.payload, sealed_seed_digest: "00".repeat(32) });
    await expect(sealedExchange(extra.session, extra.exchange)).rejects.toMatchObject({
      code: "UnknownJsonField",
    });
  });

  it("requires timestampMs in the proof payload as a canonical decimal string, before Boot Proof verification", async () => {
    const { timestampMs: _timestampMs, ...without } = fixture().payload;
    for (const [payload, code] of [
      [without, "InvalidCanonicalJson"],
      [{ ...without, timestampMs: 1750000000000 }, "InvalidDecimal"],
      [{ ...without, timestampMs: "01750000000000" }, "InvalidDecimal"],
    ] as const) {
      const f = fixture();
      f.sign(payload);
      await expect(sealedExchange(f.session, f.exchange)).rejects.toMatchObject({ code });
      expect(f.verifyReplyTrust).not.toHaveBeenCalled();
    }
  });

  it("rejects an invalid signature and refuses an unverified replica", async () => {
    const badSignature = fixture();
    badSignature.proof.signature = "00".repeat(64);
    await expect(
      sealedExchange(badSignature.session, badSignature.exchange),
    ).rejects.toMatchObject({ code: "InvalidSignature" });
    expect(badSignature.verifyReplyTrust).not.toHaveBeenCalled();

    const unverified = fixture();
    unverified.verifyReplyTrust.mockRejectedValueOnce(new Error("unverified replica"));
    await expect(
      sealedExchange(unverified.session, unverified.exchange),
    ).rejects.toThrow("unverified replica");
  });

  it("checks lowercase hex, the signed ciphertext digest, envelope authentication, and canonical plaintext", async () => {
    const uppercase = fixture();
    uppercase.response.encrypted_result = uppercase.response.encrypted_result.toUpperCase();
    await expect(
      sealedExchange(uppercase.session, uppercase.exchange),
    ).rejects.toMatchObject({ code: "InvalidHex" });

    const changed = fixture();
    changed.response.encrypted_result += "00";
    await expect(
      sealedExchange(changed.session, changed.exchange),
    ).rejects.toMatchObject({ code: "ReleaseBindingMismatch" });

    const wrongReceiver = fixture();
    wrongReceiver.replyWith(p256.getPublicKey(bytes(7), false), wrongReceiver.result);
    await expect(
      sealedExchange(wrongReceiver.session, wrongReceiver.exchange),
    ).rejects.toMatchObject({ code: "InvalidEncryptedEnvelope" });

    const noncanonical = fixture();
    noncanonical.replyWith(noncanonical.receiver, " " + noncanonical.result);
    await expect(
      sealedExchange(noncanonical.session, noncanonical.exchange),
    ).rejects.toMatchObject({ code: "InvalidCanonicalJson" });
  });
});
