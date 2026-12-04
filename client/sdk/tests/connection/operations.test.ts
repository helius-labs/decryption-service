// Covers INV-11 (lowercase hex on the wire), INV-18 (authenticated replica replies, request/ciphertext digest binding, App Proof & envelope verification)
// INV-23 (a reply without a complete, canonically encoded bootProof is rejected), and INV-28 (HTTP status mapping).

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
  function signText(payloadText: string) {
    proof.proof_payload = payloadText;
    proof.signature = encodeLowerHex(signP256Message(signing, text.encode(payloadText)));
  }
  function sign(nextPayload: object) {
    signText(canonicalizeJsonValue(nextPayload));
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
    signText,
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

  const response = { version: API_VERSION, request_id: requestId, encrypted_result: "", tvc_app_proof: {} };
  const bootProof = { awsAttestationDocB64: "AA==", ephemeralPublicKeyHex: ephemeral, qosManifestEnvelopeB64: "AA==" };
  const send = (answer: unknown) =>
    sendOperation(
      { endpoint: new URL("https://example.invalid"), apiKey: "test-key" },
      "{}",
      { fetch: async () => Response.json(answer) },
      1024,
    );

  it("returns the response and Boot Proof of a well-formed reply", async () => {
    await expect(send({ response, bootProof })).resolves.toEqual({ response, bootProof });
  });

  it.each([
    ["a null bootProof", { response, bootProof: null }],
    ["no bootProof key", { response }],
  ])("rejects %s as BootProofUnverified", async (_name, answer) => {
    await expect(send(answer)).rejects.toMatchObject({ code: "BootProofUnverified" });
  });

  it.each(Object.keys(bootProof))("rejects a bootProof without a string %s as InvalidCanonicalJson", async (field) => {
    const { [field as keyof typeof bootProof]: _removed, ...partial } = bootProof;
    for (const malformed of [partial, { ...bootProof, [field]: 1 }, { ...bootProof, [field]: null }]) {
      await expect(send({ response, bootProof: malformed })).rejects.toMatchObject({ code: "InvalidCanonicalJson" });
    }
  });

  it("rejects a bootProof that is not an object as InvalidCanonicalJson", async () => {
    await expect(send({ response, bootProof: "AA==" })).rejects.toMatchObject({ code: "InvalidCanonicalJson" });
  });

  it.each([
    ["the reply", { response, bootProof, extra: 1 }],
    ["bootProof", { response, bootProof: { ...bootProof, deploymentId: "d" } }],
  ])("rejects an unknown key in %s as UnknownJsonField", async (_name, answer) => {
    await expect(send(answer)).rejects.toMatchObject({ code: "UnknownJsonField" });
  });

  it.each(
    (["awsAttestationDocB64", "qosManifestEnvelopeB64"] as const).flatMap((field) =>
      [["unpadded", "AA"], ["with whitespace", "AA==\n"], ["with non-zero trailing bits", "AB=="], ["url-safe", "-_8="]]
        .map(([name, value]) => [field, name, value] as const)),
  )("rejects %s %s as BootProofUnverified", async (field, _name, value) => {
    await expect(send({ response, bootProof: { ...bootProof, [field]: value } })).rejects.toMatchObject({
      code: "BootProofUnverified",
    });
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
      code: "ReplyBindingMismatch",
    });
  });

  it("rejects a response from another request and an oversized encrypted result", async () => {
    const wrong = fixture();
    wrong.response.request_id = "00".repeat(32);
    await expect(sealedExchange(wrong.session, wrong.exchange)).rejects.toMatchObject({
      code: "ReplyBindingMismatch",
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
      code: "ReplyBindingMismatch",
    });

    const malformed = fixture();
    malformed.signText(" " + malformed.proof.proof_payload);
    await expect(
      sealedExchange(malformed.session, malformed.exchange),
    ).rejects.toMatchObject({ code: "TurnkeyEvidenceInvalid" });

    const fractional = fixture();
    fractional.signText(fractional.proof.proof_payload.replace('"version":1', '"version":1.0'));
    await expect(
      sealedExchange(fractional.session, fractional.exchange),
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

  it("checks the App Proof signature over the payload bytes before reading the payload", async () => {
    const respaced = fixture();
    respaced.proof.proof_payload = " " + respaced.proof.proof_payload;
    await expect(sealedExchange(respaced.session, respaced.exchange)).rejects.toMatchObject({
      code: "InvalidSignature",
    });

    const der = fixture();
    der.proof.signature = "30" + der.proof.signature;
    await expect(sealedExchange(der.session, der.exchange)).rejects.toMatchObject({
      code: "DerSignatureRejected",
    });

    const upper = fixture();
    upper.proof.signature = upper.proof.signature.toUpperCase();
    await expect(sealedExchange(upper.session, upper.exchange)).rejects.toMatchObject({ code: "InvalidHex" });
  });

  it("refuses a payload that is not an OperationProofPayload with a canonical decimal timestampMs, before Boot Proof verification", async () => {
    const { timestampMs: _timestampMs, ...without } = fixture().payload;
    for (const payload of [
      without,
      { ...without, timestampMs: 1750000000000 },
      { ...without, timestampMs: "01750000000000" },
      [],
    ]) {
      const f = fixture();
      f.sign(payload);
      await expect(sealedExchange(f.session, f.exchange)).rejects.toMatchObject({ code: "TurnkeyEvidenceInvalid" });
      expect(f.verifyReplyTrust).not.toHaveBeenCalled();
    }
  });

  it.each(["public_key", "signature"] as const)("refuses uppercase hex in the App Proof %s", async (field) => {
    const f = fixture();
    f.proof[field] = f.proof[field].toUpperCase();
    expect(f.proof[field]).not.toBe(f.proof[field].toLowerCase());
    await expect(sealedExchange(f.session, f.exchange)).rejects.toMatchObject({ code: "InvalidHex" });
    expect(f.verifyReplyTrust).not.toHaveBeenCalled();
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
    ).rejects.toMatchObject({ code: "ReplyBindingMismatch" });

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
