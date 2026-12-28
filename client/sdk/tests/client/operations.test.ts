// Covers INV-18 (a reply opens only after its Boot Proof and App Proof verify against the pinned trust),
// INV-22 (trust selection by network), and INV-28 (HTTPS origin enforcement).
// `@turnkey/crypto` is replaced at the module boundary; everything else is the real client.

import { address } from "@solana/kit";
import { beforeEach, expect, it, vi } from "vitest";

import { approvedManifest } from "../../src/attestation/manifest.js";
import { createDecryptionService } from "../../src/client/decryption.js";
import { enclaveReply } from "../support/enclave.js";
import { deployment, signedManifestEnvelopeB64, type Operator } from "../support/manifest.js";
import { qosPublic, secret } from "../support/p256.js";

const verifyWithQosPolicy = vi.hoisted(() => vi.fn());

vi.mock("@turnkey/crypto", () => ({ verifyWithQosPolicy }));

const owner = address("11111111111111111111111111111111");
const recipients = [{ address: owner, tag: new Uint8Array(32) }];
const { operators, trust, manifest, requestSecretKey } = deployment("operations");
const ephemeralSigningSecret = secret("operations-ephemeral-signing");
const ephemeralPublicKey = qosPublic(secret("operations-ephemeral-encryption"), ephemeralSigningSecret);

function service(approvers: readonly Operator[] = operators) {
  const bootProof = {
    ephemeralPublicKeyHex: ephemeralPublicKey,
    awsAttestationDocB64: "AA==",
    qosManifestEnvelopeB64: signedManifestEnvelopeB64(manifest(), approvers),
  };
  const fetch = vi.fn(async (_url: URL, init?: RequestInit) => {
    expect(new Headers(init?.headers).get("x-api-key")).toBe("test-key");
    return enclaveReply(init?.body, {
      requestSecretKey,
      ephemeralPublicKey,
      ephemeralSigningSecret,
      bootProof,
    }).response;
  });
  return {
    bootProof,
    fetch,
    client: createDecryptionService({
      network: "devnet",
      endpoint: new URL("https://gate.example"),
      apiKey: "test-key",
      trust,
      transport: { fetch },
    }),
  };
}

beforeEach(() => {
  verifyWithQosPolicy.mockReset().mockResolvedValue(undefined);
});

it("refuses an endpoint that is not an https origin", () => {
  for (const invalid of [
    "http://gate.example",
    "https://gate.example/extra",
    "https://gate.example?a=1",
    "https://gate.example#frag",
    "https://user:pass@gate.example",
  ]) {
    expect(() => createDecryptionService({
      network: "devnet",
      endpoint: new URL(invalid),
      apiKey: "test-key",
      trust,
    })).toThrow(expect.objectContaining({ code: "InvalidServiceConfig" }));
  }
});

it("builds a client from a supplied trust and refuses a network without a pin, another network's trust, and an invalid trust", () => {
  const config = { endpoint: new URL("https://gate.example"), apiKey: "test-key" };
  expect(() => createDecryptionService({ ...config, network: "devnet", trust })).not.toThrow();
  for (const [extra, code] of [
    [{ network: "mainnet" }, "TrustNotPinned"],
    [{ network: "mainnet", trust }, "NetworkMismatch"],
    [{ network: "devnet", trust: { ...trust, quorumPublicKey: "04" } }, "TrustInvalid"],
    [{ network: "devnet", trust: { ...trust, requestPublicKey: "ff".repeat(1568) } }, "TrustInvalid"],
    [{ network: "testnet" }, "UnknownNetwork"],
  ] as const) {
    expect(() => createDecryptionService({ ...config, ...extra } as Parameters<typeof createDecryptionService>[0]))
      .toThrow(expect.objectContaining({ code }));
  }
});

it("opens a reply after Turnkey's verifier accepts the approved manifest's hash and PCRs, once per replica", async () => {
  const { client, bootProof, fetch } = service();
  await expect(client.encryptionKeys(recipients)).resolves.toMatchObject({ keys: [{}] });
  expect(fetch.mock.calls.map(([url]) => url.pathname)).toEqual(["/v1/decryption/operations"]);
  expect(verifyWithQosPolicy).toHaveBeenCalledOnce();
  const [appProof, turnkeyBootProof, policy] = verifyWithQosPolicy.mock.calls[0]!;
  expect(appProof).toMatchObject({ publicKey: ephemeralPublicKey });
  expect(turnkeyBootProof).toEqual({
    awsAttestationDocB64: bootProof.awsAttestationDocB64,
    ephemeralPublicKeyHex: ephemeralPublicKey,
  });
  expect(policy).toEqual(approvedManifest(bootProof.qosManifestEnvelopeB64, trust));

  await expect(client.encryptionKeys(recipients)).resolves.toMatchObject({ keys: [{}] });
  expect(verifyWithQosPolicy).toHaveBeenCalledOnce();
});

it("refuses a reply whose attestation Turnkey's verifier rejects", async () => {
  const { client } = service();
  verifyWithQosPolicy.mockImplementation(async () => {
    throw new Error("QOS PCR17 live manifest commitment mismatch");
  });
  await expect(client.encryptionKeys(recipients)).rejects.toMatchObject({
    code: "BootProofUnverified",
    message: "BootProofUnverified",
  });
});

it("refuses a reply whose manifest lacks a threshold of pinned approvals, without consulting the attestation", async () => {
  const { client } = service([operators[0]]);
  await expect(client.encryptionKeys(recipients)).rejects.toMatchObject({ code: "BootProofUnverified" });
  expect(verifyWithQosPolicy).not.toHaveBeenCalled();
});
