// Covers INV-15 and INV-16 (the Nitro attestation is checked by `@turnkey/crypto` against the hash and
// PCR0-3 of the manifest the pinned set approved, and any refusal is `BootProofUnverified`).
// No test here accepts a genuine attestation end to end: that needs a live enclave's document,
// its manifest, and an App Proof from its ephemeral key.

import { readFileSync } from "node:fs";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { approvedManifest } from "../../src/attestation/manifest.js";
import { TVC_APP_PROOF_SCHEME } from "../../src/wire/constants.js";
import { canonicalizeJsonValue, encodeLowerHex } from "../../src/wire/encoding.js";
import { deployment, signedManifestEnvelopeB64 } from "../support/manifest.js";
import { qosPublic, secret, signP256Message } from "../support/p256.js";

const turnkey = vi.hoisted(() => ({
  verifyWithQosPolicy: vi.fn(),
  real: undefined as unknown as typeof import("@turnkey/crypto").verifyWithQosPolicy,
}));

vi.mock("@turnkey/crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@turnkey/crypto")>();
  turnkey.real = actual.verifyWithQosPolicy;
  return { ...actual, verifyWithQosPolicy: turnkey.verifyWithQosPolicy };
});

const { verifyBootProof } = await import("../../src/attestation/boot-proof.js");

/** A real AWS Nitro attestation document: the 2022 mock document from tkhq/qos. */
const REAL_AWS_DOCUMENT_B64 = readFileSync(
  new URL("../fixtures/qos-mock-attestation-doc.b64", import.meta.url),
  "utf8",
);

const { operators, trust, manifest } = deployment("boot");
const signingSecret = secret("boot-ephemeral-sign");
const ephemeralPublicKey = qosPublic(secret("boot-ephemeral-enc"), signingSecret);
const proofPayload = canonicalizeJsonValue({ timestampMs: "1750000000000" });
const appProof = {
  scheme: TVC_APP_PROOF_SCHEME,
  public_key: ephemeralPublicKey,
  proof_payload: proofPayload,
  signature: encodeLowerHex(signP256Message(signingSecret, new TextEncoder().encode(proofPayload))),
} as const;
const bootProof = {
  awsAttestationDocB64: "AA==",
  ephemeralPublicKeyHex: ephemeralPublicKey,
  qosManifestEnvelopeB64: signedManifestEnvelopeB64(manifest(), operators),
};
const UNVERIFIED = { code: "BootProofUnverified", message: "BootProofUnverified" };

/** Runs Turnkey's own verifier and keeps the reason it gave, which `verifyBootProof` discards. */
function throughRealVerifier(): { reason?: string } {
  const seen: { reason?: string } = {};
  turnkey.verifyWithQosPolicy.mockImplementation(async (...args: Parameters<typeof turnkey.real>) => {
    try {
      await turnkey.real(...args);
    } catch (error) {
      seen.reason = String(error);
      throw error;
    }
  });
  return seen;
}

describe("verifyBootProof", () => {
  beforeEach(() => {
    turnkey.verifyWithQosPolicy.mockReset().mockResolvedValue(undefined);
  });

  it("hands Turnkey's verifier the proofs and the approved manifest's hash and PCR0-3", async () => {
    await expect(verifyBootProof(appProof, bootProof, trust)).resolves.toBeUndefined();
    const policy = approvedManifest(bootProof.qosManifestEnvelopeB64, trust);
    expect(policy.allowedManifestSha256).toHaveLength(1);
    expect(turnkey.verifyWithQosPolicy.mock.calls).toEqual([[
      {
        scheme: TVC_APP_PROOF_SCHEME,
        publicKey: appProof.public_key,
        proofPayload: appProof.proof_payload,
        signature: appProof.signature,
      },
      {
        awsAttestationDocB64: bootProof.awsAttestationDocB64,
        ephemeralPublicKeyHex: bootProof.ephemeralPublicKeyHex,
      },
      policy,
    ]]);
  });

  it("reports a refusal by Turnkey's verifier as BootProofUnverified, without its reason", async () => {
    turnkey.verifyWithQosPolicy.mockImplementation(async () => {
      throw new Error("QOS PCR0 does not match policy");
    });
    await expect(verifyBootProof(appProof, bootProof, trust)).rejects.toMatchObject(UNVERIFIED);
  });

  it("never asks Turnkey's verifier about a manifest the pinned set did not approve", async () => {
    const oneApproval = { ...bootProof, qosManifestEnvelopeB64: signedManifestEnvelopeB64(manifest(), [operators[0]]) };
    await expect(verifyBootProof(appProof, oneApproval, trust)).rejects.toMatchObject(UNVERIFIED);
    expect(turnkey.verifyWithQosPolicy).not.toHaveBeenCalled();
  });
});

describe("verifyBootProof through the real @turnkey/crypto", () => {
  it("passes an App Proof whose signature the real verifier accepts", async () => {
    const seen = throughRealVerifier();
    await expect(verifyBootProof(appProof, bootProof, trust)).rejects.toMatchObject(UNVERIFIED);
    // The one-byte document is what it refuses, after the App Proof signature check.
    expect(seen.reason).toBeDefined();
    expect(seen.reason).not.toMatch(/signature|scheme|public key/i);

    const forged = { ...appProof, signature: "11".repeat(64) };
    await expect(verifyBootProof(forged, bootProof, trust)).rejects.toMatchObject(UNVERIFIED);
    expect(seen.reason).toMatch(/Signature verification failed/);
  });

  it("gets a genuine AWS Nitro document through COSE and chain checks, then refuses its foreign key", async () => {
    const seen = throughRealVerifier();
    const real = { ...bootProof, awsAttestationDocB64: REAL_AWS_DOCUMENT_B64 };
    await expect(verifyBootProof(appProof, real, trust)).rejects.toMatchObject(UNVERIFIED);
    expect(seen.reason).toMatch(/Ephemeral pub keys .* should all match/);

    const bytes = Buffer.from(REAL_AWS_DOCUMENT_B64, "base64");
    bytes[bytes.length - 1]! ^= 1;
    const flipped = { ...real, awsAttestationDocB64: bytes.toString("base64") };
    await expect(verifyBootProof(appProof, flipped, trust)).rejects.toMatchObject(UNVERIFIED);
    expect(seen.reason).toMatch(/COSE_Sign1 ES384 verification failed/);
  });
});
