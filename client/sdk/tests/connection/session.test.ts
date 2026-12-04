// Covers INV-22 and INV-29 (the session carries the pinned trust, verifies a Boot Proof once per
// proof and ephemeral key, and stops for an aborted caller).

import { beforeEach, describe, expect, it, vi } from "vitest";

import { createAttestedSession } from "../../src/connection/session.js";
import { TVC_APP_PROOF_SCHEME } from "../../src/wire/constants.js";
import { deployment } from "../support/manifest.js";
import { qosPublic, secret } from "../support/p256.js";

const verifyBootProofMock = vi.hoisted(() => vi.fn());

vi.mock("../../src/attestation/boot-proof.js", () => ({ verifyBootProof: verifyBootProofMock }));

const { trust } = deployment("cache");
const publicKey = qosPublic(secret("cache-ephemeral-enc"), secret("cache-ephemeral-sign"));
const payload = (timestampMs: string, n = 0) => JSON.stringify({ n, timestampMs });
const appProof = { scheme: TVC_APP_PROOF_SCHEME, public_key: publicKey, proof_payload: payload("1750000000000"), signature: "00" } as const;
const bootProof = {
  ephemeralPublicKeyHex: publicKey,
  awsAttestationDocB64: "attestation",
  qosManifestEnvelopeB64: "envelope",
};
const session = () =>
  createAttestedSession({ endpoint: new URL("https://gate.example"), apiKey: "test-key", trust, transport: { fetch: vi.fn() } });

describe("attested session", () => {
  beforeEach(() => {
    verifyBootProofMock.mockReset().mockResolvedValue(undefined);
  });

  it("verifies a Boot Proof against the pinned trust once, and again for any other proof, key, or timestampMs", async () => {
    const s = session();
    await s.verifyReplyTrust(appProof, bootProof);
    expect(verifyBootProofMock.mock.calls).toEqual([[appProof, bootProof, trust]]);

    // A later reply from the same replica signs another payload under the same key.
    await s.verifyReplyTrust({ ...appProof, proof_payload: payload("1750000000000", 1), signature: "01" }, bootProof);
    expect(verifyBootProofMock).toHaveBeenCalledTimes(1);

    const otherKey = qosPublic(secret("other-enc"), secret("other-sign"));
    for (const [proof, boot] of [
      [appProof, { ...bootProof, awsAttestationDocB64: "tampered" }],
      [appProof, { ...bootProof, qosManifestEnvelopeB64: "tampered" }],
      [appProof, { ...bootProof, ephemeralPublicKeyHex: otherKey }],
      [{ ...appProof, public_key: otherKey }, bootProof],
      [{ ...appProof, proof_payload: payload("1750000000001") }, bootProof],
    ] as const) {
      const before = verifyBootProofMock.mock.calls.length;
      await s.verifyReplyTrust(proof, boot);
      expect(verifyBootProofMock).toHaveBeenCalledTimes(before + 1);
    }
  });

  it("does not cache a refused Boot Proof, or one for another session", async () => {
    const s = session();
    verifyBootProofMock.mockRejectedValueOnce(new Error("refused"));
    await expect(s.verifyReplyTrust(appProof, bootProof)).rejects.toThrow("refused");
    await s.verifyReplyTrust(appProof, bootProof);
    expect(verifyBootProofMock).toHaveBeenCalledTimes(2);

    await session().verifyReplyTrust(appProof, bootProof);
    expect(verifyBootProofMock).toHaveBeenCalledTimes(3);
  });

  it("keeps at most 64 verified Boot Proofs, dropping the oldest", async () => {
    const s = session();
    const proof = (n: number) => ({ ...bootProof, awsAttestationDocB64: `attestation-${n}` });
    for (let n = 0; n <= 64; n += 1) await s.verifyReplyTrust(appProof, proof(n));
    expect(verifyBootProofMock).toHaveBeenCalledTimes(65);
    await s.verifyReplyTrust(appProof, proof(64));
    await s.verifyReplyTrust(appProof, proof(1));
    expect(verifyBootProofMock).toHaveBeenCalledTimes(65);
    await s.verifyReplyTrust(appProof, proof(0));
    expect(verifyBootProofMock).toHaveBeenCalledTimes(66);
  });

  it("never caches a Boot Proof with a non-string field, or an App Proof payload without a timestampMs", async () => {
    const s = session();
    const malformed = { ...bootProof, awsAttestationDocB64: 7 as unknown as string };
    await s.verifyReplyTrust(appProof, malformed);
    await s.verifyReplyTrust(appProof, malformed);
    expect(verifyBootProofMock).toHaveBeenCalledTimes(2);
    for (const proof_payload of ["{}", "null", "not json"]) {
      await s.verifyReplyTrust({ ...appProof, proof_payload }, bootProof);
      await s.verifyReplyTrust({ ...appProof, proof_payload }, bootProof);
    }
    expect(verifyBootProofMock).toHaveBeenCalledTimes(8);
  });

  it("rejects an aborted caller before verifying the Boot Proof", async () => {
    await expect(
      session().verifyReplyTrust(appProof, bootProof, AbortSignal.abort(new Error("cancelled"))),
    ).rejects.toThrow("cancelled");
    expect(verifyBootProofMock).not.toHaveBeenCalled();
  });
});
