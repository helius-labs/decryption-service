// Covers INV-15 (ES384 COSE_Sign1 & X.509 chain) and INV-16 (attestation shape, PCR0-3, PCR17, replica key, clock skew).

import { p256 } from "@noble/curves/p256";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { MAX_CLOCK_SKEW_MS } from "../../src/wire/constants.js";
import { encodeLowerHex } from "../../src/wire/encoding.js";
import { secret } from "../support/p256.js";
import {
  EPHEMERAL_PUBLIC_KEY_HEX,
  bootProof,
  EXPECTED_PCRS,
  MANIFEST_DIGEST,
  NOW_MS,
  pcr,
  type AttestationOverrides,
} from "./boot-proof.testkit.js";

const verifyChainMock = vi.hoisted(() => vi.fn());

vi.mock("../../src/attestation/turnkey.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/attestation/turnkey.js")>()),
  verifyTurnkeyAwsAttestation: verifyChainMock,
}));

const { isVerifiedBootProofValidAt, verifyBootProof } = await import("../../src/attestation/boot-proof.js");

function verify(overrides: AttestationOverrides = {}, input: Record<string, unknown> = {}) {
  return verifyBootProof({
    ephemeralPublicKey: EPHEMERAL_PUBLIC_KEY_HEX,
    bootProof: bootProof(overrides),
    expectedManifestSha256: encodeLowerHex(MANIFEST_DIGEST),
    expectedPcrs: EXPECTED_PCRS,
    nowMs: NOW_MS,
    ...input,
  } as Parameters<typeof verifyBootProof>[0]);
}

describe("verifyBootProof", () => {
  beforeEach(() => verifyChainMock.mockReset().mockResolvedValue(undefined));

  it("accepts a well-formed attestation and validates the chain on the verifier clock", async () => {
    const attestationMs = NOW_MS - 10_000n;
    const verified = await verify();
    expect(verified.attestationTimestampMs).toBe(attestationMs);
    expect(verified.rootNotBeforeMs).toBeLessThan(NOW_MS);
    expect(verified.rootNotAfterMs).toBeGreaterThan(NOW_MS);
    expect(isVerifiedBootProofValidAt(verified, NOW_MS)).toBe(true);
    expect(isVerifiedBootProofValidAt(verified, 0n)).toBe(false);
    expect(isVerifiedBootProofValidAt(verified, attestationMs - MAX_CLOCK_SKEW_MS)).toBe(true);
    expect(isVerifiedBootProofValidAt(verified, attestationMs - MAX_CLOCK_SKEW_MS - 1n)).toBe(false);
    expect(isVerifiedBootProofValidAt(verified, verified.rootNotAfterMs + 1n)).toBe(false);
    expect(verifyChainMock).toHaveBeenCalledTimes(1);
    expect(verifyChainMock.mock.calls[0]?.[3]).toBe(Number(NOW_MS));
  });

  it("accepts old boot evidence when a current App Proof proves the attested key is live", async () => {
    const verified = await verify({}, { nowMs: NOW_MS + 86_400_000n });
    expect(verified.attestationTimestampMs).toBe(NOW_MS - 10_000n);
    expect(verifyChainMock).toHaveBeenCalledTimes(1);
    expect(verifyChainMock.mock.calls[0]?.[3]).toBe(Number(NOW_MS + 86_400_000n));
  });

  it("rejects an attestation timestamped beyond the allowed clock skew", async () => {
    await expect(verify({}, { nowMs: NOW_MS - 3_600_000n })).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: timestamp",
    });
    expect(verifyChainMock).not.toHaveBeenCalled();
  });

  it("rejects a manifest digest that is not the attested user data", async () => {
    await expect(
      verify({}, { expectedManifestSha256: encodeLowerHex(secret("other-manifest")) }),
    ).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: bindings",
    });
    await expect(verify({}, { expectedManifestSha256: "" })).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: bindings",
    });
    expect(verifyChainMock).not.toHaveBeenCalled();
  });

  it("rejects identity PCRs that do not match the independently pinned values", async () => {
    for (const index of [0, 1, 2, 3]) {
      verifyChainMock.mockClear();
      await expect(
        verify({ pcrOverrides: { [index]: pcr(0xee) } }),
      ).rejects.toMatchObject({
        code: "BootProofUnverified",
        message: "BootProofUnverified: bindings",
      });
      expect(verifyChainMock).not.toHaveBeenCalled();
    }
  });

  it("rejects a live-manifest PCR17 that does not commit to this manifest and key", async () => {
    await expect(verify({ pcrOverrides: { 17: pcr(0x99) } })).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: bindings",
    });
  });

  it("rejects an attested key that differs from the App Proof key", async () => {
    const other = Uint8Array.from([
      ...p256.getPublicKey(secret("other-encryption"), false),
      ...p256.getPublicKey(secret("other-signing"), false),
    ]);
    await expect(verify({ entries: { public_key: other } })).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: bindings",
    });
  });

  it("rejects a Boot Proof whose advertised ephemeral key is not the attested one", async () => {
    const proof = bootProof();
    await expect(
      verify({}, { bootProof: { ...proof, ephemeralPublicKeyHex: "04".padEnd(260, "9") } }),
    ).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: bindings",
    });
  });

  it("rejects a non-null nonce, a non-SHA384 digest, and a missing module id", async () => {
    await expect(verify({ entries: { nonce: secret("n") } })).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: shape",
    });
    await expect(verify({ entries: { digest: "SHA256" } })).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: shape",
    });
    await expect(verify({ entries: { module_id: "" } })).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: shape",
    });
  });

  it("rejects an attestation that does not carry all 32 attestable PCRs", async () => {
    await expect(verify({ pcrCount: 31 })).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: shape",
    });
    await expect(verify({ pcrCount: 33 })).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: shape",
    });
  });

  it("rejects a truncated COSE_Sign1 envelope and undecodable base64", async () => {
    await expect(verify({ coseLength: 3 })).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: decode",
    });
    await expect(
      verify({}, { bootProof: { ...bootProof(), awsAttestationDocB64: "!!!not base64!!!" } }),
    ).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: decode",
    });
    expect(verifyChainMock).not.toHaveBeenCalled();
  });

  it("rejects a COSE_Sign1 protected header whose alg is not ES384", async () => {
    await expect(verify({ protectedHeaders: Uint8Array.from([0xa1, 0x01, 0x26]) })).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: shape",
    });
    await expect(verify({ protectedHeaders: new Uint8Array(0) })).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: shape",
    });
    expect(verifyChainMock).not.toHaveBeenCalled();
  });

});
