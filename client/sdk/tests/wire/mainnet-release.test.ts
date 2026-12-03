// Covers INV-20 (fail-closed mainnet trust anchors, distinct authority threshold >= 2, revocation floor, bounded lifetime).

import { p256 } from "@noble/curves/p256";
import { describe, expect, it } from "vitest";

import { policySigningDigest, verifySignedReleasePolicy } from "../../src/attestation/release-policy.js";
import { encodeLowerHex } from "../../src/wire/encoding.js";
import type { ReleasePolicy, SignedReleasePolicy } from "../../src/wire/protocol.js";
import { bindMainnetRelease, connectionTrust, type MainnetTrust } from "../../src/wire/releases.js";
import { fixtureManifestSet } from "../support/manifest-set.js";
import { signP256Prehash } from "../support/p256.js";
import { MAX_ENCRYPTED_REQUEST_BYTES } from "../support/limits.js";

const now = 1_800_000_000_000n;
const secrets = [new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)];
const publicKeys = secrets.map((secret) => encodeLowerHex(p256.getPublicKey(secret, false)));
const pcrs = { 0: "11".repeat(48), 1: "11".repeat(48), 2: "11".repeat(48), 3: "11".repeat(48) } as const;
const trust: MainnetTrust = {
  releaseAuthorities: {
    authoritySetId: "mainnet",
    threshold: 2,
    minimumRevocationEpoch: "2",
    keys: publicKeys.map((publicKey, i) => ({ keyId: String(i), publicKey })),
  },
  securityDomainId: "33".repeat(32),
  quorumPublicKey: publicKeys.join(""),
  maximumPolicyLifetimeMs: 60_000,
};
const policy: ReleasePolicy = {
  version: 1, network: "mainnet",
  securityDomainId: trust.securityDomainId, quorumPublicKey: trust.quorumPublicKey,
  quorumKeyId: "quorum", quorumKeyEpoch: "1", revocationEpoch: "2",
  namespace: "spr-decryption", manifestSet: fixtureManifestSet, minimumManifestNonce: "0",
  allowedQosIdentityPcrs: [pcrs],
  allowedOperations: ["ServicePublicKeys", "ServiceDecrypt"],
  maxEncryptedRequestBytes: MAX_ENCRYPTED_REQUEST_BYTES, maxEncryptedResponseBytes: MAX_ENCRYPTED_REQUEST_BYTES,
  turnkeyTrustRootId: "aws-nitro-root-g1",
  validFromMs: String(now - 60_000n), expiresAtMs: String(now),
};

function signed(value = policy): SignedReleasePolicy {
  return {
    policy: value,
    authoritySetId: trust.releaseAuthorities.authoritySetId,
    signatures: secrets.map((key, i) => ({
      keyId: String(i),
      signature: encodeLowerHex(signP256Prehash(key, policySigningDigest(value))),
    })),
  };
}

function verify(signedPolicy: SignedReleasePolicy, anchors = trust, time = now) {
  bindMainnetRelease(signedPolicy, anchors);
  verifySignedReleasePolicy(signedPolicy, anchors.releaseAuthorities, "mainnet", time);
}

describe("mainnet pins", () => {
  it("requires both distinct pinned signatures and the current revocation epoch", () => {
    const valid = signed();
    expect(() => verify(valid)).not.toThrow();
    expect(() => verify({ ...valid, signatures: valid.signatures.slice(0, 1) })).toThrow(/ReleasePolicyInvalid/);
    expect(() => verify(signed({ ...policy, revocationEpoch: "1" }))).toThrow(/ReleasePolicyInvalid/);
    expect(() => verify(valid, trust, now + 1n)).toThrow(/ExpiredRequest/);
  });

  it("requires the independently pinned Quorum key, domain, and policy lifetime", () => {
    for (const value of [
      { ...policy, quorumPublicKey: publicKeys[1]! + publicKeys[0]! },
      { ...policy, securityDomainId: "00".repeat(32) },
      { ...policy, expiresAtMs: String(now + 1n) },
      { ...policy, validFromMs: "0", expiresAtMs: "60000" },
      { ...policy, manifestSet: { ...policy.manifestSet, threshold: 1 } },
      {
        ...policy,
        validFromMs: String(BigInt(Number.MAX_SAFE_INTEGER)),
        expiresAtMs: String(BigInt(Number.MAX_SAFE_INTEGER) + 1n),
      },
    ]) expect(() => verify(signed(value))).toThrow(/ReleasePolicyInvalid/);
    expect(() => verify(signed(), {
      ...trust, releaseAuthorities: { ...trust.releaseAuthorities, threshold: 1 },
    })).toThrow(/ReleasePolicyInvalid/);
    expect(() => verify(signed(), { ...trust, maximumPolicyLifetimeMs: 31 * 86_400_000 }))
      .toThrow(/ReleasePolicyInvalid/);
  });

  it("does not use caller-supplied trust anchors when no mainnet anchors ship", () => {
    const supplied = { releasePolicy: signed(), releaseAuthorities: trust.releaseAuthorities };
    expect(() => bindMainnetRelease(supplied.releasePolicy, null)).toThrow(/ReleaseNotPinned/);
    // An untrusted bundle alone can never establish the independently compiled trust anchors.
    expect(() => connectionTrust("mainnet", supplied)).toThrow();
  });
});
