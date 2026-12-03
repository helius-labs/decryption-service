// Covers INV-19 (signed release policies: network isolation, distinct authority keys, strict decimals, expiry/tampering).

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { p256 } from "@noble/curves/p256";
import { describe, expect, it } from "vitest";

import { assertExactObjectKeys, encodeLowerHex } from "../../src/wire/encoding.js";
import { signP256Prehash } from "../support/p256.js";
import { policySigningDigest, verifySignedReleasePolicy } from "../../src/attestation/release-policy.js";
import type { Network, PinnedReleaseAuthorities, ReleasePolicy } from "../../src/wire/protocol.js";
import { DECRYPTION_SERVICE_RELEASES as RELEASES, releaseFor } from "../../src/wire/releases.js";
import { fixtureManifestSet } from "../support/manifest-set.js";
import { MAX_ENCRYPTED_REQUEST_BYTES } from "../support/limits.js";

const RELEASES_DIR = join(dirname(fileURLToPath(import.meta.url)), "../../releases");
const NETWORKS: readonly Network[] = ["devnet", "mainnet"];
const POLICY_KEYS = [
  "version",
  "network",
  "securityDomainId",
  "namespace",
  "manifestSet",
  "minimumManifestNonce",
  "allowedQosIdentityPcrs",
  "quorumKeyId",
  "quorumKeyEpoch",
  "quorumPublicKey",
  "allowedOperations",
  "maxEncryptedRequestBytes",
  "maxEncryptedResponseBytes",
  "turnkeyTrustRootId",
  "validFromMs",
  "expiresAtMs",
  "revocationEpoch",
] as const;

describe("the committed release files", () => {
  const files = readdirSync(RELEASES_DIR).sort();

  it("are one per network", () => {
    expect(files).toEqual(NETWORKS.map((network) => `${network}.json`));
  });

  it.each(NETWORKS)("%s pins nothing, or a release that verifies for it", (network) => {
    const pinned = JSON.parse(readFileSync(join(RELEASES_DIR, `${network}.json`), "utf8")) as unknown;
    if (pinned === null) {
      expect(Object.hasOwn(RELEASES, network)).toBe(false);
      expect(() => releaseFor(network)).toThrowError(/ReleaseNotPinned/);
      return;
    }
    // The JSON is cast to `ReleaseTrust` unchecked at import, so its exact shape is checked here.
    const release = releaseFor(network);
    assertExactObjectKeys(release, ["releasePolicy", "releaseAuthorities"], "ReleasePolicyInvalid");
    assertExactObjectKeys(release.releasePolicy, ["policy", "authoritySetId", "signatures"], "ReleasePolicyInvalid");
    assertExactObjectKeys(release.releasePolicy.policy, POLICY_KEYS, "ReleasePolicyInvalid");
    verifySignedReleasePolicy(release.releasePolicy, release.releaseAuthorities, network, BigInt(Date.now()));
    expect(network === "mainnet" ? release.releasePolicy : release).toEqual(pinned);
  });
});

describe("a signed release", () => {
  const authority = p256.utils.randomPrivateKey();
  const policy: ReleasePolicy = {
    version: 1,
    network: "devnet",
    securityDomainId: "33".repeat(32),
    namespace: "fixture-namespace",
    manifestSet: fixtureManifestSet,
    minimumManifestNonce: "0",
    allowedQosIdentityPcrs: [{ 0: "aa".repeat(48), 1: "bb".repeat(48), 2: "cc".repeat(48), 3: "dd".repeat(48) }],
    quorumKeyId: "quorum",
    quorumKeyEpoch: "1",
    quorumPublicKey: "04".repeat(130),
    allowedOperations: ["ServicePublicKeys", "ServiceDecrypt"],
    maxEncryptedRequestBytes: MAX_ENCRYPTED_REQUEST_BYTES,
    maxEncryptedResponseBytes: MAX_ENCRYPTED_REQUEST_BYTES,
    turnkeyTrustRootId: "aws-nitro-root-g1",
    validFromMs: "1700000000000",
    expiresAtMs: "1900000000000",
    revocationEpoch: "0",
  };
  const file = (signed: ReleasePolicy) => ({
    releasePolicy: {
      policy: signed,
      authoritySetId: "set",
      signatures: [{ keyId: "authority", signature: encodeLowerHex(signP256Prehash(authority, policySigningDigest(signed))) }],
    },
    releaseAuthorities: {
      authoritySetId: "set",
      threshold: 1,
      keys: [{ keyId: "authority", publicKey: encodeLowerHex(p256.getPublicKey(authority, false)) }],
      minimumRevocationEpoch: "0",
    },
  });
  const verify = (release: ReturnType<typeof file>) =>
    verifySignedReleasePolicy(
      release.releasePolicy,
      release.releaseAuthorities as PinnedReleaseAuthorities,
      "devnet",
      1_800_000_000_000n,
    );

  it("verifies under its pinned authority", () => {
    expect(() => verify(file(policy))).not.toThrow();
  });

  it.each([undefined, NaN, 0, 1.5, "1", 2, 256])("rejects a malformed or impossible authority threshold %s", (threshold) => {
    const signed = file(policy);
    const release = { ...signed, releaseAuthorities: { ...signed.releaseAuthorities, threshold } };
    expect(() => verify(release as ReturnType<typeof file>)).toThrowError(/ReleasePolicyInvalid/);
  });

  it("rejects the same authority key under two IDs", () => {
    const signed = file(policy);
    const key = signed.releaseAuthorities.keys[0]!;
    signed.releaseAuthorities.keys.push({ ...key, keyId: "alias" });
    expect(() => verify(signed)).toThrowError(/ReleasePolicyInvalid/);
  });

  it("rejects noncanonical decimals in a signed policy and its authority set", () => {
    const signed = file({ ...policy, revocationEpoch: "0x0" });
    expect(() => verify(signed)).toThrowError("InvalidDecimal");
    const noncanonical = file(policy);
    noncanonical.releaseAuthorities.minimumRevocationEpoch = "00";
    expect(() => verify(noncanonical)).toThrowError("InvalidDecimal");
  });

  it("is refused when its policy cannot be canonicalized", () => {
    const tampered = file(policy);
    tampered.releasePolicy.policy = { ...policy, namespace: "\ud800" };
    expect(() => verify(tampered)).toThrowError(/InvalidCanonicalJson/);
  });
});
