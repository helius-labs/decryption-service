// Covers INV-18, INV-22, INV-29 (attested session target binding, live clock, network check, verified Boot Proof cache).

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { qosJsonHash } from "../../src/attestation/manifest.js";
import { policySigningDigest } from "../../src/attestation/release-policy.js";
import { createPolicyStore } from "../../src/connection/policy.js";
import { createAttestedSession } from "../../src/connection/session.js";
import { MAX_CLOCK_SKEW_MS, MAX_ENCRYPTED_REQUEST_BYTES } from "../../src/wire/constants.js";
import { encodeLowerHex } from "../../src/wire/encoding.js";
import type {
  PinnedReleaseAuthorities,
  ReleasePolicy,
  SignedReleasePolicy,
} from "../../src/wire/protocol.js";
import { signP256Prehash } from "../support/p256.js";

const verifyBootProofMock = vi.hoisted(() => vi.fn());

vi.mock("../../src/attestation/boot-proof.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/attestation/boot-proof.js")>()),
  verifyBootProof: verifyBootProofMock,
}));

function secret(label: string): Uint8Array {
  return sha256(new TextEncoder().encode(label));
}

function qosPublic(encryptionSecret: Uint8Array, signingSecret: Uint8Array): string {
  return encodeLowerHex(
    Uint8Array.from([
      ...p256.getPublicKey(encryptionSecret, false),
      ...p256.getPublicKey(signingSecret, false),
    ]),
  );
}

function sessionFixture() {
  const quorumPublicKey = qosPublic(secret("cache-quorum-enc"), secret("cache-quorum-sign"));
  const ephemeralPublicKey = qosPublic(secret("cache-ephemeral-enc"), secret("cache-ephemeral-sign"));
  const operatorSignSecret = secret("cache-operator-sign");
  const operatorPubKey = qosPublic(secret("cache-operator-enc"), operatorSignSecret);
  const authoritySecret = secret("cache-authority");
  const pcrs = {
    0: "44".repeat(48),
    1: "55".repeat(48),
    2: "66".repeat(48),
    3: "77".repeat(48),
  } as const;
  const manifest = {
    version: "v2",
    namespace: { name: "cache-ns", nonce: 0, quorumKey: quorumPublicKey },
    manifestSet: { threshold: 1, members: [{ alias: "op1", pubKey: operatorPubKey }] },
    enclave: { pcr0: pcrs[0], pcr1: pcrs[1], pcr2: pcrs[2], pcr3: pcrs[3] },
    pivot: { debugMode: false, env: {} },
  };
  const manifestHash = qosJsonHash(manifest);
  const approvalSig = p256
    .sign(sha256(manifestHash), operatorSignSecret, { lowS: true })
    .toCompactRawBytes();
  const manifestEnvelopeB64 = Buffer.from(
    JSON.stringify({
      manifest,
      manifestSetApprovals: [
        {
          member: { alias: "op1", pubKey: operatorPubKey },
          signature: encodeLowerHex(approvalSig),
        },
      ],
    }),
  ).toString("base64");
  const policy: ReleasePolicy = {
    version: 1,
    network: "devnet",
    securityDomainId: "33".repeat(32),
    namespace: "cache-ns",
    manifestSet: { threshold: 1, members: [{ alias: "op1", publicKey: operatorPubKey }] },
    minimumManifestNonce: "0",
    allowedQosIdentityPcrs: [pcrs],
    quorumKeyId: "quorum-cache",
    quorumKeyEpoch: "1",
    quorumPublicKey,
    allowedOperations: ["ServicePublicKeys", "ServiceDecrypt"],
    maxEncryptedRequestBytes: MAX_ENCRYPTED_REQUEST_BYTES,
    maxEncryptedResponseBytes: MAX_ENCRYPTED_REQUEST_BYTES,
    turnkeyTrustRootId: "aws-nitro-root-g1",
    validFromMs: "1700000000000",
    expiresAtMs: "1800000000000",
    revocationEpoch: "0",
  };
  const signedPolicy: SignedReleasePolicy = {
    policy,
    authoritySetId: "cache-authorities",
    signatures: [
      {
        keyId: "cache-authority",
        signature: encodeLowerHex(signP256Prehash(authoritySecret, policySigningDigest(policy))),
      },
    ],
  };
  const authorities: PinnedReleaseAuthorities = {
    authoritySetId: "cache-authorities",
    threshold: 1,
    minimumRevocationEpoch: "0",
    keys: [
      {
        keyId: "cache-authority",
        publicKey: encodeLowerHex(p256.getPublicKey(authoritySecret, false)),
      },
    ],
  };
  const bootProof = {
    ephemeralPublicKeyHex: ephemeralPublicKey,
    awsAttestationDocB64: "valid-nitro-attestation-doc",
    qosManifestEnvelopeB64: manifestEnvelopeB64,
  };
  return { ephemeralPublicKey, signedPolicy, authorities, bootProof };
}

describe("attested session", () => {
  beforeEach(() => {
    verifyBootProofMock.mockReset();
  });

  it("builds the request target from the pin without contacting the enclave", async () => {
    const { signedPolicy, authorities } = sessionFixture();
    const fetch = vi.fn();
    const policyStore = createPolicyStore({
      network: "devnet",
      initialPolicy: signedPolicy,
      releaseAuthorities: authorities,
      mainnetTrust: null,
      nowMs: () => 1_750_000_000_000n,
      transport: { fetch },
    });
    const session = createAttestedSession({
      endpoint: new URL("https://tvc.example.invalid"),
      apiKey: "test-key",
      policyStore,
      transport: { fetch },
    });
    await expect(session.currentTarget()).resolves.toMatchObject({
      network: "devnet",
      quorumKeyId: "quorum-cache",
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("reads the clock per use instead of freezing one instant", async () => {
    const seen: bigint[] = [];
    let tick = 1_750_000_000_000n;
    const clock = () => {
      seen.push(tick);
      tick += 1_000n;
      return tick;
    };
    const policyFixture = JSON.parse(
      readFileSync(
        join(
          dirname(fileURLToPath(import.meta.url)),
          "../../../../wire/fixtures/signed-release-policy.json",
        ),
        "utf8",
      ),
    ) as Record<string, unknown>;
    const policyStore = createPolicyStore({
      network: "devnet",
      initialPolicy: policyFixture.signed as SignedReleasePolicy,
      releaseAuthorities: policyFixture.authorities as PinnedReleaseAuthorities,
      mainnetTrust: null,
      nowMs: clock,
      transport: { fetch: async () => new Response("{}", { status: 500 }) },
    });
    const session = createAttestedSession({
      endpoint: new URL("https://tvc.example.invalid"),
      apiKey: "test-key",
      policyStore,
    });
    await session.currentTarget();
    const afterTarget = seen.length;
    expect(afterTarget).toBeGreaterThan(0);
    session.nowMs();
    expect(seen.length).toBeGreaterThan(afterTarget);
  });

  it("refuses a release for another network before fetching anything", () => {
    const { signedPolicy, authorities } = sessionFixture();
    const fetch = vi.fn();
    expect(() =>
      createPolicyStore({
        network: "mainnet",
        initialPolicy: signedPolicy,
        releaseAuthorities: authorities,
        mainnetTrust: null,
        nowMs: () => 1_750_000_000_000n,
        transport: { fetch },
      }),
    ).toThrow(expect.objectContaining({ code: "NetworkMismatch" }));
    expect(fetch).not.toHaveBeenCalled();
  });

  it("caches verified Boot Proofs per (policy, key, proof digest) and misses on tamper or bound expiry", async () => {
    const { ephemeralPublicKey, signedPolicy, authorities, bootProof } = sessionFixture();
    let now = 1_750_000_600_000n;
    const bounds = {
      attestationTimestampMs: 1_750_000_500_000n,
      rootNotBeforeMs: 1_600_000_000_000n,
      rootNotAfterMs: 1_760_000_000_000n,
    };
    verifyBootProofMock.mockResolvedValue(bounds);
    const policyStore = createPolicyStore({
      network: "devnet",
      initialPolicy: signedPolicy,
      releaseAuthorities: authorities,
      mainnetTrust: null,
      nowMs: () => now,
      transport: { fetch: vi.fn() },
    });
    const session = createAttestedSession({
      endpoint: new URL("https://gate.example"),
      apiKey: "test-key",
      policyStore,
      transport: { fetch: vi.fn() },
    });

    // First reply verifies and caches.
    await session.verifyReplyTrust(ephemeralPublicKey, bootProof);
    expect(verifyBootProofMock).toHaveBeenCalledTimes(1);

    // Second reply with identical Boot Proof within bounds hits cache.
    await session.verifyReplyTrust(ephemeralPublicKey, bootProof);
    expect(verifyBootProofMock).toHaveBeenCalledTimes(1);

    // Tampered Boot Proof for the same ephemeral key misses cache and re-verifies.
    const tampered = { ...bootProof, awsAttestationDocB64: "tampered-nitro-attestation-doc" };
    verifyBootProofMock.mockRejectedValueOnce(new Error("BootProofUnverified: aws-chain"));
    await expect(session.verifyReplyTrust(ephemeralPublicKey, tampered)).rejects.toThrow(
      "BootProofUnverified",
    );
    expect(verifyBootProofMock).toHaveBeenCalledTimes(2);

    // Clock moving before attestationTimestampMs - MAX_CLOCK_SKEW_MS misses cache and fails closed.
    now = bounds.attestationTimestampMs - MAX_CLOCK_SKEW_MS - 1n;
    verifyBootProofMock.mockRejectedValueOnce(new Error("BootProofUnverified: timestamp"));
    await expect(session.verifyReplyTrust(ephemeralPublicKey, bootProof)).rejects.toThrow(
      "BootProofUnverified",
    );
    expect(verifyBootProofMock).toHaveBeenCalledTimes(3);

    // Clock moving past rootNotAfterMs misses cache and fails closed.
    now = bounds.rootNotAfterMs + 1n;
    verifyBootProofMock.mockRejectedValueOnce(new Error("BootProofUnverified: aws-chain"));
    await expect(session.verifyReplyTrust(ephemeralPublicKey, bootProof)).rejects.toThrow(
      "BootProofUnverified",
    );
    expect(verifyBootProofMock).toHaveBeenCalledTimes(4);
  });

  it("rejects an aborted caller before verifying the Boot Proof", async () => {
    const { ephemeralPublicKey, signedPolicy, authorities, bootProof } = sessionFixture();
    const policyStore = createPolicyStore({
      network: "devnet",
      initialPolicy: signedPolicy,
      releaseAuthorities: authorities,
      mainnetTrust: null,
      nowMs: () => 1_750_000_600_000n,
      transport: { fetch: vi.fn() },
    });
    const session = createAttestedSession({
      endpoint: new URL("https://gate.example"),
      apiKey: "test-key",
      policyStore,
      transport: { fetch: vi.fn() },
    });

    await expect(
      session.verifyReplyTrust(
        ephemeralPublicKey,
        bootProof,
        AbortSignal.abort(new Error("cancelled")),
      ),
    ).rejects.toThrow("cancelled");
    expect(verifyBootProofMock).not.toHaveBeenCalled();
  });
});
