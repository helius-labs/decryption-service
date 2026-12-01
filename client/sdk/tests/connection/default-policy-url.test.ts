// Covers default static CDN policy URL selection in createDecryptionService:
// - standard callers omitting `release` and `policyUrl` fetch defaultPolicyUrl(network)
// - `policyUrl: null` explicitly disables CDN fetches (bundled fallback only)
// - explicit `release` without `policyUrl` remains static unless `policyUrl` is supplied

import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
import { address } from "@solana/kit";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { policySigningDigest } from "../../src/attestation/release-policy.js";
import { createDecryptionService } from "../../src/client/decryption.js";
import { defaultPolicyUrl } from "../../src/connection/policy.js";
import { signP256Prehash } from "../../src/crypto/p256.js";
import {
  API_VERSION,
  DEFAULT_DEVNET_POLICY_URL,
  DEFAULT_MAINNET_POLICY_URL,
  MAX_ENCRYPTED_REQUEST_BYTES,
} from "../../src/wire/constants.js";
import { encodeLowerHex } from "../../src/wire/hex.js";
import { canonicalizeJsonValue } from "../../src/wire/jcs.js";
import type { MainnetTrust } from "../../src/wire/releases.js";
import type {
  Network,
  PinnedReleaseAuthorities,
  QosIdentityPcrs,
  ReleasePolicy,
  SignedReleasePolicy,
} from "../../src/wire/types.js";
import { fixtureManifestSet } from "../support/manifest-set.js";

const connectionTrustMock = vi.hoisted(() => vi.fn());

vi.mock("../../src/wire/releases.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/wire/releases.js")>()),
  connectionTrust: connectionTrustMock,
}));

const owner = address("11111111111111111111111111111111");

function pcrs(byteHex: string): QosIdentityPcrs {
  return {
    0: byteHex.repeat(48),
    1: byteHex.repeat(48),
    2: byteHex.repeat(48),
    3: byteHex.repeat(48),
  };
}

function secret(label: string): Uint8Array {
  return sha256(new TextEncoder().encode(label));
}

function makeFixture(network: Network) {
  const secrets = [secret(`default-cdn-${network}-1`), secret(`default-cdn-${network}-2`)];
  const publicKeys = secrets.map((s) => encodeLowerHex(p256.getPublicKey(s, false)));
  const authorities: PinnedReleaseAuthorities = {
    authoritySetId: "release-auth-v1",
    threshold: 2,
    minimumRevocationEpoch: "1",
    keys: publicKeys.map((publicKey, i) => ({ keyId: `k${i + 1}`, publicKey })),
  };
  const quorumPublicKey = publicKeys.join("");
  const now = BigInt(Date.now());
  const validFromMs = (now - 60_000n).toString();
  const expiresAtMs = (now + 3_600_000n).toString();
  const policy: ReleasePolicy = {
    version: API_VERSION,
    network,
    securityDomainId: "33".repeat(32),
    namespace: "spr-decryption",
    manifestSet: fixtureManifestSet,
    minimumManifestNonce: "2",
    allowedQosIdentityPcrs: [pcrs("10")],
    quorumKeyId: "quorum-1",
    quorumKeyEpoch: "1",
    quorumPublicKey,
    allowedOperations: ["ServicePublicKeys", "ServiceDecrypt"],
    maxEncryptedRequestBytes: MAX_ENCRYPTED_REQUEST_BYTES,
    maxEncryptedResponseBytes: MAX_ENCRYPTED_REQUEST_BYTES,
    turnkeyTrustRootId: "aws-nitro-root-g1",
    validFromMs,
    expiresAtMs,
    revocationEpoch: "3",
  };
  const signed: SignedReleasePolicy = {
    policy,
    authoritySetId: authorities.authoritySetId,
    signatures: secrets.map((s, i) => ({
      keyId: `k${i + 1}`,
      signature: encodeLowerHex(signP256Prehash(s, policySigningDigest(policy))),
    })),
  };
  const mainnetTrust: MainnetTrust | null = network === "mainnet"
    ? {
        releaseAuthorities: authorities,
        securityDomainId: "33".repeat(32),
        quorumPublicKey,
        maximumPolicyLifetimeMs: 86_400_000,
      }
    : null;
  return { signed, authorities, mainnetTrust };
}

beforeEach(() => {
  connectionTrustMock.mockReset();
});

describe("createDecryptionService default policy CDN URL", () => {
  it("defaults to DEFAULT_MAINNET_POLICY_URL when release and policyUrl are omitted", async () => {
    const { signed, authorities, mainnetTrust } = makeFixture("mainnet");
    connectionTrustMock.mockReturnValue({
      initialPolicy: signed,
      releaseAuthorities: authorities,
      mainnetTrust,
    });

    const calls: string[] = [];
    const service = createDecryptionService({
      network: "mainnet",
      endpoint: new URL("https://gate.example"),
      apiKey: "secret-api-key",
      transport: {
        async fetch(url, init) {
          calls.push(`${init?.method ?? "GET"} ${url.href}`);
          if (url.href === DEFAULT_MAINNET_POLICY_URL) {
            expect(new Headers(init?.headers).get("x-api-key")).toBeNull();
            expect(init?.redirect).toBe("error");
            return new Response(canonicalizeJsonValue(signed), { status: 200 });
          }
          return new Response("hosted endpoint stub", { status: 502 });
        },
      },
    });

    await expect(service.address(owner)).rejects.toBeDefined();
    expect(connectionTrustMock).toHaveBeenCalledWith("mainnet", undefined, true);
    expect(calls).toEqual([
      `GET ${DEFAULT_MAINNET_POLICY_URL}`,
      "POST https://gate.example/v1/decryption/operations",
    ]);
  });

  it("disables CDN fetching when policyUrl is explicitly null", async () => {
    const { signed, authorities, mainnetTrust } = makeFixture("mainnet");
    connectionTrustMock.mockReturnValue({
      initialPolicy: signed,
      releaseAuthorities: authorities,
      mainnetTrust,
    });

    const calls: string[] = [];
    const service = createDecryptionService({
      network: "mainnet",
      endpoint: new URL("https://gate.example"),
      apiKey: "secret-api-key",
      policyUrl: null,
      transport: {
        async fetch(url, init) {
          calls.push(`${init?.method ?? "GET"} ${url.href}`);
          return new Response("hosted endpoint stub", { status: 502 });
        },
      },
    });

    await expect(service.address(owner)).rejects.toBeDefined();
    expect(connectionTrustMock).toHaveBeenCalledWith("mainnet", undefined, false);
    expect(calls).toEqual(["POST https://gate.example/v1/decryption/operations"]);
  });

  it("stays static when explicit release is passed without policyUrl, and uses defaultPolicyUrl when supplied", async () => {
    const { signed, authorities } = makeFixture("devnet");
    connectionTrustMock.mockReturnValue({
      initialPolicy: signed,
      releaseAuthorities: authorities,
      mainnetTrust: null,
    });

    const staticCalls: string[] = [];
    const staticService = createDecryptionService({
      network: "devnet",
      endpoint: new URL("https://gate.example"),
      apiKey: "secret-api-key",
      release: { releasePolicy: signed, releaseAuthorities: authorities },
      transport: {
        async fetch(url, init) {
          staticCalls.push(`${init?.method ?? "GET"} ${url.href}`);
          return new Response("hosted endpoint stub", { status: 502 });
        },
      },
    });

    await expect(staticService.address(owner)).rejects.toBeDefined();
    expect(staticCalls).toEqual(["POST https://gate.example/v1/decryption/operations"]);

    const cdnCalls: string[] = [];
    const dynamicService = createDecryptionService({
      network: "devnet",
      endpoint: new URL("https://gate.example"),
      apiKey: "secret-api-key",
      release: { releasePolicy: signed, releaseAuthorities: authorities },
      policyUrl: defaultPolicyUrl("devnet"),
      transport: {
        async fetch(url, init) {
          cdnCalls.push(`${init?.method ?? "GET"} ${url.href}`);
          if (url.href === DEFAULT_DEVNET_POLICY_URL) {
            expect(new Headers(init?.headers).get("x-api-key")).toBeNull();
            expect(init?.redirect).toBe("error");
            return new Response(canonicalizeJsonValue(signed), { status: 200 });
          }
          return new Response("hosted endpoint stub", { status: 502 });
        },
      },
    });

    await expect(dynamicService.address(owner)).rejects.toBeDefined();
    expect(cdnCalls).toEqual([
      `GET ${DEFAULT_DEVNET_POLICY_URL}`,
      "POST https://gate.example/v1/decryption/operations",
    ]);
  });
});
