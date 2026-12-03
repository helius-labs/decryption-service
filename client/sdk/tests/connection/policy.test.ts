// Covers R4 dynamic signed release policies: static HTTPS CDN bounds (<= 64 KiB, no redirects,
// no x-api-key), offline verification, strict monotonicity, expired fallback recovery,
// fail-closed expiry during CDN outages, and rate-limited reactive refresh on Boot Proof mismatch.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
import { ViewingKey } from "@heliuslabs/spr/keypair";
import { address } from "@solana/kit";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { checkPolicyMonotonicity, policySigningDigest } from "../../src/attestation/release-policy.js";
import { createDecryptionService, resolvePolicyUrl } from "../../src/client/decryption.js";
import {
  createPolicyStore,
  defaultPolicyUrl,
  requireHttpsPolicyUrl,
  type PolicyStore,
} from "../../src/connection/policy.js";
import { qosPublic, secret, signP256Message, signP256Prehash } from "../support/p256.js";
import { qosDecrypt, qosEncrypt } from "../../src/crypto/qos.js";
import {
  API_VERSION,
  DEFAULT_DEVNET_POLICY_URL,
  DEFAULT_MAINNET_POLICY_URL,
  MAX_RELEASE_POLICY_BYTES,
  TVC_APP_PROOF_SCHEME,
} from "../../src/wire/constants.js";
import {
  canonicalizeJsonValue,
  decodeLowerHex,
  encodeLowerHex,
} from "../../src/wire/encoding.js";
import { DecryptionServiceError } from "../../src/wire/error.js";
import {
  resultDigest,
  SERVICE_PROOF_TYPE,
  serviceRequestDigest,
  type Network,
  type PinnedReleaseAuthorities,
  type QosIdentityPcrs,
  type ReleasePolicy,
  type ServiceRequest,
  type SignedReleasePolicy,
} from "../../src/wire/protocol.js";
import type { MainnetTrust } from "../../src/wire/releases.js";
import { fixtureManifestSet } from "../support/manifest-set.js";
import { MAX_ENCRYPTED_REQUEST_BYTES } from "../support/limits.js";

const verifyBootProofMock = vi.hoisted(() => vi.fn());

vi.mock("../../src/attestation/boot-proof.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/attestation/boot-proof.js")>()),
  verifyBootProof: verifyBootProofMock,
}));

const POLICY_STORE_FIXTURE_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../../../wire/fixtures/policy-store.json",
);
const MANIFEST_FIXTURE_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../../../decryption-service/tests/fixtures/qos-0.12.1-manifest-envelope.json",
);

const owner = address("11111111111111111111111111111111");

function pcrs(byteHex: string): QosIdentityPcrs {
  return {
    0: byteHex.repeat(48),
    1: byteHex.repeat(48),
    2: byteHex.repeat(48),
    3: byteHex.repeat(48),
  };
}

function mainnetFixture(network: Network = "mainnet") {
  const secrets = [secret("policy-auth-1"), secret("policy-auth-2")];
  const publicKeys = secrets.map((s) => encodeLowerHex(p256.getPublicKey(s, false)));
  const authorities: PinnedReleaseAuthorities = {
    authoritySetId: "release-auth-v1",
    threshold: 2,
    minimumRevocationEpoch: "1",
    keys: publicKeys.map((publicKey, i) => ({ keyId: `k${i + 1}`, publicKey })),
  };
  const quorumPublicKey = publicKeys.join("");
  const trust: MainnetTrust | null = network === "mainnet"
    ? {
        releaseAuthorities: authorities,
        securityDomainId: "33".repeat(32),
        quorumPublicKey,
        maximumPolicyLifetimeMs: 86_400_000,
      }
    : null;
  const basePolicy: ReleasePolicy = {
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
    validFromMs: "1700000000000",
    expiresAtMs: "1700086400000",
    revocationEpoch: "3",
  };
  const sign = (policy: ReleasePolicy): SignedReleasePolicy => ({
    policy,
    authoritySetId: authorities.authoritySetId,
    signatures: secrets.map((s, i) => ({
      keyId: `k${i + 1}`,
      signature: encodeLowerHex(signP256Prehash(s, policySigningDigest(policy))),
    })),
  });
  return { basePolicy, authorities, trust, sign };
}

beforeEach(() => {
  verifyBootProofMock.mockReset().mockResolvedValue(undefined);
});

describe("policy URL validation", () => {
  it("refuses non-HTTPS, credentialed, and fragment policy URLs", () => {
    for (const invalid of [
      "http://cdn.example/decryption-policy/mainnet.json",
      "https://user:pass@cdn.example/decryption-policy/mainnet.json",
      "https://cdn.example/decryption-policy/mainnet.json#frag",
    ]) {
      expect(() => requireHttpsPolicyUrl(new URL(invalid))).toThrow(
        expect.objectContaining({ code: "InvalidServiceConfig" }),
      );
    }
    expect(requireHttpsPolicyUrl(new URL("https://cdn.example/decryption-policy/mainnet.json?v=1")).href)
      .toBe("https://cdn.example/decryption-policy/mainnet.json?v=1");
  });

  it("has a default CDN URL only for a known network", () => {
    expect(() => requireHttpsPolicyUrl(defaultPolicyUrl("devnet"))).not.toThrow();
    expect(() => requireHttpsPolicyUrl(defaultPolicyUrl("mainnet"))).not.toThrow();
    expect(() => defaultPolicyUrl("testnet" as Network)).toThrow(
      expect.objectContaining({ code: "UnknownNetwork" }),
    );
  });

  it("refuses negative, non-integer, or non-finite cache TTL and cooldown settings", () => {
    const { basePolicy, authorities, trust, sign } = mainnetFixture("mainnet");
    const initial = sign(basePolicy);
    for (const bad of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() =>
        createPolicyStore({
          network: "mainnet",
          initialPolicy: initial,
          releaseAuthorities: authorities,
          mainnetTrust: trust,
          policyUrl: new URL("https://cdn.example/decryption-policy/mainnet.json"),
          cacheTtlMs: bad,
        }),
      ).toThrow(expect.objectContaining({ code: "InvalidServiceConfig" }));
      expect(() =>
        createPolicyStore({
          network: "mainnet",
          initialPolicy: initial,
          releaseAuthorities: authorities,
          mainnetTrust: trust,
          policyUrl: new URL("https://cdn.example/decryption-policy/mainnet.json"),
          refreshCooldownMs: bad,
        }),
      ).toThrow(expect.objectContaining({ code: "InvalidServiceConfig" }));
    }
  });
});

describe("PolicyStore over a static HTTPS CDN", () => {
  it("fetches without x-api-key, caches within TTL, deduplicates concurrent fetches, and transitions PCRs", async () => {
    const { basePolicy, authorities, trust, sign } = mainnetFixture("mainnet");
    const initial = sign(basePolicy);
    const transition = sign({
      ...basePolicy,
      allowedQosIdentityPcrs: [pcrs("10"), pcrs("20")],
      validFromMs: "1700000001000",
      expiresAtMs: "1700086401000",
    });
    const steady = sign({
      ...basePolicy,
      allowedQosIdentityPcrs: [pcrs("20")],
      validFromMs: "1700000500000",
      expiresAtMs: "1700086900000",
    });

    let now = 1_700_000_010_000n;
    const queue = [transition, steady];
    const fetch = vi.fn(async (url: URL, init?: RequestInit) => {
      expect(url.href).toBe("https://cdn.example/decryption-policy/mainnet.json");
      expect(init?.method).toBe("GET");
      expect(init?.redirect).toBe("error");
      expect(new Headers(init?.headers).get("x-api-key")).toBeNull();
      const next = queue.shift()!;
      return new Response(canonicalizeJsonValue(next), { status: 200 });
    });

    const store = createPolicyStore({
      network: "mainnet",
      initialPolicy: initial,
      releaseAuthorities: authorities,
      mainnetTrust: trust,
      policyUrl: new URL("https://cdn.example/decryption-policy/mainnet.json"),
      cacheTtlMs: 300_000,
      transport: { fetch },
      nowMs: () => now,
    });

    // Two concurrent reads share a single CDN fetch.
    const [firstA, firstB] = await Promise.all([
      store.getCurrentPolicy(),
      store.getCurrentPolicy(),
    ]);
    expect(firstA).toEqual(transition);
    expect(firstB).toEqual(transition);
    expect(fetch).toHaveBeenCalledTimes(1);

    // Within TTL: served from cache.
    now += 299_999n;
    expect(await store.getCurrentPolicy()).toEqual(transition);
    expect(fetch).toHaveBeenCalledTimes(1);

    // After TTL: refreshes to steady-state [newPcrs].
    now += 500_000n;
    expect(await store.getCurrentPolicy()).toEqual(steady);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("recovers from an expired bundled fallback via CDN and fails closed when CDN is down", async () => {
    const { basePolicy, authorities, trust, sign } = mainnetFixture("mainnet");
    const expiredFallback = sign(basePolicy);
    const renewed = sign({
      ...basePolicy,
      validFromMs: "1700086401000",
      expiresAtMs: "1700172801000",
    });

    const now = 1_700_086_460_000n;
    const responses: Array<() => Promise<Response>> = [
      async () => new Response("down", { status: 503 }),
      async () => new Response(canonicalizeJsonValue(renewed), { status: 200 }),
    ];
    const store = createPolicyStore({
      network: "mainnet",
      initialPolicy: expiredFallback,
      releaseAuthorities: authorities,
      mainnetTrust: trust,
      policyUrl: new URL("https://cdn.example/decryption-policy/mainnet.json"),
      transport: { fetch: async () => responses.shift()!() },
      nowMs: () => now,
    });

    await expect(store.getCurrentPolicy()).rejects.toMatchObject({ code: "ExpiredRequest" });
    await expect(store.getCurrentPolicy()).resolves.toEqual(renewed);
  });

  // Replays the scenarios the Rust client also runs, so the two policy stores cannot
  // drift apart on fallback, backoff, or fail-closed behaviour.
  describe("shared policy-store scenarios", () => {
    type Outcome = { policy?: string; error?: string };
    type Step = {
      now_ms: string;
      cdn: { policy?: string; status?: number } | null;
      expect: Outcome;
      fetches: number;
    };
    const fixture = JSON.parse(readFileSync(POLICY_STORE_FIXTURE_PATH, "utf8")) as {
      authorities: PinnedReleaseAuthorities;
      cache_ttl_ms: number;
      policies: Record<string, SignedReleasePolicy>;
      scenarios: { name: string; initial: string | null; steps: Step[] }[];
    };

    it.each(fixture.scenarios)("$name", async ({ initial, steps }) => {
      let step = steps[0]!;
      const fetch = vi.fn(async () =>
        step.cdn?.policy
          ? new Response(canonicalizeJsonValue(fixture.policies[step.cdn.policy]))
          : new Response(null, { status: step.cdn?.status ?? 500 }),
      );
      let store: PolicyStore | undefined;
      for (step of steps) {
        store ??= createPolicyStore({
          network: "devnet",
          initialPolicy: initial ? fixture.policies[initial]! : null,
          releaseAuthorities: fixture.authorities,
          mainnetTrust: null,
          policyUrl: new URL("https://cdn.example/decryption-policy/devnet.json"),
          cacheTtlMs: fixture.cache_ttl_ms,
          transport: { fetch },
          nowMs: () => BigInt(step.now_ms),
        });
        const outcome: Outcome = await store.getCurrentPolicy().then(
          (served) => ({
            policy: Object.keys(fixture.policies).find(
              (name) => canonicalizeJsonValue(fixture.policies[name]) === canonicalizeJsonValue(served),
            ),
          }),
          (error: unknown) => ({ error: (error as DecryptionServiceError).code }),
        );
        expect(outcome).toEqual(step.expect);
        expect(fetch).toHaveBeenCalledTimes(step.fetches);
      }
    });
  });

  it("never adopts rolled-back, forged, unknown-field, oversized, or redirected CDN responses", async () => {
    const { basePolicy, authorities, trust, sign } = mainnetFixture("mainnet");
    const initial = sign(basePolicy);
    let now = 1_700_000_010_000n;

    let nextResponse: () => Response = () => new Response("", { status: 200 });
    const store = createPolicyStore({
      network: "mainnet",
      initialPolicy: initial,
      releaseAuthorities: authorities,
      mainnetTrust: trust,
      policyUrl: new URL("https://cdn.example/decryption-policy/mainnet.json"),
      cacheTtlMs: 0,
      transport: { fetch: async () => nextResponse() },
      nowMs: () => now,
    });

    // Each rejected refresh leaves the verified bundled policy in place.
    // Lower revocationEpoch.
    const lowerEpoch = sign({
      ...basePolicy,
      revocationEpoch: "2",
      validFromMs: "1700000001000",
      expiresAtMs: "1700086401000",
    });
    nextResponse = () => new Response(canonicalizeJsonValue(lowerEpoch), { status: 200 });
    await expect(store.getCurrentPolicy()).resolves.toEqual(initial);

    // Lower minimumManifestNonce.
    const lowerNonce = sign({
      ...basePolicy,
      minimumManifestNonce: "1",
      validFromMs: "1700000001000",
      expiresAtMs: "1700086401000",
    });
    nextResponse = () => new Response(canonicalizeJsonValue(lowerNonce), { status: 200 });
    await expect(store.getCurrentPolicy()).resolves.toEqual(initial);

    // Replayed older validFromMs within the same (epoch, nonce).
    const olderValidFrom = sign({
      ...basePolicy,
      validFromMs: "1699999999999",
      expiresAtMs: "1700086399999",
    });
    nextResponse = () => new Response(canonicalizeJsonValue(olderValidFrom), { status: 200 });
    await expect(store.getCurrentPolicy()).resolves.toEqual(initial);

    // Forged signature.
    const forged: SignedReleasePolicy = {
      ...initial,
      signatures: [
        { ...initial.signatures[0]!, signature: "00".repeat(64) },
        ...initial.signatures.slice(1),
      ],
    };
    nextResponse = () => new Response(canonicalizeJsonValue(forged), { status: 200 });
    await expect(store.getCurrentPolicy()).resolves.toEqual(initial);

    // Unknown field injected into policy JSON.
    const withExtra = { ...initial, unexpected: true };
    nextResponse = () => new Response(JSON.stringify(withExtra), { status: 200 });
    await expect(store.getCurrentPolicy()).resolves.toEqual(initial);

    // Oversized body > 64 KiB.
    nextResponse = () => new Response(" ".repeat(Number(MAX_RELEASE_POLICY_BYTES) + 1), { status: 200 });
    await expect(store.getCurrentPolicy()).resolves.toEqual(initial);

    // HTTP 302 redirect.
    nextResponse = () => new Response(null, { status: 302, headers: { location: "https://evil.example/p.json" } });
    await expect(store.getCurrentPolicy()).resolves.toEqual(initial);

    // Once the bundled policy expires there is nothing left to serve, so the rejection surfaces.
    now = 1_700_086_400_001n;
    nextResponse = () => new Response(canonicalizeJsonValue(lowerEpoch), { status: 200 });
    await expect(store.getCurrentPolicy()).rejects.toMatchObject({ code: "ReleasePolicyInvalid" });
    nextResponse = () => new Response(null, { status: 302, headers: { location: "https://evil.example/p.json" } });
    await expect(store.getCurrentPolicy()).rejects.toMatchObject({ code: "DiscoveryUntrusted" });

    // Direct monotonicity check parity.
    expect(() => checkPolicyMonotonicity(basePolicy, {
      ...basePolicy,
      revocationEpoch: "4",
      expiresAtMs: "1700050000000",
    })).not.toThrow();
    expect(() => checkPolicyMonotonicity(basePolicy, {
      ...basePolicy,
      revocationEpoch: "4",
      minimumManifestNonce: "1",
    })).toThrow(/ReleasePolicyInvalid/);
  });
});

describe("end-to-end reactive refresh on Boot Proof mismatch", () => {
  it("refreshes the policy once without x-api-key on QOS PCR upgrade, succeeds transparently, and rate-limits retries", async () => {
    const manifestJson = readFileSync(MANIFEST_FIXTURE_PATH, "utf8");
    const envelope = JSON.parse(manifestJson) as {
      manifest: {
        namespace: { name: string; quorumKey: string };
        manifestSet: { threshold: string | number; members: { alias: string; pubKey: string }[] };
        enclave: { pcr0: string; pcr1: string; pcr2: string; pcr3: string };
      };
    };
    const newPcrs: QosIdentityPcrs = {
      0: envelope.manifest.enclave.pcr0,
      1: envelope.manifest.enclave.pcr1,
      2: envelope.manifest.enclave.pcr2,
      3: envelope.manifest.enclave.pcr3,
    };
    const oldPcrs = pcrs("aa");

    const quorumEncSecret = secret("reactive-quorum-enc");
    const ephemeralSignSecret = secret("reactive-ephemeral-sign");
    const authoritySecret = secret("reactive-authority");
    const quorumPublicKey = qosPublic(quorumEncSecret, secret("reactive-quorum-sign"));
    const ephemeralPublicKey = qosPublic(secret("reactive-ephemeral-enc"), ephemeralSignSecret);
    const operatorSignSecret = secret("reactive-operator-sign");
    const operatorPubKey = qosPublic(secret("reactive-operator-enc"), operatorSignSecret);

    const customManifest = {
      version: "v2",
      namespace: {
        name: "reactive-ns",
        nonce: 0,
        quorumKey: quorumPublicKey,
      },
      manifestSet: {
        threshold: 1,
        members: [{ alias: "op1", pubKey: operatorPubKey }],
      },
      enclave: {
        pcr0: newPcrs[0],
        pcr1: newPcrs[1],
        pcr2: newPcrs[2],
        pcr3: newPcrs[3],
      },
      pivot: { debugMode: false, env: {} },
    };
    const { qosJsonHash } = await import("../../src/attestation/manifest.js");
    const manifestHash = qosJsonHash(customManifest);
    const approvalSig = p256.sign(sha256(manifestHash), operatorSignSecret, { lowS: true }).toCompactRawBytes();
    const customEnvelopeB64 = Buffer.from(JSON.stringify({
      manifest: customManifest,
      manifestSetApprovals: [{
        member: { alias: "op1", pubKey: operatorPubKey },
        signature: encodeLowerHex(approvalSig),
      }],
    })).toString("base64");

    const makePolicy = (allowed: readonly QosIdentityPcrs[], validFromMs: string): SignedReleasePolicy => {
      const policy: ReleasePolicy = {
        version: API_VERSION,
        network: "devnet",
        securityDomainId: "33".repeat(32),
        namespace: "reactive-ns",
        manifestSet: { threshold: 1, members: [{ alias: "op1", publicKey: operatorPubKey }] },
        minimumManifestNonce: "0",
        allowedQosIdentityPcrs: allowed,
        quorumKeyId: "quorum",
        quorumKeyEpoch: "1",
        quorumPublicKey,
        allowedOperations: ["ServicePublicKeys", "ServiceDecrypt"],
        maxEncryptedRequestBytes: MAX_ENCRYPTED_REQUEST_BYTES,
        maxEncryptedResponseBytes: MAX_ENCRYPTED_REQUEST_BYTES,
        turnkeyTrustRootId: "aws-nitro-root-g1",
        validFromMs,
        expiresAtMs: "1800000000000",
        revocationEpoch: "0",
      };
      return {
        policy,
        authoritySetId: "authorities",
        signatures: [{
          keyId: "authority",
          signature: encodeLowerHex(signP256Prehash(authoritySecret, policySigningDigest(policy))),
        }],
      };
    };

    const authorities: PinnedReleaseAuthorities = {
      authoritySetId: "authorities",
      threshold: 1,
      minimumRevocationEpoch: "0",
      keys: [{ keyId: "authority", publicKey: encodeLowerHex(p256.getPublicKey(authoritySecret, false)) }],
    };

    const signedV1 = makePolicy([oldPcrs], "1700000000000");
    const signedV2 = makePolicy([oldPcrs, newPcrs], "1700000005000");

    let activeCdnPolicy = signedV1;
    let firstCdnFetchDone = false;
    const now = 1_750_000_000_000n;
    const calls: string[] = [];

    const service = createDecryptionService({
      network: "devnet",
      endpoint: new URL("https://gate.example"),
      apiKey: "secret-api-key",
      policyUrl: new URL("https://cdn.example/decryption-policy/devnet.json"),
      policyCacheTtlMs: 300_000,
      policyRefreshCooldownMs: 10_000,
      nowMs: () => now,
      release: { releasePolicy: signedV1, releaseAuthorities: authorities },
      transport: {
        async fetch(url, init) {
          calls.push(`${init?.method ?? "GET"} ${url.href}`);
          if (url.hostname === "cdn.example") {
            expect(new Headers(init?.headers).get("x-api-key")).toBeNull();
            expect(init?.redirect).toBe("error");
            const body = canonicalizeJsonValue(activeCdnPolicy);
            if (!firstCdnFetchDone) {
              firstCdnFetchDone = true;
              // Simulate QOS upgrade publishing signedV2 immediately after initial cache warm!
              activeCdnPolicy = signedV2;
            }
            return new Response(body, { status: 200 });
          }
          expect(url.pathname).toBe("/v1/decryption/operations");
          expect(new Headers(init?.headers).get("x-api-key")).toBe("secret-api-key");
          const wireReq = JSON.parse(String(init?.body)) as { ciphertext: string };
          const reqPlain = new TextDecoder().decode(qosDecrypt(quorumEncSecret, decodeLowerHex(wireReq.ciphertext)));
          const req = JSON.parse(reqPlain) as ServiceRequest;
          const reqDigest = serviceRequestDigest(req);
          const resultPlain = canonicalizeJsonValue({
            type: "PublicKeys",
            viewing_public_key: encodeLowerHex(ViewingKey.generate().publicKey().toBytes()),
            nullifier_public_key: "22".repeat(32),
          });
          const encryptedResult = await qosEncrypt(
            decodeLowerHex(req.client_response_public_key),
            new TextEncoder().encode(resultPlain),
          );
          const proofPayload = canonicalizeJsonValue({
            type: SERVICE_PROOF_TYPE,
            version: API_VERSION,
            request_id: req.request_id,
            request_digest: encodeLowerHex(reqDigest),
            result_digest: encodeLowerHex(resultDigest(encryptedResult)),
            operation: "ServicePublicKeys",
          });
          return Response.json({
            response: {
              version: API_VERSION,
              request_id: req.request_id,
              encrypted_result: encodeLowerHex(encryptedResult),
              tvc_app_proof: {
                scheme: TVC_APP_PROOF_SCHEME,
                public_key: ephemeralPublicKey,
                proof_payload: proofPayload,
                signature: encodeLowerHex(signP256Message(ephemeralSignSecret, new TextEncoder().encode(proofPayload))),
              },
            },
            bootProof: {
              ephemeralPublicKeyHex: ephemeralPublicKey,
              awsAttestationDocB64: "mock-nitro-doc",
              qosManifestEnvelopeB64: customEnvelopeB64,
            },
          });
        },
      },
    });

    // The client initially caches signedV1 ([oldPcrs]), sends the operation, receives the
    // upgraded replica's Boot Proof ([newPcrs]), triggers ONE reactive CDN fetch to get
    // signedV2 ([oldPcrs, newPcrs]), re-verifies the Boot Proof with expectedPcrs === newPcrs,
    // and returns the shielded address transparently without failing the operation!
    await service.address(owner);
    expect(verifyBootProofMock).toHaveBeenCalledOnce();
    expect(verifyBootProofMock).toHaveBeenCalledWith(expect.objectContaining({
      ephemeralPublicKey,
      expectedManifestSha256: encodeLowerHex(manifestHash),
      expectedPcrs: newPcrs,
    }));
    expect(calls).toEqual([
      "GET https://cdn.example/decryption-policy/devnet.json",
      "POST https://gate.example/v1/decryption/operations",
      "GET https://cdn.example/decryption-policy/devnet.json",
    ]);

    // If the Boot Proof suddenly fails bindings again within the 10s cooldown,
    // no extra CDN fetch is performed (rate-limited).
    verifyBootProofMock.mockRejectedValueOnce(new DecryptionServiceError("BootProofUnverified", "bindings"));
    await expect(service.address(owner)).rejects.toMatchObject({ code: "BootProofUnverified" });
    expect(calls).toHaveLength(4);
    expect(calls[3]).toBe("POST https://gate.example/v1/decryption/operations");
  });

  it("defaults CDN fetching to mainnet only and lets devnet stay static unless policyUrl is passed", async () => {
    const { basePolicy, authorities, sign } = mainnetFixture("devnet");
    const signed = sign(basePolicy);
    const explicitRelease = { releasePolicy: signed, releaseAuthorities: authorities };
    const now = 1_700_000_001_000n;

    // Mainnet defaults to the canonical CloudFront URL unless release is overridden or policyUrl is null.
    expect(resolvePolicyUrl("mainnet", undefined, undefined)?.href).toBe(DEFAULT_MAINNET_POLICY_URL);
    expect(resolvePolicyUrl("mainnet", undefined, null)).toBeUndefined();
    expect(resolvePolicyUrl("mainnet", explicitRelease, undefined)).toBeUndefined();
    expect(resolvePolicyUrl("mainnet", explicitRelease, defaultPolicyUrl("mainnet"))?.href).toBe(
      DEFAULT_MAINNET_POLICY_URL,
    );

    // Devnet stays static on its bundled pin by default (ephemeral --devnet-sign keypair)
    // unless a caller explicitly opts in with policyUrl.
    expect(resolvePolicyUrl("devnet", undefined, undefined)).toBeUndefined();
    expect(() => resolvePolicyUrl("devnet", undefined, new URL("http://cdn.example/p.json"))).toThrow(
      DecryptionServiceError,
    );

    const staticCalls: string[] = [];
    const staticDevnet = createDecryptionService({
      network: "devnet",
      endpoint: new URL("https://gate.example"),
      apiKey: "secret-api-key",
      release: explicitRelease,
      nowMs: () => now,
      transport: {
        async fetch(url, init) {
          staticCalls.push(`${init?.method ?? "GET"} ${url.href}`);
          return new Response("gateway stub", { status: 502 });
        },
      },
    });
    await expect(staticDevnet.address(owner)).rejects.toBeDefined();
    expect(staticCalls).toEqual(["POST https://gate.example/v1/decryption/operations"]);

    const cdnCalls: string[] = [];
    const dynamicDevnet = createDecryptionService({
      network: "devnet",
      endpoint: new URL("https://gate.example"),
      apiKey: "secret-api-key",
      release: explicitRelease,
      policyUrl: defaultPolicyUrl("devnet"),
      nowMs: () => now,
      transport: {
        async fetch(url, init) {
          cdnCalls.push(`${init?.method ?? "GET"} ${url.href}`);
          if (url.href === DEFAULT_DEVNET_POLICY_URL) {
            expect(new Headers(init?.headers).get("x-api-key")).toBeNull();
            expect(init?.redirect).toBe("error");
            return new Response(canonicalizeJsonValue(signed), { status: 200 });
          }
          return new Response("gateway stub", { status: 502 });
        },
      },
    });
    await expect(dynamicDevnet.address(owner)).rejects.toBeDefined();
    expect(cdnCalls).toEqual([
      `GET ${DEFAULT_DEVNET_POLICY_URL}`,
      "POST https://gate.example/v1/decryption/operations",
    ]);
  });
});
