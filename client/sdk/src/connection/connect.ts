import { sha256 } from "@noble/hashes/sha256";
import { awaitWithSignal } from "./request.js";
import { verifyP256Message } from "../crypto/p256.js";
import { parseQosP256Public, qosEncrypt } from "../crypto/qos.js";
import {
  API_VERSION,
  EXPECTED_TURNKEY_TRUST_ROOT_ID,
  QOS_P256_PUBLIC_LEN,
  SHA256_LEN,
  TVC_APP_PROOF_KEYS,
  TVC_APP_PROOF_SCHEME,
  TVC_QOS_PING_PROOF_TYPE,
} from "../wire/constants.js";
import { DecryptionServiceError } from "../wire/error.js";
import { decodeLowerHex, encodeLowerHex } from "../wire/hex.js";
import { canonicalizeJsonValue } from "../wire/jcs.js";
import { assertExactObjectKeys, parseStrictJson } from "../wire/json.js";
import type { ReleaseTrust } from "../wire/releases.js";
import {
  SERVICE_INFO_KEYS,
  type Network,
  type ReleasePolicy,
  type ServiceInfo,
} from "../wire/types.js";
import { createDefaultTransport, type DecryptionServiceTransport } from "./http.js";
import {
  isVerifiedBootProofValidAt,
  verifyBootProof,
  type QosIdentityPcrs,
  type VerifiedBootProof,
} from "../attestation/boot-proof.js";
import { approvedManifest } from "../attestation/manifest.js";
import { policySigningDigest } from "../attestation/release-policy.js";
import type {
  TurnkeyAppProofWire,
  TurnkeyBootProofWire,
} from "../attestation/turnkey.js";
import { fetchDiscovery, fetchPing, lookupBootProof, type EnclaveBackend } from "./backend.js";
import { requireCurrentReleasePolicy } from "./operations.js";
import { createPolicyStore, type PolicyStore } from "./policy.js";

const MAX_VERIFIED_BOOT_CACHE_ENTRIES = 64;
const te = new TextEncoder();

const PING_RESPONSE_KEYS = ["version", "tvc_app_proof"] as const;

type QosPingResponse = {
  version: number;
  tvc_app_proof: {
    scheme: string;
    public_key: string;
    proof_payload: string;
    signature: string;
  };
};

export type DecryptionServiceConnectionConfig = {
  /** The network the enclave serves; the release policy must name it. */
  network: Network;
  /** Where the client reaches the enclave. */
  backend: EnclaveBackend;
  /** The release the enclave is verified against (or initial fallback when `policyUrl` is set). */
  release?: ReleaseTrust;
  /** Optional persistent policy store shared across session refreshes to preserve monotonicity. */
  policyStore?: PolicyStore;
  /** Optional static HTTPS URL serving a `SignedReleasePolicy` JSON document. */
  policyUrl?: URL;
  /** Optional CDN policy cache TTL in milliseconds (default 5 minutes). */
  policyCacheTtlMs?: number;
  /** Optional reactive refresh cooldown in milliseconds (default 10 seconds). */
  policyRefreshCooldownMs?: number;
  /**
   * Verifier clock. A function, not an instant: a fixed value would freeze
   * request timestamps and certificate-chain validation for the client's
   * whole life.
   */
  nowMs?: () => bigint;
  transport?: DecryptionServiceTransport;
};

/** What a request takes from the pin. */
export type ServiceTarget = {
  readonly network: Network;
  readonly quorumKeyId: string;
  readonly quorumKeyEpoch: string;
  readonly quorumPublicKey: string;
  readonly maxEncryptedRequestBytes: bigint;
  readonly maxEncryptedResponseBytes: bigint;
};

/** What one verification established, and how to check each answer. */
export type ConnectedTvcRuntime = {
  readonly backend: EnclaveBackend;
  readonly target: ServiceTarget;
  readonly transport: DecryptionServiceTransport;
  readonly releasePolicyValidFromMs: bigint;
  readonly releasePolicyExpiresAtMs: bigint;
  readonly nowMs: () => bigint;
  readonly isPolicyStale?: () => boolean;
  readonly trustVerifier: {
    verifyOperationAppProof(
      proof: TurnkeyAppProofWire,
      signal?: AbortSignal,
      bootProof?: TurnkeyBootProofWire,
    ): Promise<void>;
  };
};

export function parseServiceInfo(text: string): ServiceInfo {
  return parseStrictJson<ServiceInfo>(text, SERVICE_INFO_KEYS);
}

/** Request fields taken from the pin. */
export function serviceTargetFromPolicy(policy: ReleasePolicy): ServiceTarget {
  return {
    network: policy.network,
    quorumKeyId: policy.quorumKeyId,
    quorumKeyEpoch: policy.quorumKeyEpoch,
    quorumPublicKey: policy.quorumPublicKey,
    maxEncryptedRequestBytes: BigInt(policy.maxEncryptedRequestBytes),
    maxEncryptedResponseBytes: BigInt(policy.maxEncryptedResponseBytes),
  };
}

export async function fetchLiveServiceInfo(
  endpoint: URL,
  signal?: AbortSignal,
  transport = createDefaultTransport(),
): Promise<ServiceInfo> {
  return parseServiceInfo(await fetchDiscovery(endpoint, transport, signal));
}

function requireQosPublicKey(value: string): Uint8Array {
  const bytes = decodeLowerHex(value);
  if (bytes.length !== QOS_P256_PUBLIC_LEN) throw new DecryptionServiceError("InvalidPublicKey");
  return bytes;
}

/** A random challenge encrypted to the quorum key, and the payload the enclave must sign. */
export type QosPingChallenge = { readonly body: string; readonly payload: string };

export async function qosPingChallenge(quorumPublicKey: string): Promise<QosPingChallenge> {
  const quorumPublic = parseQosP256Public(requireQosPublicKey(quorumPublicKey));
  const payload = canonicalizeJsonValue({
    type: TVC_QOS_PING_PROOF_TYPE,
    version: API_VERSION,
    challenge: encodeLowerHex(crypto.getRandomValues(new Uint8Array(SHA256_LEN))),
  });
  const body = canonicalizeJsonValue({
    version: API_VERSION,
    encrypted_challenge: encodeLowerHex(
      await qosEncrypt(quorumPublic.encryption, new TextEncoder().encode(payload)),
    ),
  });
  return { body, payload };
}

export function verifyQosPingAnswer(text: string, challenge: QosPingChallenge): TurnkeyAppProofWire {
  const parsed = parseStrictJson<QosPingResponse>(text, PING_RESPONSE_KEYS);
  if (parsed.version !== API_VERSION) throw new DecryptionServiceError("UnsupportedVersion");
  assertExactObjectKeys(parsed.tvc_app_proof, TVC_APP_PROOF_KEYS, "TurnkeyEvidenceInvalid");
  const proof = parsed.tvc_app_proof;
  if (proof.scheme !== TVC_APP_PROOF_SCHEME || proof.proof_payload !== challenge.payload) {
    throw new DecryptionServiceError("TurnkeyEvidenceInvalid");
  }
  // The signature proves possession. The Boot Proof authenticates this key.
  verifyP256Message(
    parseQosP256Public(requireQosPublicKey(proof.public_key)).signing,
    new TextEncoder().encode(proof.proof_payload),
    decodeLowerHex(proof.signature),
  );
  return {
    scheme: TVC_APP_PROOF_SCHEME,
    publicKey: proof.public_key,
    proofPayload: proof.proof_payload,
    signature: proof.signature,
  };
}

/** What a release tool checks of a live replica before it signs a release policy for it. */
export type ApprovedDeployment = {
  readonly manifestDigest: string;
  readonly executableDigest: string;
  readonly quorumPublicKey: string;
};

export type VerifyLiveReplicaInput = {
  /** The enclave's public ingress. */
  readonly endpoint: URL;
  /** Discovery from the data plane. */
  readonly info: ServiceInfo;
  /** Identity derived from the authenticated deployment manifest. */
  readonly approved: ApprovedDeployment;
  /** The PCR0-3 pinned for the QOS version, never read from the enclave. */
  readonly qosIdentityPcrs: QosIdentityPcrs;
  /** The trust root the release names; only the one this package pins verifies. */
  readonly turnkeyTrustRootId: string;
  /** Turnkey's Boot Proof for the replica whose ephemeral public key is given. */
  readonly bootProof: (ephemeralPublicKey: string, signal?: AbortSignal) => Promise<TurnkeyBootProofWire>;
  readonly transport?: DecryptionServiceTransport;
  readonly nowMs?: bigint;
  readonly signal?: AbortSignal;
};

export async function verifyLiveReplica(input: VerifyLiveReplicaInput): Promise<void> {
  const { signal } = input;
  signal?.throwIfAborted();
  if (input.turnkeyTrustRootId !== EXPECTED_TURNKEY_TRUST_ROOT_ID) {
    throw new DecryptionServiceError("ReleasePolicyInvalid", `this client pins the trust root ${EXPECTED_TURNKEY_TRUST_ROOT_ID}`);
  }
  const info = parseServiceInfo(JSON.stringify(input.info));
  if (info.version !== API_VERSION ||
      info.manifest_digest !== input.approved.manifestDigest ||
      info.executable_digest !== input.approved.executableDigest ||
      info.quorum_public_key !== input.approved.quorumPublicKey) {
    throw new DecryptionServiceError("ReleaseBindingMismatch");
  }
  const transport = input.transport ?? createDefaultTransport();
  const challenge = await qosPingChallenge(input.approved.quorumPublicKey);
  const appProof = verifyQosPingAnswer(
    await fetchPing(input.endpoint, challenge.body, transport, signal),
    challenge,
  );
  const bootProof = await awaitWithSignal(input.bootProof(appProof.publicKey, signal), signal);
  await awaitWithSignal(verifyBootProof({
    ephemeralPublicKey: appProof.publicKey,
    bootProof,
    expectedManifestSha256: input.approved.manifestDigest,
    expectedPcrs: input.qosIdentityPcrs,
    nowMs: input.nowMs ?? BigInt(Date.now()),
  }), signal);
}

function isPolicyMismatchBootError(error: unknown): boolean {
  return (
    error instanceof DecryptionServiceError &&
    error.code === "BootProofUnverified" &&
    (error.message.endsWith(": manifest") || error.message.endsWith(": bindings"))
  );
}

function isVerifiedBootBounds(value: unknown): value is VerifiedBootProof {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<VerifiedBootProof>;
  return (
    typeof candidate.attestationTimestampMs === "bigint" &&
    typeof candidate.rootNotBeforeMs === "bigint" &&
    typeof candidate.rootNotAfterMs === "bigint"
  );
}

function bootProofCacheDigest(proof: TurnkeyBootProofWire): string | null {
  if (
    typeof proof.awsAttestationDocB64 !== "string" ||
    typeof proof.ephemeralPublicKeyHex !== "string" ||
    (proof.qosManifestEnvelopeB64 !== undefined && typeof proof.qosManifestEnvelopeB64 !== "string")
  ) {
    return null;
  }
  const hasher = sha256.create();
  for (const field of [
    proof.awsAttestationDocB64,
    proof.ephemeralPublicKeyHex,
    proof.qosManifestEnvelopeB64,
  ]) {
    if (field === undefined) {
      hasher.update(Uint8Array.of(0));
    } else {
      const bytes = te.encode(field);
      const len = new Uint8Array(4);
      new DataView(len.buffer).setUint32(0, bytes.length, false);
      hasher.update(Uint8Array.of(1));
      hasher.update(len);
      hasher.update(bytes);
    }
  }
  return encodeLowerHex(hasher.digest());
}

export async function connectAndVerifyTvc(
  config: DecryptionServiceConnectionConfig,
  signal?: AbortSignal,
): Promise<ConnectedTvcRuntime> {
  signal?.throwIfAborted();
  const nowMs = config.nowMs ?? (() => BigInt(Date.now()));
  const transport = config.transport ?? createDefaultTransport();
  const { backend, network } = config;
  const store = config.policyStore ?? (() => {
    if (!config.release) {
      throw new DecryptionServiceError("ReleaseNotPinned");
    }
    return createPolicyStore({
      network,
      initialPolicy: config.release.releasePolicy,
      releaseAuthorities: config.release.releaseAuthorities,
      mainnetTrust: null,
      ...(config.policyUrl ? { policyUrl: config.policyUrl } : {}),
      ...(config.policyCacheTtlMs !== undefined ? { cacheTtlMs: config.policyCacheTtlMs } : {}),
      ...(config.policyRefreshCooldownMs !== undefined
        ? { refreshCooldownMs: config.policyRefreshCooldownMs }
        : {}),
      transport,
      nowMs,
    });
  })();

  const activePolicy = await store.getCurrentPolicy(signal);
  const policyGeneration = store.generation();
  const target = serviceTargetFromPolicy(activePolicy.policy);

  const policyDigests = new WeakMap<ReleasePolicy, string>();
  const verifiedBootCache = new Map<string, VerifiedBootProof>();

  const policyDigestHex = (policy: ReleasePolicy): string => {
    let digest = policyDigests.get(policy);
    if (digest === undefined) {
      digest = encodeLowerHex(policySigningDigest(policy));
      policyDigests.set(policy, digest);
    }
    return digest;
  };

  const cacheKeyFor = (
    policy: ReleasePolicy,
    ephemeralPublicKey: string,
    bootProof?: TurnkeyBootProofWire,
  ): string | null => {
    const pDigest = policyDigestHex(policy);
    if (bootProof === undefined) {
      return `direct:${pDigest}:${ephemeralPublicKey}`;
    }
    const bDigest = bootProofCacheDigest(bootProof);
    if (bDigest === null) return null;
    return `bundled:${pDigest}:${ephemeralPublicKey}:${bDigest}`;
  };

  const rememberVerifiedBoot = (key: string | null, verified: unknown): void => {
    if (key === null || !isVerifiedBootBounds(verified)) return;
    if (!verifiedBootCache.has(key) && verifiedBootCache.size >= MAX_VERIFIED_BOOT_CACHE_ENTRIES) {
      verifiedBootCache.clear();
    }
    verifiedBootCache.set(key, verified);
  };

  const verifyAgainstPolicy = async (
    appProof: TurnkeyAppProofWire,
    proof: TurnkeyBootProofWire,
    policy: ReleasePolicy,
    verificationNow: bigint,
    verifySignal?: AbortSignal,
  ) => {
    const { manifestSha256, matchedPcrs } = approvedManifest(proof, policy);
    return awaitWithSignal(verifyBootProof({
      ephemeralPublicKey: appProof.publicKey,
      bootProof: proof,
      expectedManifestSha256: manifestSha256,
      expectedPcrs: matchedPcrs,
      nowMs: verificationNow,
    }), verifySignal);
  };

  const verifyReplica = async (
    appProof: TurnkeyAppProofWire,
    verificationNow: bigint,
    verifySignal?: AbortSignal,
    bootProof?: TurnkeyBootProofWire,
  ) => {
    const current = store.requireCurrent(verificationNow);
    const cacheKey = cacheKeyFor(current.policy, appProof.publicKey, bootProof);
    if (cacheKey !== null) {
      const cached = verifiedBootCache.get(cacheKey);
      if (cached !== undefined && isVerifiedBootProofValidAt(cached, verificationNow)) {
        return;
      }
    }
    const proof = bootProof ?? await lookupBootProof(backend, appProof, verifySignal);
    try {
      const verified = await verifyAgainstPolicy(
        appProof,
        proof,
        current.policy,
        verificationNow,
        verifySignal,
      );
      rememberVerifiedBoot(cacheKey, verified);
    } catch (error) {
      if (!isPolicyMismatchBootError(error)) throw error;
      const updated = await store.tryReactiveRefresh(verifySignal);
      if (!updated) throw error;
      const refreshNow = nowMs();
      const updatedKey = cacheKeyFor(updated.policy, appProof.publicKey, bootProof);
      if (updatedKey !== null) {
        const cached = verifiedBootCache.get(updatedKey);
        if (cached !== undefined && isVerifiedBootProofValidAt(cached, refreshNow)) {
          return;
        }
      }
      const verified = await verifyAgainstPolicy(
        appProof,
        proof,
        updated.policy,
        refreshNow,
        verifySignal,
      );
      rememberVerifiedBoot(updatedKey, verified);
    }
  };

  const releasePolicyValidFromMs = BigInt(activePolicy.policy.validFromMs);
  const releasePolicyExpiresAtMs = BigInt(activePolicy.policy.expiresAtMs);
  const trustVerifier: ConnectedTvcRuntime["trustVerifier"] = Object.freeze({
    async verifyOperationAppProof(operationAppProof, operationSignal, bootProof) {
      operationSignal?.throwIfAborted();
      const verificationNow = nowMs();
      const current = store.requireCurrent(verificationNow);
      requireCurrentReleasePolicy(
        {
          releasePolicyValidFromMs: BigInt(current.policy.validFromMs),
          releasePolicyExpiresAtMs: BigInt(current.policy.expiresAtMs),
        },
        verificationNow,
      );
      await verifyReplica(operationAppProof, verificationNow, operationSignal, bootProof);
    },
  });

  return {
    backend,
    target,
    transport,
    releasePolicyValidFromMs,
    releasePolicyExpiresAtMs,
    nowMs,
    isPolicyStale: () => store.isStale() || store.generation() !== policyGeneration,
    trustVerifier,
  };
}
