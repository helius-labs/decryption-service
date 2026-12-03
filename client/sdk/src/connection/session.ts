import { sha256 } from "@noble/hashes/sha256";

import {
  isVerifiedBootProofValidAt,
  verifyBootProof,
  type VerifiedBootProof,
} from "../attestation/boot-proof.js";
import { approvedManifest } from "../attestation/manifest.js";
import { policySigningDigest } from "../attestation/release-policy.js";
import type { BootProofWire } from "../attestation/turnkey.js";
import { encodeLowerHex } from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import type { Network, ReleasePolicy } from "../wire/protocol.js";
import {
  awaitWithSignal,
  createDefaultTransport,
  type DecryptionServiceTransport,
} from "./http.js";
import type { PolicyStore } from "./policy.js";

const MAX_VERIFIED_BOOT_CACHE_ENTRIES = 64;
const te = new TextEncoder();

/** Request fields derived from the active signed release policy. */
export type ServiceTarget = {
  readonly network: Network;
  readonly quorumKeyId: string;
  readonly quorumKeyEpoch: string;
  readonly quorumPublicKey: string;
  readonly maxEncryptedRequestBytes: bigint;
  readonly maxEncryptedResponseBytes: bigint;
};

/** Transport, policy target, and Boot Proof verification state for one client instance. */
export type DecryptionServiceSession = {
  readonly endpoint: URL;
  /** Sent as `x-api-key`. */
  readonly apiKey: string;
  readonly transport: DecryptionServiceTransport;
  nowMs(): bigint;
  currentTarget(signal?: AbortSignal): Promise<ServiceTarget>;
  requirePolicyWindow(now?: bigint): void;
  verifyReplyTrust(
    ephemeralPublicKey: string,
    bootProof: BootProofWire,
    signal?: AbortSignal,
  ): Promise<void>;
};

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

function bootProofCacheDigest(proof: BootProofWire): string | null {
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

/**
 * Attested session backed by a monotonic `PolicyStore` and a bounded
 * `(policy, ephemeralKey, bootProofDigest)` verification cache that survives
 * CDN policy refreshes and transient HTTP errors.
 */
export function createAttestedSession(config: {
  readonly endpoint: URL;
  readonly apiKey: string;
  readonly policyStore: PolicyStore;
  readonly transport?: DecryptionServiceTransport;
}): DecryptionServiceSession {
  const { endpoint, apiKey, policyStore } = config;
  const transport = config.transport ?? createDefaultTransport();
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
    bootProof: BootProofWire,
  ): string | null => {
    const bDigest = bootProofCacheDigest(bootProof);
    if (bDigest === null) return null;
    return `${policyDigestHex(policy)}:${ephemeralPublicKey}:${bDigest}`;
  };

  const rememberVerifiedBoot = (key: string | null, verified: unknown): void => {
    if (key === null || !isVerifiedBootBounds(verified)) return;
    if (!verifiedBootCache.has(key) && verifiedBootCache.size >= MAX_VERIFIED_BOOT_CACHE_ENTRIES) {
      verifiedBootCache.clear();
    }
    verifiedBootCache.set(key, verified);
  };

  const verifyAgainstPolicy = async (
    ephemeralPublicKey: string,
    proof: BootProofWire,
    policy: ReleasePolicy,
    verificationNow: bigint,
    signal?: AbortSignal,
  ) => {
    const { manifestSha256, matchedPcrs } = approvedManifest(proof, policy);
    return awaitWithSignal(
      verifyBootProof({
        ephemeralPublicKey,
        bootProof: proof,
        expectedManifestSha256: manifestSha256,
        expectedPcrs: matchedPcrs,
        nowMs: verificationNow,
      }),
      signal,
    );
  };

  return {
    endpoint,
    apiKey,
    transport,
    nowMs: () => policyStore.nowMs(),

    async currentTarget(signal?: AbortSignal): Promise<ServiceTarget> {
      const active = await policyStore.getCurrentPolicy(signal);
      return serviceTargetFromPolicy(active.policy);
    },

    requirePolicyWindow(now?: bigint): void {
      policyStore.requireCurrent(now);
    },

    async verifyReplyTrust(
      ephemeralPublicKey: string,
      bootProof: BootProofWire,
      signal?: AbortSignal,
    ): Promise<void> {
      signal?.throwIfAborted();
      const verificationNow = policyStore.nowMs();
      const current = policyStore.requireCurrent(verificationNow);
      const cacheKey = cacheKeyFor(current.policy, ephemeralPublicKey, bootProof);
      if (cacheKey !== null) {
        const cached = verifiedBootCache.get(cacheKey);
        if (cached !== undefined && isVerifiedBootProofValidAt(cached, verificationNow)) {
          return;
        }
      }
      try {
        const verified = await verifyAgainstPolicy(
          ephemeralPublicKey,
          bootProof,
          current.policy,
          verificationNow,
          signal,
        );
        rememberVerifiedBoot(cacheKey, verified);
      } catch (error) {
        if (!isPolicyMismatchBootError(error)) throw error;
        const updated = await policyStore.tryReactiveRefresh(signal);
        if (!updated) throw error;
        const refreshNow = policyStore.nowMs();
        const updatedKey = cacheKeyFor(updated.policy, ephemeralPublicKey, bootProof);
        if (updatedKey !== null) {
          const cached = verifiedBootCache.get(updatedKey);
          if (cached !== undefined && isVerifiedBootProofValidAt(cached, refreshNow)) {
            return;
          }
        }
        const verified = await verifyAgainstPolicy(
          ephemeralPublicKey,
          bootProof,
          updated.policy,
          refreshNow,
          signal,
        );
        rememberVerifiedBoot(updatedKey, verified);
      }
    },
  };
}
