import { sha256 } from "@noble/hashes/sha256";

import {
  isVerifiedBootProofValidAt,
  verifyBootProof,
  type VerifiedBootProof,
} from "../attestation/boot-proof.js";
import { approvedManifest } from "../attestation/manifest.js";
import type { BootProofWire } from "../attestation/turnkey.js";
import { encodeLowerHex } from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import type { Network, OperationKind, ReleasePolicy } from "../wire/protocol.js";
import {
  awaitWithSignal,
  createDefaultTransport,
  type DecryptionServiceTransport,
} from "./http.js";
import type { PolicyStore, VerifiedPolicyEntry } from "./policy.js";

const MAX_VERIFIED_BOOT_CACHE_ENTRIES = 64;
const te = new TextEncoder();

/** Request fields derived from the active signed release policy. */
export type ServiceTarget = {
  readonly network: Network;
  readonly quorumKeyId: string;
  readonly quorumKeyEpoch: string;
  readonly quorumPublicKey: string;
  readonly allowedOperations: readonly OperationKind[];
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
  requirePolicyWindow(): void;
  verifyReplyTrust(
    ephemeralPublicKey: string,
    bootProof: BootProofWire,
    signal?: AbortSignal,
  ): Promise<void>;
};

function serviceTargetFromPolicy(policy: ReleasePolicy): ServiceTarget {
  return {
    network: policy.network,
    quorumKeyId: policy.quorumKeyId,
    quorumKeyEpoch: policy.quorumKeyEpoch,
    quorumPublicKey: policy.quorumPublicKey,
    allowedOperations: policy.allowedOperations,
    maxEncryptedRequestBytes: BigInt(policy.maxEncryptedRequestBytes),
    maxEncryptedResponseBytes: BigInt(policy.maxEncryptedResponseBytes),
  };
}

function isPolicyMismatchBootError(error: unknown): boolean {
  return (
    error instanceof DecryptionServiceError &&
    error.code === "BootProofUnverified" &&
    (error.detail === "manifest" || error.detail === "bindings")
  );
}

/** A non-string field is left uncached, so it can never alias a verified proof. */
function bootProofCacheDigest(proof: BootProofWire): string | null {
  const fields = [proof.awsAttestationDocB64, proof.ephemeralPublicKeyHex, proof.qosManifestEnvelopeB64];
  if (!fields.every((field) => typeof field === "string")) return null;
  return encodeLowerHex(sha256(te.encode(JSON.stringify(fields))));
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
  const verifiedBootCache = new Map<string, VerifiedBootProof>();

  const verifyOrCache = async (
    ephemeralPublicKey: string,
    proof: BootProofWire,
    entry: VerifiedPolicyEntry,
    verificationNow: bigint,
    signal?: AbortSignal,
  ): Promise<void> => {
    const proofDigest = bootProofCacheDigest(proof);
    const key = proofDigest === null ? null : `${entry.digestHex}:${ephemeralPublicKey}:${proofDigest}`;
    const cached = key === null ? undefined : verifiedBootCache.get(key);
    if (cached && isVerifiedBootProofValidAt(cached, verificationNow)) return;
    const { manifestSha256, matchedPcrs } = approvedManifest(proof, entry.signed.policy);
    const verified = await awaitWithSignal(
      verifyBootProof({
        ephemeralPublicKey,
        bootProof: proof,
        expectedManifestSha256: manifestSha256,
        expectedPcrs: matchedPcrs,
        nowMs: verificationNow,
      }),
      signal,
    );
    if (key === null) return;
    if (!verifiedBootCache.has(key) && verifiedBootCache.size >= MAX_VERIFIED_BOOT_CACHE_ENTRIES) {
      verifiedBootCache.delete(verifiedBootCache.keys().next().value!);
    }
    verifiedBootCache.set(key, verified);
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

    requirePolicyWindow(): void {
      policyStore.requireCurrentWithDigest(policyStore.nowMs());
    },

    async verifyReplyTrust(
      ephemeralPublicKey: string,
      bootProof: BootProofWire,
      signal?: AbortSignal,
    ): Promise<void> {
      signal?.throwIfAborted();
      const verificationNow = policyStore.nowMs();
      const current = policyStore.requireCurrentWithDigest(verificationNow);
      try {
        await verifyOrCache(ephemeralPublicKey, bootProof, current, verificationNow, signal);
      } catch (error) {
        if (!isPolicyMismatchBootError(error)) throw error;
        const updated = await policyStore.tryReactiveRefreshWithDigest(signal);
        if (!updated) throw error;
        await verifyOrCache(ephemeralPublicKey, bootProof, updated, policyStore.nowMs(), signal);
      }
    },
  };
}
