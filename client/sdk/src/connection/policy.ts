import {
  DEFAULT_DEVNET_POLICY_URL,
  DEFAULT_MAINNET_POLICY_URL,
  DEFAULT_POLICY_CACHE_TTL_MS,
  DEFAULT_POLICY_REFRESH_COOLDOWN_MS,
  MAX_RELEASE_POLICY_BYTES,
} from "../wire/constants.js";
import {
  assertExactObjectKeys,
  decodeDecimalU64,
  encodeLowerHex,
  parseStrictJson,
} from "../wire/encoding.js";
import { DecryptionServiceError, DecryptionServiceHttpError } from "../wire/error.js";
import {
  requireNetwork,
  type Network,
  type PinnedReleaseAuthorities,
  type ReleasePolicy,
  type SignedReleasePolicy,
} from "../wire/protocol.js";
import { bindMainnetRelease, type MainnetTrust } from "../wire/releases.js";
import {
  checkPolicyMonotonicity,
  policySigningDigest,
  verifySignedReleasePolicy,
  verifySignedReleasePolicyIgnoringExpiry,
} from "../attestation/release-policy.js";
import {
  awaitWithSignal,
  createDefaultTransport,
  fetchWithSignal,
  httpError,
  readBoundedText,
  type DecryptionServiceTransport,
} from "./http.js";

const SIGNED_RELEASE_POLICY_KEYS = ["policy", "authoritySetId", "signatures"] as const;
const RELEASE_POLICY_KEYS = [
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
const MANIFEST_SET_KEYS = ["threshold", "members"] as const;
const MANIFEST_SET_MEMBER_KEYS = ["alias", "publicKey"] as const;
const SIGNATURE_KEYS = ["keyId", "signature"] as const;

export type PolicyStoreConfig = {
  readonly network: Network;
  readonly initialPolicy: SignedReleasePolicy | null;
  readonly releaseAuthorities: PinnedReleaseAuthorities;
  readonly mainnetTrust: MainnetTrust | null;
  readonly requireMainnetTrust?: boolean;
  readonly policyUrl?: URL;
  readonly cacheTtlMs?: number;
  readonly refreshCooldownMs?: number;
  readonly transport?: DecryptionServiceTransport;
  readonly nowMs?: () => bigint;
};

/** Canonical static HTTPS CDN URL serving the signed release policy for `network`. */
export function defaultPolicyUrl(network: Network): URL {
  const valid = requireNetwork(network);
  return new URL(valid === "devnet" ? DEFAULT_DEVNET_POLICY_URL : DEFAULT_MAINNET_POLICY_URL);
}

/** Validates a static CDN policy URL: HTTPS only, non-empty host, no credentials or fragment. */
export function requireHttpsPolicyUrl(input: URL): URL {
  let parsed: URL;
  try {
    parsed = new URL(input);
  } catch {
    throw new DecryptionServiceError("InvalidServiceConfig");
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.host === "" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.hash !== ""
  ) {
    throw new DecryptionServiceError("InvalidServiceConfig");
  }
  return parsed;
}

/** Parses an untrusted CDN policy body with strict object-key checks at every nested level. */
export function parseSignedReleasePolicy(text: string): SignedReleasePolicy {
  const signed = parseStrictJson<SignedReleasePolicy>(text, SIGNED_RELEASE_POLICY_KEYS);
  assertExactObjectKeys(signed.policy, RELEASE_POLICY_KEYS, "ReleasePolicyInvalid");
  assertExactObjectKeys(signed.policy.manifestSet, MANIFEST_SET_KEYS, "ReleasePolicyInvalid");
  if (!Array.isArray(signed.policy.manifestSet.members) || !Array.isArray(signed.signatures)) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }
  for (const member of signed.policy.manifestSet.members) {
    assertExactObjectKeys(member, MANIFEST_SET_MEMBER_KEYS, "ReleasePolicyInvalid");
  }
  for (const signature of signed.signatures) {
    assertExactObjectKeys(signature, SIGNATURE_KEYS, "ReleasePolicyInvalid");
  }
  return signed;
}

function isWithinWindow(policy: ReleasePolicy, nowMs: bigint): boolean {
  const validFrom = decodeDecimalU64(policy.validFromMs);
  const expiresAt = decodeDecimalU64(policy.expiresAtMs);
  return nowMs >= validFrom && nowMs <= expiresAt;
}

function isTransientFetchError(error: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) return false;
  if (error instanceof DecryptionServiceHttpError) {
    return error.status >= 500 || error.status === 429;
  }
  if (error instanceof DecryptionServiceError) {
    return false;
  }
  if (error instanceof DOMException && error.name === "AbortError") {
    return false;
  }
  return true;
}

export type VerifiedPolicyEntry = {
  readonly signed: SignedReleasePolicy;
  readonly digestHex: string;
};

/**
 * Persists the client's verified release policy and monotonic high-water mark across
 * TTL refreshes, reactive Boot Proof refreshes, and session reconnections.
 */
export type PolicyStore = {
  readonly nowMs: () => bigint;
  requireCurrent(now?: bigint): SignedReleasePolicy;
  requireCurrentWithDigest(now?: bigint): VerifiedPolicyEntry;
  getCurrentPolicy(signal?: AbortSignal): Promise<SignedReleasePolicy>;
  tryReactiveRefresh(signal?: AbortSignal): Promise<SignedReleasePolicy | null>;
  tryReactiveRefreshWithDigest(signal?: AbortSignal): Promise<VerifiedPolicyEntry | null>;
};

export function createPolicyStore(config: PolicyStoreConfig): PolicyStore {
  const { network, releaseAuthorities, mainnetTrust } = config;
  const nowMs = config.nowMs ?? (() => BigInt(Date.now()));
  const transport = config.transport ?? createDefaultTransport();
  const policyUrl = config.policyUrl ? requireHttpsPolicyUrl(config.policyUrl) : undefined;
  const rawCacheTtlMs = config.cacheTtlMs ?? DEFAULT_POLICY_CACHE_TTL_MS;
  const rawRefreshCooldownMs = config.refreshCooldownMs ?? DEFAULT_POLICY_REFRESH_COOLDOWN_MS;

  if (
    !Number.isSafeInteger(rawCacheTtlMs) ||
    rawCacheTtlMs < 0 ||
    !Number.isSafeInteger(rawRefreshCooldownMs) ||
    rawRefreshCooldownMs < 0
  ) {
    throw new DecryptionServiceError("InvalidServiceConfig");
  }
  const cacheTtlMs = BigInt(rawCacheTtlMs);
  const refreshCooldownMs = BigInt(rawRefreshCooldownMs);
  if (config.requireMainnetTrust && network === "mainnet" && !mainnetTrust) {
    throw new DecryptionServiceError("ReleaseNotPinned", "mainnet trust anchors are unavailable");
  }
  if (!config.initialPolicy && !policyUrl) {
    throw new DecryptionServiceError("ReleaseNotPinned", `no policy or policyUrl configured for ${network}`);
  }

  let best: VerifiedPolicyEntry | null = null;
  let lastFetchMs: bigint | null = null;
  let lastReactiveRefreshMs: bigint | null = null;

  if (config.initialPolicy) {
    const initial = structuredClone(config.initialPolicy);
    if (mainnetTrust) {
      bindMainnetRelease(initial, mainnetTrust);
    }
    if (policyUrl) {
      // Authenticate the bundled fallback as the monotonicity baseline even if its
      // validity window has elapsed, so the first CDN fetch can replace it cleanly.
      verifySignedReleasePolicyIgnoringExpiry(initial, releaseAuthorities, network);
    } else {
      verifySignedReleasePolicy(initial, releaseAuthorities, network, nowMs());
    }
    best = { signed: initial, digestHex: encodeLowerHex(policySigningDigest(initial.policy)) };
  }

  type Flight = { controller: AbortController; promise: Promise<VerifiedPolicyEntry>; users: number };
  let pendingFetch: Flight | null = null;

  async function fetchAndVerifyPolicy(signal: AbortSignal): Promise<SignedReleasePolicy> {
    if (!policyUrl) {
      throw new DecryptionServiceError("ReleaseNotPinned");
    }
    const response = await fetchWithSignal(
      transport,
      policyUrl,
      {
        method: "GET",
        redirect: "error",
        headers: { accept: "application/json" },
      },
      signal,
    );
    if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
      void response.body?.cancel().catch(() => undefined);
      throw new DecryptionServiceError("DiscoveryUntrusted", "policy redirect rejected");
    }
    if (!response.ok) {
      if (response.status >= 500 || response.status === 429) {
        throw httpError(response, "DiscoveryUntrusted");
      }
      void response.body?.cancel().catch(() => undefined);
      throw new DecryptionServiceError("DiscoveryUntrusted", `HTTP ${response.status}`);
    }
    const text = await readBoundedText(response, MAX_RELEASE_POLICY_BYTES, signal);
    const fetched = parseSignedReleasePolicy(text);
    const now = nowMs();
    if (mainnetTrust) {
      bindMainnetRelease(fetched, mainnetTrust);
    }
    verifySignedReleasePolicy(fetched, releaseAuthorities, network, now);
    if (best) {
      checkPolicyMonotonicity(best.signed.policy, fetched.policy);
    }
    return fetched;
  }

  async function runSingleFlightFetch(signal?: AbortSignal): Promise<VerifiedPolicyEntry> {
    signal?.throwIfAborted();
    let flight: Flight | undefined;
    try {
      if (!pendingFetch) {
        const controller = new AbortController();
        const current: Flight = {
          controller,
          users: 0,
          promise: Promise.resolve()
            .then(async () => {
              controller.signal.throwIfAborted();
              const fetched = await fetchAndVerifyPolicy(controller.signal);
              controller.signal.throwIfAborted();
              // Re-check monotonicity against any concurrent update before committing.
              if (best) {
                checkPolicyMonotonicity(best.signed.policy, fetched.policy);
              }
              const cloned = structuredClone(fetched);
              best = {
                signed: cloned,
                digestHex: encodeLowerHex(policySigningDigest(cloned.policy)),
              };
              lastFetchMs = nowMs();
              return best;
            })
            .finally(() => {
              if (pendingFetch === current) pendingFetch = null;
            }),
        };
        pendingFetch = current;
      }
      flight = pendingFetch;
      flight.users += 1;
      return await awaitWithSignal(flight.promise, signal);
    } finally {
      if (flight && --flight.users === 0 && pendingFetch === flight) {
        pendingFetch = null;
        flight.controller.abort(signal?.reason);
      }
    }
  }

  function isStale(now = nowMs()): boolean {
    if (!policyUrl) return false;
    if (!best || !isWithinWindow(best.signed.policy, now)) return true;
    if (lastFetchMs === null) return true;
    return now - lastFetchMs >= cacheTtlMs;
  }

  function requireCurrentWithDigest(now = nowMs()): VerifiedPolicyEntry {
    if (!best) {
      throw new DecryptionServiceError("ReleaseNotPinned");
    }
    if (!isWithinWindow(best.signed.policy, now)) {
      throw new DecryptionServiceError("ExpiredRequest");
    }
    return best;
  }

  async function tryReactiveRefreshWithDigest(
    signal?: AbortSignal,
  ): Promise<VerifiedPolicyEntry | null> {
    if (!policyUrl) return null;
    signal?.throwIfAborted();
    const now = nowMs();
    if (lastReactiveRefreshMs !== null && now - lastReactiveRefreshMs < refreshCooldownMs) {
      return null;
    }
    lastReactiveRefreshMs = now;
    const previousDigest = best?.digestHex ?? null;
    try {
      const updated = await runSingleFlightFetch(signal);
      return updated.digestHex === previousDigest ? null : updated;
    } catch (error) {
      if (isTransientFetchError(error, signal)) {
        return null;
      }
      throw error;
    }
  }

  return {
    nowMs,
    requireCurrentWithDigest,
    requireCurrent(now = nowMs()): SignedReleasePolicy {
      return requireCurrentWithDigest(now).signed;
    },

    async getCurrentPolicy(signal?: AbortSignal): Promise<SignedReleasePolicy> {
      signal?.throwIfAborted();
      const now = nowMs();
      if (isStale(now)) {
        try {
          return (await runSingleFlightFetch(signal)).signed;
        } catch (error) {
          if (isTransientFetchError(error, signal)) {
            const checkNow = nowMs();
            if (best && isWithinWindow(best.signed.policy, checkNow)) {
              return best.signed;
            }
            if (best) {
              throw new DecryptionServiceError("ExpiredRequest");
            }
          }
          throw error;
        }
      }
      return requireCurrentWithDigest(now).signed;
    },

    tryReactiveRefreshWithDigest,
    async tryReactiveRefresh(signal?: AbortSignal): Promise<SignedReleasePolicy | null> {
      const updated = await tryReactiveRefreshWithDigest(signal);
      return updated ? updated.signed : null;
    },
  };
}
