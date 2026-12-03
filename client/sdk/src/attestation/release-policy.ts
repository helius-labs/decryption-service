import {
  API_VERSION,
  EXPECTED_TURNKEY_TRUST_ROOT_ID,
  MAX_ALLOWED_QOS_IDENTITY_PCRS,
  MAX_IDENTIFIER_LEN,
  SHA384_LEN,
} from "../wire/constants.js";
import {
  assertExactObjectKeys,
  canonicalizeJsonValue,
  decodeDecimalU64,
  decodeLowerHex,
} from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import {
  releasePolicyDigest,
  type Network,
  type PinnedReleaseAuthorities,
  type QosIdentityPcrs,
  type ReleasePolicy,
  type SignedReleasePolicy,
} from "../wire/protocol.js";
import { verifyP256Prehash } from "../crypto/p256.js";
import { parseQosP256Public } from "../crypto/qos.js";

const te = new TextEncoder();

export function policySigningDigest(policy: unknown): Uint8Array {
  return releasePolicyDigest(te.encode(canonicalizeJsonValue(policy)));
}

/**
 * Accepts `signed` only for `network`, at a threshold of `authorities`, while
 * `nowMs` is inside its validity window. Mirrors `verify_signed_release_policy`
 * in `wire/`, check for check.
 */
export function verifySignedReleasePolicy(
  signed: SignedReleasePolicy,
  authorities: PinnedReleaseAuthorities,
  network: Network,
  nowMs: bigint,
): void {
  verifySignedReleasePolicyInner(signed, authorities, network, nowMs);
}

/**
 * Verifies every structural, trust, and threshold-signature invariant on `signed`
 * without checking `nowMs` against `[validFromMs, expiresAtMs]`.
 *
 * Used only to authenticate a bundled fallback policy as a monotonicity baseline
 * when a dynamic `policyUrl` is configured to fetch a fresh replacement.
 */
export function verifySignedReleasePolicyIgnoringExpiry(
  signed: SignedReleasePolicy,
  authorities: PinnedReleaseAuthorities,
  network: Network,
): void {
  verifySignedReleasePolicyInner(signed, authorities, network, null);
}

function verifySignedReleasePolicyInner(
  signed: SignedReleasePolicy,
  authorities: PinnedReleaseAuthorities,
  network: Network,
  nowMs: bigint | null,
): void {
  if (signed.policy.version !== API_VERSION) {
    throw new DecryptionServiceError("UnsupportedVersion");
  }
  if (signed.policy.network !== network) {
    throw new DecryptionServiceError("NetworkMismatch");
  }
  const { threshold, keys } = authorities;
  if (!Number.isSafeInteger(threshold) || threshold < 1 || threshold > 255 ||
      !Array.isArray(keys) || threshold > keys.length) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }
  if (signed.authoritySetId !== authorities.authoritySetId) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }
  if (signed.policy.turnkeyTrustRootId !== EXPECTED_TURNKEY_TRUST_ROOT_ID ||
      !manifestSetIsPinned(signed.policy) ||
      !allowedPcrsAreValid(signed.policy.allowedQosIdentityPcrs)) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }
  if (
    decodeDecimalU64(signed.policy.revocationEpoch) <
    decodeDecimalU64(authorities.minimumRevocationEpoch)
  ) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }
  const validFrom = decodeDecimalU64(signed.policy.validFromMs);
  const expires = decodeDecimalU64(signed.policy.expiresAtMs);
  if (validFrom > expires) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }
  if (nowMs !== null && (nowMs < validFrom || nowMs > expires)) {
    throw new DecryptionServiceError("ExpiredRequest");
  }
  if (!Array.isArray(signed.signatures) || signed.signatures.length === 0) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }

  const byId = new Map<string, Uint8Array>();
  const publicKeys = new Set<string>();
  for (const key of keys) {
    if (byId.has(key.keyId) || publicKeys.has(key.publicKey)) {
      throw new DecryptionServiceError("ReleasePolicyInvalid");
    }
    const publicKey = decodeLowerHex(key.publicKey);
    publicKeys.add(key.publicKey);
    byId.set(key.keyId, publicKey);
  }

  const seen = new Set<string>();
  const duplicates = new Set<string>();
  for (const signature of signed.signatures) {
    if (seen.has(signature.keyId)) duplicates.add(signature.keyId);
    seen.add(signature.keyId);
  }

  const digest = policySigningDigest(signed.policy);
  let accepted = 0;
  for (const signature of signed.signatures) {
    if (duplicates.has(signature.keyId)) continue;
    const publicKey = byId.get(signature.keyId);
    if (!publicKey) continue;
    verifyP256Prehash(publicKey, digest, decodeLowerHex(signature.signature));
    accepted += 1;
  }
  if (accepted < threshold) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }
}

/**
 * Rejects any candidate policy that changes network/domain/Quorum key or rolls back
 * `revocationEpoch`, `minimumManifestNonce`, or (within the same epoch and nonce)
 * `validFromMs` / `expiresAtMs`. Mirrors `check_policy_monotonicity` in `wire/`.
 */
export function checkPolicyMonotonicity(
  current: ReleasePolicy,
  candidate: ReleasePolicy,
): void {
  if (candidate.network !== current.network) {
    throw new DecryptionServiceError("NetworkMismatch");
  }
  const currentEpoch = decodeDecimalU64(current.revocationEpoch);
  const candidateEpoch = decodeDecimalU64(candidate.revocationEpoch);
  const currentNonce = decodeDecimalU64(current.minimumManifestNonce);
  const candidateNonce = decodeDecimalU64(candidate.minimumManifestNonce);
  if (
    candidate.securityDomainId !== current.securityDomainId ||
    candidate.quorumPublicKey !== current.quorumPublicKey ||
    candidateEpoch < currentEpoch ||
    candidateNonce < currentNonce
  ) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }
  if (candidateEpoch === currentEpoch && candidateNonce === currentNonce) {
    const currentValidFrom = decodeDecimalU64(current.validFromMs);
    const candidateValidFrom = decodeDecimalU64(candidate.validFromMs);
    const currentExpiresAt = decodeDecimalU64(current.expiresAtMs);
    const candidateExpiresAt = decodeDecimalU64(candidate.expiresAtMs);
    if (
      candidateValidFrom < currentValidFrom ||
      (candidateValidFrom === currentValidFrom && candidateExpiresAt < currentExpiresAt)
    ) {
      throw new DecryptionServiceError("ReleasePolicyInvalid");
    }
  }
}

function isValidIdentityPcrs(entry: QosIdentityPcrs): boolean {
  try {
    assertExactObjectKeys(entry, ["0", "1", "2", "3"], "ReleasePolicyInvalid");
    for (const index of [0, 1, 2, 3] as const) {
      if (typeof entry[index] !== "string" || decodeLowerHex(entry[index]).length !== SHA384_LEN) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

/** Validates 1..=2 distinct QOS identity PCR0–3 tuples with 48-byte lowercase hex values. */
export function allowedPcrsAreValid(pcrs: readonly QosIdentityPcrs[] | undefined): boolean {
  if (!Array.isArray(pcrs) || pcrs.length === 0 || pcrs.length > MAX_ALLOWED_QOS_IDENTITY_PCRS) {
    return false;
  }
  for (const entry of pcrs) {
    if (!isValidIdentityPcrs(entry)) return false;
  }
  if (pcrs.length === 2) {
    const a = pcrs[0];
    const b = pcrs[1];
    if (a && b && a[0] === b[0] && a[1] === b[1] && a[2] === b[2] && a[3] === b[3]) {
      return false;
    }
  }
  return true;
}

/** Namespace, threshold, and member keys on the pin. */
function manifestSetIsPinned(policy: ReleasePolicy): boolean {
  const { namespace, manifestSet } = policy;
  if (typeof namespace !== "string" || namespace.length === 0 || namespace.length > MAX_IDENTIFIER_LEN) {
    return false;
  }
  if (!manifestSet || !Number.isSafeInteger(manifestSet.threshold) || manifestSet.threshold < 1 ||
      !Array.isArray(manifestSet.members) || manifestSet.members.length === 0 ||
      manifestSet.threshold > manifestSet.members.length) {
    return false;
  }
  try {
    decodeDecimalU64(policy.minimumManifestNonce);
  } catch {
    return false;
  }
  const aliases = new Set<string>();
  const keys = new Set<string>();
  for (const member of manifestSet.members) {
    if (typeof member?.alias !== "string" || member.alias.length === 0 ||
        member.alias.length > MAX_IDENTIFIER_LEN ||
        aliases.has(member.alias) || keys.has(member.publicKey)) {
      return false;
    }
    try {
      parseQosP256Public(decodeLowerHex(member.publicKey));
    } catch {
      return false;
    }
    aliases.add(member.alias);
    keys.add(member.publicKey);
  }
  return true;
}
