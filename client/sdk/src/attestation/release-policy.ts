import {
  API_VERSION,
  EXPECTED_TURNKEY_TRUST_ROOT_ID,
  MAX_ALLOWED_QOS_IDENTITY_PCRS,
  MAX_AUTHORITY_THRESHOLD,
  MAX_IDENTIFIER_LEN,
  SHA384_LEN,
} from "../wire/constants.js";
import { canonicalizeJsonValue } from "../wire/jcs.js";
import { releasePolicyDigest } from "../wire/digest.js";
import { decodeDecimalU64 } from "../wire/decimal.js";
import { decodeLowerHex } from "../wire/hex.js";
import { DecryptionServiceError } from "../wire/error.js";
import { assertExactObjectKeys } from "../wire/json.js";
import type {
  Network,
  PinnedReleaseAuthorities,
  QosIdentityPcrs,
  ReleasePolicy,
  ServiceInfo,
  SignedReleasePolicy,
} from "../wire/types.js";
import { SERVICE_PROOF_TYPE } from "../wire/decryption.js";
import { verifyP256Prehash } from "../crypto/p256.js";
import { parseQosP256Public } from "../crypto/qos.js";

const IDENTITY_PCR_KEYS = ["0", "1", "2", "3"] as const;

export function policySigningDigest(policy: unknown): Uint8Array {
  return releasePolicyDigest(new TextEncoder().encode(canonicalizeJsonValue(policy)));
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
  if (!Number.isSafeInteger(threshold) || threshold < 1 || threshold > MAX_AUTHORITY_THRESHOLD ||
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

/** Validates 1..=2 distinct QOS identity PCR0–3 tuples with 48-byte lowercase hex values. */
export function allowedPcrsAreValid(pcrs: readonly QosIdentityPcrs[] | undefined): boolean {
  if (!Array.isArray(pcrs) || pcrs.length === 0 || pcrs.length > MAX_ALLOWED_QOS_IDENTITY_PCRS) {
    return false;
  }
  const seen = new Set<string>();
  for (const entry of pcrs) {
    try {
      assertExactObjectKeys(entry, IDENTITY_PCR_KEYS, "ReleasePolicyInvalid");
      for (const index of [0, 1, 2, 3] as const) {
        if (typeof entry[index] !== "string" || decodeLowerHex(entry[index]).length !== SHA384_LEN) {
          return false;
        }
      }
      const key = `${entry[0]}:${entry[1]}:${entry[2]}:${entry[3]}`;
      if (seen.has(key)) return false;
      seen.add(key);
    } catch {
      return false;
    }
  }
  return true;
}

/**
 * Binds every security field of `/v1/info` to a policy that has already
 * verified for the client's network, so discovery must name that network too.
 */
export function bindDiscoveryToPolicy(
  info: ServiceInfo,
  signed: SignedReleasePolicy,
): void {
  const policy = signed.policy;
  if (info.network !== policy.network) {
    throw new DecryptionServiceError("NetworkMismatch");
  }
  if (info.version !== API_VERSION) {
    throw new DecryptionServiceError("UnsupportedVersion");
  }
  if (info.proof_type !== SERVICE_PROOF_TYPE) {
    throw new DecryptionServiceError("ReleaseBindingMismatch");
  }
  if (info.security_domain_id !== policy.securityDomainId) {
    throw new DecryptionServiceError("ReleaseBindingMismatch");
  }
  if (info.quorum_key_id !== policy.quorumKeyId) {
    throw new DecryptionServiceError("ReleaseBindingMismatch");
  }
  if (info.quorum_key_epoch !== policy.quorumKeyEpoch) {
    throw new DecryptionServiceError("QuorumKeyEpochMismatch");
  }
  if (info.quorum_public_key !== policy.quorumPublicKey) {
    throw new DecryptionServiceError("ReleaseBindingMismatch");
  }
  if (
    info.supported_operations.length !== policy.allowedOperations.length ||
    info.supported_operations.some(
      (operation, index) => operation !== policy.allowedOperations[index],
    )
  ) {
    throw new DecryptionServiceError("ReleaseBindingMismatch");
  }
  if (
    decodeDecimalU64(info.max_encrypted_request_bytes) !==
      BigInt(policy.maxEncryptedRequestBytes) ||
    decodeDecimalU64(info.max_encrypted_response_bytes) !==
      BigInt(policy.maxEncryptedResponseBytes)
  ) {
    throw new DecryptionServiceError("ReleaseBindingMismatch");
  }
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
