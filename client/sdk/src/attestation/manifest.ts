import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";

import {
  MAX_U32,
  MAX_U32_BIGINT,
  SEC1_UNCOMPRESSED_LEN,
  SHA384_LEN,
} from "../wire/constants.js";
import { decodeDecimalU64, decodeLowerHex, encodeLowerHex, parseStrictJson } from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import type { ManifestSetPolicy, ReleasePolicy } from "../wire/protocol.js";
import { parseUncompressedSec1 } from "../crypto/p256.js";
import { decodeBase64, type QosIdentityPcrs } from "./boot-proof.js";
import type { BootProofWire } from "./turnkey.js";

const td = new TextDecoder("utf-8", { fatal: true });
const te = new TextEncoder();
const IDENTITY_PCR_INDICES = [0, 1, 2, 3] as const;

/**
 * QOS canonical JSON. Integer numbers become decimal strings, null object
 * fields are omitted, and object keys sort by UTF-16 code units.
 */
export function canonicalizeQosJson(value: unknown): string {
  return qosJson(value);
}

export function qosJsonHash(value: unknown): Uint8Array {
  return sha256(te.encode(canonicalizeQosJson(value)));
}

function qosJsonString(value: string): string {
  if (/[\uD800-\uDFFF]/u.test(value)) throw new DecryptionServiceError("BootProofUnverified");
  return JSON.stringify(value);
}

function qosJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new DecryptionServiceError("BootProofUnverified");
    return JSON.stringify(String(value));
  }
  if (typeof value === "string") return qosJsonString(value);
  if (Array.isArray(value)) {
    return `[${value.map(qosJson).join(",")}]`;
  }
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((key) => record[key] !== null && record[key] !== undefined)
      .sort();
    return `{${keys.map((key) => `${qosJsonString(key)}:${qosJson(record[key])}`).join(",")}}`;
  }
  throw new DecryptionServiceError("BootProofUnverified");
}

export type ApprovedManifest = {
  readonly manifestSha256: string;
  /** The exact PCR0–3 tuple from `policy.allowedQosIdentityPcrs` matched by the manifest. */
  readonly matchedPcrs: QosIdentityPcrs;
};

/**
 * Hash and matched PCR tuple of the Boot Proof manifest when the pinned manifest set approved it.
 * The caller must verify the Nitro attestation document against `matchedPcrs` so manifest and
 * attestation PCRs never mix across entries.
 */
export function approvedManifest(
  bootProof: BootProofWire,
  policy: ReleasePolicy,
): ApprovedManifest {
  try {
    const { digest, matchedPcrs } = approvedDigest(bootProof, policy);
    return { manifestSha256: encodeLowerHex(digest), matchedPcrs };
  } catch {
    throw new DecryptionServiceError("BootProofUnverified", "manifest");
  }
}

function approvedDigest(
  bootProof: BootProofWire,
  policy: ReleasePolicy,
): { digest: Uint8Array; matchedPcrs: QosIdentityPcrs } {
  const envelope = parseStrictJson<unknown>(td.decode(decodeBase64(bootProof.qosManifestEnvelopeB64)));
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const record = envelope as Record<string, unknown>;
  const manifest = record.manifest;
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const digest = qosJsonHash(manifest);
  const body = manifest as Record<string, unknown>;
  if (body.version !== "v2") {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const pivot = body.pivot as Record<string, unknown> | undefined;
  if (
    !pivot ||
    typeof pivot !== "object" ||
    Array.isArray(pivot) ||
    pivot.debugMode !== false ||
    (pivot.env !== undefined &&
      pivot.env !== null &&
      (typeof pivot.env !== "object" || Array.isArray(pivot.env) || Object.keys(pivot.env).length > 0))
  ) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  if (!sameManifestSet(policy.manifestSet, body.manifestSet)) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  requireApprovals(record.manifestSetApprovals, policy.manifestSet, digest);
  const namespace = body.namespace as Record<string, unknown> | undefined;
  const floor = decodeDecimalU64(policy.minimumManifestNonce);
  if (
    floor > MAX_U32_BIGINT ||
    !namespace ||
    namespace.name !== policy.namespace ||
    nonce(namespace.nonce) < floor ||
    namespace.quorumKey !== policy.quorumPublicKey
  ) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const enclave = body.enclave as Record<string, unknown> | undefined;
  if (!enclave || !Array.isArray(policy.allowedQosIdentityPcrs)) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const matchedPcrs = policy.allowedQosIdentityPcrs.find(
    (pcrs) =>
      enclave.pcr0 === pcrs[0] &&
      enclave.pcr1 === pcrs[1] &&
      enclave.pcr2 === pcrs[2] &&
      enclave.pcr3 === pcrs[3],
  );
  if (!matchedPcrs) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  for (const index of IDENTITY_PCR_INDICES) {
    if (decodeLowerHex(matchedPcrs[index]).length !== SHA384_LEN) {
      throw new DecryptionServiceError("BootProofUnverified");
    }
  }
  return { digest, matchedPcrs };
}

function sameManifestSet(pinned: ManifestSetPolicy, live: unknown): boolean {
  if (!live || typeof live !== "object" || Array.isArray(live)) return false;
  const set = live as Record<string, unknown>;
  const members = set.members;
  if (
    !Array.isArray(members) ||
    members.length !== pinned.members.length ||
    integer(set.threshold) !== pinned.threshold
  ) {
    return false;
  }
  return pinned.members.every((member) =>
    members.some((candidate) => {
      if (!candidate || typeof candidate !== "object") return false;
      const liveMember = candidate as Record<string, unknown>;
      return liveMember.alias === member.alias && liveMember.pubKey === member.publicKey;
    }),
  );
}

function requireApprovals(live: unknown, pinned: ManifestSetPolicy, digest: Uint8Array): void {
  if (!Array.isArray(live)) throw new DecryptionServiceError("BootProofUnverified");
  const seen = new Set<string>();
  let accepted = 0;
  for (const approval of live) {
    if (!approval || typeof approval !== "object") throw new DecryptionServiceError("BootProofUnverified");
    const record = approval as Record<string, unknown>;
    const member = record.member as Record<string, unknown> | undefined;
    if (
      !member ||
      typeof member.alias !== "string" ||
      typeof member.pubKey !== "string" ||
      typeof record.signature !== "string"
    ) {
      throw new DecryptionServiceError("BootProofUnverified");
    }
    const pinnedMember = pinned.members.find(
      (candidate) => candidate.alias === member.alias && candidate.publicKey === member.pubKey,
    );
    if (!pinnedMember || seen.has(pinnedMember.publicKey)) {
      throw new DecryptionServiceError("BootProofUnverified");
    }
    const key = decodeLowerHex(pinnedMember.publicKey);
    verifyManifestApproval(
      key.subarray(SEC1_UNCOMPRESSED_LEN),
      digest,
      decodeLowerHex(record.signature),
    );
    seen.add(pinnedMember.publicKey);
    accepted += 1;
  }
  if (accepted < pinned.threshold) throw new DecryptionServiceError("BootProofUnverified");
}

function nonce(value: unknown): bigint {
  const parsed = integer(value);
  if (parsed === undefined || parsed < 0 || parsed > MAX_U32) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  return BigInt(parsed);
}

function integer(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isSafeInteger(value)) return value;
  if (typeof value === "string" && /^[0-9]+$/.test(value)) {
    const parsed = Number(value);
    if (Number.isSafeInteger(parsed) && String(parsed) === value.replace(/^0+(?=\d)/, "")) return parsed;
  }
  return undefined;
}

/** QOS stores the operator signature as produced. Normalize S, then check SHA-256 of the manifest hash. */
function verifyManifestApproval(
  publicSec1: Uint8Array,
  digest: Uint8Array,
  signature: Uint8Array,
): void {
  parseUncompressedSec1(publicSec1);
  let normalized;
  try {
    normalized = p256.Signature.fromCompact(signature).normalizeS();
  } catch {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  if (!p256.verify(normalized, sha256(digest), publicSec1, { prehash: false })) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
}
