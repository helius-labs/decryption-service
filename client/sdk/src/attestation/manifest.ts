import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha2";

import type { QosVerificationPolicy } from "@turnkey/crypto";

import { SEC1_UNCOMPRESSED_LEN, SHA384_LEN } from "../wire/constants.js";
import { decodeLowerHex, parseStrictJson, requireHex } from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import type { NetworkTrust } from "../wire/trust.js";
import { parseUncompressedSec1 } from "../crypto/p256.js";

/** Standard alphabet, padded, no whitespace, zero trailing bits: one encoding per byte string. */
const CANONICAL_BASE64_RE =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/][AQgw]==|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=)?$/;

export function isCanonicalBase64(value: unknown): value is string {
  return typeof value === "string" && CANONICAL_BASE64_RE.test(value);
}

const td = new TextDecoder("utf-8", { fatal: true });
const te = new TextEncoder();

export function qosJsonHash(value: unknown): Uint8Array {
  return sha256(te.encode(canonicalizeQosJson(value)));
}

function qosJsonString(value: string): string {
  if (/[\uD800-\uDFFF]/u.test(value)) throw new DecryptionServiceError("BootProofUnverified");
  return JSON.stringify(value);
}

/**
 * QOS canonical JSON. Integer numbers become decimal strings, null object
 * fields are omitted, and object keys sort by UTF-16 code units.
 */
function canonicalizeQosJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new DecryptionServiceError("BootProofUnverified");
    return JSON.stringify(String(value));
  }
  if (typeof value === "string") return qosJsonString(value);
  if (Array.isArray(value)) {
    return `[${value.map(canonicalizeQosJson).join(",")}]`;
  }
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((key) => record[key] !== null && record[key] !== undefined)
      .sort();
    return `{${keys.map((key) => `${qosJsonString(key)}:${canonicalizeQosJson(record[key])}`).join(",")}}`;
  }
  throw new DecryptionServiceError("BootProofUnverified");
}

type Json = Record<string, unknown>;

function object(value: unknown): Json {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  return value as Json;
}

/** An object with every `required` key and no key outside `required` and `optional`. */
function fields(value: unknown, required: readonly string[], optional: readonly string[] = []): Json {
  const record = object(value);
  const known = Object.keys(record).every((key) => required.includes(key) || optional.includes(key));
  if (!known || !required.every((key) => key in record)) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  return record;
}

/**
 * Accepts the QOS ManifestV2 envelope only when it is for the pinned namespace, manifest set, and
 * Quorum key, runs without debug mode or a pivot environment, and carries approvals from a
 * threshold of pinned members. Returns the manifest hash and the manifest's own PCR0-3, which the
 * Nitro attestation must then match.
 */
export function approvedManifest(
  qosManifestEnvelopeB64: string,
  trust: NetworkTrust,
): QosVerificationPolicy {
  if (!isCanonicalBase64(qosManifestEnvelopeB64)) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const text = td.decode(Uint8Array.from(atob(qosManifestEnvelopeB64), (char) => char.charCodeAt(0)));
  // The key sets `qos_core` accepts for a V2 envelope, its manifest, and its pivot.
  const envelope = fields(parseStrictJson<unknown>(text), ["manifest", "manifestSetApprovals", "shareSetApprovals"]);
  const manifest = fields(
    envelope.manifest,
    ["version", "namespace", "pivot", "manifestSet", "shareSet", "enclave"],
    ["dns"],
  );
  const digest = qosJsonHash(manifest);
  const pivot = fields(manifest.pivot, ["hash", "restart", "bridgeConfig", "debugMode", "args"], ["env"]);
  const namespace = object(manifest.namespace);
  const enclave = object(manifest.enclave);
  if (
    manifest.version !== "v2" ||
    pivot.debugMode !== false ||
    (pivot.env !== undefined && pivot.env !== null && Object.keys(object(pivot.env)).length > 0) ||
    !sameManifestSet(trust.manifestSet, manifest.manifestSet) ||
    namespace.name !== trust.namespace ||
    namespace.quorumKey !== trust.quorumPublicKey
  ) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  requireApprovals(envelope.manifestSetApprovals, trust.manifestSet, digest);
  const pcr = (value: unknown) => requireHex(value as string, SHA384_LEN);
  return {
    allowedManifestSha256: [digest],
    expectedPcrs: {
      0: pcr(enclave.pcr0),
      1: pcr(enclave.pcr1),
      2: pcr(enclave.pcr2),
      3: pcr(enclave.pcr3),
    },
  };
}

function sameManifestSet(pinned: NetworkTrust["manifestSet"], live: unknown): boolean {
  const set = object(live);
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
      const liveMember = candidate as Json;
      return liveMember.alias === member.alias && liveMember.pubKey === member.publicKey;
    }),
  );
}

function requireApprovals(live: unknown, pinned: NetworkTrust["manifestSet"], digest: Uint8Array): void {
  if (!Array.isArray(live)) throw new DecryptionServiceError("BootProofUnverified");
  const seen = new Set<string>();
  for (const approval of live) {
    const record = object(approval);
    const member = object(record.member);
    const pinnedMember = pinned.members.find(
      (candidate) => candidate.alias === member.alias && candidate.publicKey === member.pubKey,
    );
    if (!pinnedMember || seen.has(pinnedMember.publicKey)) {
      throw new DecryptionServiceError("BootProofUnverified");
    }
    verifyManifestApproval(
      decodeLowerHex(pinnedMember.publicKey).subarray(SEC1_UNCOMPRESSED_LEN),
      digest,
      decodeLowerHex(record.signature as string),
    );
    seen.add(pinnedMember.publicKey);
  }
  if (seen.size < pinned.threshold) throw new DecryptionServiceError("BootProofUnverified");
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
