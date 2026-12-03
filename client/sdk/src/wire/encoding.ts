import { type ObjectNode, parse as parseJsonAst, traverse } from "@humanwhocodes/momoa";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

import { MAX_U64_BIGINT } from "./constants.js";
import { DecryptionServiceError } from "./error.js";

export function encodeLowerHex(bytes: Uint8Array): string {
  return bytesToHex(bytes);
}

export function decodeLowerHex(input: string): Uint8Array {
  let decoded: Uint8Array;
  try {
    decoded = hexToBytes(input);
  } catch {
    throw new DecryptionServiceError("InvalidHex");
  }
  if (bytesToHex(decoded) !== input) throw new DecryptionServiceError("InvalidHex");
  return decoded;
}

export function requireHex(input: string, length?: number): Uint8Array {
  const decoded = decodeLowerHex(input);
  if (length !== undefined && decoded.length !== length) throw new DecryptionServiceError("InvalidHex");
  return decoded;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

export function encodeDecimalU64(value: bigint): string {
  if (value < 0n || value > MAX_U64_BIGINT) {
    throw new DecryptionServiceError("InvalidDecimal");
  }
  return value.toString(10);
}

export function decodeDecimalU64(input: string): bigint {
  let value: bigint;
  try {
    value = BigInt(input);
  } catch {
    throw new DecryptionServiceError("InvalidDecimal");
  }
  if (value < 0n || value > MAX_U64_BIGINT || value.toString(10) !== input) {
    throw new DecryptionServiceError("InvalidDecimal");
  }
  return value;
}

function jsonString(value: string): string {
  // A Unicode-aware match catches lone surrogates but accepts valid pairs.
  if (/[\uD800-\uDFFF]/u.test(value)) {
    throw new DecryptionServiceError("InvalidCanonicalJson");
  }
  return JSON.stringify(value);
}

export function canonicalizeJsonValue(value: unknown): string {
  if (typeof value === "string") return jsonString(value);
  if (value === null || typeof value === "boolean" || Number.isInteger(value)) {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${Array.from(value, canonicalizeJsonValue).join(",")}]`;
  }
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const entries = Object.keys(record).sort().map(
      (key) => `${jsonString(key)}:${canonicalizeJsonValue(record[key])}`,
    );
    return `{${entries.join(",")}}`;
  }
  throw new DecryptionServiceError("InvalidCanonicalJson");
}

export function isRfc8785(input: string): boolean {
  try {
    return canonicalizeJsonValue(JSON.parse(input) as unknown) === input;
  } catch {
    return false;
  }
}

function assertNoDuplicateJsonKeys(text: string): void {
  const ast = parseJsonAst(text, { mode: "json", ranges: false, tokens: false });
  traverse(ast, {
    enter(node) {
      if (node.type !== "Object") return;
      const seen = new Set<string>();
      for (const member of (node as ObjectNode).members) {
        const key = member.name.type === "String" ? member.name.value : member.name.name;
        if (seen.has(key)) throw new DecryptionServiceError("DuplicateJsonField");
        seen.add(key);
      }
    },
  });
}

/**
 * Parses JSON, rejecting duplicate keys and trailing data. When `exactKeys` is
 * given, the top-level object must carry exactly those keys, mirroring serde's
 * `deny_unknown_fields` plus its required-field checks on the Rust side.
 */
export function parseStrictJson<T>(text: string, exactKeys?: readonly string[]): T {
  let value: unknown;
  try {
    value = JSON.parse(text) as unknown;
    assertNoDuplicateJsonKeys(text);
  } catch (error) {
    if (error instanceof DecryptionServiceError) throw error;
    throw new DecryptionServiceError("InvalidCanonicalJson");
  }
  if (exactKeys) assertExactObjectKeys(value, exactKeys, "InvalidCanonicalJson");
  return value as T;
}

/**
 * Requires the object's own keys to be exactly `expected`. Rejecting only
 * unknown keys would let a peer omit a field and surface it downstream as an
 * `undefined` read rather than a protocol error.
 */
export function assertExactObjectKeys(
  value: unknown,
  expected: readonly string[],
  invalidObjectCode: string,
): void {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new DecryptionServiceError(invalidObjectCode);
  }
  const keys = Object.keys(value);
  for (const key of keys) {
    if (!expected.includes(key)) throw new DecryptionServiceError("UnknownJsonField");
  }
  if (keys.length !== expected.length) throw new DecryptionServiceError("InvalidCanonicalJson");
}
