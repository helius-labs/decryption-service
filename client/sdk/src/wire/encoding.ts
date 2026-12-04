import { type ObjectNode, parse as parseJsonAst, traverse } from "@humanwhocodes/momoa";
import { bytesToHex } from "@noble/hashes/utils";

import { MAX_U64_BIGINT } from "./constants.js";
import { DecryptionServiceError } from "./error.js";

const LOWER_HEX = new Uint8Array(256).fill(0xff);
for (let i = 0; i < 10; i += 1) LOWER_HEX[48 + i] = i;
for (let i = 0; i < 6; i += 1) LOWER_HEX[97 + i] = 10 + i;

const CANONICAL_DECIMAL_RE = /^(?:0|[1-9]\d*)$/;
/** Matches `serde_json`'s recursion limit, so both clients reject the same nesting. */
const MAX_JSON_DEPTH = 128;

export { bytesToHex as encodeLowerHex };

/** Lowercase only: uppercase hex is not canonical on the wire. */
export function decodeLowerHex(input: string): Uint8Array {
  if (typeof input !== "string" || (input.length & 1) !== 0) {
    throw new DecryptionServiceError("InvalidHex");
  }
  const out = new Uint8Array(input.length >>> 1);
  for (let i = 0, j = 0; i < input.length; i += 2, j += 1) {
    const c0 = input.charCodeAt(i);
    const c1 = input.charCodeAt(i + 1);
    const hi = c0 < 256 ? LOWER_HEX[c0]! : 0xff;
    const lo = c1 < 256 ? LOWER_HEX[c1]! : 0xff;
    if (((hi | lo) & 0xf0) !== 0) {
      throw new DecryptionServiceError("InvalidHex");
    }
    out[j] = (hi << 4) | lo;
  }
  return out;
}

export function requireHex(input: string, length?: number): Uint8Array {
  const decoded = decodeLowerHex(input);
  if (length !== undefined && decoded.length !== length) throw new DecryptionServiceError("InvalidHex");
  return decoded;
}

export function encodeDecimalU64(value: bigint): string {
  if (value < 0n || value > MAX_U64_BIGINT) {
    throw new DecryptionServiceError("InvalidDecimal");
  }
  return value.toString(10);
}

export function decodeDecimalU64(input: string): bigint {
  if (typeof input !== "string" || !CANONICAL_DECIMAL_RE.test(input)) {
    throw new DecryptionServiceError("InvalidDecimal");
  }
  const value = BigInt(input);
  if (value > MAX_U64_BIGINT) {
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

function assertNoDuplicateJsonKeysOrDeepNesting(text: string): void {
  const ast = parseJsonAst(text, { mode: "json", ranges: false, tokens: false });
  let depth = 0;
  traverse(ast, {
    enter(node) {
      // Every number on the wire is an integer; `1.0` and `1e0` would otherwise parse as `1`.
      if (node.type === "Number") {
        const literal = text.slice(node.loc.start.offset, node.loc.end.offset);
        if (!/^-?(0|[1-9]\d*)$/.test(literal)) throw new DecryptionServiceError("InvalidCanonicalJson");
      }
      if (node.type !== "Object" && node.type !== "Array") return;
      depth += 1;
      if (depth >= MAX_JSON_DEPTH) throw new DecryptionServiceError("InvalidCanonicalJson");
      if (node.type !== "Object") return;
      const seen = new Set<string>();
      for (const member of (node as ObjectNode).members) {
        const key = member.name.type === "String" ? member.name.value : member.name.name;
        if (seen.has(key)) throw new DecryptionServiceError("DuplicateJsonField");
        seen.add(key);
      }
    },
    exit(node) {
      if (node.type === "Object" || node.type === "Array") depth -= 1;
    },
  });
}

/**
 * Parses JSON, rejecting duplicate keys, trailing data, and nesting deeper than
 * `MAX_JSON_DEPTH` (including input deep enough to overflow the parser's stack). When `exactKeys` is
 * given, the top-level object must carry exactly those keys, mirroring serde's
 * `deny_unknown_fields` plus its required-field checks on the Rust side.
 */
export function parseStrictJson<T>(text: string, exactKeys?: readonly string[]): T {
  let value: unknown;
  try {
    value = JSON.parse(text) as unknown;
    assertNoDuplicateJsonKeysOrDeepNesting(text);
  } catch (error) {
    if (error instanceof DecryptionServiceError) throw error;
    throw new DecryptionServiceError("InvalidCanonicalJson");
  }
  if (exactKeys) assertExactObjectKeys(value, exactKeys, "InvalidCanonicalJson");
  return value as T;
}

/**
 * Parses JSON once, rejects duplicate keys, verifies exact RFC 8785 canonical form,
 * and enforces exact top-level keys when provided.
 */
export function parseCanonicalJson<T>(text: string, exactKeys?: readonly string[]): T {
  const value = parseStrictJson<unknown>(text);
  if (canonicalizeJsonValue(value) !== text) {
    throw new DecryptionServiceError("InvalidCanonicalJson");
  }
  if (exactKeys) assertExactObjectKeys(value, exactKeys, "InvalidCanonicalJson");
  return value as T;
}

/**
 * Requires the object's own keys to be exactly `expected`: an unknown key is
 * `UnknownJsonField`; a non-object or a missing key is `invalidCode`. Rejecting only
 * unknown keys would let a peer omit a field and surface it downstream as an
 * `undefined` read rather than a protocol error.
 */
export function assertExactObjectKeys(
  value: unknown,
  expected: readonly string[],
  invalidCode: string,
): void {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new DecryptionServiceError(invalidCode);
  }
  const keys = Object.keys(value);
  for (const key of keys) {
    if (!expected.includes(key)) throw new DecryptionServiceError("UnknownJsonField");
  }
  if (keys.length !== expected.length) throw new DecryptionServiceError(invalidCode);
}
