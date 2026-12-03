// Strict CBOR subset policy for AWS Nitro COSE_Sign1 attestation documents,
// layered on `cborg`'s strict RFC 8949 tokenizer.
//
// Because attestation bytes are parsed before signature verification, this
// policy accepts only what NSM emits:
//   - shortest-form definite encodings (`strict: true`), except an optional
//     bounded indefinite root map for real Nitro attestation payloads;
//   - no floats and no simple values beyond false/true/null;
//   - copied `Uint8Array` byte strings, `Map` containers (blocking `__proto__`),
//     scalar-only unique map keys, bounded nesting depth, and no trailing bytes.

import { type Token, Tokenizer, Type } from "cborg";

const COSE_SIGN1_TAG = 18;
const MAX_DEPTH = 16;
const MAX_INDEFINITE_ROOT_MAP_ENTRIES = 32;

export type CborValue =
  | null
  | boolean
  | number
  | Uint8Array
  | string
  | CborValue[]
  | Map<string | number, CborValue>;

export class CborError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CborError";
  }
}

function classifyTokenizerError(error: unknown): CborError {
  if (error instanceof CborError) return error;
  const message = error instanceof Error ? error.message : String(error);
  if (message.includes("more bytes than necessary")) {
    return new CborError("non-minimal CBOR argument");
  }
  if (message.includes("not enough data")) {
    return new CborError("truncated CBOR item");
  }
  if (message.includes("undefined values") || message.includes("simple values")) {
    return new CborError("unsupported CBOR simple value");
  }
  if (message.includes("indefinite length") || message.includes("invalid minor")) {
    return new CborError("unsupported CBOR argument encoding");
  }
  if (message.includes("safe integer")) {
    return new CborError("CBOR argument too large");
  }
  return new CborError(message);
}

function nextToken(tokenizer: Tokenizer): Token {
  try {
    return tokenizer.next();
  } catch (error) {
    throw classifyTokenizerError(error);
  }
}

function assertMapKey(
  entries: Map<string | number, CborValue>,
  key: CborValue,
): string | number {
  if (typeof key !== "string" && typeof key !== "number") {
    throw new CborError("unsupported CBOR map key");
  }
  if (entries.has(key)) throw new CborError("duplicate CBOR map key");
  return key;
}

function readToken(
  tokenizer: Tokenizer,
  token: Token,
  depth: number,
  allowIndefiniteRootMap: boolean,
): CborValue {
  if (depth > MAX_DEPTH) throw new CborError("CBOR nesting too deep");

  if (
    Type.equals(token.type, Type.uint) ||
    Type.equals(token.type, Type.negint) ||
    Type.equals(token.type, Type.string) ||
    Type.equals(token.type, Type.false) ||
    Type.equals(token.type, Type.true) ||
    Type.equals(token.type, Type.null)
  ) {
    return token.value as CborValue;
  }

  if (Type.equals(token.type, Type.bytes)) {
    const bytes = token.value as Uint8Array;
    return bytes.length === 0 ? new Uint8Array(0) : bytes;
  }

  if (Type.equals(token.type, Type.array)) {
    const length = token.value as number;
    if (!Number.isFinite(length)) {
      throw new CborError("unsupported CBOR argument encoding");
    }
    const items: CborValue[] = [];
    for (let i = 0; i < length; i += 1) {
      items.push(readValue(tokenizer, depth + 1, false));
    }
    return items;
  }

  if (Type.equals(token.type, Type.map)) {
    const length = token.value as number;
    if (!Number.isFinite(length)) {
      if (depth !== 0 || !allowIndefiniteRootMap) {
        throw new CborError("unsupported CBOR argument encoding");
      }
      return readIndefiniteRootMap(tokenizer, depth);
    }
    const entries = new Map<string | number, CborValue>();
    for (let i = 0; i < length; i += 1) {
      const key = assertMapKey(entries, readValue(tokenizer, depth + 1, false));
      entries.set(key, readValue(tokenizer, depth + 1, false));
    }
    return entries;
  }

  if (Type.equals(token.type, Type.tag)) {
    if (token.value !== COSE_SIGN1_TAG || depth !== 0) {
      throw new CborError("unsupported CBOR tag");
    }
    return readValue(tokenizer, depth + 1, false);
  }

  throw new CborError("unsupported CBOR simple value");
}

function readIndefiniteRootMap(
  tokenizer: Tokenizer,
  depth: number,
): Map<string | number, CborValue> {
  const entries = new Map<string | number, CborValue>();
  while (true) {
    const keyToken = nextToken(tokenizer);
    if (Type.equals(keyToken.type, Type.break)) return entries;
    if (entries.size >= MAX_INDEFINITE_ROOT_MAP_ENTRIES) {
      throw new CborError("indefinite root map has too many entries");
    }
    const key = assertMapKey(entries, readToken(tokenizer, keyToken, depth + 1, false));
    const valueToken = nextToken(tokenizer);
    if (Type.equals(valueToken.type, Type.break)) {
      throw new CborError("indefinite root map is missing a value");
    }
    entries.set(key, readToken(tokenizer, valueToken, depth + 1, false));
  }
}

function readValue(
  tokenizer: Tokenizer,
  depth: number,
  allowIndefiniteRootMap: boolean,
): CborValue {
  if (depth > MAX_DEPTH) throw new CborError("CBOR nesting too deep");
  return readToken(tokenizer, nextToken(tokenizer), depth, allowIndefiniteRootMap);
}

function decodeStrict(bytes: Uint8Array, allowIndefiniteRootMap: boolean): CborValue {
  const tokenizer = new Tokenizer(bytes, {
    strict: true,
    allowIndefinite: allowIndefiniteRootMap,
    allowUndefined: false,
    allowBigInt: false,
    rejectInvalidUtf8: true,
  });
  const value = readValue(tokenizer, 0, allowIndefiniteRootMap);
  if (!tokenizer.done()) throw new CborError("trailing bytes after CBOR item");
  return value;
}

/** Decodes one deterministic CBOR item and rejects trailing bytes. */
export function decodeCbor(bytes: Uint8Array): CborValue {
  return decodeStrict(bytes, false);
}

/** Decodes the one non-deterministic container NSM emits around an attestation. */
export function decodeAwsNitroAttestationCbor(bytes: Uint8Array): CborValue {
  return decodeStrict(bytes, true);
}
