// Covers INV-09, INV-11, INV-12, INV-18 (cross-runtime canonical wire, view-grant digest, P-256, QOS envelope, and App Proof payload conformance).

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { sha256 } from "@noble/hashes/sha2";
import { describe, expect, it } from "vitest";
import {
  canonicalizeJsonValue,
  decodeDecimalU64,
  decodeLowerHex,
  encodeDecimalU64,
  encodeLowerHex,
  parseCanonicalJson,
  parseStrictJson,
} from "../../src/wire/encoding.js";
import {
  resultDigest,
  viewGrantDigest,
  viewGrantMessage,
  type ViewGrant,
} from "../../src/wire/protocol.js";
import {
  MAX_ENCRYPTED_REQUEST_BYTES,
  MAX_ENCRYPTED_RESPONSE_BYTES,
  NULLIFIER_SECRET_LEN,
  QOS_ENVELOPE_OVERHEAD,
  X25519_PUBLIC_KEY_LEN,
} from "../../src/wire/constants.js";
import { DecryptionServiceError } from "../../src/wire/error.js";
import {
  parseUncompressedSec1,
  verifyP256Message,
  verifyP256Prehash,
} from "../../src/crypto/p256.js";
import {
  parseQosP256Public,
  qosDecrypt,
  qosEncryptWith,
} from "../../src/crypto/qos.js";
import { secret } from "../support/p256.js";

const fixturesDir = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../../../wire/fixtures",
);

function readFixture(name: string): string {
  return readFileSync(join(fixturesDir, name), "utf8");
}

function readJson(name: string): Record<string, unknown> {
  return JSON.parse(readFixture(name)) as Record<string, unknown>;
}

const HEALTH_KEYS = ["status"] as const;

function isRfc8785(text: string): boolean {
  try {
    parseCanonicalJson(text);
    return true;
  } catch {
    return false;
  }
}

describe("content-addressed fixtures", () => {
  it("matches MANIFEST sha256 for every file", () => {
    const manifest = JSON.parse(readFixture("MANIFEST.json")) as {
      files: Record<string, string>;
    };
    for (const [name, digest] of Object.entries(manifest.files)) {
      const body = readFixture(name);
      expect(encodeLowerHex(sha256(new TextEncoder().encode(body)))).toBe(digest);
    }
  });
});

describe("page limit", () => {
  it("matches the encoded indexer page", () => {
    const page = readJson("page-limit.json");
    expect(page.qos_envelope_overhead).toBe(QOS_ENVELOPE_OVERHEAD);
    expect(page.max_encrypted_request_bytes).toBe(MAX_ENCRYPTED_REQUEST_BYTES);
    expect(page.max_encrypted_response_bytes).toBe(MAX_ENCRYPTED_RESPONSE_BYTES);
    expect(page.nullifier_secret_len).toBe(NULLIFIER_SECRET_LEN);
    expect(page.x25519_public_key_len).toBe(X25519_PUBLIC_KEY_LEN);
  });
});

describe("RFC 8785 / JCS", () => {
  it("matches the Rust object-sort fixture", () => {
    const fixture = readJson("jcs-object-sort.json");
    expect(canonicalizeJsonValue(fixture.input)).toBe(fixture.canonical_json);
    expect(encodeLowerHex(sha256(new TextEncoder().encode(String(fixture.canonical_json))))).toBe(
      fixture.canonical_sha256,
    );
  });

  it("sorts by UTF-16 and rejects lone surrogates in keys and values", () => {
    expect(canonicalizeJsonValue({ "\ue000": 1, "𝄞": "\u001b" })).toBe(
      '{"𝄞":"\\u001b","\ue000":1}',
    );
    // Each text is what a lenient encoder would emit, so only the surrogate check refuses it.
    expect(() => parseCanonicalJson('{"x":"\\ud800"}')).toThrowError("InvalidCanonicalJson");
    expect(() => parseCanonicalJson('{"\\ud800":1}')).toThrowError("InvalidCanonicalJson");
    expect(isRfc8785('{"x":"\ud834\udd1e"}')).toBe(true);
  });
});

describe("canonical hex", () => {
  it("accepts lowercase only", () => {
    expect(decodeLowerHex("00ab")).toEqual(Uint8Array.of(0x00, 0xab));
    for (const bad of ["AB", "aB", "0x", "abc"]) {
      expect(() => decodeLowerHex(bad), bad).toThrowError("InvalidHex");
    }
  });
});

describe("canonical u64", () => {
  it("encodes the Rust vectors and rejects negatives", () => {
    const fixture = readJson("canonical-u64.json") as {
      values: { input: string; encoded: string }[];
      negative: string[];
    };
    for (const row of fixture.values) {
      const input = BigInt(row.input);
      expect(encodeDecimalU64(input)).toBe(row.encoded);
      expect(decodeDecimalU64(row.encoded)).toBe(input);
    }
    for (const bad of fixture.negative) {
      expect(() => decodeDecimalU64(bad)).toThrowError(DecryptionServiceError);
    }
  });
});

describe("P-256 signatures", () => {
  it("accepts raw low-S and rejects DER, high-S, compressed keys, and double hashing", () => {
    const fixture = readJson("p256-signatures.json");
    const publicKey = decodeLowerHex(String(fixture.public_key));
    const digest = decodeLowerHex(String(fixture.digest));
    const raw = decodeLowerHex(String(fixture.raw_low_s));
    verifyP256Prehash(publicKey, digest, raw);
    verifyP256Message(publicKey, new TextEncoder().encode(String(fixture.message)), raw);
    expect(() =>
      verifyP256Prehash(publicKey, digest, decodeLowerHex(String(fixture.der))),
    ).toThrowError(/DerSignatureRejected/);
    expect(() =>
      verifyP256Prehash(publicKey, digest, decodeLowerHex(String(fixture.high_s))),
    ).toThrowError(/HighSSignature/);
    expect(() =>
      parseUncompressedSec1(decodeLowerHex(String(fixture.compressed_public_key))),
    ).toThrowError(/CompressedKeyRejected/);
    // A signature over SHA-256(digest) is not a signature over digest.
    expect(() =>
      verifyP256Prehash(
        publicKey,
        digest,
        decodeLowerHex(String(fixture.double_hash_signature)),
      ),
    ).toThrowError(/^InvalidSignature$/);
  });
});

describe("QOS envelope", () => {
  it("parses the 130-byte public key and matches the Borsh envelope", () => {
    const pub = readJson("qos-p256-public.json");
    const parsed = parseQosP256Public(decodeLowerHex(String(pub.public_key)));
    expect(encodeLowerHex(parsed.encryption)).toBe(pub.encryption_sec1);
    const envelope = readJson("qos-borsh-envelope.json");
    const produced = qosEncryptWith(
      decodeLowerHex(String(envelope.receiver_encryption_public)),
      decodeLowerHex(String(envelope.plaintext)),
      decodeLowerHex(String(envelope.ephemeral_secret)),
      decodeLowerHex(String(envelope.nonce)),
    );
    expect(encodeLowerHex(produced)).toBe(envelope.envelope);
  });

  it("rejects truncated ciphertext and the wrong receiver key", () => {
    const positive = readJson("qos-borsh-envelope.json");
    const fixture = readJson("qos-negative.json");
    const envelope = decodeLowerHex(String(fixture.envelope));
    const truncated = decodeLowerHex(String(fixture.truncated_envelope));
    const wrong = decodeLowerHex(String(fixture.wrong_receiver_secret));
    // The receiver secret `wire/tests/fixtures/mod.rs` sealed the envelope to.
    const receiver = secret("decryption-service-test-encryption-sk");
    expect(encodeLowerHex(qosDecrypt(receiver, envelope))).toBe(positive.plaintext);
    expect(() => qosDecrypt(wrong, envelope)).toThrowError(/InvalidEncryptedEnvelope/);
    expect(() => qosDecrypt(receiver, truncated)).toThrowError(/InvalidEncryptedEnvelope/);
  });
});

describe("JSON reject", () => {
  it("rejects unknown and duplicate fields", () => {
    const fixture = readJson("json-reject.json");
    expect(() => parseStrictJson(String(fixture.unknown_field), HEALTH_KEYS)).toThrowError(
      /UnknownJsonField/,
    );
    expect(() => parseStrictJson(String(fixture.duplicate_field), HEALTH_KEYS)).toThrowError(
      /DuplicateJsonField/,
    );
  });

  it("reports malformed primitives and wrong top-level types as protocol errors", () => {
    expect(() => parseStrictJson("[truee]")).toThrowError("InvalidCanonicalJson");
    expect(() => parseStrictJson("[]", HEALTH_KEYS)).toThrowError("InvalidCanonicalJson");
    for (const number of ["1.0", "1e0", "1E2", "-0.0", "10.5"]) {
      expect(() => parseStrictJson(`{"version":${number}}`)).toThrowError("InvalidCanonicalJson");
    }
    expect(() => parseStrictJson('{"a":[0,-1,10],"b":"1.0"}')).not.toThrow();
    // Same nesting ceiling as serde_json, and no raw RangeError past the parser's stack.
    const nested = (depth: number) => "[".repeat(depth) + "]".repeat(depth);
    expect(() => parseStrictJson(nested(127))).not.toThrow();
    expect(() => parseStrictJson(nested(128))).toThrowError("InvalidCanonicalJson");
    expect(() => parseStrictJson(nested(100_000))).toThrowError(DecryptionServiceError);
  });
});

describe("proof payload UTF-8", () => {
  const fixture = readJson("proof-payload-utf8.json");
  const signing = parseQosP256Public(decodeLowerHex(String(fixture.public_key))).signing;
  const verify = (payload: unknown, signature: unknown) =>
    verifyP256Message(
      signing,
      new TextEncoder().encode(String(payload)),
      decodeLowerHex(String(signature)),
    );

  it("preserves exact bytes and verifies the App Proof", () => {
    const payload = String(fixture.proof_payload);
    expect(encodeLowerHex(new TextEncoder().encode(payload))).toBe(fixture.proof_payload_hex);
    expect(isRfc8785(payload)).toBe(true);
    verify(payload, fixture.signature);
    expect(() => verify(payload, fixture.non_jcs_signature)).toThrowError(/^InvalidSignature$/);
  });

  it("refuses the high-S form and a non-JCS payload on the App Proof path", () => {
    expect(() => verify(fixture.proof_payload, fixture.high_s_signature)).toThrowError(
      /HighSSignature/,
    );
    expect(isRfc8785(String(fixture.non_jcs_payload))).toBe(false);
  });
});

it("matches the Rust encrypted-result digest", () => {
  const fixture = readJson("digests.json");
  expect(encodeLowerHex(resultDigest(new TextEncoder().encode("encrypted-result")))).toBe(
    fixture.result_digest,
  );
});

it("matches the Rust view-grant digest and off-chain message", () => {
  const { grant, owner_public_key, digest, message } = readJson("digests.json").view_grant as {
    grant: ViewGrant;
    owner_public_key: string;
    digest: string;
    message: string;
  };
  expect(encodeLowerHex(viewGrantDigest(grant))).toBe(digest);
  expect(encodeLowerHex(viewGrantDigest({ ...grant, signature: "ab".repeat(64) }))).toBe(digest);
  expect(
    encodeLowerHex(viewGrantMessage(decodeLowerHex(owner_public_key), decodeLowerHex(digest))),
  ).toBe(message);

  // The documented construction: H(domain || 0x00 || JCS(grant without signature)), then the label and hex digest.
  const { signature: _signature, ...unsigned } = grant;
  const te = new TextEncoder();
  expect(
    encodeLowerHex(sha256(te.encode(`SPR_DECRYPTION_SERVICE_VIEW_GRANT_V1\0${canonicalizeJsonValue(unsigned)}`))),
  ).toBe(digest);
  expect(message.endsWith(encodeLowerHex(te.encode(`TSPP/decryption-service/view-grant/v1/${digest}`)))).toBe(true);
});
