import { sha384 } from "@noble/hashes/sha512";
import { DecryptionServiceError } from "../wire/error.js";
import {
  MAX_CLOCK_SKEW_MS,
  MAX_SAFE_INTEGER_BIGINT,
  QOS_P256_PUBLIC_LEN,
  SHA256_LEN,
  SHA384_LEN,
} from "../wire/constants.js";
import {
  bytesEqual,
  canonicalizeJsonValue,
  decodeLowerHex,
  encodeLowerHex,
} from "../wire/encoding.js";
import {
  type CborValue,
  decodeAwsNitroAttestationCbor,
  decodeCbor,
} from "./cbor.js";
import {
  awsNitroRootValidityBoundsMs,
  type BootProofWire,
  type CoseSign1,
  verifyTurnkeyAwsAttestation,
} from "./turnkey.js";

import type { QosIdentityPcrs } from "../wire/protocol.js";
export type { QosIdentityPcrs };

const QOS_LIVE_MANIFEST_PCR_COMMITMENT_DOMAIN = "qos-live-manifest-pcr-commitment-v1";
const QOS_ATTESTABLE_PCR_COUNT = 32;
const COSE_HEADER_ALG = 1;
const COSE_ALG_ES384 = -35;
const STANDARD_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const te = new TextEncoder();

type VerifyBootProofInput = {
  /** Public key from a previously signature-checked App Proof. */
  ephemeralPublicKey: string;
  bootProof: BootProofWire;
  expectedManifestSha256: string;
  expectedPcrs: QosIdentityPcrs;
  /** Verifier clock. Rejects future attestations and validates the certificate chain now. */
  nowMs: bigint;
};

type AwsNitroAttestationDocument = Map<string | number, CborValue>;

type DecodedBootProof = {
  coseSign1: CoseSign1;
  attestation: AwsNitroAttestationDocument;
  certificate: Uint8Array;
  cabundle: Uint8Array[];
};

/** Time validity bounds of a cryptographically verified Boot Proof. */
export type VerifiedBootProof = {
  readonly attestationTimestampMs: bigint;
  readonly rootNotBeforeMs: bigint;
  readonly rootNotAfterMs: bigint;
};

/**
 * Checks whether a previously verified Boot Proof's time-dependent checks
 * (attestation freshness skew and pinned AWS root lifetime) still hold at `nowMs`.
 */
export function isVerifiedBootProofValidAt(
  bounds: VerifiedBootProof,
  nowMs: bigint,
): boolean {
  return (
    nowMs > 0n &&
    nowMs <= MAX_SAFE_INTEGER_BIGINT &&
    bounds.attestationTimestampMs <= nowMs + MAX_CLOCK_SKEW_MS &&
    nowMs >= bounds.rootNotBeforeMs &&
    nowMs <= bounds.rootNotAfterMs
  );
}

/**
 * Verifies a replica's Boot Proof with Turnkey's AWS Nitro helpers plus
 * independently pinned QOS manifest/PCR checks.
 */
export async function verifyBootProof(input: VerifyBootProofInput): Promise<VerifiedBootProof> {
  let stage = "decode";
  try {
    const decoded = decodeBootProof(input.bootProof);
    stage = "shape";
    validateCoseProtectedHeader(decoded.coseSign1.protectedHeaders);
    const attestationTimestampMs = validateAttestationShape(decoded.attestation);
    stage = "timestamp";
    assertAttestationFreshness(attestationTimestampMs, input.nowMs);

    stage = "bindings";
    verifyProofBindings(input, decoded.attestation);

    // Check root validity on the verifier's clock and leaf/intermediate validity
    // at the attestation timestamp.
    stage = "aws-chain";
    await verifyTurnkeyAwsAttestation(
      decoded.coseSign1,
      decoded.certificate,
      decoded.cabundle,
      Number(input.nowMs),
      attestationTimestampMs,
    );
    const rootBounds = awsNitroRootValidityBoundsMs();
    return {
      attestationTimestampMs: BigInt(attestationTimestampMs),
      rootNotBeforeMs: rootBounds.notBeforeMs,
      rootNotAfterMs: rootBounds.notAfterMs,
    };
  } catch {
    // Stage names contain no proof bytes or remote error text. They make a
    // fail-closed deployment diagnosable without widening the public error
    // code or leaking attestation material into application logs.
    throw new DecryptionServiceError("BootProofUnverified", stage);
  }
}

export function computeQosLiveManifestCommitmentPcr(
  manifestDigest: Uint8Array,
  ephemeralPublicKey: Uint8Array,
): Uint8Array {
  if (manifestDigest.length !== SHA256_LEN || ephemeralPublicKey.length !== QOS_P256_PUBLIC_LEN) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const commitmentPreimage = te.encode(
    canonicalizeJsonValue({
      domain: QOS_LIVE_MANIFEST_PCR_COMMITMENT_DOMAIN,
      ephemeralPublicKey: encodeLowerHex(ephemeralPublicKey),
      manifestHash: encodeLowerHex(manifestDigest),
    }),
  );
  const commitment = sha384(commitmentPreimage);
  return sha384.create().update(new Uint8Array(SHA384_LEN)).update(commitment).digest();
}

function decodeBootProof(bootProof: BootProofWire): DecodedBootProof {
  const decodedCose = decodeCbor(decodeBase64(bootProof.awsAttestationDocB64));
  if (!Array.isArray(decodedCose) || decodedCose.length !== 4) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const [protectedHeaders, , payload, signature] = decodedCose;
  const coseSign1: CoseSign1 = {
    protectedHeaders: asBytes(protectedHeaders),
    payload: asBytes(payload),
    signature: asBytes(signature),
  };
  const decoded = decodeAwsNitroAttestationCbor(coseSign1.payload);
  if (!(decoded instanceof Map)) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const certificate = asBytes(decoded.get("certificate"));
  const cabundle = decoded.get("cabundle");
  if (!Array.isArray(cabundle) || cabundle.length === 0) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  return { coseSign1, attestation: decoded, certificate, cabundle: cabundle.map(asBytes) };
}

function validateCoseProtectedHeader(protectedHeaders: Uint8Array): void {
  if (protectedHeaders.length === 0) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const header = decodeCbor(protectedHeaders);
  if (!(header instanceof Map) || header.get(COSE_HEADER_ALG) !== COSE_ALG_ES384) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
}

function validateAttestationShape(attestation: AwsNitroAttestationDocument): number {
  const moduleId = attestation.get("module_id");
  if (typeof moduleId !== "string" || moduleId.length === 0) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  if (attestation.get("digest") !== "SHA384") {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const timestamp = attestation.get("timestamp");
  if (typeof timestamp !== "number" || !Number.isSafeInteger(timestamp) || timestamp <= 0) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const nonce = attestation.get("nonce");
  if (nonce !== null && nonce !== undefined) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const pcrs = attestation.get("pcrs");
  if (!(pcrs instanceof Map) || pcrs.size !== QOS_ATTESTABLE_PCR_COUNT) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  for (let index = 0; index < QOS_ATTESTABLE_PCR_COUNT; index += 1) {
    getPcrFromMap(pcrs, index);
  }
  return timestamp;
}

function assertAttestationFreshness(timestampMs: number, nowMs: bigint): void {
  // Narrowed to Number below for the certificate-chain check, so anything past
  // the safe-integer range would silently lose precision.
  if (nowMs <= 0n || nowMs > MAX_SAFE_INTEGER_BIGINT) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  // The signed challenge or operation reply proves live possession of the key.
  if (BigInt(timestampMs) > nowMs + MAX_CLOCK_SKEW_MS) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
}

function verifyProofBindings(
  input: VerifyBootProofInput,
  attestation: AwsNitroAttestationDocument,
): void {
  const expected = decodeFixedLowerHex(input.expectedManifestSha256, SHA256_LEN);
  // QOS puts the canonical JSON manifest digest in the attested user data.
  const manifestDigest = asBytes(attestation.get("user_data"));
  if (!bytesEqual(manifestDigest, expected)) {
    throw new DecryptionServiceError("BootProofUnverified");
  }

  const attestedPublicKey = asBytes(attestation.get("public_key"));
  if (attestedPublicKey.length !== QOS_P256_PUBLIC_LEN) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const appPublicKey = decodeFixedLowerHex(input.ephemeralPublicKey, QOS_P256_PUBLIC_LEN);
  const bootPublicKey = decodeFixedLowerHex(
    input.bootProof.ephemeralPublicKeyHex,
    QOS_P256_PUBLIC_LEN,
  );
  if (!bytesEqual(appPublicKey, bootPublicKey) || !bytesEqual(bootPublicKey, attestedPublicKey)) {
    throw new DecryptionServiceError("BootProofUnverified");
  }

  const pcrs = attestation.get("pcrs");
  if (!(pcrs instanceof Map)) throw new DecryptionServiceError("BootProofUnverified");
  for (const index of [0, 1, 2, 3] as const) {
    const expectedPcr = decodeFixedLowerHex(input.expectedPcrs[index], SHA384_LEN);
    if (!bytesEqual(expectedPcr, getPcrFromMap(pcrs, index))) {
      throw new DecryptionServiceError("BootProofUnverified");
    }
  }

  const expectedLivePcr = computeQosLiveManifestCommitmentPcr(manifestDigest, attestedPublicKey);
  if (!bytesEqual(expectedLivePcr, getPcrFromMap(pcrs, 17))) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
}

function getPcrFromMap(pcrs: Map<unknown, unknown>, index: number): Uint8Array {
  // NSM keys the PCR map by CBOR unsigned integer, so the lookup is by number.
  // A text-keyed map is outside the format and is rejected here.
  const bytes = asBytes(pcrs.get(index));
  if (bytes.length !== SHA384_LEN) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  return bytes;
}

function decodeFixedLowerHex(value: string, length: number): Uint8Array {
  const bytes = decodeLowerHex(value);
  if (bytes.length !== length) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  return bytes;
}

export function decodeBase64(value: string): Uint8Array {
  if (typeof value !== "string" || value.length === 0 || !STANDARD_BASE64_RE.test(value)) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  let binary: string;
  try {
    binary = atob(value);
  } catch {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function asBytes(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) return value;
  throw new DecryptionServiceError("BootProofUnverified");
}
