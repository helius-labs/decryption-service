// COSE_Sign1 ES384 verification uses WebCrypto natively here (bypassing
// `@turnkey/crypto`'s `verifyCoseSign1Sig`, whose `cbor-js` CJS default import
// breaks under native Node ESM), while the Nitro X.509 certificate chain uses
// Turnkey's `verifyCertificateChain`. boot-proof.ts still pins the replica key,
// PCR0–3, PCR17, and the manifest digest. Turnkey's `verify` does not, and it
// also requires a `timestampMs` field our proofs do not carry.

import {
  BasicConstraintsExtension,
  KeyUsageFlags,
  KeyUsagesExtension,
  X509Certificate,
} from "@peculiar/x509";
import { quorumKeyEncrypt, verifyCertificateChain } from "@turnkey/crypto";
import type { v1AppProof, v1BootProof } from "@turnkey/sdk-types";

const ES384_RAW_SIGNATURE_LEN = 96;
const COSE_SIGN1_CONTEXT_CBOR = new Uint8Array([
  0x84, // array(4)
  0x6a, // text(10) "Signature1"
  0x53, 0x69, 0x67, 0x6e, 0x61, 0x74, 0x75, 0x72, 0x65, 0x31,
]);
const CBOR_EMPTY_BSTR = 0x40;

function encodeCborBstrHeader(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 0 || length > 0xffff_ffff) {
    throw new Error("CBOR byte string length out of range");
  }
  if (length < 24) {
    return new Uint8Array([0x40 | length]);
  }
  if (length <= 0xff) {
    return new Uint8Array([0x58, length]);
  }
  if (length <= 0xffff) {
    return new Uint8Array([0x59, (length >>> 8) & 0xff, length & 0xff]);
  }
  return new Uint8Array([
    0x5a,
    (length >>> 24) & 0xff,
    (length >>> 16) & 0xff,
    (length >>> 8) & 0xff,
    length & 0xff,
  ]);
}

/** Encodes RFC 8152 COSE_Sign1 Sig_structure = ["Signature1", protected, b"", payload]. */
export function encodeCoseSign1SigStructure(
  protectedHeaders: Uint8Array,
  payload: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const protHdr = encodeCborBstrHeader(protectedHeaders.length);
  const payloadHdr = encodeCborBstrHeader(payload.length);
  const total =
    COSE_SIGN1_CONTEXT_CBOR.length +
    protHdr.length +
    protectedHeaders.length +
    1 +
    payloadHdr.length +
    payload.length;
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  out.set(COSE_SIGN1_CONTEXT_CBOR, offset);
  offset += COSE_SIGN1_CONTEXT_CBOR.length;
  out.set(protHdr, offset);
  offset += protHdr.length;
  out.set(protectedHeaders, offset);
  offset += protectedHeaders.length;
  out[offset++] = CBOR_EMPTY_BSTR;
  out.set(payloadHdr, offset);
  offset += payloadHdr.length;
  out.set(payload, offset);
  return out;
}

/**
 * Verifies a Nitro COSE_Sign1 ES384 signature directly with WebCrypto rather
 * than `@turnkey/crypto`'s `verifyCoseSign1Sig`, whose `import * as CBOR from
 * "cbor-js"` breaks under native Node ESM.
 */
export async function verifyCoseSign1Es384(
  coseSign1: CoseSign1,
  leafCertDer: Uint8Array,
): Promise<void> {
  if (coseSign1.signature.length !== ES384_RAW_SIGNATURE_LEN) {
    throw new Error("COSE_Sign1 ES384 signature must be 96 bytes");
  }
  const leafCert = new X509Certificate(new Uint8Array(leafCertDer));
  const publicKey = await globalThis.crypto.subtle.importKey(
    "spki",
    leafCert.publicKey.rawData,
    { name: "ECDSA", namedCurve: "P-384" },
    false,
    ["verify"],
  );
  const tbs = encodeCoseSign1SigStructure(coseSign1.protectedHeaders, coseSign1.payload);
  const signature = new Uint8Array(new ArrayBuffer(coseSign1.signature.length));
  signature.set(coseSign1.signature);
  const valid = await globalThis.crypto.subtle.verify(
    { name: "ECDSA", hash: { name: "SHA-384" } },
    publicKey,
    signature,
    tbs,
  );
  if (!valid) {
    throw new Error("COSE_Sign1 ES384 verification failed");
  }
}

const AWS_NITRO_ROOT_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIICETCCAZagAwIBAgIRAPkxdWgbkK/hHUbMtOTn+FYwCgYIKoZIzj0EAwMwSTEL
MAkGA1UEBhMCVVMxDzANBgNVBAoMBkFtYXpvbjEMMAoGA1UECwwDQVdTMRswGQYD
VQQDDBJhd3Mubml0cm8tZW5jbGF2ZXMwHhcNMTkxMDI4MTMyODA1WhcNNDkxMDI4
MTQyODA1WjBJMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGQW1hem9uMQwwCgYDVQQL
DANBV1MxGzAZBgNVBAMMEmF3cy5uaXRyby1lbmNsYXZlczB2MBAGByqGSM49AgEG
BSuBBAAiA2IABPwCVOumCMHzaHDimtqQvkY4MpJzbolL//Zy2YlES1BR5TSksfbb
48C8WBoyt7F2Bw7eEtaaP+ohG2bnUs990d0JX28TcPQXCEPZ3BABIeTPYwEoCWZE
h8l5YoQwTcU/9KNCMEAwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUkCW1DdkF
R+eWw5b6cp3PmanfS5YwDgYDVR0PAQH/BAQDAgGGMAoGCCqGSM49BAMDA2kAMGYC
MQCjfy+Rocm9Xue4YnwWmNJVA44fA0P5W2OpYow9OYCVRaEevL8uO1XYru5xtMPW
rfMCMQCi85sWBbJwKKXdS6BptQFuZbT73o/gBh1qUxl/nNr12UO8Yfwr6wPLb+6N
IwLz3/Y=
-----END CERTIFICATE-----`;

const AWS_NITRO_ROOT_CERT = new X509Certificate(AWS_NITRO_ROOT_CERT_PEM);
const AWS_NITRO_ROOT_NOT_BEFORE_MS = BigInt(AWS_NITRO_ROOT_CERT.notBefore.getTime());
const AWS_NITRO_ROOT_NOT_AFTER_MS = BigInt(AWS_NITRO_ROOT_CERT.notAfter.getTime());

export function awsNitroRootValidityBoundsMs(): {
  readonly notBeforeMs: bigint;
  readonly notAfterMs: bigint;
} {
  return {
    notBeforeMs: AWS_NITRO_ROOT_NOT_BEFORE_MS,
    notAfterMs: AWS_NITRO_ROOT_NOT_AFTER_MS,
  };
}

export type CoseSign1 = {
  readonly protectedHeaders: Uint8Array;
  readonly payload: Uint8Array;
  readonly signature: Uint8Array;
};

export type TurnkeyAppProofWire = v1AppProof;
export type TurnkeyBootProofWire = v1BootProof;

/** QOS envelope for a shared quorum encryption key. Any replica can open it. */
export function encryptToQuorumKey(
  receiverEncryptionSec1: Uint8Array,
  plaintext: Uint8Array,
): Promise<Uint8Array> {
  return quorumKeyEncrypt(receiverEncryptionSec1, plaintext);
}

export async function verifyTurnkeyAwsAttestation(
  coseSign1: CoseSign1,
  certificate: Uint8Array,
  cabundle: Uint8Array[],
  timestampMs: number,
  attestationTimestampMs: number = timestampMs,
): Promise<void> {
  assertCertValidAt(AWS_NITRO_ROOT_CERT, attestationTimestampMs, true);
  assertCertValidAt(certificate, attestationTimestampMs, false);
  // cabundle[0] is an untrusted copy of the root; verifyCertificateChain discards it
  // and substitutes AWS_NITRO_ROOT_CERT_PEM, so check only intermediates here.
  for (const intermediate of cabundle.slice(1)) {
    assertCertValidAt(intermediate, attestationTimestampMs, true);
  }
  await verifyCoseSign1Es384(coseSign1, certificate);
  await verifyCertificateChain(cabundle, AWS_NITRO_ROOT_CERT_PEM, certificate, timestampMs);
}

/** Enforces X.509 validity at `timestampMs` and, for CA certs, CA constraints. */
export function assertCertValidAt(
  certOrDer: X509Certificate | Uint8Array,
  timestampMs: number,
  requireCa = false,
): void {
  if (!Number.isSafeInteger(timestampMs) || timestampMs <= 0) {
    throw new Error("invalid certificate check timestamp");
  }
  const cert = certOrDer instanceof X509Certificate
    ? certOrDer
    : new X509Certificate(new Uint8Array(certOrDer));
  const notBeforeMs = cert.notBefore.getTime();
  const notAfterMs = cert.notAfter.getTime();
  if (notBeforeMs > notAfterMs || timestampMs < notBeforeMs || timestampMs > notAfterMs) {
    throw new Error("certificate outside validity window");
  }
  if (requireCa) {
    const basicConstraints = cert.getExtension(BasicConstraintsExtension);
    if (!basicConstraints?.ca) {
      throw new Error("intermediate certificate is not a CA");
    }
    const keyUsage = cert.getExtension(KeyUsagesExtension);
    if (keyUsage && (keyUsage.usages & KeyUsageFlags.keyCertSign) === 0) {
      throw new Error("intermediate certificate lacks keyCertSign");
    }
  }
}
