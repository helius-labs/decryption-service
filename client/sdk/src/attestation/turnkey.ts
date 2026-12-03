// AWS Nitro COSE_Sign1 ES384 and X.509 chain verification against the pinned AWS root.
// `boot-proof.ts` pins the replica key, PCR0–3, PCR17, and the manifest digest.

import { sha256 } from "@noble/hashes/sha256";
import {
  BasicConstraintsExtension,
  cryptoProvider,
  ExtendedKeyUsage,
  ExtendedKeyUsageExtension,
  KeyUsageFlags,
  KeyUsagesExtension,
  X509Certificate,
  X509ChainBuilder,
} from "@peculiar/x509";
import { encode as encodeCbor } from "cborg";
import { encodeLowerHex } from "../wire/encoding.js";

const ES384_RAW_SIGNATURE_LEN = 96;
/** basicConstraints, keyUsage, extKeyUsage: the only extensions this verifier processes. */
const PROCESSED_EXTENSIONS = new Set(["2.5.29.19", "2.5.29.15", "2.5.29.37"]);

function ensureWebCrypto(): Crypto {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto API is not available in this environment");
  }
  cryptoProvider.set(globalThis.crypto);
  return globalThis.crypto;
}

/** Encodes RFC 8152 COSE_Sign1 Sig_structure = ["Signature1", protected, b"", payload]. */
export function encodeCoseSign1SigStructure(
  protectedHeaders: Uint8Array,
  payload: Uint8Array,
): Uint8Array<ArrayBuffer> {
  return new Uint8Array(
    encodeCbor(["Signature1", protectedHeaders, new Uint8Array(0), payload]),
  );
}

/** Verifies a Nitro COSE_Sign1 ES384 signature against the leaf certificate's P-384 key. */
export async function verifyCoseSign1Es384(
  coseSign1: CoseSign1,
  leafCert: X509Certificate,
): Promise<void> {
  if (coseSign1.signature.length !== ES384_RAW_SIGNATURE_LEN) {
    throw new Error("COSE_Sign1 ES384 signature must be 96 bytes");
  }
  const webCrypto = ensureWebCrypto();
  const publicKey = await webCrypto.subtle.importKey(
    "spki",
    leafCert.publicKey.rawData,
    { name: "ECDSA", namedCurve: "P-384" },
    false,
    ["verify"],
  );
  const valid = await webCrypto.subtle.verify(
    { name: "ECDSA", hash: { name: "SHA-384" } },
    publicKey,
    new Uint8Array(coseSign1.signature),
    encodeCoseSign1SigStructure(coseSign1.protectedHeaders, coseSign1.payload),
  );
  if (!valid) {
    throw new Error("COSE_Sign1 ES384 verification failed");
  }
}

const AWS_NITRO_ROOT_CERT_SHA256 =
  "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";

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
if (encodeLowerHex(sha256(new Uint8Array(AWS_NITRO_ROOT_CERT.rawData))) !== AWS_NITRO_ROOT_CERT_SHA256) {
  throw new Error("pinned AWS Nitro root fingerprint mismatch");
}
export const AWS_NITRO_ROOT_VALIDITY_MS = {
  notBefore: BigInt(AWS_NITRO_ROOT_CERT.notBefore.getTime()),
  notAfter: BigInt(AWS_NITRO_ROOT_CERT.notAfter.getTime()),
} as const;

export type CoseSign1 = {
  readonly protectedHeaders: Uint8Array;
  readonly payload: Uint8Array;
  readonly signature: Uint8Array;
};

export type BootProofWire = {
  readonly awsAttestationDocB64: string;
  readonly ephemeralPublicKeyHex: string;
  readonly qosManifestEnvelopeB64: string;
};

/**
 * Path constraints over a built chain, leaf first: a non-CA leaf, each issuer's
 * `pathLenConstraint`, no unprocessed critical extension, and `serverAuth` in any
 * extended key usage, as webpki enforces for the Rust client.
 */
export function assertChainConstraints(chain: readonly X509Certificate[]): void {
  chain.forEach((cert, depth) => {
    const basicConstraints = cert.getExtension(BasicConstraintsExtension);
    if (depth === 0 && basicConstraints?.ca) {
      throw new Error("CA certificate used as the attestation leaf");
    }
    // `depth - 1` intermediate CAs sit between this issuer and the leaf.
    if (basicConstraints?.pathLength !== undefined && basicConstraints.pathLength < depth - 1) {
      throw new Error("pathLenConstraint violated");
    }
    if (cert.extensions.some((ext) => ext.critical && !PROCESSED_EXTENSIONS.has(ext.type))) {
      throw new Error("unsupported critical certificate extension");
    }
    const signature = cert.signatureAlgorithm as { name?: string; hash?: { name?: string } };
    const key = cert.publicKey.algorithm as { name?: string; namedCurve?: string };
    if (signature.name !== "ECDSA" || signature.hash?.name !== "SHA-384" ||
        key.name !== "ECDSA" || key.namedCurve !== "P-384") {
      throw new Error("certificate is not ECDSA P-384 with SHA-384");
    }
    const extendedKeyUsage = cert.getExtension(ExtendedKeyUsageExtension);
    if (extendedKeyUsage && !extendedKeyUsage.usages.includes(ExtendedKeyUsage.serverAuth)) {
      throw new Error("certificate extended key usage excludes serverAuth");
    }
  });
}

async function verifyAwsCertificateChain(
  intermediates: readonly X509Certificate[],
  leaf: X509Certificate,
): Promise<void> {
  ensureWebCrypto();
  // The builder links a certificate to an issuer only when the issuer's subject
  // matches and its key verifies the signature, and it stops at a self-signed one.
  const chain = await new X509ChainBuilder({
    certificates: [AWS_NITRO_ROOT_CERT, ...intermediates],
  }).build(leaf);
  if (chain.length !== intermediates.length + 2 || chain.at(-1) !== AWS_NITRO_ROOT_CERT) {
    throw new Error("certificate chain does not use every intermediate up to the pinned AWS Nitro root");
  }
  assertChainConstraints(chain);
}

export async function verifyTurnkeyAwsAttestation(
  coseSign1: CoseSign1,
  certificate: Uint8Array,
  cabundle: Uint8Array[],
  timestampMs: number,
  attestationTimestampMs: number,
): Promise<void> {
  // Enclaves outlive the 3-hour Nitro leaf certificate, so the verifier clock applies
  // only to the pinned root; the leaf and intermediates are checked at the attestation time.
  assertCertValidAt(AWS_NITRO_ROOT_CERT, attestationTimestampMs);
  assertCertValidAt(AWS_NITRO_ROOT_CERT, timestampMs);
  const leaf = new X509Certificate(new Uint8Array(certificate));
  assertCertValidAt(leaf, attestationTimestampMs);
  // cabundle[0] is an untrusted copy of the root; the pinned root replaces it.
  const intermediates = cabundle.slice(1).map((der) => {
    const cert = new X509Certificate(new Uint8Array(der));
    assertCertValidAt(cert, attestationTimestampMs, true);
    return cert;
  });
  await verifyCoseSign1Es384(coseSign1, leaf);
  await verifyAwsCertificateChain(intermediates, leaf);
}

/** Enforces X.509 validity at `timestampMs` and, for an issuer, `CA:true` with `keyCertSign` when key usage is present. */
export function assertCertValidAt(cert: X509Certificate, timestampMs: number, requireCa = false): void {
  if (timestampMs < cert.notBefore.getTime() || timestampMs > cert.notAfter.getTime()) {
    throw new Error("certificate outside validity window");
  }
  if (requireCa) {
    if (!cert.getExtension(BasicConstraintsExtension)?.ca) {
      throw new Error("intermediate certificate is not a CA");
    }
    const keyUsage = cert.getExtension(KeyUsagesExtension);
    if (keyUsage && (keyUsage.usages & KeyUsageFlags.keyCertSign) === 0) {
      throw new Error("intermediate certificate lacks keyCertSign");
    }
  }
}
