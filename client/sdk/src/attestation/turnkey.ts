// AWS Nitro COSE_Sign1 ES384 + X.509 certificate-chain verification using
// WebCrypto and `@peculiar/x509` directly (no `@turnkey/*` runtime dependencies).
// `boot-proof.ts` pins the replica key, PCR0–3, PCR17, and the manifest digest.

import { sha256 } from "@noble/hashes/sha256";
import {
  BasicConstraintsExtension,
  cryptoProvider,
  KeyUsageFlags,
  KeyUsagesExtension,
  X509Certificate,
  X509ChainBuilder,
} from "@peculiar/x509";
import { encode as encodeCbor } from "cborg";
import { bytesEqual, encodeLowerHex } from "../wire/encoding.js";

const ES384_RAW_SIGNATURE_LEN = 96;

function ensureWebCrypto(): Crypto {
  if (typeof globalThis === "undefined" || !globalThis.crypto?.subtle) {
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

/** Verifies a Nitro COSE_Sign1 ES384 signature directly with WebCrypto. */
export async function verifyCoseSign1Es384(
  coseSign1: CoseSign1,
  leafCertOrDer: X509Certificate | Uint8Array,
): Promise<void> {
  if (coseSign1.signature.length !== ES384_RAW_SIGNATURE_LEN) {
    throw new Error("COSE_Sign1 ES384 signature must be 96 bytes");
  }
  const webCrypto = ensureWebCrypto();
  const leafCert = leafCertOrDer instanceof X509Certificate
    ? leafCertOrDer
    : new X509Certificate(new Uint8Array(leafCertOrDer));
  const publicKey = await webCrypto.subtle.importKey(
    "spki",
    leafCert.publicKey.rawData,
    { name: "ECDSA", namedCurve: "P-384" },
    false,
    ["verify"],
  );
  const tbs = encodeCoseSign1SigStructure(coseSign1.protectedHeaders, coseSign1.payload);
  const signature = new Uint8Array(new ArrayBuffer(coseSign1.signature.length));
  signature.set(coseSign1.signature);
  const valid = await webCrypto.subtle.verify(
    { name: "ECDSA", hash: { name: "SHA-384" } },
    publicKey,
    signature,
    tbs,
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
const AWS_NITRO_ROOT_DER = new Uint8Array(AWS_NITRO_ROOT_CERT.rawData);
if (encodeLowerHex(sha256(AWS_NITRO_ROOT_DER)) !== AWS_NITRO_ROOT_CERT_SHA256) {
  throw new Error("pinned AWS Nitro root fingerprint mismatch");
}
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

export type BootProofWire = {
  readonly awsAttestationDocB64: string;
  readonly ephemeralPublicKeyHex: string;
  readonly qosManifestEnvelopeB64: string;
};

async function verifyAwsCertificateChain(
  intermediates: readonly X509Certificate[],
  leaf: X509Certificate,
  nowMs: number,
): Promise<void> {
  ensureWebCrypto();
  const builder = new X509ChainBuilder({
    certificates: [AWS_NITRO_ROOT_CERT, ...intermediates],
  });
  const chain = await builder.build(leaf);
  if (chain.length !== intermediates.length + 2) {
    throw new Error("incomplete X.509 certificate chain");
  }
  const anchor = chain[chain.length - 1];
  if (!anchor || !bytesEqual(new Uint8Array(anchor.rawData), AWS_NITRO_ROOT_DER)) {
    throw new Error("certificate chain did not anchor at pinned AWS Nitro root");
  }
  const checkDate = new Date(nowMs);
  for (let i = 0; i < chain.length; i += 1) {
    const cert = chain[i];
    if (!cert) throw new Error("missing certificate in chain");
    if (i === chain.length - 1) {
      const ok = await cert.verify({ publicKey: cert.publicKey, date: checkDate });
      if (!ok) throw new Error("pinned root failed self-signature verification");
    } else {
      const issuer = chain[i + 1];
      if (!issuer) throw new Error("missing issuer certificate in chain");
      // Leaf and intermediate validity windows were verified at attestationTimestampMs;
      // Nitro attestation leaf certs expire after 3 hours while enclaves are immutable.
      const ok = await cert.verify({
        publicKey: issuer.publicKey,
        signatureOnly: true,
        date: checkDate,
      });
      if (!ok) throw new Error("certificate signature verification failed");
    }
  }
}

export async function verifyTurnkeyAwsAttestation(
  coseSign1: CoseSign1,
  certificate: Uint8Array,
  cabundle: Uint8Array[],
  timestampMs: number,
  attestationTimestampMs: number = timestampMs,
): Promise<void> {
  assertCertValidAt(AWS_NITRO_ROOT_CERT, attestationTimestampMs, true);
  assertCertValidAt(AWS_NITRO_ROOT_CERT, timestampMs, true);
  const leaf = new X509Certificate(new Uint8Array(certificate));
  assertCertValidAt(leaf, attestationTimestampMs, false);
  // cabundle[0] is an untrusted copy of the root; verifyAwsCertificateChain discards it
  // and substitutes AWS_NITRO_ROOT_CERT, so parse and check only intermediates here.
  const intermediates = cabundle.slice(1).map((der) => {
    const cert = new X509Certificate(new Uint8Array(der));
    assertCertValidAt(cert, attestationTimestampMs, true);
    return cert;
  });
  await verifyCoseSign1Es384(coseSign1, leaf);
  await verifyAwsCertificateChain(intermediates, leaf, timestampMs);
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
