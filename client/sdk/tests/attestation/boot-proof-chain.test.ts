// Covers INV-15 (pinned AWS Nitro root, X.509 validity windows, CA and path constraints).
// Nothing is mocked: a synthetic attestation is well-formed but not chained to the
// pinned AWS Nitro root, so accepting it would mean the chain check is not load-bearing.
import {
  BasicConstraintsExtension,
  ExtendedKeyUsage,
  ExtendedKeyUsageExtension,
  Extension,
  KeyUsageFlags,
  KeyUsagesExtension,
  X509CertificateGenerator,
  type X509Certificate,
} from "@peculiar/x509";
import { describe, expect, it } from "vitest";
import { verifyBootProof } from "../../src/attestation/boot-proof.js";
import {
  assertCertValidAt,
  assertChainConstraints,
  encodeCoseSign1SigStructure,
  verifyCoseSign1Es384,
} from "../../src/attestation/turnkey.js";
import {
  EPHEMERAL_PUBLIC_KEY_HEX,
  bootProof,
  EXPECTED_PCRS,
  MANIFEST_DIGEST,
  NOW_MS,
} from "./boot-proof.testkit.js";
import { encodeLowerHex } from "../../src/wire/encoding.js";

const START_MS = Date.UTC(2025, 0, 1, 0, 0, 0);
const END_MS = Date.UTC(2025, 0, 1, 3, 0, 0);

async function generateTestCert(options: {
  ca?: boolean;
  pathLength?: number;
  keyUsages?: KeyUsageFlags;
  extensions?: Extension[];
  curve?: string;
  hash?: string;
} = {}): Promise<{ cert: X509Certificate; keys: CryptoKeyPair }> {
  const keys = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: options.curve ?? "P-384" },
    true,
    ["sign", "verify"],
  );
  const extensions = [...(options.extensions ?? [])];
  if (options.ca !== undefined) {
    extensions.push(new BasicConstraintsExtension(options.ca, options.pathLength, true));
  }
  if (options.keyUsages !== undefined) {
    extensions.push(new KeyUsagesExtension(options.keyUsages, true));
  }
  const cert = await X509CertificateGenerator.createSelfSigned({
    name: "CN=test",
    keys,
    signingAlgorithm: { name: "ECDSA", hash: options.hash ?? "SHA-384" },
    notBefore: new Date(START_MS),
    notAfter: new Date(END_MS),
    extensions,
  });
  return { cert, keys };
}

describe("Boot Proof AWS Nitro chain", () => {
  it("fails closed on an attestation that is not chained to the pinned AWS root", async () => {
    await expect(
      verifyBootProof({
        ephemeralPublicKey: EPHEMERAL_PUBLIC_KEY_HEX,
        bootProof: bootProof(),
        expectedManifestSha256: encodeLowerHex(MANIFEST_DIGEST),
        expectedPcrs: EXPECTED_PCRS,
        nowMs: NOW_MS,
      }),
    ).rejects.toMatchObject({
      code: "BootProofUnverified",
      message: "BootProofUnverified: aws-chain",
    });
  });

  it("enforces X.509 validity windows and intermediate CA constraints", async () => {
    const { cert: leaf } = await generateTestCert({ ca: false, keyUsages: KeyUsageFlags.digitalSignature });
    expect(() => assertCertValidAt(leaf, START_MS)).not.toThrow();
    expect(() => assertCertValidAt(leaf, END_MS)).not.toThrow();
    expect(() => assertCertValidAt(leaf, START_MS - 1)).toThrow();
    expect(() => assertCertValidAt(leaf, END_MS + 1)).toThrow();
    expect(() => assertCertValidAt(leaf, START_MS, true)).toThrow();

    const { cert: ca } = await generateTestCert({
      ca: true,
      keyUsages: KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign,
    });
    expect(() => assertCertValidAt(ca, START_MS, true)).not.toThrow();
    expect(() => assertCertValidAt(ca, END_MS + 1, true)).toThrow();

    const { cert: noCertSignCa } = await generateTestCert({
      ca: true,
      keyUsages: KeyUsageFlags.digitalSignature,
    });
    expect(() => assertCertValidAt(noCertSignCa, START_MS, true)).toThrow();
  });

  it("enforces pathLenConstraint, critical extensions, key usage, and ECDSA P-384 along the chain", async () => {
    const { cert: leaf } = await generateTestCert({ ca: false });
    const { cert: ca } = await generateTestCert({ ca: true });
    const { cert: caPath0 } = await generateTestCert({ ca: true, pathLength: 0 });
    const { cert: caPath1 } = await generateTestCert({ ca: true, pathLength: 1 });
    expect(() => assertChainConstraints([leaf, caPath0, caPath1, ca])).not.toThrow();
    expect(() => assertChainConstraints([leaf, ca, caPath0, ca])).toThrow("pathLenConstraint");
    expect(() => assertChainConstraints([ca, ca])).toThrow("leaf");

    const { cert: unknownCritical } = await generateTestCert({
      extensions: [new Extension("1.2.3.4", true, new Uint8Array([0x05, 0x00]))],
    });
    expect(() => assertChainConstraints([unknownCritical, ca])).toThrow("critical");
    const { cert: unknownOptional } = await generateTestCert({
      extensions: [new Extension("1.2.3.4", false, new Uint8Array([0x05, 0x00]))],
    });
    expect(() => assertChainConstraints([unknownOptional, ca])).not.toThrow();

    const { cert: clientOnly } = await generateTestCert({
      extensions: [new ExtendedKeyUsageExtension([ExtendedKeyUsage.clientAuth])],
    });
    expect(() => assertChainConstraints([clientOnly, ca])).toThrow("serverAuth");
    const { cert: server } = await generateTestCert({
      extensions: [new ExtendedKeyUsageExtension([ExtendedKeyUsage.serverAuth], true)],
    });
    expect(() => assertChainConstraints([server, ca])).not.toThrow();

    const { cert: p256 } = await generateTestCert({ curve: "P-256" });
    expect(() => assertChainConstraints([p256, ca])).toThrow("P-384");
    const { cert: sha256Signed } = await generateTestCert({ hash: "SHA-256" });
    expect(() => assertChainConstraints([sha256Signed, ca])).toThrow("SHA-384");
  });

  it("verifies COSE_Sign1 ES384 signatures against the leaf key", async () => {
    const { cert, keys } = await generateTestCert();
    const protectedHeaders = new Uint8Array([0xa1, 0x01, 0x38, 0x22]); // {1: -35} (ES384)
    const payload = new Uint8Array(300).fill(0xab);
    const signature = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: { name: "SHA-384" } },
        keys.privateKey,
        encodeCoseSign1SigStructure(protectedHeaders, payload),
      ),
    );
    await expect(
      verifyCoseSign1Es384({ protectedHeaders, payload, signature }, cert),
    ).resolves.toBeUndefined();

    const tamperedPayload = new Uint8Array(payload);
    tamperedPayload[0] = (tamperedPayload[0] ?? 0) ^ 0x01;
    await expect(
      verifyCoseSign1Es384({ protectedHeaders, payload: tamperedPayload, signature }, cert),
    ).rejects.toThrow("COSE_Sign1 ES384 verification failed");

    await expect(
      verifyCoseSign1Es384({ protectedHeaders, payload, signature: signature.slice(0, 64) }, cert),
    ).rejects.toThrow("96 bytes");
  });
});
