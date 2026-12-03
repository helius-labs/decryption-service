// Synthetic AWS Nitro attestation builders shared by the Boot Proof tests.
// Excluded from the published build; imported only by *.test.ts.
import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
import { encode as encodeCbor } from "cborg";
import { TVC_APP_PROOF_SCHEME } from "../../src/wire/constants.js";
import { canonicalizeJsonValue, encodeLowerHex } from "../../src/wire/encoding.js";
import type { CborValue } from "../../src/attestation/cbor.js";
import type { BootProofWire } from "../../src/attestation/turnkey.js";
import { computeQosLiveManifestCommitmentPcr } from "../../src/attestation/boot-proof.js";
import { signP256Message } from "../support/p256.js";

export const NOW_MS = 1_750_000_000_000n;
const ATTESTATION_TIMESTAMP = 1_749_999_990_000;

export function label(text: string): Uint8Array {
  return sha256(new TextEncoder().encode(text));
}

export function pcr(fill: number): Uint8Array {
  return new Uint8Array(48).fill(fill);
}

export const EXPECTED_PCRS = {
  0: encodeLowerHex(pcr(0x44)),
  1: encodeLowerHex(pcr(0x55)),
  2: encodeLowerHex(pcr(0x66)),
  3: encodeLowerHex(pcr(0x77)),
} as const;

export const MANIFEST_DIGEST = label("boot-proof-manifest");
const ENCRYPTION_SECRET = label("boot-proof-encryption");
const SIGNING_SECRET = label("boot-proof-signing");
const EPHEMERAL_PUBLIC_KEY = Uint8Array.from([
  ...p256.getPublicKey(ENCRYPTION_SECRET, false),
  ...p256.getPublicKey(SIGNING_SECRET, false),
]);

export type AttestationOverrides = {
  entries?: Record<string, CborValue>;
  pcrOverrides?: Record<number, Uint8Array>;
  pcrCount?: number;
  coseLength?: number;
  protectedHeaders?: Uint8Array;
};

function attestationPcrs(overrides: AttestationOverrides): Map<string | number, CborValue> {
  const identity: Record<number, Uint8Array> = { 0: pcr(0x44), 1: pcr(0x55), 2: pcr(0x66), 3: pcr(0x77) };
  const live = computeQosLiveManifestCommitmentPcr(MANIFEST_DIGEST, EPHEMERAL_PUBLIC_KEY);
  const pcrs = new Map<string | number, CborValue>();
  for (let index = 0; index < (overrides.pcrCount ?? 32); index += 1) {
    pcrs.set(index, overrides.pcrOverrides?.[index] ?? identity[index] ?? (index === 17 ? live : pcr(0)));
  }
  return pcrs;
}

export function bootProof(overrides: AttestationOverrides = {}): BootProofWire {
  const payload = new Map<string | number, CborValue>([
    ["module_id", "i-0000000000000000-enc0000000000000000"],
    ["digest", "SHA384"],
    ["timestamp", ATTESTATION_TIMESTAMP],
    ["pcrs", attestationPcrs(overrides)],
    ["certificate", label("leaf-certificate")],
    ["cabundle", [label("root-certificate")]],
    ["public_key", EPHEMERAL_PUBLIC_KEY],
    ["user_data", MANIFEST_DIGEST],
    ["nonce", null],
  ]);
  for (const [key, value] of Object.entries(overrides.entries ?? {})) payload.set(key, value);

  const cose: CborValue[] = [
    overrides.protectedHeaders ?? Uint8Array.from([0xa1, 0x01, 0x38, 0x22]),
    new Map(),
    encodeCbor(payload),
    new Uint8Array(96).fill(0x11),
  ];
  return {
    awsAttestationDocB64: Buffer.from(
      encodeCbor(cose.slice(0, overrides.coseLength ?? 4)),
    ).toString("base64"),
    ephemeralPublicKeyHex: encodeLowerHex(EPHEMERAL_PUBLIC_KEY),
    qosManifestEnvelopeB64: "unused",
  };
}

export function appProof(): {
  readonly scheme: string;
  readonly publicKey: string;
  readonly proofPayload: string;
  readonly signature: string;
} {
  const proofPayload = canonicalizeJsonValue({
    type: "spr.decryption_service.v1",
    version: 1,
    challenge: encodeLowerHex(label("challenge")),
  });
  return {
    scheme: TVC_APP_PROOF_SCHEME,
    publicKey: encodeLowerHex(EPHEMERAL_PUBLIC_KEY),
    proofPayload,
    signature: encodeLowerHex(
      signP256Message(SIGNING_SECRET, new TextEncoder().encode(proofPayload)),
    ),
  };
}
