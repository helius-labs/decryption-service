import { verifyWithQosPolicy } from "@turnkey/crypto";

import type { TVC_APP_PROOF_SCHEME } from "../wire/constants.js";
import { assertExactObjectKeys } from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import type { NetworkTrust } from "../wire/trust.js";
import { approvedManifest, isCanonicalBase64 } from "./manifest.js";

export type BootProofWire = {
  readonly awsAttestationDocB64: string;
  readonly ephemeralPublicKeyHex: string;
  readonly qosManifestEnvelopeB64: string;
};

export type AppProofWire = {
  readonly scheme: typeof TVC_APP_PROOF_SCHEME;
  readonly public_key: string;
  readonly proof_payload: string;
  readonly signature: string;
};

/**
 * A reply's `bootProof`, with the Rust client's codes: an absent or null proof is
 * `BootProofUnverified`, an unknown field `UnknownJsonField`, any other shape error
 * `InvalidCanonicalJson`, and base64 that is not canonical `BootProofUnverified`.
 */
export function parseBootProof(value: unknown): BootProofWire {
  if (value === undefined || value === null) throw new DecryptionServiceError("BootProofUnverified");
  assertExactObjectKeys(
    value,
    ["awsAttestationDocB64", "ephemeralPublicKeyHex", "qosManifestEnvelopeB64"],
    "InvalidCanonicalJson",
  );
  const proof = value as BootProofWire;
  if (Object.values(proof).some((field) => typeof field !== "string")) {
    throw new DecryptionServiceError("InvalidCanonicalJson");
  }
  if (!isCanonicalBase64(proof.awsAttestationDocB64) || !isCanonicalBase64(proof.qosManifestEnvelopeB64)) {
    throw new DecryptionServiceError("BootProofUnverified");
  }
  return proof;
}

type TurnkeyBootProof = Parameters<typeof verifyWithQosPolicy>[1];

/**
 * Accepts a replica's Boot Proof for the key that signed `appProof`: the pinned manifest set
 * approved its manifest, and Turnkey's verifier accepts the Nitro attestation for that manifest
 * hash, the manifest's PCR0-3, PCR17, and the App Proof key. Every failure is `BootProofUnverified`.
 */
export async function verifyBootProof(
  appProof: AppProofWire,
  bootProof: BootProofWire,
  trust: NetworkTrust,
): Promise<void> {
  try {
    const policy = approvedManifest(bootProof.qosManifestEnvelopeB64, trust);
    await verifyWithQosPolicy(
      {
        scheme: appProof.scheme,
        publicKey: appProof.public_key,
        proofPayload: appProof.proof_payload,
        signature: appProof.signature,
      },
      // Turnkey's Boot Proof type has more fields than a reply carries; its verifier reads these two.
      {
        awsAttestationDocB64: bootProof.awsAttestationDocB64,
        ephemeralPublicKeyHex: bootProof.ephemeralPublicKeyHex,
      } as TurnkeyBootProof,
      policy,
    );
  } catch {
    throw new DecryptionServiceError("BootProofUnverified");
  }
}
