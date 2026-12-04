import { sha256 } from "@noble/hashes/sha2";

import { verifyBootProof, type AppProofWire, type BootProofWire } from "../attestation/boot-proof.js";
import { encodeLowerHex } from "../wire/encoding.js";
import type { NetworkTrust } from "../wire/trust.js";
import {
  awaitWithSignal,
  createDefaultTransport,
  type DecryptionServiceTransport,
} from "./http.js";

const MAX_VERIFIED_BOOT_CACHE_ENTRIES = 64;
const te = new TextEncoder();

/** Transport, pinned trust, and Boot Proof verification state for one client instance. */
export type DecryptionServiceSession = {
  readonly endpoint: URL;
  /** Sent as `x-api-key`. */
  readonly apiKey: string;
  readonly transport: DecryptionServiceTransport;
  readonly trust: NetworkTrust;
  /** `appProof` must already carry a valid signature under its own key. */
  verifyReplyTrust(appProof: AppProofWire, bootProof: BootProofWire, signal?: AbortSignal): Promise<void>;
};

/**
 * Includes the App Proof's `timestampMs`, the date at which Turnkey's verifier validates the AWS
 * certificate chain. A non-string field is left uncached, so it can never alias a verified proof.
 */
function cacheKey(appProof: AppProofWire, proof: BootProofWire): string | null {
  let timestampMs: unknown;
  try {
    timestampMs = (JSON.parse(appProof.proof_payload) as { timestampMs?: unknown }).timestampMs;
  } catch {
    return null;
  }
  const fields = [
    appProof.public_key,
    timestampMs,
    proof.awsAttestationDocB64,
    proof.ephemeralPublicKeyHex,
    proof.qosManifestEnvelopeB64,
  ];
  if (!fields.every((field) => typeof field === "string")) return null;
  return encodeLowerHex(sha256(te.encode(JSON.stringify(fields))));
}

/** A session that verifies each replica's Boot Proof once per (Boot Proof, ephemeral key, `timestampMs`). */
export function createAttestedSession(config: {
  readonly endpoint: URL;
  readonly apiKey: string;
  readonly trust: NetworkTrust;
  readonly transport?: DecryptionServiceTransport;
}): DecryptionServiceSession {
  const { endpoint, apiKey, trust } = config;
  const verified = new Set<string>();
  return {
    endpoint,
    apiKey,
    trust,
    transport: config.transport ?? createDefaultTransport(),

    async verifyReplyTrust(appProof, bootProof, signal): Promise<void> {
      signal?.throwIfAborted();
      const key = cacheKey(appProof, bootProof);
      if (key !== null && verified.has(key)) return;
      await awaitWithSignal(verifyBootProof(appProof, bootProof, trust), signal);
      if (key === null) return;
      if (verified.size >= MAX_VERIFIED_BOOT_CACHE_ENTRIES) {
        verified.delete(verified.values().next().value!);
      }
      verified.add(key);
    },
  };
}
