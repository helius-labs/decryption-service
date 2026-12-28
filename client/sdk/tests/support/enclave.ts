import { sha256 } from "@noble/hashes/sha2";

import { openFrame, sealFrame } from "../../src/crypto/frame.js";
import { decryptUtxo, UserSeed } from "../../src/crypto/user-keys.js";
import { TVC_APP_PROOF_SCHEME } from "../../src/wire/constants.js";
import { canonicalizeJsonValue, decodeLowerHex, encodeLowerHex } from "../../src/wire/encoding.js";
import {
  resultDigest,
  SERVICE_PROOF_TYPE,
  serviceRequestDigest,
  type ServiceRequest,
  type ServiceResult,
} from "../../src/wire/protocol.js";
import { signP256Message } from "./p256.js";

const te = new TextEncoder();
const SEED_VERSION = 1;
const OPERATION_KINDS = {
  EncryptionKeys: "ServiceEncryptionKeys",
  Decrypt: "ServiceDecrypt",
  Export: "ServiceExport",
} as const;

/** The user seed the test enclave derives for a base58 address. */
export function testUserSeed(address: string): UserSeed {
  return UserSeed.fromBytes(SEED_VERSION, sha256(te.encode(`user-seed/${address}`)));
}

/** The request inside an encrypted request body. */
export function openRequest(body: unknown, requestSecretKey: Uint8Array): ServiceRequest {
  const { ciphertext } = JSON.parse(String(body)) as { ciphertext: string };
  return JSON.parse(
    new TextDecoder().decode(openFrame("request", requestSecretKey, decodeLowerHex(ciphertext))),
  ) as ServiceRequest;
}

/** What the enclave answers, with a salt that is fixed instead of random. */
export function resultOf({ operation }: ServiceRequest): ServiceResult {
  switch (operation.type) {
    case "EncryptionKeys": {
      const salt = new Uint8Array(16).fill(0x5a);
      salt[0] = SEED_VERSION;
      return {
        type: "EncryptionKeys",
        salt: encodeLowerHex(salt),
        keys: operation.recipients.map(({ address, tag }) => ({
          utxo_key: encodeLowerHex(testUserSeed(address).utxoKey(decodeLowerHex(tag), salt)),
          nullifier_public_key: "22".repeat(32),
        })),
      };
    }
    case "Decrypt": {
      const seed = testUserSeed(operation.grant?.owner ?? operation.signer);
      return {
        type: "Decrypt",
        nullifier_secrets: [
          { seed_version: SEED_VERSION, nullifier_secret: encodeLowerHex(seed.nullifierSecret().nullifierSecret) },
        ],
        plaintexts: operation.items.map((item) => {
          const salt = decodeLowerHex(item.salt);
          if (salt[0] !== SEED_VERSION) return "";
          const utxoKey = seed.utxoKey(decodeLowerHex(item.tag), salt);
          const slotIndex = Number(item.slot_index);
          return encodeLowerHex(decryptUtxo(decodeLowerHex(item.ciphertext), { utxoKey, salt, slotIndex }));
        }),
      };
    }
    case "Export":
      return {
        type: "Export",
        user_seeds: [
          { seed_version: SEED_VERSION, user_seed: encodeLowerHex(testUserSeed(operation.owner).toBytes()) },
        ],
      };
  }
}

/**
 * What a replica answers to one request body: its result (or `result`) sealed to the request's
 * response key (or to `sealTo`), under an App Proof for that request.
 */
export function enclaveReply(
  body: unknown,
  replica: {
    readonly requestSecretKey: Uint8Array;
    readonly ephemeralPublicKey: string;
    readonly ephemeralSigningSecret: Uint8Array;
    readonly bootProof: unknown;
    readonly sealTo?: Uint8Array;
    readonly result?: unknown;
  },
): { readonly request: ServiceRequest; readonly sealed: Uint8Array; readonly response: Response } {
  const request = openRequest(body, replica.requestSecretKey);
  const sealed = sealFrame(
    "response",
    replica.sealTo ?? decodeLowerHex(request.client_response_public_key),
    te.encode(canonicalizeJsonValue(replica.result ?? resultOf(request))),
  );
  const proofPayload = canonicalizeJsonValue({
    type: SERVICE_PROOF_TYPE,
    request_digest: encodeLowerHex(serviceRequestDigest(request)),
    result_digest: encodeLowerHex(resultDigest(sealed)),
    operation: OPERATION_KINDS[request.operation.type],
    timestampMs: "1750000000000",
  });
  const response = Response.json({
    response: {
      encrypted_result: encodeLowerHex(sealed),
      tvc_app_proof: {
        scheme: TVC_APP_PROOF_SCHEME,
        public_key: replica.ephemeralPublicKey,
        proof_payload: proofPayload,
        signature: encodeLowerHex(signP256Message(replica.ephemeralSigningSecret, te.encode(proofPayload))),
      },
    },
    bootProof: replica.bootProof,
  });
  return { request, sealed, response };
}
