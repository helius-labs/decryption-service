import { ViewingKey } from "@heliuslabs/spr/keypair";

import { qosDecrypt, qosEncrypt } from "../../src/crypto/qos.js";
import { API_VERSION, TVC_APP_PROOF_SCHEME } from "../../src/wire/constants.js";
import { canonicalizeJsonValue, decodeLowerHex, encodeLowerHex } from "../../src/wire/encoding.js";
import {
  resultDigest,
  SERVICE_PROOF_TYPE,
  serviceRequestDigest,
  type ServiceRequest,
} from "../../src/wire/protocol.js";
import { signP256Message } from "./p256.js";

const te = new TextEncoder();

/**
 * What a replica answers to one `PublicKeys` request body: the result sealed to
 * the request's response key (or to `sealTo`), under an App Proof for that request.
 */
export function publicKeysReply(
  body: unknown,
  replica: {
    readonly quorumEncryptionSecret: Uint8Array;
    readonly ephemeralPublicKey: string;
    readonly ephemeralSigningSecret: Uint8Array;
    readonly bootProof: unknown;
    readonly sealTo?: Uint8Array;
  },
): { readonly sealed: Uint8Array; readonly response: Response } {
  const { ciphertext } = JSON.parse(String(body)) as { ciphertext: string };
  const request = JSON.parse(
    new TextDecoder().decode(qosDecrypt(replica.quorumEncryptionSecret, decodeLowerHex(ciphertext))),
  ) as ServiceRequest;
  const sealed = qosEncrypt(
    replica.sealTo ?? decodeLowerHex(request.client_response_public_key),
    te.encode(canonicalizeJsonValue({
      type: "PublicKeys",
      viewing_public_key: encodeLowerHex(ViewingKey.generate().publicKey().toBytes()),
      nullifier_public_key: "22".repeat(32),
    })),
  );
  const proofPayload = canonicalizeJsonValue({
    type: SERVICE_PROOF_TYPE,
    version: API_VERSION,
    request_id: request.request_id,
    request_digest: encodeLowerHex(serviceRequestDigest(request)),
    result_digest: encodeLowerHex(resultDigest(sealed)),
    operation: "ServicePublicKeys",
    timestampMs: "1750000000000",
  });
  const response = Response.json({
    response: {
      version: API_VERSION,
      request_id: request.request_id,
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
  return { sealed, response };
}
