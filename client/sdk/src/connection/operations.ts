import { verifyP256Message } from "../crypto/p256.js";
import { parseQosP256Public, qosDecrypt, qosEncrypt } from "../crypto/qos.js";
import { parseBootProof, type AppProofWire, type BootProofWire } from "../attestation/boot-proof.js";
import {
  API_VERSION,
  MAX_ENCRYPTED_REQUEST_BYTES,
  MAX_ENCRYPTED_RESPONSE_BYTES,
  QOS_ENVELOPE_OVERHEAD,
  QOS_P256_PUBLIC_LEN,
  RAW_P256_SIGNATURE_LEN,
  TVC_APP_PROOF_KEYS,
  TVC_APP_PROOF_SCHEME,
} from "../wire/constants.js";
import {
  assertExactObjectKeys,
  canonicalizeJsonValue,
  decodeDecimalU64,
  encodeLowerHex,
  parseCanonicalJson,
  parseStrictJson,
  requireHex,
} from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import {
  resultDigest,
  SERVICE_PROOF_TYPE,
  type OperationKind,
} from "../wire/protocol.js";
import {
  awaitWithSignal,
  endpointUrl,
  fetchWithSignal,
  httpError,
  readBoundedText,
  type DecryptionServiceTransport,
} from "./http.js";
import type { NetworkTrust } from "../wire/trust.js";
import type { DecryptionServiceSession } from "./session.js";

const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });
const MAX_BOOT_PROOF_BYTES = 512 * 1024;

const ENCRYPTED_RESPONSE_KEYS = [
  "version",
  "request_id",
  "encrypted_result",
  "tvc_app_proof",
] as const;
/** Room for the JSON envelope and App Proof around the hex ciphertext. */
const RESPONSE_ENVELOPE_SLACK = 65_536;

const OPERATION_PROOF_KEYS = [
  "type",
  "version",
  "request_id",
  "request_digest",
  "result_digest",
  "operation",
  "timestampMs",
] as const;

type EncryptedRequestWire = {
  readonly version: number;
  readonly quorum_key_id: string;
  readonly quorum_key_epoch: string;
  readonly ciphertext: string;
};

type EncryptedResponse = {
  version: number;
  request_id: string;
  encrypted_result: string;
  tvc_app_proof: AppProofWire;
};

type OperationProofPayload = {
  type: string;
  version: number;
  request_id: string;
  request_digest: string;
  result_digest: string;
  operation: OperationKind;
  /** The replica's Boot Proof attestation time. Required by Turnkey's verifier; not otherwise used. */
  timestampMs: string;
};

/** One request, complete and signed, and what its answer must prove. */
export type Exchange = {
  readonly request: Readonly<{ request_id: string }>;
  readonly requestDigest: Uint8Array;
  /** The secret half of the request's `client_response_public_key`. */
  readonly responseSecret: Uint8Array;
  readonly operation: OperationKind;
};

function operationHttpErrorCode(status: number): string {
  if (status === 429) return "OperationRateLimited";
  if (status >= 500) return "OperationUnavailable";
  return "OperationRejected";
}

/** Posts one encrypted operation to `POST /v1/decryption/operations`. */
export async function sendOperation(
  target: {
    readonly endpoint: URL;
    readonly apiKey: string;
  },
  body: string,
  transport: DecryptionServiceTransport,
  maxAnswerBytes: number,
  signal?: AbortSignal,
): Promise<{ response: EncryptedResponse; bootProof: BootProofWire }> {
  const response = await fetchWithSignal(
    transport,
    endpointUrl(target.endpoint, "/v1/decryption/operations"),
    {
      method: "POST",
      redirect: "error",
      headers: { "content-type": "application/json", "x-api-key": target.apiKey },
      body,
    },
    signal,
  );
  if (!response.ok) {
    throw httpError(response, operationHttpErrorCode(response.status));
  }
  const text = await readBoundedText(response, maxAnswerBytes + MAX_BOOT_PROOF_BYTES, signal);
  const answer = parseStrictJson<{ response?: unknown; bootProof?: unknown }>(text);
  assertExactObjectKeys(
    answer,
    answer?.bootProof === undefined ? ["response"] : ["response", "bootProof"],
    "InvalidCanonicalJson",
  );
  const bootProof = parseBootProof(answer.bootProof);
  assertExactObjectKeys(answer.response, ENCRYPTED_RESPONSE_KEYS, "InvalidCanonicalJson");
  return { response: answer.response as EncryptedResponse, bootProof };
}

function encryptedRequest(trust: NetworkTrust, ciphertext: string): EncryptedRequestWire {
  return {
    version: API_VERSION,
    quorum_key_id: trust.quorumKeyId,
    quorum_key_epoch: trust.quorumKeyEpoch,
    ciphertext,
  };
}

function checkRequestSize(bytes: number): void {
  if (bytes > MAX_ENCRYPTED_REQUEST_BYTES) {
    throw new DecryptionServiceError("RequestTooLarge");
  }
}

/**
 * Refuses a request whose canonical inner byte length would exceed the encrypted
 * HTTP request ceiling, before anyone signs it, so a caller can split the batch.
 */
export function checkSignedRequestByteSize(trust: NetworkTrust, signedInnerBytes: number): void {
  const wrapperBytes = te.encode(canonicalizeJsonValue(encryptedRequest(trust, ""))).length;
  checkRequestSize(wrapperBytes + 2 * (signedInnerBytes + QOS_ENVELOPE_OVERHEAD));
}

async function verifyOperationProof(
  session: DecryptionServiceSession,
  exchange: Exchange,
  response: EncryptedResponse,
  encryptedResult: Uint8Array,
  bootProof: BootProofWire,
  signal?: AbortSignal,
): Promise<void> {
  assertExactObjectKeys(response.tvc_app_proof, TVC_APP_PROOF_KEYS, "InvalidCanonicalJson");
  const proof = response.tvc_app_proof;
  if (proof.scheme !== TVC_APP_PROOF_SCHEME) {
    throw new DecryptionServiceError("TurnkeyEvidenceInvalid");
  }
  let payload: OperationProofPayload;
  try {
    payload = parseCanonicalJson<OperationProofPayload>(proof.proof_payload);
  } catch (error) {
    if (error instanceof DecryptionServiceError && error.code === "InvalidCanonicalJson") {
      throw new DecryptionServiceError("TurnkeyEvidenceInvalid");
    }
    throw error;
  }
  const proofPublic = parseQosP256Public(requireHex(proof.public_key, QOS_P256_PUBLIC_LEN));
  verifyP256Message(
    proofPublic.signing,
    te.encode(proof.proof_payload),
    requireHex(proof.signature, RAW_P256_SIGNATURE_LEN),
  );
  assertExactObjectKeys(payload, OPERATION_PROOF_KEYS, "TurnkeyEvidenceInvalid");
  try {
    decodeDecimalU64(payload.timestampMs);
  } catch {
    throw new DecryptionServiceError("TurnkeyEvidenceInvalid");
  }
  await awaitWithSignal(session.verifyReplyTrust(proof, bootProof, signal), signal);
  if (
    payload.type !== SERVICE_PROOF_TYPE ||
    payload.version !== API_VERSION ||
    payload.request_id !== exchange.request.request_id ||
    payload.request_digest !== encodeLowerHex(exchange.requestDigest) ||
    payload.result_digest !== encodeLowerHex(resultDigest(encryptedResult)) ||
    payload.operation !== exchange.operation
  ) {
    throw new DecryptionServiceError("ReplyBindingMismatch");
  }
}

/**
 * Encrypts the request to the Quorum key, sends it, and opens the answer once
 * its App Proof and Boot Proof authenticate this request and its result. The
 * reply must be canonical JSON carrying exactly `exactKeys`.
 */
export async function sealedExchangeJson<T>(
  session: DecryptionServiceSession,
  exchange: Exchange,
  exactKeys: readonly string[],
  signal?: AbortSignal,
): Promise<T> {
  signal?.throwIfAborted();
  const quorum = parseQosP256Public(
    requireHex(session.trust.quorumPublicKey, QOS_P256_PUBLIC_LEN),
  );
  const ciphertext = qosEncrypt(
    quorum.encryption,
    te.encode(canonicalizeJsonValue(exchange.request)),
  );
  const body = canonicalizeJsonValue(encryptedRequest(session.trust, encodeLowerHex(ciphertext)));
  checkRequestSize(te.encode(body).length);
  // The ciphertext is hex, so it cannot exceed twice the byte ceiling;
  // RESPONSE_ENVELOPE_SLACK covers the surrounding JSON and App Proof.
  const { response, bootProof } = await sendOperation(
    session,
    body,
    session.transport,
    MAX_ENCRYPTED_RESPONSE_BYTES * 2 + RESPONSE_ENVELOPE_SLACK,
    signal,
  );
  if (response.version !== API_VERSION || response.request_id !== exchange.request.request_id) {
    throw new DecryptionServiceError("ReplyBindingMismatch");
  }
  if (
    typeof response.encrypted_result === "string" &&
    response.encrypted_result.length > MAX_ENCRYPTED_RESPONSE_BYTES * 2
  ) {
    throw new DecryptionServiceError("ResponseTooLarge");
  }
  const encryptedResult = requireHex(response.encrypted_result);
  await verifyOperationProof(session, exchange, response, encryptedResult, bootProof, signal);
  let plaintext: string;
  try {
    plaintext = td.decode(qosDecrypt(exchange.responseSecret, encryptedResult));
  } catch {
    throw new DecryptionServiceError("InvalidEncryptedEnvelope");
  }
  return parseCanonicalJson<T>(plaintext, exactKeys);
}
