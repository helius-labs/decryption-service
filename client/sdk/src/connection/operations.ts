import { verifyP256Message } from "../crypto/p256.js";
import { parseQosP256Public, qosDecrypt, qosEncrypt } from "../crypto/qos.js";
import type { BootProofWire } from "../attestation/turnkey.js";
import {
  API_VERSION,
  QOS_ENVELOPE_OVERHEAD,
  QOS_P256_PUBLIC_LEN,
  RAW_P256_SIGNATURE_LEN,
  SHA256_LEN,
  TVC_APP_PROOF_KEYS,
  TVC_APP_PROOF_SCHEME,
} from "../wire/constants.js";
import {
  assertExactObjectKeys,
  bytesEqual,
  canonicalizeJsonValue,
  encodeLowerHex,
  isRfc8785,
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
import type { DecryptionServiceSession, ServiceTarget } from "./session.js";

const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });
const MAX_BOOT_PROOF_BYTES = 512n * 1024n;
const HTTP_TOO_MANY_REQUESTS = 429;
const HTTP_SERVER_ERROR_MIN = 500;

const ENCRYPTED_RESPONSE_KEYS = [
  "version",
  "request_id",
  "encrypted_result",
  "tvc_app_proof",
] as const;
/** Room for the JSON envelope and App Proof around the hex ciphertext. */
const RESPONSE_ENVELOPE_SLACK = 65_536n;

const OPERATION_PROOF_KEYS = [
  "type",
  "version",
  "request_id",
  "request_digest",
  "result_digest",
  "operation",
] as const;

export type EncryptedRequestWire = {
  readonly version: number;
  readonly quorum_key_id: string;
  readonly quorum_key_epoch: string;
  readonly ciphertext: string;
};

type EncryptedResponse = {
  version: number;
  request_id: string;
  encrypted_result: string;
  tvc_app_proof: {
    scheme: string;
    public_key: string;
    proof_payload: string;
    signature: string;
  };
};

type OperationProofPayload = {
  type: string;
  version: number;
  request_id: string;
  request_digest: string;
  result_digest: string;
  operation: OperationKind;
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
  if (status === HTTP_TOO_MANY_REQUESTS) return "OperationRateLimited";
  if (status >= HTTP_SERVER_ERROR_MIN) return "OperationUnavailable";
  return "OperationRejected";
}

/** Posts one encrypted operation to `POST /v1/decryption/operations`. */
export async function sendOperation(
  target: {
    readonly endpoint: URL;
    readonly apiKey: string;
  },
  request: EncryptedRequestWire,
  transport: DecryptionServiceTransport,
  maxAnswerBytes: bigint,
  signal?: AbortSignal,
): Promise<{ responseText: string; bootProof: BootProofWire }> {
  const url = endpointUrl(target.endpoint, "/v1/decryption/operations");
  const body = canonicalizeJsonValue(request);
  if (!target.apiKey.trim()) {
    throw new DecryptionServiceError("InvalidServiceConfig");
  }
  const response = await fetchWithSignal(
    transport,
    url,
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
  const answer = parseStrictJson<{ response: unknown; bootProof: unknown }>(
    text,
    ["response", "bootProof"],
  );
  const responseText = JSON.stringify(answer.response);
  if (BigInt(te.encode(responseText).length) > maxAnswerBytes) {
    throw new DecryptionServiceError("ResponseTooLarge");
  }
  if (
    answer.bootProof === null ||
    typeof answer.bootProof !== "object" ||
    Array.isArray(answer.bootProof)
  ) {
    throw new DecryptionServiceError("BootProofUnverified", "decode");
  }
  return { responseText, bootProof: answer.bootProof as BootProofWire };
}

function encryptedRequest(
  target: ServiceTarget,
  ciphertext: string,
): EncryptedRequestWire {
  return {
    version: API_VERSION,
    quorum_key_id: target.quorumKeyId,
    quorum_key_epoch: target.quorumKeyEpoch,
    ciphertext,
  };
}

function enclaveRequestBytes(request: EncryptedRequestWire): number {
  return te.encode(canonicalizeJsonValue(request)).length;
}

function checkRequestSize(target: ServiceTarget, bytes: number): void {
  if (BigInt(bytes) > target.maxEncryptedRequestBytes) {
    throw new DecryptionServiceError("RequestTooLarge");
  }
}

/**
 * Refuses a request too large to send before anyone signs it, so a caller can
 * split the batch. `signed` is the request with its signature at full width.
 */
export function checkSignedRequestSize(target: ServiceTarget, signed: object): void {
  const ciphertextBytes =
    te.encode(canonicalizeJsonValue(signed)).length + QOS_ENVELOPE_OVERHEAD;
  checkRequestSize(
    target,
    enclaveRequestBytes(encryptedRequest(target, "")) + 2 * ciphertextBytes,
  );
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
  if (proof.scheme !== TVC_APP_PROOF_SCHEME || !isRfc8785(proof.proof_payload)) {
    throw new DecryptionServiceError("TurnkeyEvidenceInvalid");
  }
  const proofPublic = parseQosP256Public(requireHex(proof.public_key, QOS_P256_PUBLIC_LEN));
  verifyP256Message(
    proofPublic.signing,
    te.encode(proof.proof_payload),
    requireHex(proof.signature, RAW_P256_SIGNATURE_LEN),
  );
  await awaitWithSignal(session.verifyReplyTrust(proof.public_key, bootProof, signal), signal);
  const payload = parseStrictJson<OperationProofPayload>(
    proof.proof_payload,
    OPERATION_PROOF_KEYS,
  );
  if (
    payload.type !== SERVICE_PROOF_TYPE ||
    payload.version !== API_VERSION ||
    payload.request_id !== exchange.request.request_id ||
    payload.request_digest !== encodeLowerHex(exchange.requestDigest) ||
    payload.result_digest !== encodeLowerHex(resultDigest(encryptedResult)) ||
    payload.operation !== exchange.operation
  ) {
    throw new DecryptionServiceError("ReleaseBindingMismatch");
  }
}

/**
 * Encrypts the request to the Quorum key, sends it, and opens the answer once
 * its App Proof and Boot Proof authenticate this request and its result.
 */
export async function sealedExchange(
  session: DecryptionServiceSession,
  target: ServiceTarget,
  exchange: Exchange,
  signal?: AbortSignal,
): Promise<string> {
  signal?.throwIfAborted();
  const quorum = parseQosP256Public(
    requireHex(target.quorumPublicKey, QOS_P256_PUBLIC_LEN),
  );
  const ciphertext = qosEncrypt(
    quorum.encryption,
    te.encode(canonicalizeJsonValue(exchange.request)),
  );
  const encrypted = encryptedRequest(target, encodeLowerHex(ciphertext));
  checkRequestSize(target, enclaveRequestBytes(encrypted));
  // The ciphertext is hex, so it cannot exceed twice the byte ceiling;
  // RESPONSE_ENVELOPE_SLACK covers the surrounding JSON and App Proof.
  const maxResponseBytes = target.maxEncryptedResponseBytes;
  const { responseText, bootProof } = await sendOperation(
    session,
    encrypted,
    session.transport,
    maxResponseBytes * 2n + RESPONSE_ENVELOPE_SLACK,
    signal,
  );
  const response = parseStrictJson<EncryptedResponse>(responseText, ENCRYPTED_RESPONSE_KEYS);
  if (
    response.version !== API_VERSION ||
    !bytesEqual(
      requireHex(response.request_id, SHA256_LEN),
      requireHex(exchange.request.request_id, SHA256_LEN),
    )
  ) {
    throw new DecryptionServiceError("ReleaseBindingMismatch");
  }
  const encryptedResult = requireHex(response.encrypted_result);
  if (BigInt(encryptedResult.length) > maxResponseBytes) {
    throw new DecryptionServiceError("ResponseTooLarge");
  }
  await verifyOperationProof(session, exchange, response, encryptedResult, bootProof, signal);
  let plaintext: string;
  try {
    plaintext = td.decode(qosDecrypt(exchange.responseSecret, encryptedResult));
  } catch {
    throw new DecryptionServiceError("InvalidEncryptedEnvelope");
  }
  if (!isRfc8785(plaintext)) throw new DecryptionServiceError("InvalidCanonicalJson");
  return plaintext;
}
