import { DecryptionServiceError } from "../wire/error.js";
import { canonicalizeJsonValue } from "../wire/jcs.js";
import { parseStrictJson } from "../wire/json.js";
import type { TurnkeyBootProofWire } from "../attestation/turnkey.js";
import {
  endpointUrl,
  fetchWithSignal,
  httpError,
  readBoundedText,
  type DecryptionServiceTransport,
} from "./http.js";

export type EnclaveBackend = {
  readonly endpoint: URL;
  /** Sent as `x-api-key`. Required for attested endpoints. */
  readonly apiKey?: string;
  /** Loopback local-dev testkit mode (no `x-api-key`, accepts `bootProof: null`). */
  readonly localUnattested?: true;
};

/** The enclave's request fields around the ciphertext. */
export type EncryptedRequestWire = {
  readonly version: number;
  readonly quorum_key_id: string;
  readonly quorum_key_epoch: string;
  readonly ciphertext: string;
};

const MAX_DISCOVERY_RESPONSE_BYTES = 64n * 1024n;
const MAX_PING_RESPONSE_BYTES = 64n * 1024n;
const MAX_BOOT_PROOF_BYTES = 512n * 1024n;
const HTTP_TOO_MANY_REQUESTS = 429;
const HTTP_SERVER_ERROR_MIN = 500;

function operationHttpErrorCode(status: number): string {
  if (status === HTTP_TOO_MANY_REQUESTS) return "OperationRateLimited";
  if (status >= HTTP_SERVER_ERROR_MIN) return "OperationUnavailable";
  return "OperationRejected";
}

function postJson(
  transport: DecryptionServiceTransport,
  url: URL,
  body: string,
  signal?: AbortSignal,
): Promise<Response> {
  return fetchWithSignal(transport, url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body,
  }, signal);
}

function postOperation(
  backend: EnclaveBackend,
  transport: DecryptionServiceTransport,
  body: string,
  signal?: AbortSignal,
): Promise<Response> {
  const url = endpointUrl(backend.endpoint, "/v1/decryption/operations");
  if (backend.localUnattested === true) {
    return postJson(transport, url, body, signal);
  }
  const apiKey = backend.apiKey;
  if (apiKey === undefined || !apiKey.trim()) {
    throw new DecryptionServiceError("InvalidServiceConfig");
  }
  return fetchWithSignal(transport, url, {
    method: "POST",
    redirect: "error",
    headers: { "content-type": "application/json", "x-api-key": apiKey },
    body,
  }, signal);
}

async function readAnswer(
  response: Response,
  failureCode: string,
  maxBytes: bigint,
  signal?: AbortSignal,
): Promise<string> {
  if (!response.ok) throw httpError(response, failureCode);
  return readBoundedText(response, maxBytes, signal);
}

/** The enclave's answer to `pingBody`, a QOS ping encrypted to its quorum key. */
export async function fetchPing(
  endpoint: URL,
  pingBody: string,
  transport: DecryptionServiceTransport,
  signal?: AbortSignal,
): Promise<string> {
  const ping = await postJson(transport, endpointUrl(endpoint, "/v1/ping"), pingBody, signal);
  return readAnswer(ping, "BootProofUnverified", MAX_PING_RESPONSE_BYTES, signal);
}

export async function fetchDiscovery(
  endpoint: URL,
  transport: DecryptionServiceTransport,
  signal?: AbortSignal,
): Promise<string> {
  const response = await fetchWithSignal(
    transport,
    endpointUrl(endpoint, "/v1/info"),
    undefined,
    signal,
  );
  return readAnswer(response, "DiscoveryUntrusted", MAX_DISCOVERY_RESPONSE_BYTES, signal);
}

/** Posts one operation to `POST /v1/decryption/operations`. */
export async function sendOperation(
  backend: EnclaveBackend,
  request: EncryptedRequestWire,
  transport: DecryptionServiceTransport,
  maxAnswerBytes: bigint,
  signal?: AbortSignal,
): Promise<{ responseText: string; bootProof?: TurnkeyBootProofWire }> {
  const response = await postOperation(
    backend,
    transport,
    canonicalizeJsonValue(request),
    signal,
  );
  const text = await readAnswer(
    response,
    operationHttpErrorCode(response.status),
    maxAnswerBytes + MAX_BOOT_PROOF_BYTES,
    signal,
  );
  const answer = parseStrictJson<{ response: unknown; bootProof: unknown }>(
    text,
    ["response", "bootProof"],
  );
  const responseText = JSON.stringify(answer.response);
  if (BigInt(new TextEncoder().encode(responseText).length) > maxAnswerBytes) {
    throw new DecryptionServiceError("ResponseTooLarge");
  }
  if (backend.localUnattested === true) {
    if (answer.bootProof !== null) {
      throw new DecryptionServiceError("BootProofUnverified", "decode");
    }
    return { responseText };
  }
  if (
    answer.bootProof === null ||
    typeof answer.bootProof !== "object" ||
    Array.isArray(answer.bootProof)
  ) {
    throw new DecryptionServiceError("BootProofUnverified", "decode");
  }
  return { responseText, bootProof: answer.bootProof as TurnkeyBootProofWire };
}
