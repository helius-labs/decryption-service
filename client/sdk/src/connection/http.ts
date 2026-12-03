import {
  DEFAULT_REQUEST_TIMEOUT_MS,
  MAX_SAFE_INTEGER_BIGINT,
  MAX_SET_TIMEOUT_MS,
} from "../wire/constants.js";
import { DecryptionServiceError, DecryptionServiceHttpError } from "../wire/error.js";

/** Fetch implementation used for enclave HTTP requests. */
export type DecryptionServiceTransport = {
  fetch(input: URL, init?: RequestInit): Promise<Response>;
};

/** Applies to the whole SDK call, including verification and any decrypt batches. */
export interface DecryptionServiceRequestOptions {
  readonly signal?: AbortSignal;
  /** Total time allowed in milliseconds. Defaults to the client setting, or two minutes. */
  readonly timeoutMs?: number;
}

export function createDefaultTransport(): DecryptionServiceTransport {
  return { fetch: (input, init) => fetch(input, init) };
}

export function requestScope(
  options: DecryptionServiceRequestOptions = {},
  defaultTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
) {
  const timeoutMs = options.timeoutMs ?? defaultTimeoutMs;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > MAX_SET_TIMEOUT_MS) {
    throw new DecryptionServiceError("InvalidRequestTimeout");
  }
  const controller = new AbortController();
  const signal = options.signal ? AbortSignal.any([options.signal, controller.signal]) : controller.signal;
  const timer = setTimeout(() => controller.abort(new DOMException("TVC request timed out", "TimeoutError")), timeoutMs);
  return { signal, dispose: () => clearTimeout(timer) };
}

/** Only race work whose late result cannot authorize, publish a connection, or write storage. */
export async function awaitWithSignal<T>(work: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return work;
  let abort!: () => void;
  const cancelled = new Promise<never>((_resolve, reject) => {
    abort = () => reject(signal.reason);
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
  });
  try {
    const result = await Promise.race([work, cancelled]);
    signal.throwIfAborted();
    return result;
  } finally { signal.removeEventListener("abort", abort); }
}

const td = new TextDecoder("utf-8", { fatal: true });

export function endpointUrl(endpoint: URL, path: string): URL {
  const base = new URL(endpoint);
  if (!base.pathname.endsWith("/")) base.pathname += "/";
  return new URL(path.replace(/^\/+/, ""), base);
}

/**
 * Reads an untrusted response body without first buffering an attacker-chosen
 * amount of data. TVC responses are canonical JSON, so malformed UTF-8 is a
 * protocol error rather than text that may be repaired with U+FFFD.
 */
export async function readBoundedText(response: Response, maxBytes: bigint, signal?: AbortSignal): Promise<string> {
  const body = await readBoundedBytes(response, maxBytes, signal);
  try {
    return td.decode(body);
  } catch {
    throw new DecryptionServiceError("InvalidCanonicalJson");
  }
}

/** Reads an untrusted response body as bytes, refusing more than `maxBytes`. */
async function readBoundedBytes(
  response: Response,
  maxBytes: bigint,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  signal?.throwIfAborted();
  if (maxBytes <= 0n || maxBytes > MAX_SAFE_INTEGER_BIGINT) {
    throw new DecryptionServiceError("ResponseTooLarge");
  }
  const limit = Number(maxBytes);
  if (!response.body) {
    const body = new Uint8Array(await awaitWithSignal(response.arrayBuffer(), signal));
    if (body.length > limit) throw new DecryptionServiceError("ResponseTooLarge");
    return body;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await awaitWithSignal(reader.read(), signal);
      if (done) break;
      total += value.length;
      if (total > limit) throw new DecryptionServiceError("ResponseTooLarge");
      chunks.push(value);
    }
  } finally {
    // A custom stream may never settle its cancellation promise.
    void reader.cancel().catch(() => undefined);
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.length;
  }
  return body;
}

/** Cancel a late custom-transport response as well as native fetch. */
export async function fetchWithSignal(
  transport: DecryptionServiceTransport, url: URL, init?: RequestInit, signal?: AbortSignal,
): Promise<Response> {
  signal?.throwIfAborted();
  const work = transport.fetch(url, { ...init, ...(signal ? { signal } : {}) });
  try { return await awaitWithSignal(work, signal); }
  catch (error) {
    if (signal?.aborted) void work.then((response) => response.body?.cancel()).catch(() => undefined);
    throw error;
  }
}

export function httpError(response: Response, code: string): DecryptionServiceHttpError {
  void response.body?.cancel().catch(() => undefined);
  return new DecryptionServiceHttpError(code, response.status, response.headers.get("retry-after"));
}
