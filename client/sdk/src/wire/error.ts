export class DecryptionServiceError extends Error {
  readonly code: string;
  readonly detail: string | undefined;

  /**
   * `code` is the stable protocol identifier callers compare against; `detail`
   * is optional human-readable context, which may include untrusted text and
   * therefore never becomes part of `code`.
   */
  constructor(code: string, detail?: string) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "DecryptionServiceError";
    this.code = code;
    this.detail = detail;
  }
}

/** HTTP failures retain rate-limit information without returning an untrusted response body. */
export class DecryptionServiceHttpError extends DecryptionServiceError {
  constructor(code: string, readonly status: number, readonly retryAfter: string | null) {
    super(code, `HTTP ${status}`);
    this.name = "DecryptionServiceHttpError";
  }
}
