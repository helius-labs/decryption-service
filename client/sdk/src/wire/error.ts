/** `code` is the stable protocol identifier callers compare against. */
export class DecryptionServiceError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = "DecryptionServiceError";
  }
}

/** HTTP failures retain rate-limit information without returning an untrusted response body. */
export class DecryptionServiceHttpError extends DecryptionServiceError {
  constructor(code: string, readonly status: number, readonly retryAfter: string | null) {
    super(code);
    this.name = "DecryptionServiceHttpError";
  }
}

/** A decrypt batch item failed local validation before signing or sending. */
export class InvalidDecryptItemError extends DecryptionServiceError {
  constructor(readonly index: number) {
    super("InvalidDecryptItem");
    this.name = "InvalidDecryptItemError";
    this.message = `InvalidDecryptItem(${index})`;
  }
}
