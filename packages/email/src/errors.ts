/**
 * A failed send. `code` is a short machine-readable reason (`http_503`, `network`, `smtp_550`) and
 * the message is generic on purpose: provider replies can contain the recipient's address.
 */
export class EmailSendError extends Error {
  readonly code: string;
  readonly retryable: boolean;
  readonly retryAfterMs?: number | undefined;

  constructor(
    code: string,
    options: { retryable: boolean; retryAfterMs?: number | undefined },
  ) {
    super(`email send failed: ${code}`);
    this.name = "EmailSendError";
    this.code = code;
    this.retryable = options.retryable;
    this.retryAfterMs = options.retryAfterMs;
  }
}
