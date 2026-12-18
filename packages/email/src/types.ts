/** One transactional email with a one-time code. Plain data: it is stored, signed and sent as is. */
export interface EmailMessage {
  /** Stable across retries, so receivers can drop duplicates. */
  id: string;
  /** What the mail is for, for example `password_reset`. Free text; the caller decides the vocabulary. */
  kind: string;
  to: string;
  subject: string;
  text: string;
  html: string;
  /** The one-time code that is also inside `text` and `html`. Sent to webhooks for custom templates. */
  code: string;
  link?: string | undefined;
  /** Epoch milliseconds after which the code is no longer valid. */
  expiresAt: number;
  from?: string | undefined;
  userId?: string | undefined;
}

export interface EmailRequestInfo {
  method: string;
  host: string;
  route: string;
  durationSeconds: number;
  status?: number | undefined;
  errorType?: string | undefined;
}

/** Observation points. Never receive a code, a link, a body or an address. */
export interface EmailHooks {
  onRequest?(info: EmailRequestInfo): void;
}

export interface EmailProvider {
  readonly name: string;
  /** Resolves when the provider accepted the mail. Throws {@link EmailSendError} otherwise. */
  send(message: EmailMessage): Promise<void>;
}
