/** One transactional email: a one-time code or a notice. Plain data: it is stored, signed and sent as is. */
export interface EmailMessage {
  /** Stable across retries, so receivers can drop duplicates. */
  id: string;
  /** What the mail is for, for example `password_reset`. Free text; the caller decides the vocabulary. */
  kind: string;
  to: string;
  subject: string;
  text: string;
  html: string;
  /** The one-time code that is also inside `text` and `html`, for custom templates. Notices have none. */
  code?: string | undefined;
  link?: string | undefined;
  /** Epoch milliseconds after which the mail is not worth sending: the code is dead, or the notice is old. */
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
