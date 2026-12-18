import { EmailSendError } from "./errors.js";
import { signWebhookPayload } from "./sign.js";
import type { EmailHooks, EmailMessage, EmailProvider } from "./types.js";

const MAX_RETRY_AFTER_MS = 300_000;

function reportRequest(hooks: EmailHooks | undefined, info: Parameters<NonNullable<EmailHooks["onRequest"]>>[0]): void {
  try {
    hooks?.onRequest?.(info);
  } catch {
    // An observer must never change the outcome of a send.
  }
}

function parseRetryAfter(value: string | null): number | undefined {
  if (value === null) return undefined;
  const seconds = Number(value);
  let ms: number;
  if (Number.isFinite(seconds)) {
    ms = seconds * 1000;
  } else {
    const date = Date.parse(value);
    if (Number.isNaN(date)) return undefined;
    ms = date - Date.now();
  }
  return Math.min(Math.max(ms, 0), MAX_RETRY_AFTER_MS);
}

function classifyFetchError(error: unknown): EmailSendError {
  const name = error instanceof Error ? error.name : "";
  if (name === "TimeoutError" || name === "AbortError") {
    return new EmailSendError("timeout", { retryable: true });
  }
  if (error instanceof TypeError && /redirect/i.test(error.message)) {
    return new EmailSendError("redirect", { retryable: false });
  }
  return new EmailSendError("network", { retryable: true });
}

export interface WebhookProviderOptions {
  url: string;
  /** Signs every request; receivers verify it. */
  secret: string;
  from?: string | undefined;
  hooks?: EmailHooks | undefined;
  timeoutMs?: number | undefined;
  /** For tests and unusual runtimes. */
  fetch?: typeof fetch | undefined;
}

/**
 * Posts `{ kind, message }` as JSON to `url`, signed with `secret`. Intended for a receiver you run
 * (a Worker, a function, an internal service) that composes or forwards the mail.
 */
export function createWebhookProvider(options: WebhookProviderOptions): EmailProvider {
  if (!options.url) throw new Error("webhook url is required");
  if (!options.secret) throw new Error("webhook secret is required");
  const parsedUrl = new URL(options.url);

  return {
    name: "webhook",
    async send(message: EmailMessage): Promise<void> {
      // userId only lets the queue erase a user's pending mail; the receiver does not need it.
      const { userId: _internalUserId, ...visible } = message;
      const body = JSON.stringify({
        kind: message.kind,
        message: { ...visible, from: message.from ?? options.from },
      });
      const timestamp = Math.floor(Date.now() / 1000);
      const start = performance.now();
      let status: number | undefined;
      let errorType: string | undefined;
      try {
        let response: Response;
        try {
          response = await (options.fetch ?? globalThis.fetch)(options.url, {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "x-headless-auth-signature": signWebhookPayload(options.secret, timestamp, body),
            },
            body,
            redirect: "error",
            signal: AbortSignal.timeout(options.timeoutMs ?? 8_000),
          });
        } catch (error) {
          const failure = classifyFetchError(error);
          errorType = failure.code;
          throw failure;
        }
        status = response.status;
        if (!response.ok) {
          errorType = String(response.status);
          if (response.status === 429) {
            throw new EmailSendError("http_429", {
              retryable: true,
              retryAfterMs: parseRetryAfter(response.headers.get("retry-after")),
            });
          }
          throw new EmailSendError(`http_${response.status}`, {
            retryable: response.status >= 500,
          });
        }
      } finally {
        reportRequest(options.hooks, {
          method: "POST",
          host: parsedUrl.hostname,
          route: parsedUrl.pathname,
          durationSeconds: (performance.now() - start) / 1000,
          status,
          errorType,
        });
      }
    },
  };
}

export interface ConsoleProviderOptions {
  from?: string | undefined;
}

/**
 * Development provider: logs that a mail would have been sent. It prints no code, no body, no link
 * and no address, only the recipient's domain. To see real mail locally, use SMTP with a catcher.
 */
export function createConsoleProvider(options: ConsoleProviderOptions = {}): EmailProvider {
  return {
    name: "console",
    async send(message: EmailMessage): Promise<void> {
      const at = message.to.lastIndexOf("@");
      console.log(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: "info",
          service: "headless-auth-email",
          provider: "console",
          kind: message.kind,
          message: {
            id: message.id,
            kind: message.kind,
            toDomain: at >= 0 ? message.to.slice(at + 1) : "",
            from: message.from ?? options.from,
            subject: message.subject,
            expiresAt: message.expiresAt,
          },
        }),
      );
    },
  };
}

/** The part of a Nodemailer transport this package uses, so any compatible sender can be injected. */
export interface SmtpTransport {
  sendMail(options: {
    from: string;
    to: string;
    subject: string;
    text: string;
    html: string;
    messageId: string;
  }): Promise<unknown>;
}

export interface SmtpProviderOptions {
  transport: SmtpTransport;
  /** Default sender, for example `Acme <auth@example.com>`. A message's own `from` wins. */
  from: string;
  /** Only used to label hook reports. */
  host?: string | undefined;
  hooks?: EmailHooks | undefined;
}

/** Connection-level failures worth retrying, and the ones that will not get better by themselves. */
const SMTP_PERMANENT_CODES = new Set(["EAUTH", "EENVELOPE", "EMESSAGE"]);

/**
 * Sort a transport failure into a retry class using the reply code or the error code only. The
 * server's reply text and the original error are dropped: they can hold the recipient's address.
 */
export function classifySmtpError(error: unknown): EmailSendError {
  const fields = typeof error === "object" && error !== null ? (error as Record<string, unknown>) : {};
  const reply = typeof fields.responseCode === "number" ? fields.responseCode : undefined;
  if (reply !== undefined && reply >= 400 && reply < 600) {
    return new EmailSendError(`smtp_${reply}`, { retryable: reply < 500 });
  }
  const code = typeof fields.code === "string" && /^[A-Z]{3,20}$/.test(fields.code) ? fields.code : undefined;
  if (code) {
    return new EmailSendError(`smtp_${code.toLowerCase()}`, { retryable: !SMTP_PERMANENT_CODES.has(code) });
  }
  return new EmailSendError("smtp_error", { retryable: true });
}

function messageIdDomain(from: string): string {
  return /@([^>\s]+)>?\s*$/.exec(from)?.[1] ?? "headless-auth.invalid";
}

/**
 * Sends through any SMTP service (Cloudflare Email Service, SES, Postmark, Mailgun, your own relay)
 * via an injected Nodemailer-style transport. The Message-ID is derived from the message `id`, so a
 * retry carries the same one and a relay that de-duplicates can drop the second copy.
 */
export function createSmtpProvider(options: SmtpProviderOptions): EmailProvider {
  if (!options.from) throw new Error("smtp provider needs a from address");
  return {
    name: "smtp",
    async send(message: EmailMessage): Promise<void> {
      const from = message.from ?? options.from;
      const start = performance.now();
      let failure: EmailSendError | undefined;
      try {
        await options.transport.sendMail({
          from,
          to: message.to,
          subject: message.subject,
          text: message.text,
          html: message.html,
          messageId: `<${message.id}@${messageIdDomain(from)}>`,
        });
      } catch (error) {
        failure = classifySmtpError(error);
        throw failure;
      } finally {
        const reply = failure ? /^smtp_(\d{3})$/.exec(failure.code)?.[1] : undefined;
        reportRequest(options.hooks, {
          method: "SMTP",
          host: options.host ?? "smtp",
          route: "send",
          durationSeconds: (performance.now() - start) / 1000,
          ...(reply ? { status: Number(reply) } : {}),
          ...(failure ? { errorType: failure.code } : {}),
        });
      }
    },
  };
}
