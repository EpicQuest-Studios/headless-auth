import type { Env } from "@headless-auth/config";
import {
  classifySmtpError,
  createConsoleProvider,
  createSmtpProvider,
  createWebhookProvider,
  type EmailHooks,
  type EmailProvider,
  type SmtpTransport,
} from "@headless-auth/email";
import { createTransport } from "nodemailer";
import { recordHttpClientRequest } from "./otel.js";

export type { EmailMessage, EmailProvider } from "@headless-auth/email";

/** Explicit no-op provider for deployments where email is disabled. Nothing is queued for it. */
export const disabledEmailProvider: EmailProvider = {
  name: "disabled",
  async send(): Promise<void> {},
};

const emailHooks: EmailHooks = {
  onRequest: (info) =>
    recordHttpClientRequest({
      method: info.method,
      serverAddress: info.host,
      route: info.route,
      durationSeconds: info.durationSeconds,
      ...(info.status !== undefined ? { status: info.status } : {}),
      ...(info.errorType ? { errorType: info.errorType } : {}),
    }),
};

/** A Nodemailer-style transport: sends mail and can check its own connection and login. */
export interface VerifiableSmtpTransport extends SmtpTransport {
  verify(): Promise<unknown>;
}

export interface EmailProviderDeps {
  /** For tests. Defaults to Nodemailer's `createTransport`. */
  createTransport?: (options: Record<string, unknown>) => VerifiableSmtpTransport;
}

export interface BuiltEmailProvider {
  provider: EmailProvider;
  /** Connects and logs in once, without sending. Only SMTP has one. */
  verify?: () => Promise<void>;
}

/** Build the configured email delivery provider, plus a connection check where one exists. */
export function buildEmailProvider(env: Env, deps: EmailProviderDeps = {}): BuiltEmailProvider {
  switch (env.EMAIL_PROVIDER) {
    case "console":
      return { provider: createConsoleProvider({ from: env.EMAIL_FROM }) };
    case "webhook":
      if (!env.EMAIL_WEBHOOK_URL || !env.EMAIL_WEBHOOK_SECRET) {
        throw new Error(
          "EMAIL_WEBHOOK_URL and EMAIL_WEBHOOK_SECRET are required for EMAIL_PROVIDER=webhook",
        );
      }
      return {
        provider: createWebhookProvider({
          url: env.EMAIL_WEBHOOK_URL,
          secret: env.EMAIL_WEBHOOK_SECRET,
          from: env.EMAIL_FROM,
          hooks: emailHooks,
        }),
      };
    case "smtp": {
      if (!env.EMAIL_SMTP_HOST || !env.EMAIL_FROM) {
        throw new Error("EMAIL_SMTP_HOST and EMAIL_FROM are required for EMAIL_PROVIDER=smtp");
      }
      const port = env.EMAIL_SMTP_PORT;
      const transport = (deps.createTransport ?? ((options) => createTransport(options as never)))({
        host: env.EMAIL_SMTP_HOST,
        port,
        // 465 speaks TLS from the first byte. Any other port must upgrade with STARTTLS in
        // production, so mail and credentials never cross the network in clear text.
        secure: port === 465,
        requireTLS: env.NODE_ENV === "production" && port !== 465,
        ...(env.EMAIL_SMTP_USER && env.EMAIL_SMTP_PASSWORD
          ? { auth: { user: env.EMAIL_SMTP_USER, pass: env.EMAIL_SMTP_PASSWORD } }
          : {}),
        connectionTimeout: 10_000,
        greetingTimeout: 10_000,
        socketTimeout: 10_000,
      });
      return {
        provider: createSmtpProvider({ transport, from: env.EMAIL_FROM, host: env.EMAIL_SMTP_HOST }),
        verify: async () => {
          await transport.verify();
        },
      };
    }
    case "disabled":
      return { provider: disabledEmailProvider };
  }
}

/** Factory for the configured email delivery provider. */
export function createEmailProvider(env: Env, deps: EmailProviderDeps = {}): EmailProvider {
  return buildEmailProvider(env, deps).provider;
}

/**
 * Check the mail server once at boot. A failure is only a warning: the queue keeps mail until the
 * server is back, and readiness never depends on mail. Only the error code is logged, because
 * server replies can echo the login or an address.
 */
export async function checkEmailTransport(
  verify: () => Promise<void>,
  log: (entry: Record<string, unknown>) => void = (entry) =>
    (entry.level === "warn" ? console.warn : console.log)(
      JSON.stringify({ ts: new Date().toISOString(), service: "headless-auth-email", ...entry }),
    ),
): Promise<void> {
  try {
    await verify();
    log({ level: "info", msg: "email_smtp_check_ok" });
  } catch (error) {
    log({ level: "warn", msg: "email_smtp_check_failed", code: classifySmtpError(error).code });
  }
}
