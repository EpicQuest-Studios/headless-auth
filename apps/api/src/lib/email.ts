import type { Env } from "@headless-auth/config";
import {
  createConsoleProvider,
  createWebhookProvider,
  type EmailHooks,
  type EmailProvider,
} from "@headless-auth/email";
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

/** Factory for the configured email delivery provider. */
export function createEmailProvider(env: Env): EmailProvider {
  switch (env.EMAIL_PROVIDER) {
    case "console":
      return createConsoleProvider({ from: env.EMAIL_FROM });
    case "webhook":
      if (!env.EMAIL_WEBHOOK_URL || !env.EMAIL_WEBHOOK_SECRET) {
        throw new Error(
          "EMAIL_WEBHOOK_URL and EMAIL_WEBHOOK_SECRET are required for EMAIL_PROVIDER=webhook",
        );
      }
      return createWebhookProvider({
        url: env.EMAIL_WEBHOOK_URL,
        secret: env.EMAIL_WEBHOOK_SECRET,
        from: env.EMAIL_FROM,
        hooks: emailHooks,
      });
    case "disabled":
      return disabledEmailProvider;
  }
}
