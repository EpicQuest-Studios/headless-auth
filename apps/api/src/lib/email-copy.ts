import type { Env } from "@headless-auth/config";
import { uuidv7 } from "@headless-auth/crypto";
import type { EmailMessage } from "@headless-auth/email";

/** The three emails headless-auth sends. `verify_email` covers registration and later verification. */
export type AuthEmailKind = "verify_email" | "password_reset" | "email_login";

const SUBJECTS: Record<AuthEmailKind, string> = {
  verify_email: "Verify your email address",
  password_reset: "Reset your password",
  email_login: "Your sign-in code",
};

const INTROS: Record<AuthEmailKind, string> = {
  verify_email: "Use this code to verify your email address.",
  password_reset: "Use this code to reset your password.",
  email_login: "Use this code to sign in.",
};

const escapeHtml = (value: string): string =>
  value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");

export function composeAuthEmail(input: {
  env: Pick<Env, "EMAIL_FROM" | "RP_NAME">;
  kind: AuthEmailKind;
  to: string;
  userId?: string | undefined;
  code: string;
  expiresAt: number;
}): EmailMessage {
  const minutes = Math.max(1, Math.round((input.expiresAt - Date.now()) / 60_000));
  const intro = INTROS[input.kind];
  const outro = `It expires in ${minutes} minutes. If you did not ask for it, you can ignore this message.`;
  return {
    id: uuidv7(),
    kind: input.kind,
    to: input.to,
    userId: input.userId,
    from: input.env.EMAIL_FROM,
    subject: SUBJECTS[input.kind],
    text: `${intro}\n\n${input.code}\n\n${outro}\n`,
    html: `<p>${escapeHtml(intro)}</p><p><code>${escapeHtml(input.code)}</code></p><p>${escapeHtml(outro)}</p>`,
    code: input.code,
    expiresAt: input.expiresAt,
  };
}
