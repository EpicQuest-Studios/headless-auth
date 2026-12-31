import type { Env } from "@headless-auth/config";
import { uuidv7 } from "@headless-auth/crypto";
import { renderEmail, type BrandOptions, type EmailMessage } from "@headless-auth/email";
import {
  CODE_EMAIL_KINDS,
  hasLinkPlaceholder,
  NOTICE_KINDS,
  type CodeEmailKind,
  type EmailTemplate,
  type EmailTemplates,
  type NoticeKind,
} from "./email-templates.js";

export type { CodeEmailKind, NoticeKind } from "./email-templates.js";

type CopyEnv = Pick<
  Env,
  | "NODE_ENV"
  | "RP_NAME"
  | "EMAIL_FROM"
  | "EMAIL_BRAND_NAME"
  | "EMAIL_BRAND_COLOR"
  | "EMAIL_BRAND_LOGO_URL"
  | "EMAIL_BRAND_LOGO_WIDTH"
  | "EMAIL_BRAND_FONT"
  | "EMAIL_FOOTER_TEXT"
  | "EMAIL_BUTTON_COLOR"
  | "EMAIL_BUTTON_TEXT_COLOR"
  | "EMAIL_BUTTON_RADIUS"
  | "EMAIL_LINK_URL"
>;

interface NoticeCopy {
  subject: string;
  heading: string;
  body: string;
  notice: string;
}

interface Copy extends NoticeCopy {
  button_label: string;
}

/** Old news after a day: a notice that could not be sent by then is dropped. */
const NOTICE_LIFETIME_MS = 24 * 60 * 60_000;

const NOTICE = "If you did not ask for this, you can ignore this email.";

/** Built-in English wording. Each field can be replaced from the templates file. */
const CODE_COPY: Record<CodeEmailKind, Copy> = {
  verify_email: {
    subject: "Verify your email for {{brand}}",
    heading: "Verify your email address",
    body: "Use the code below to verify your email address. It expires in {{expires_minutes}} minutes.",
    notice: NOTICE,
    button_label: "Verify email",
  },
  password_reset: {
    subject: "Reset your {{brand}} password",
    heading: "Reset your password",
    body: "Use the code below to choose a new password. It expires in {{expires_minutes}} minutes.",
    notice: NOTICE,
    button_label: "Reset password",
  },
  email_login: {
    subject: "Your {{brand}} sign-in code",
    heading: "Sign in",
    body: "Use the code below to sign in. It expires in {{expires_minutes}} minutes.",
    notice: NOTICE,
    button_label: "Continue sign-in",
  },
};

const NOT_YOU =
  "If this was you, there is nothing to do. If this wasn't you, change your sign-in details and contact support right away.";

const NOTICE_COPY: Record<NoticeKind, NoticeCopy> = {
  email_changed: {
    subject: "Your {{brand}} email address was changed",
    heading: "Your email address was changed",
    body: "Your account now uses a different email address. This one no longer works for signing in or resetting the password.",
    notice: "If this wasn't you, contact support right away.",
  },
  password_changed: {
    subject: "Your {{brand}} password was changed",
    heading: "Your password was changed",
    body: "The password for your account was set or changed.",
    notice: NOT_YOU,
  },
  passkey_added: {
    subject: "A passkey was added to your {{brand}} account",
    heading: "A passkey was added",
    body: "A new passkey can now sign in to your account.",
    notice: NOT_YOU,
  },
  passkey_removed: {
    subject: "A passkey was removed from your {{brand}} account",
    heading: "A passkey was removed",
    body: "One of your passkeys can no longer sign in to your account.",
    notice: NOT_YOU,
  },
  account_recovered: {
    subject: "Your {{brand}} account was recovered",
    heading: "Your account was recovered",
    body: "Someone used one of your recovery codes and added a new passkey. Older passkeys and the password may no longer work.",
    notice: NOT_YOU,
  },
  recovery_codes_rotated: {
    subject: "Your {{brand}} recovery codes were replaced",
    heading: "Your recovery codes were replaced",
    body: "New recovery codes were created for your account. The old ones no longer work.",
    notice: NOT_YOU,
  },
  totp_enabled: {
    subject: "Two-step sign-in was turned on for {{brand}}",
    heading: "Two-step sign-in was turned on",
    body: "Signing in to your account with a password or an emailed code now also asks for a code from an authenticator app.",
    notice: NOT_YOU,
  },
  totp_disabled: {
    subject: "Two-step sign-in was turned off for {{brand}}",
    heading: "Two-step sign-in was turned off",
    body: "Signing in to your account no longer asks for a code from an authenticator app.",
    notice: NOT_YOU,
  },
  address_in_use: {
    subject: "You already have a {{brand}} account",
    heading: "You already have an account",
    body: "Someone tried to use this email address for another account. If it was you, sign in to the account you already have. If you forgot your password, you can reset it there.",
    notice: "If it wasn't you, there is nothing to do. Your account has not changed.",
  },
  api_key_created: {
    subject: "An API key was created for your {{brand}} account",
    heading: "An API key was created",
    body: "A new API key was minted for your account. Self-service API keys are revoked automatically if you reset your password or change your sign-in credentials.",
    notice: NOT_YOU,
  },
};

export interface ComposeInput {
  kind: CodeEmailKind;
  to: string;
  userId?: string | undefined;
  code: string;
  /** Epoch milliseconds after which the code is dead. */
  expiresAt: number;
}

export interface NoticeInput {
  kind: NoticeKind;
  to: string;
  userId?: string | undefined;
}

export interface AuthEmailComposer {
  /** An email with a one-time code. */
  compose(input: ComposeInput): EmailMessage;
  /** An email about a change to the account. */
  notice(input: NoticeInput): EmailMessage;
}

/** Black or white, whichever reads better on `color` (`#rrggbb`). */
function readableOn(color: string): string {
  const r = Number.parseInt(color.slice(1, 3), 16);
  const g = Number.parseInt(color.slice(3, 5), 16);
  const b = Number.parseInt(color.slice(5, 7), 16);
  return 0.299 * r + 0.587 * g + 0.114 * b > 150 ? "#000000" : "#ffffff";
}

function fill(text: string, values: Record<string, string>): string {
  return text.replace(/\{\{\s*([A-Za-z0-9_]*)\s*\}\}/g, (match, name: string) => values[name] ?? match);
}

function linkFor(
  template: EmailTemplate | undefined,
  globalUrl: string | undefined,
  kind: CodeEmailKind,
  code: string,
): string | undefined {
  if (template?.button === false) return undefined;
  const url = template?.link_url ?? globalUrl;
  if (!url) return undefined;
  if (hasLinkPlaceholder(url)) {
    return fill(url, { code: encodeURIComponent(code), type: encodeURIComponent(kind) });
  }
  return `${url}#type=${encodeURIComponent(kind)}&code=${encodeURIComponent(code)}`;
}

/**
 * Builds the auth emails from the settings and the optional wording overrides. The link's
 * host comes from settings only, never from the request. Creating a composer renders a sample of
 * every email, so a setting that cannot be rendered stops start-up instead of failing a request.
 */
export function createAuthEmailComposer(env: CopyEnv, templates: EmailTemplates): AuthEmailComposer {
  const brandName = env.EMAIL_BRAND_NAME ?? env.RP_NAME;
  const buttonColor = env.EMAIL_BUTTON_COLOR ?? env.EMAIL_BRAND_COLOR;
  const brand: BrandOptions = {
    name: brandName,
    color: env.EMAIL_BRAND_COLOR,
    logoUrl: env.EMAIL_BRAND_LOGO_URL,
    logoWidth: env.EMAIL_BRAND_LOGO_WIDTH,
    font: env.EMAIL_BRAND_FONT,
    footer: env.EMAIL_FOOTER_TEXT,
    button: {
      color: buttonColor,
      textColor: env.EMAIL_BUTTON_TEXT_COLOR ?? readableOn(buttonColor),
      radius: env.EMAIL_BUTTON_RADIUS,
    },
  };

  if (env.NODE_ENV === "production") {
    for (const [kind, template] of Object.entries(templates)) {
      if (template?.link_url && new URL(template.link_url.replace(/\{\{\s*\w*\s*\}\}/g, "x")).protocol !== "https:") {
        throw new Error(`${kind}.link_url must use https in production`);
      }
    }
  }

  const composer: AuthEmailComposer = {
    notice(input) {
      const template = templates[input.kind];
      const copy = (field: keyof NoticeCopy): string =>
        fill(template?.[field] ?? NOTICE_COPY[input.kind][field], { brand: brandName });
      return {
        id: uuidv7(),
        kind: input.kind,
        to: input.to,
        userId: input.userId,
        from: env.EMAIL_FROM,
        subject: copy("subject"),
        ...renderEmail({ brand, heading: copy("heading"), body: copy("body"), notice: copy("notice") }),
        expiresAt: Date.now() + NOTICE_LIFETIME_MS,
      };
    },

    compose(input) {
      const template = templates[input.kind];
      const defaults = CODE_COPY[input.kind];
      const minutes = Math.max(1, Math.round((input.expiresAt - Date.now()) / 60_000));
      const values = { brand: brandName, expires_minutes: String(minutes) };
      const copy = (field: keyof Copy): string => fill(template?.[field] ?? defaults[field], values);

      const url = linkFor(template, env.EMAIL_LINK_URL, input.kind, input.code);
      const { text, html } = renderEmail({
        brand,
        heading: copy("heading"),
        body: copy("body"),
        notice: copy("notice"),
        code: input.code,
        link: url ? { url, label: copy("button_label") } : undefined,
      });
      return {
        id: uuidv7(),
        kind: input.kind,
        to: input.to,
        userId: input.userId,
        from: env.EMAIL_FROM,
        subject: copy("subject"),
        text,
        html,
        code: input.code,
        link: url,
        expiresAt: input.expiresAt,
      };
    },
  };

  // Fail at boot, not on a user's request: render every email once with sample values.
  for (const kind of CODE_EMAIL_KINDS) {
    composer.compose({ kind, to: "sample@example.com", code: `${kind}_sample`, expiresAt: Date.now() + 900_000 });
  }
  for (const kind of NOTICE_KINDS) composer.notice({ kind, to: "sample@example.com" });
  return composer;
}
