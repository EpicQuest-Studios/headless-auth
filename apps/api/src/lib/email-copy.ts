import type { Env } from "@headless-auth/config";
import { uuidv7 } from "@headless-auth/crypto";
import { renderCodeEmail, type BrandOptions, type EmailMessage } from "@headless-auth/email";
import {
  hasLinkPlaceholder,
  type AuthEmailKind,
  type EmailTemplate,
  type EmailTemplates,
} from "./email-templates.js";

export type { AuthEmailKind } from "./email-templates.js";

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

interface Copy {
  subject: string;
  heading: string;
  body: string;
  notice: string;
  button_label: string;
}

const NOTICE = "If you did not ask for this, you can ignore this email.";

/** Built-in English wording. Each field can be replaced from the templates file. */
const DEFAULT_COPY: Record<AuthEmailKind, Copy> = {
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

export interface ComposeInput {
  kind: AuthEmailKind;
  to: string;
  userId?: string | undefined;
  code: string;
  /** Epoch milliseconds after which the code is dead. */
  expiresAt: number;
}

export interface AuthEmailComposer {
  compose(input: ComposeInput): EmailMessage;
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
  kind: AuthEmailKind,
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
 * Builds the three auth emails from the settings and the optional wording overrides. The link's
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
    compose(input) {
      const template = templates[input.kind];
      const defaults = DEFAULT_COPY[input.kind];
      const minutes = Math.max(1, Math.round((input.expiresAt - Date.now()) / 60_000));
      const values = { brand: brandName, expires_minutes: String(minutes) };
      const copy = (field: keyof Copy): string => fill(template?.[field] ?? defaults[field], values);

      const url = linkFor(template, env.EMAIL_LINK_URL, input.kind, input.code);
      const { text, html } = renderCodeEmail({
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
  for (const kind of Object.keys(DEFAULT_COPY) as AuthEmailKind[]) {
    composer.compose({ kind, to: "sample@example.com", code: `${kind}_sample`, expiresAt: Date.now() + 900_000 });
  }
  return composer;
}
