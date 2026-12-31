import { readFileSync } from "node:fs";

/** Emails that carry a one-time code. `verify_email` covers registration and later verification. */
export const CODE_EMAIL_KINDS = ["verify_email", "password_reset", "email_login"] as const;
/** Emails that tell the owner about a change to the account. They have no code and no link. */
export const NOTICE_KINDS = [
  "email_changed",
  "password_changed",
  "passkey_added",
  "passkey_removed",
  "account_recovered",
  "recovery_codes_rotated",
  "totp_enabled",
  "totp_disabled",
  "address_in_use",
  "api_key_created",
] as const;
export type CodeEmailKind = (typeof CODE_EMAIL_KINDS)[number];
export type NoticeKind = (typeof NOTICE_KINDS)[number];
export type AuthEmailKind = CodeEmailKind | NoticeKind;
export const AUTH_EMAIL_KINDS: readonly AuthEmailKind[] = [...CODE_EMAIL_KINDS, ...NOTICE_KINDS];

/** Edited wording for one email. Anything left out falls back to the built-in English text. */
export interface EmailTemplate {
  subject?: string;
  heading?: string;
  /** Blank lines start a new paragraph. */
  body?: string;
  /** The line under the code, for example "ignore this if you did not ask". */
  notice?: string;
  button_label?: string;
  /** Replaces EMAIL_LINK_URL for this email. May contain `{{code}}` and `{{type}}`. */
  link_url?: string;
  /** `false` leaves only the code, with no button. */
  button?: boolean;
}

export type EmailTemplates = Partial<Record<AuthEmailKind, EmailTemplate>>;

/** Placeholders usable in the wording, and in that of notices. The code is deliberately not one: the layout always places it. */
export const COPY_PLACEHOLDERS = ["brand", "expires_minutes"] as const;
export const NOTICE_PLACEHOLDERS = ["brand"] as const;
/** Placeholders usable in a link_url. */
export const LINK_PLACEHOLDERS = ["code", "type"] as const;

const MAX_FIELD = 500;
const TEXT_FIELDS = ["subject", "heading", "body", "notice", "button_label"] as const;
const ONE_LINE_FIELDS = new Set(["subject", "heading", "notice", "button_label"]);
const CODE_FIELDS: readonly string[] = [...TEXT_FIELDS, "link_url", "button"];
const NOTICE_FIELDS: readonly string[] = ["subject", "heading", "body", "notice"];

const PLACEHOLDER = /\{\{\s*([A-Za-z0-9_]*)\s*\}\}/g;

function unknownPlaceholders(value: string, allowed: readonly string[]): string[] {
  const bad: string[] = [];
  for (const match of value.matchAll(PLACEHOLDER)) {
    if (!allowed.includes(match[1]!)) bad.push(`{{${match[1]}}}`);
  }
  return bad;
}

export function hasLinkPlaceholder(value: string): boolean {
  return unknownPlaceholders(value, []).length > 0;
}

function checkLinkUrl(where: string, value: string): void {
  const bad = unknownPlaceholders(value, LINK_PLACEHOLDERS);
  if (bad.length > 0) {
    throw new Error(`${where}: unknown placeholder ${bad.join(", ")} (use {{code}} or {{type}})`);
  }
  const hasPlaceholder = hasLinkPlaceholder(value);
  let parsed: URL;
  try {
    parsed = new URL(value.replace(PLACEHOLDER, "x"));
  } catch {
    throw new Error(`${where}: not a valid URL`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`${where}: must be an http(s) URL`);
  }
  if (!hasPlaceholder && value.includes("#")) {
    throw new Error(`${where}: must not contain a # (the code is added after it), or use {{code}}`);
  }
}

/** Validate a parsed templates object. Throws with the offending path so a typo stops start-up. */
export function parseEmailTemplates(raw: unknown): EmailTemplates {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("email templates must be a JSON object keyed by email name");
  }
  const result: EmailTemplates = {};
  for (const [kind, entry] of Object.entries(raw)) {
    if (!(AUTH_EMAIL_KINDS as readonly string[]).includes(kind)) {
      throw new Error(`unknown email "${kind}" (expected ${AUTH_EMAIL_KINDS.join(", ")})`);
    }
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      throw new Error(`${kind}: must be an object`);
    }
    const isNotice = (NOTICE_KINDS as readonly string[]).includes(kind);
    const fields = isNotice ? NOTICE_FIELDS : CODE_FIELDS;
    const template: Record<string, unknown> = {};
    for (const [field, value] of Object.entries(entry)) {
      const where = `${kind}.${field}`;
      if (!fields.includes(field)) {
        throw new Error(`${kind}: unknown field "${field}" (expected ${fields.join(", ")})`);
      }
      if (field === "button") {
        if (typeof value !== "boolean") throw new Error(`${where}: must be true or false`);
        template[field] = value;
        continue;
      }
      if (typeof value !== "string") throw new Error(`${where}: must be a string`);
      if (value.length > MAX_FIELD) throw new Error(`${where}: longer than ${MAX_FIELD} characters`);
      if (field === "link_url") {
        checkLinkUrl(where, value);
      } else {
        if (ONE_LINE_FIELDS.has(field) && /[\r\n]/.test(value)) {
          throw new Error(`${where}: must not contain a line break`);
        }
        const bad = unknownPlaceholders(value, isNotice ? NOTICE_PLACEHOLDERS : COPY_PLACEHOLDERS);
        if (bad.length > 0) {
          throw new Error(
            `${where}: unknown placeholder ${bad.join(", ")} ` +
              (isNotice
                ? "(use {{brand}})"
                : "(use {{brand}} or {{expires_minutes}}; the code is added by the layout)"),
          );
        }
      }
      template[field] = value;
    }
    result[kind as AuthEmailKind] = template as EmailTemplate;
  }
  return result;
}

/** Read EMAIL_TEMPLATES_FILE once at boot. No file means no overrides. */
export function loadEmailTemplates(file: string | undefined): EmailTemplates {
  if (!file) return {};
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    throw new Error(`EMAIL_TEMPLATES_FILE ${file} could not be read`);
  }
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error(`EMAIL_TEMPLATES_FILE ${file} is not valid JSON`);
  }
  try {
    return parseEmailTemplates(json);
  } catch (error) {
    throw new Error(`EMAIL_TEMPLATES_FILE ${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
}
