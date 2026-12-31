import { findEnvNameProblems, type EnvNameProblems } from "./env-names.js";
import { z } from "zod";
import { loadConfigFile } from "./config-file.js";
import { normalizeOrigin, type NormalizedOrigin } from "./domain-verify.js";

const oneLine = (value: string): boolean => !/[\r\n]/.test(value);
const hexColor = z.string().regex(/^#[0-9a-fA-F]{6}$/, "must be #rrggbb");
const httpUrl = z.url().refine((value) => {
  try {
    const protocol = new URL(value).protocol;
    return protocol === "https:" || protocol === "http:";
  } catch {
    return false;
  }
}, "must be an http(s) URL");
/** `fetch` refuses a URL with credentials, so every delivery to one would fail. */
const webhookUrl = httpUrl.refine((value) => {
  if (!URL.canParse(value)) return true; // Already reported.
  const { username, password } = new URL(value);
  return username === "" && password === "";
}, "must not contain a username or password; the receiver can check the signature instead");

export const DEFAULT_CLIENT_SECRET = "dev-client-secret-change-me";
export const DEFAULT_OPERATOR_TOKEN = "dev-operator-token-change-me!!";
export const DEFAULT_APP_SUB_PEPPER = "dev-only-change-me-32-bytes-minimum!!";
export const DEFAULT_JWKS_ENCRYPTION_KEY = "dev-jwks-key-change-me-32-bytes-min!!";
export const DEFAULT_TOTP_ENCRYPTION_KEY = "dev-totp-key-change-me-32-bytes-min!!";
export const DEFAULT_EMAIL_QUEUE_ENCRYPTION_KEY = "dev-email-queue-key-change-me-32-min!!";
export const DEFAULT_EMAIL_FONT =
  "-apple-system, BlinkMacSystemFont, Segoe UI, Helvetica, Arial, sans-serif";
export const DEFAULT_ALLOWED_ORIGINS =
  "http://localhost:3000,http://localhost:4000,http://localhost:5173";

/** Return true when `hostname` identifies a local loopback host. */
export function isLoopbackHost(hostname: string): boolean {
  const bare = hostname.trim().replace(/^\[(.*)\]$/, "$1").toLowerCase();
  return (
    bare === "localhost" ||
    bare === "127.0.0.1" ||
    bare === "::1" ||
    bare.endsWith(".localhost")
  );
}

/** Abuse-protection flow groups that can independently require proof-of-work. */
export const POW_FLOW_GROUPS = ["login", "register", "recovery", "password", "email"] as const;
export type PowFlowGroup = (typeof POW_FLOW_GROUPS)[number];

/** Parse a comma-separated POW_PROTECT list into validated flow groups. */
export function parsePowProtect(raw: string): PowFlowGroup[] {
  const seen = new Set<PowFlowGroup>();
  const out: PowFlowGroup[] = [];
  for (const part of raw.split(",")) {
    const value = part.trim().toLowerCase();
    if (!value) continue;
    if (!(POW_FLOW_GROUPS as readonly string[]).includes(value)) {
      throw new Error(`unknown POW_PROTECT flow group: ${value}`);
    }
    if (!seen.has(value as PowFlowGroup)) {
      seen.add(value as PowFlowGroup);
      out.push(value as PowFlowGroup);
    }
  }
  return out;
}

/** Return true when proof-of-work is enabled for the given flow group. */
export function powProtectsGroup(
  env: Pick<Env, "POW_ENABLED" | "POW_PROTECT">,
  group: PowFlowGroup,
): boolean {
  if (!env.POW_ENABLED) return false;
  try {
    return parsePowProtect(env.POW_PROTECT).includes(group);
  } catch {
    return false;
  }
}

const API_KEY_SCOPE_RE = /^[a-z0-9][a-z0-9_.:-]{0,63}$/;

/** Parse a comma-separated API_KEY_SELF_SERVICE_SCOPES allowlist (empty when unset/blank). */
export function parseApiKeySelfServiceScopes(raw: string | undefined): string[] {
  if (raw === undefined || raw.trim() === "") return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(",")) {
    const value = part.trim();
    if (!value) continue;
    if (!API_KEY_SCOPE_RE.test(value)) {
      throw new Error(
        `API_KEY_SELF_SERVICE_SCOPES entry "${value}" must match ${API_KEY_SCOPE_RE}`,
      );
    }
    if (!seen.has(value)) {
      seen.add(value);
      out.push(value);
    }
  }
  if (out.length > 64) {
    throw new Error("API_KEY_SELF_SERVICE_SCOPES may contain at most 64 scopes");
  }
  return out;
}

/** Resolve the default TTL for self-service human API keys (7 d capped by max TTL when unset). */
export function resolveSelfServiceDefaultTtl(
  env: Pick<
    Env,
    "API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS" | "API_KEY_SELF_SERVICE_MAX_TTL_SECONDS"
  >,
): number {
  return (
    env.API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS ??
    Math.min(7 * 24 * 60 * 60, env.API_KEY_SELF_SERVICE_MAX_TTL_SECONDS)
  );
}

/**
 * Parse a comma-separated API_KEY_AUDIENCES allowlist.
 * Defaults to `[`${clientId}:api`]` when unset or blank.
 */
export function parseApiKeyAudiences(
  raw: string | undefined,
  clientId: string,
): string[] {
  if (raw === undefined || raw.trim() === "") {
    return [`${clientId}:api`];
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(",")) {
    const value = part.trim();
    if (!value) continue;
    if (value.length > 256) {
      throw new Error("each API_KEY_AUDIENCES entry must be at most 256 characters");
    }
    if (/[\s\p{Cc}]/u.test(value)) {
      throw new Error("API_KEY_AUDIENCES entries must not contain whitespace or control characters");
    }
    if (!seen.has(value)) {
      seen.add(value);
      out.push(value);
    }
  }
  if (out.length === 0) {
    throw new Error("API_KEY_AUDIENCES must contain at least one audience");
  }
  return out;
}

/**
 * Parse a comma-separated origin allowlist into canonical normalized origins.
 * Only http/https origins are valid for browser WebAuthn ceremonies.
 */
export function parseAllowedOrigins(raw: string): NormalizedOrigin[] {
  const seen = new Set<string>();
  const out: NormalizedOrigin[] = [];
  for (const part of raw.split(",")) {
    const value = part.trim();
    if (!value) continue;
    const normalized = normalizeOrigin(value);
    if (normalized.protocol !== "http:" && normalized.protocol !== "https:") {
      throw new Error(`allowed origin must use http or https: ${value}`);
    }
    if (!seen.has(normalized.origin)) {
      seen.add(normalized.origin);
      out.push(normalized);
    }
  }
  return out;
}

const envBoolean = (defaultValue: boolean) =>
  z.preprocess(
    (value) => {
      if (typeof value === "boolean") return value;
      if (typeof value === "string") {
        const normalized = value.trim().toLowerCase();
        if (["true", "1", "yes", "on"].includes(normalized)) return true;
        if (["false", "0", "no", "off"].includes(normalized)) return false;
      }
      return value;
    },
    z.boolean(),
  ).default(defaultValue);

export const envSchema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    PORT: z.coerce.number().int().positive().default(3000),
    BIND_HOST: z.preprocess(
      (value) =>
        typeof value === "string"
          ? value.trim() === ""
            ? undefined
            : value.trim()
          : value,
      z
        .string()
        .min(1)
        .max(253)
        .regex(/^[A-Za-z0-9.:-]+$/, "BIND_HOST must be a valid host address")
        .optional(),
    ),
    CLIENT_IP_HEADER: z.preprocess(
      (value) => (typeof value === "string" && value.trim() === "" ? undefined : value),
      z
        .string()
        .min(1)
        .max(64)
        .regex(/^[A-Za-z0-9-]+$/, "CLIENT_IP_HEADER must be a valid HTTP header name")
        .optional(),
    ),
    // Legacy setting detection: TRUST_PROXY was removed in favor of CLIENT_IP_HEADER.
    TRUST_PROXY: z.string().optional(),
    DB_SCHEMA: z
      .string()
      .min(1)
      .max(63)
      .regex(/^[a-z_][a-z0-9_]*$/, "DB_SCHEMA must be a lowercase PostgreSQL identifier")
      .default("public"),
    DATABASE_URL: z.string().min(1).default("./data/headless-auth.db"),
    DB_POOL_MAX: z.coerce.number().int().min(1).max(100).default(10),

    /** Sign-ins (code exchanges) a backend may make per minute from one address. */
    TOKEN_RATE_LIMIT_PER_MINUTE: z.coerce.number().int().min(1).max(1_000_000).default(3000),

    RP_ID: z.string().min(1).default("localhost"),
    RP_ID_MODE: z.enum(["origin", "configured"]).default("origin"),
    RP_NAME: z.string().min(1).default("headless-auth"),
    API_ORIGIN: z.url().default("http://localhost:3000"),
    ALLOWED_ORIGINS: z.string().min(1).default(DEFAULT_ALLOWED_ORIGINS),
    REGISTRATION_MODE: z.enum(["open", "invite", "closed"]).default("open"),
    PASSWORD_AUTH_ENABLED: envBoolean(false),
    EMAIL_AUTH_ENABLED: envBoolean(false),
    PASSWORD_MIN_LENGTH: z.coerce.number().int().min(8).max(128).default(12),
    /** Extra passwords to refuse, one per line. Read once at boot. */
    PASSWORD_BLOCKLIST_FILE: z.string().min(1).optional(),
    EMAIL_VERIFICATION_TTL_SECONDS: z.coerce.number().int().min(60).max(86_400).default(900),
    TOTP_ENABLED: envBoolean(false),
    TOTP_ENCRYPTION_KEY: z.string().min(16).default(DEFAULT_TOTP_ENCRYPTION_KEY),

    API_KEYS_ENABLED: envBoolean(false),
    API_KEY_DEFAULT_TTL_SECONDS: z.coerce
      .number()
      .int()
      .min(60)
      .max(31_536_000)
      .default(30 * 24 * 60 * 60),
    API_KEY_MAX_TTL_SECONDS: z.coerce
      .number()
      .int()
      .min(60)
      .max(31_536_000)
      .default(90 * 24 * 60 * 60),
    API_KEY_MAX_PER_USER: z.coerce.number().int().min(1).max(1000).default(25),
    API_KEY_SELF_SERVICE_ENABLED: envBoolean(false),
    API_KEY_SELF_SERVICE_AUDIENCE: z.preprocess(
      (value) => (typeof value === "string" && value.trim() === "" ? undefined : value),
      z.string().min(1).max(256).optional(),
    ),
    API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS: z.preprocess(
      (value) => (typeof value === "string" && value.trim() === "" ? undefined : value),
      z.coerce.number().int().min(60).max(31_536_000).optional(),
    ),
    API_KEY_SELF_SERVICE_MAX_TTL_SECONDS: z.coerce
      .number()
      .int()
      .min(60)
      .max(31_536_000)
      .default(30 * 24 * 60 * 60),
    API_KEY_SELF_SERVICE_SCOPES: z.preprocess(
      (value) => (typeof value === "string" && value.trim() === "" ? undefined : value),
      z.string().min(1).max(2048).optional(),
    ),
    API_KEY_AUDIENCES: z.preprocess(
      (value) => (typeof value === "string" && value.trim() === "" ? undefined : value),
      z.string().min(1).max(2048).optional(),
    ),

    POW_ENABLED: envBoolean(false),
    POW_DIFFICULTY: z.coerce.number().int().min(8).max(28).default(18),
    POW_CHALLENGE_TTL_SECONDS: z.coerce.number().int().min(60).max(3600).default(300),
    POW_PROTECT: z.string().min(1).default("login,register,recovery,password,email"),

    CLIENT_ID: z.string().min(1).default("default"),
    CLIENT_SECRET: z.string().min(8).default(DEFAULT_CLIENT_SECRET),
    OPERATOR_TOKEN: z.string().min(16).default(DEFAULT_OPERATOR_TOKEN),
    APP_SUB_PEPPER: z.string().min(16).default(DEFAULT_APP_SUB_PEPPER),
    JWKS_ENCRYPTION_KEY: z.string().min(16).default(DEFAULT_JWKS_ENCRYPTION_KEY),

    EMAIL_PROVIDER: z.enum(["disabled", "console", "webhook", "smtp"]).default("disabled"),
    /** Rejects line breaks so a value can never add a mail header. */
    EMAIL_FROM: z.string().refine(oneLine, "must not contain line breaks").optional(),
    /** Shown in the subject, heading and layout. Defaults to RP_NAME. */
    EMAIL_BRAND_NAME: z
      .string()
      .min(1)
      .max(100)
      .refine(oneLine, "must not contain line breaks")
      .optional(),
    EMAIL_BRAND_COLOR: hexColor.default("#2563eb"),
    EMAIL_BRAND_LOGO_URL: httpUrl.optional(),
    EMAIL_BRAND_LOGO_WIDTH: z.coerce.number().int().min(16).max(400).default(120),
    EMAIL_BRAND_FONT: z
      .string()
      .regex(/^[A-Za-z0-9 ,'"-]{1,200}$/, "letters, digits, spaces, commas, hyphens and quotes only")
      .default(DEFAULT_EMAIL_FONT),
    EMAIL_FOOTER_TEXT: z.string().max(300).optional(),
    EMAIL_BUTTON_COLOR: hexColor.optional(),
    EMAIL_BUTTON_TEXT_COLOR: hexColor.optional(),
    EMAIL_BUTTON_RADIUS: z.coerce.number().int().min(0).max(32).default(6),
    /** Page in your app that opens from the email; the code travels in its fragment. */
    EMAIL_LINK_URL: httpUrl.refine((v) => !v.includes("#"), "must not contain a #").optional(),
    /** JSON file with edited subject, heading and body per email. Read once at boot. */
    EMAIL_TEMPLATES_FILE: z.string().min(1).optional(),
    EMAIL_WEBHOOK_URL: webhookUrl.optional(),
    /** SMTP relay, for example smtp.mx.cloudflare.net. A bare host name, no scheme or port. */
    EMAIL_SMTP_HOST: z
      .string()
      .regex(/^[A-Za-z0-9.-]{1,253}$|^\[[0-9A-Fa-f:]+\]$/, "must be a bare host name")
      .optional(),
    /** 465 uses implicit TLS; other ports must offer STARTTLS in production. */
    EMAIL_SMTP_PORT: z.coerce.number().int().min(1).max(65535).default(465),
    EMAIL_SMTP_USER: z.string().min(1).optional(),
    EMAIL_SMTP_PASSWORD: z.string().min(1).optional(),
    /** Signs every email webhook request (`x-headless-auth-signature`). */
    EMAIL_WEBHOOK_SECRET: z.string().min(16).optional(),
    /** Seals queued mail at rest. Must be identical on every replica. */
    EMAIL_QUEUE_ENCRYPTION_KEY: z.string().min(16).default(DEFAULT_EMAIL_QUEUE_ENCRYPTION_KEY),

    EVENT_WEBHOOK_URL: webhookUrl.optional(),
    EVENT_WEBHOOK_SECRET: z.string().min(16).optional(),

    LOG_LEVEL: z.enum(["debug", "info", "warn", "error"]).default("info"),
    HEADLESS_AUTH_OTEL: z
      .preprocess(
        (value) => (typeof value === "string" ? value.trim().toLowerCase() : value),
        z.enum(["disabled", "enabled"]),
      )
      .default("disabled"),
    OTEL_EXPORTER_OTLP_ENDPOINT: httpUrl.optional(),
    OTEL_SERVICE_NAME: z
      .string()
      .min(1)
      .max(255)
      .refine(oneLine, "must not contain line breaks")
      .optional(),
    OTEL_RESOURCE_ATTRIBUTES: z
      .string()
      .min(1)
      .max(2048)
      .refine(oneLine, "must not contain line breaks")
      .optional(),
  })
  .superRefine((val, ctx) => {
    if (val.TRUST_PROXY !== undefined) {
      ctx.addIssue({
        code: "custom",
        path: ["TRUST_PROXY"],
        message:
          "TRUST_PROXY is no longer supported; set CLIENT_IP_HEADER to the single header your proxy overwrites (for example x-real-ip or cf-connecting-ip) — every other forwarded header is ignored",
      });
    }
    const postgresUrl = /^postgres(?:ql)?:\/\//i.test(val.DATABASE_URL);
    const otherUrlScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(val.DATABASE_URL);
    if (!postgresUrl && otherUrlScheme) {
      ctx.addIssue({
        code: "custom",
        path: ["DATABASE_URL"],
        message: "DATABASE_URL must be a SQLite path, file: URI, :memory:, postgres:// URL, or postgresql:// URL",
      });
    }

    let allowedOrigins: NormalizedOrigin[] = [];
    try {
      allowedOrigins = parseAllowedOrigins(val.ALLOWED_ORIGINS);
      if (allowedOrigins.length === 0) {
        ctx.addIssue({
          code: "custom",
          path: ["ALLOWED_ORIGINS"],
          message: "ALLOWED_ORIGINS must contain at least one valid origin",
        });
      }
    } catch (err) {
      ctx.addIssue({
        code: "custom",
        path: ["ALLOWED_ORIGINS"],
        message: err instanceof Error ? err.message : "invalid ALLOWED_ORIGINS",
      });
    }

    // Browsers refuse a passkey whose RP ID is not the page's host or a parent of it.
    if (val.RP_ID_MODE === "configured") {
      const rpId = val.RP_ID.toLowerCase();
      const outside = allowedOrigins.filter(
        ({ host }) => host !== rpId && !host.endsWith(`.${rpId}`),
      );
      if (outside.length > 0) {
        ctx.addIssue({
          code: "custom",
          path: ["RP_ID"],
          message: `RP_ID ${val.RP_ID} must be the host, or a parent domain, of every allowed origin; it does not cover ${outside.map(({ origin }) => origin).join(", ")}`,
        });
      }
    }

    try {
      if (parsePowProtect(val.POW_PROTECT).length === 0) {
        ctx.addIssue({
          code: "custom",
          path: ["POW_PROTECT"],
          message: "POW_PROTECT must name at least one flow group",
        });
      }
    } catch (err) {
      ctx.addIssue({
        code: "custom",
        path: ["POW_PROTECT"],
        message: err instanceof Error ? err.message : "invalid POW_PROTECT",
      });
    }

    if (val.API_KEY_DEFAULT_TTL_SECONDS > val.API_KEY_MAX_TTL_SECONDS) {
      ctx.addIssue({
        code: "custom",
        path: ["API_KEY_DEFAULT_TTL_SECONDS"],
        message: "API_KEY_DEFAULT_TTL_SECONDS must be less than or equal to API_KEY_MAX_TTL_SECONDS",
      });
    }

    try {
      const apiKeyAudiences = parseApiKeyAudiences(val.API_KEY_AUDIENCES, val.CLIENT_ID);
      const accountAudience = `${val.API_ORIGIN}/v1/inline/account`;
      for (const aud of apiKeyAudiences) {
        if (aud === val.CLIENT_ID) {
          ctx.addIssue({
            code: "custom",
            path: ["API_KEY_AUDIENCES"],
            message: `API_KEY_AUDIENCES must not include CLIENT_ID (${val.CLIENT_ID}); keep API key audiences distinct from id_token`,
          });
        } else if (aud === accountAudience) {
          ctx.addIssue({
            code: "custom",
            path: ["API_KEY_AUDIENCES"],
            message: "API_KEY_AUDIENCES must not include the account-token audience",
          });
        }
      }
      if (
        val.API_KEY_SELF_SERVICE_AUDIENCE !== undefined &&
        !apiKeyAudiences.includes(val.API_KEY_SELF_SERVICE_AUDIENCE)
      ) {
        ctx.addIssue({
          code: "custom",
          path: ["API_KEY_SELF_SERVICE_AUDIENCE"],
          message: "API_KEY_SELF_SERVICE_AUDIENCE must be included in API_KEY_AUDIENCES",
        });
      }
    } catch (err) {
      ctx.addIssue({
        code: "custom",
        path: ["API_KEY_AUDIENCES"],
        message: err instanceof Error ? err.message : "invalid API_KEY_AUDIENCES",
      });
    }

    if (val.API_KEY_SELF_SERVICE_ENABLED && !val.API_KEYS_ENABLED) {
      ctx.addIssue({
        code: "custom",
        path: ["API_KEY_SELF_SERVICE_ENABLED"],
        message: "API_KEY_SELF_SERVICE_ENABLED requires API_KEYS_ENABLED=true",
      });
    }
    if (val.API_KEY_SELF_SERVICE_ENABLED && val.API_KEY_SELF_SERVICE_AUDIENCE === undefined) {
      ctx.addIssue({
        code: "custom",
        path: ["API_KEY_SELF_SERVICE_AUDIENCE"],
        message: "API_KEY_SELF_SERVICE_AUDIENCE is required when API_KEY_SELF_SERVICE_ENABLED=true",
      });
    }
    if (
      val.API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS !== undefined &&
      val.API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS > val.API_KEY_SELF_SERVICE_MAX_TTL_SECONDS
    ) {
      ctx.addIssue({
        code: "custom",
        path: ["API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS"],
        message:
          "API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS must be less than or equal to API_KEY_SELF_SERVICE_MAX_TTL_SECONDS",
      });
    }
    if (
      val.API_KEY_SELF_SERVICE_ENABLED &&
      val.API_KEY_SELF_SERVICE_MAX_TTL_SECONDS > val.API_KEY_MAX_TTL_SECONDS
    ) {
      ctx.addIssue({
        code: "custom",
        path: ["API_KEY_SELF_SERVICE_MAX_TTL_SECONDS"],
        message:
          "API_KEY_SELF_SERVICE_MAX_TTL_SECONDS must be less than or equal to API_KEY_MAX_TTL_SECONDS",
      });
    }
    try {
      parseApiKeySelfServiceScopes(val.API_KEY_SELF_SERVICE_SCOPES);
    } catch (err) {
      ctx.addIssue({
        code: "custom",
        path: ["API_KEY_SELF_SERVICE_SCOPES"],
        message: err instanceof Error ? err.message : "invalid API_KEY_SELF_SERVICE_SCOPES",
      });
    }

    if (val.EMAIL_PROVIDER === "webhook" && !val.EMAIL_WEBHOOK_URL) {
      ctx.addIssue({
        code: "custom",
        path: ["EMAIL_WEBHOOK_URL"],
        message: "EMAIL_WEBHOOK_URL is required when EMAIL_PROVIDER=webhook",
      });
    }

    if (val.EMAIL_PROVIDER === "smtp") {
      if (!val.EMAIL_SMTP_HOST) {
        ctx.addIssue({
          code: "custom",
          path: ["EMAIL_SMTP_HOST"],
          message: "EMAIL_SMTP_HOST is required when EMAIL_PROVIDER=smtp",
        });
      }
      if (!val.EMAIL_FROM) {
        ctx.addIssue({
          code: "custom",
          path: ["EMAIL_FROM"],
          message: "EMAIL_FROM is required when EMAIL_PROVIDER=smtp",
        });
      }
    }
    if (Boolean(val.EMAIL_SMTP_USER) !== Boolean(val.EMAIL_SMTP_PASSWORD)) {
      ctx.addIssue({
        code: "custom",
        path: [val.EMAIL_SMTP_USER ? "EMAIL_SMTP_PASSWORD" : "EMAIL_SMTP_USER"],
        message: "EMAIL_SMTP_USER and EMAIL_SMTP_PASSWORD must be set together",
      });
    }

    if (val.EMAIL_PROVIDER === "webhook" && !val.EMAIL_WEBHOOK_SECRET) {
      ctx.addIssue({
        code: "custom",
        path: ["EMAIL_WEBHOOK_SECRET"],
        message: "EMAIL_WEBHOOK_SECRET is required when EMAIL_PROVIDER=webhook",
      });
    }

    if (val.EVENT_WEBHOOK_URL && !val.EVENT_WEBHOOK_SECRET) {
      ctx.addIssue({
        code: "custom",
        path: ["EVENT_WEBHOOK_SECRET"],
        message: "EVENT_WEBHOOK_SECRET is required when EVENT_WEBHOOK_URL is set",
      });
    }

    if (val.NODE_ENV === "development") {
      let apiHostIsLoopback = true;
      try {
        apiHostIsLoopback = isLoopbackHost(new URL(val.API_ORIGIN).hostname);
      } catch {
        // Unparseable URLs are already rejected by the z.url() schema check.
      }
      const allowedAreLoopback = allowedOrigins.every((origin) => isLoopbackHost(origin.host));
      if (!apiHostIsLoopback || !allowedAreLoopback) {
        for (const secretName of defaultSecretEnvNames(val)) {
          ctx.addIssue({
            code: "custom",
            path: [secretName],
            message: `${secretName} must be changed from the development default when using non-localhost origins`,
          });
        }
      }
    }

    if (val.NODE_ENV === "production") {
      try {
        if (new URL(val.API_ORIGIN).protocol !== "https:") {
          ctx.addIssue({
            code: "custom",
            path: ["API_ORIGIN"],
            message: "API_ORIGIN must use https in production",
          });
        }
      } catch {
        // Unparseable URLs are already rejected by the z.url() schema check.
      }
      if (allowedOrigins.some((origin) => origin.protocol !== "https:")) {
        ctx.addIssue({
          code: "custom",
          path: ["ALLOWED_ORIGINS"],
          message: "ALLOWED_ORIGINS must use https in production",
        });
      }
      if (val.EMAIL_AUTH_ENABLED && val.EMAIL_PROVIDER !== "webhook" && val.EMAIL_PROVIDER !== "smtp") {
        ctx.addIssue({
          code: "custom",
          path: ["EMAIL_PROVIDER"],
          message:
            "EMAIL_PROVIDER must be webhook or smtp when EMAIL_AUTH_ENABLED=true in production (disabled delivers nothing and console prints no codes)",
        });
      }
      for (const [path, value] of [
        ["EMAIL_WEBHOOK_URL", val.EMAIL_WEBHOOK_URL],
        ["EMAIL_LINK_URL", val.EMAIL_LINK_URL],
        ["EMAIL_BRAND_LOGO_URL", val.EMAIL_BRAND_LOGO_URL],
        ["EVENT_WEBHOOK_URL", val.EVENT_WEBHOOK_URL],
      ] as const) {
        try {
          if (value !== undefined && new URL(value).protocol !== "https:") {
            ctx.addIssue({
              code: "custom",
              path: [path],
              message: `${path} must use https in production`,
            });
          }
        } catch {
          // Unparseable URLs are already rejected by the z.url() schema check.
        }
      }
      if (val.CLIENT_SECRET === DEFAULT_CLIENT_SECRET || val.CLIENT_SECRET.length < 16) {
        ctx.addIssue({
          code: "custom",
          path: ["CLIENT_SECRET"],
          message: "CLIENT_SECRET must be changed from the development default and be at least 16 characters in production",
        });
      }
      if (val.OPERATOR_TOKEN === DEFAULT_OPERATOR_TOKEN || val.OPERATOR_TOKEN.length < 24) {
        ctx.addIssue({
          code: "custom",
          path: ["OPERATOR_TOKEN"],
          message: "OPERATOR_TOKEN must be changed from the development default and be at least 24 characters in production",
        });
      }
      if (val.APP_SUB_PEPPER === DEFAULT_APP_SUB_PEPPER || val.APP_SUB_PEPPER.length < 24) {
        ctx.addIssue({
          code: "custom",
          path: ["APP_SUB_PEPPER"],
          message: "APP_SUB_PEPPER must be changed from the development default and be at least 24 characters in production",
        });
      }
      if (
        val.JWKS_ENCRYPTION_KEY === DEFAULT_JWKS_ENCRYPTION_KEY ||
        val.JWKS_ENCRYPTION_KEY.length < 24
      ) {
        ctx.addIssue({
          code: "custom",
          path: ["JWKS_ENCRYPTION_KEY"],
          message: "JWKS_ENCRYPTION_KEY must be changed from the development default and be at least 24 characters in production",
        });
      }
      if (
        val.TOTP_ENABLED &&
        (val.TOTP_ENCRYPTION_KEY === DEFAULT_TOTP_ENCRYPTION_KEY ||
          val.TOTP_ENCRYPTION_KEY.length < 24)
      ) {
        ctx.addIssue({
          code: "custom",
          path: ["TOTP_ENCRYPTION_KEY"],
          message: "TOTP_ENCRYPTION_KEY must be changed from the development default and be at least 24 characters in production",
        });
      }
      if (val.EMAIL_WEBHOOK_SECRET && val.EMAIL_WEBHOOK_SECRET.length < 24) {
        ctx.addIssue({
          code: "custom",
          path: ["EMAIL_WEBHOOK_SECRET"],
          message: "EMAIL_WEBHOOK_SECRET must be at least 24 characters in production",
        });
      }
      if (
        val.EMAIL_PROVIDER !== "disabled" &&
        (val.EMAIL_QUEUE_ENCRYPTION_KEY === DEFAULT_EMAIL_QUEUE_ENCRYPTION_KEY ||
          val.EMAIL_QUEUE_ENCRYPTION_KEY.length < 24)
      ) {
        ctx.addIssue({
          code: "custom",
          path: ["EMAIL_QUEUE_ENCRYPTION_KEY"],
          message:
            "EMAIL_QUEUE_ENCRYPTION_KEY must be changed from the development default and be at least 24 characters in production when email delivery is on",
        });
      }
      if (val.EVENT_WEBHOOK_SECRET && val.EVENT_WEBHOOK_SECRET.length < 24) {
        ctx.addIssue({
          code: "custom",
          path: ["EVENT_WEBHOOK_SECRET"],
          message: "EVENT_WEBHOOK_SECRET must be at least 24 characters in production",
        });
      }
    }
  });

export type Env = z.infer<typeof envSchema>;

/** Return the environment variable names that still hold development defaults. */
export function defaultSecretEnvNames(
  env: Pick<
    Env,
    | "CLIENT_SECRET"
    | "OPERATOR_TOKEN"
    | "APP_SUB_PEPPER"
    | "JWKS_ENCRYPTION_KEY"
    | "TOTP_ENABLED"
    | "TOTP_ENCRYPTION_KEY"
    | "EMAIL_PROVIDER"
    | "EMAIL_QUEUE_ENCRYPTION_KEY"
  >,
): string[] {
  const names: string[] = [];
  if (env.CLIENT_SECRET === DEFAULT_CLIENT_SECRET) names.push("CLIENT_SECRET");
  if (env.OPERATOR_TOKEN === DEFAULT_OPERATOR_TOKEN) names.push("OPERATOR_TOKEN");
  if (env.APP_SUB_PEPPER === DEFAULT_APP_SUB_PEPPER) names.push("APP_SUB_PEPPER");
  if (env.JWKS_ENCRYPTION_KEY === DEFAULT_JWKS_ENCRYPTION_KEY) names.push("JWKS_ENCRYPTION_KEY");
  if (env.TOTP_ENABLED && env.TOTP_ENCRYPTION_KEY === DEFAULT_TOTP_ENCRYPTION_KEY) {
    names.push("TOTP_ENCRYPTION_KEY");
  }
  if (
    env.EMAIL_PROVIDER !== "disabled" &&
    env.EMAIL_QUEUE_ENCRYPTION_KEY === DEFAULT_EMAIL_QUEUE_ENCRYPTION_KEY
  ) {
    names.push("EMAIL_QUEUE_ENCRYPTION_KEY");
  }
  return names;
}

/** Return true when `originUrl`'s canonical origin is exactly allowlisted. */
export function isOriginAllowed(
  env: Pick<Env, "ALLOWED_ORIGINS">,
  originUrl: string,
): boolean {
  try {
    const candidate = normalizeOrigin(originUrl).origin;
    return parseAllowedOrigins(env.ALLOWED_ORIGINS).some((o) => o.origin === candidate);
  } catch {
    return false;
  }
}

/** Find variables that were probably meant for this service but are not read by it. */
export function checkEnvNames(env: Record<string, string | undefined>): EnvNameProblems {
  return findEnvNameProblems(env, Object.keys(envSchema.shape));
}

export function loadEnv(overrides: Partial<Record<keyof Env, unknown>> = {}): Env {
  const configFile = process.env.CONFIG_FILE?.trim();
  const fileConfig: Partial<Record<string, unknown>> = configFile ? loadConfigFile(configFile) : {};
  const misspelled = checkEnvNames(process.env).misspelled.filter(
    ({ meant }) => fileConfig[meant] === undefined,
  );
  if (misspelled.length > 0) {
    const lines = misspelled.map(({ name, meant }) => `  ${name}: did you mean ${meant}?`);
    throw new Error(
      `Misspelled environment variables:\n${lines.join("\n")}\nIf one belongs to another program, set the suggested variable as well.`,
    );
  }
  const definedProcessEnv: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined) {
      definedProcessEnv[key] = value;
    }
  }
  const parsed = envSchema.safeParse({ ...fileConfig, ...definedProcessEnv, ...overrides });
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((i) => `  ${i.path.join(".")}: ${i.message}`)
      .join("\n");
    throw new Error(`Invalid environment:\n${issues}`);
  }
  return parsed.data;
}
