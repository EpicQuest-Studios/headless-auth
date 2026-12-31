import { describe, expect, it } from "vitest";
import {
  DEFAULT_EMAIL_QUEUE_ENCRYPTION_KEY,
  defaultSecretEnvNames,
  envSchema,
  isLoopbackHost,
  parseApiKeyAudiences,
  parseApiKeySelfServiceScopes,
  parsePowProtect,
  powProtectsGroup,
  resolveSelfServiceDefaultTtl,
} from "../src/index.js";

const base = {
  NODE_ENV: "test",
  DATABASE_URL: ":memory:",
  API_ORIGIN: "http://localhost:3000",
  ALLOWED_ORIGINS: "http://localhost:3000",
  CLIENT_SECRET: "test-client-secret",
  APP_SUB_PEPPER: "test-pepper-test-pepper-test-pepper",
};

describe("authentication foundation environment configuration", () => {
  it("defaults password and email authentication to disabled", () => {
    const env = envSchema.parse(base);
    expect(env.PASSWORD_AUTH_ENABLED).toBe(false);
    expect(env.EMAIL_AUTH_ENABLED).toBe(false);
    expect(env.CLIENT_IP_HEADER).toBeUndefined();
    expect(env.DB_SCHEMA).toBe("public");
    expect(env.PASSWORD_MIN_LENGTH).toBe(12);
    expect(env.EMAIL_VERIFICATION_TTL_SECONDS).toBe(900);
  });

  it("defaults RP_ID_MODE to origin and accepts configured parent-domain mode", () => {
    expect(envSchema.parse(base).RP_ID_MODE).toBe("origin");
    expect(envSchema.parse({ ...base, RP_ID_MODE: "configured" }).RP_ID_MODE).toBe("configured");
    expect(envSchema.safeParse({ ...base, RP_ID_MODE: "parent" }).success).toBe(false);
  });

  it("refuses configured mode when an allowed origin is outside RP_ID", () => {
    const configured = { ...base, RP_ID_MODE: "configured", RP_ID: "auth.example.com" };
    const wrong = envSchema.safeParse({
      ...configured,
      ALLOWED_ORIGINS: "https://auth.example.com,https://app.example.com",
    });
    expect(wrong.success).toBe(false);
    expect(wrong.error?.issues).toEqual([
      expect.objectContaining({
        path: ["RP_ID"],
        message: expect.stringContaining("https://app.example.com"),
      }),
    ]);
    // A shared suffix is not a parent domain.
    expect(
      envSchema.safeParse({
        ...configured,
        RP_ID: "example.com",
        ALLOWED_ORIGINS: "https://notexample.com",
      }).success,
    ).toBe(false);
    expect(
      envSchema.safeParse({
        ...configured,
        RP_ID: "Example.com",
        ALLOWED_ORIGINS: "https://example.com,https://app.example.com",
      }).success,
    ).toBe(true);
    // Origin mode ignores RP_ID.
    expect(
      envSchema.safeParse({ ...base, RP_ID: "auth.example.com", ALLOWED_ORIGINS: "https://app.example.com" })
        .success,
    ).toBe(true);
  });

  it("caps /v1/token at 3000 requests a minute unless configured", () => {
    expect(envSchema.parse(base).TOKEN_RATE_LIMIT_PER_MINUTE).toBe(3000);
    expect(
      envSchema.parse({ ...base, TOKEN_RATE_LIMIT_PER_MINUTE: "50" }).TOKEN_RATE_LIMIT_PER_MINUTE,
    ).toBe(50);
    expect(envSchema.safeParse({ ...base, TOKEN_RATE_LIMIT_PER_MINUTE: "0" }).success).toBe(false);
  });

  it.each([
    ["false", false],
    ["0", false],
    ["no", false],
    ["off", false],
    ["true", true],
    ["1", true],
    ["yes", true],
    ["on", true],
  ])("parses boolean-like string %s without truthiness confusion", (input, expected) => {
    expect(envSchema.parse({ ...base, PASSWORD_AUTH_ENABLED: input }).PASSWORD_AUTH_ENABLED).toBe(expected);
  });

  it("accepts actual booleans and validates numeric bounds", () => {
    expect(envSchema.parse({ ...base, PASSWORD_AUTH_ENABLED: true }).PASSWORD_AUTH_ENABLED).toBe(true);
    expect(envSchema.safeParse({ ...base, PASSWORD_MIN_LENGTH: 7 }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, PASSWORD_MIN_LENGTH: 129 }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, EMAIL_VERIFICATION_TTL_SECONDS: 59 }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, EMAIL_VERIFICATION_TTL_SECONDS: 86400 }).success).toBe(true);
  });

  it("requires EMAIL_PROVIDER=webhook for email auth in production but allows other providers elsewhere", () => {
    const prod = {
      ...base,
      NODE_ENV: "production",
      API_ORIGIN: "https://auth.example.com",
      ALLOWED_ORIGINS: "https://app.example.com",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
      EMAIL_AUTH_ENABLED: "true",
    };
    // Both non-delivering providers are rejected in production.
    for (const provider of ["disabled", "console"]) {
      const parsed = envSchema.safeParse({ ...prod, EMAIL_PROVIDER: provider });
      expect(parsed.success).toBe(false);
      if (!parsed.success) {
        const paths = parsed.error.issues.map((issue) => issue.path.join("."));
        expect(paths).toContain("EMAIL_PROVIDER");
      }
    }
    // The webhook provider satisfies the rule (with its required URL).
    expect(
      envSchema.safeParse({
        ...prod,
        EMAIL_PROVIDER: "webhook",
        EMAIL_WEBHOOK_URL: "https://mailer.example.com/hook",
        EMAIL_WEBHOOK_SECRET: "production-email-webhook-secret",
        EMAIL_QUEUE_ENCRYPTION_KEY: "production-email-queue-key-ok",
      }).success,
    ).toBe(true);
    // Outside production any provider is accepted.
    for (const provider of ["disabled", "console", "webhook"]) {
      const parsed = envSchema.safeParse({
        ...base,
        EMAIL_AUTH_ENABLED: "true",
        EMAIL_PROVIDER: provider,
        ...(provider === "webhook"
          ? {
              EMAIL_WEBHOOK_URL: "https://mailer.example.com/hook",
              EMAIL_WEBHOOK_SECRET: "dev-email-webhook-secret",
            }
          : {}),
      });
      expect(parsed.success).toBe(true);
    }
    expect(envSchema.parse({
      ...base,
      EMAIL_AUTH_ENABLED: "true",
      EMAIL_PROVIDER: "disabled",
    }).EMAIL_AUTH_ENABLED).toBe(true);

    const shortProdSecrets = envSchema.safeParse({
      ...base,
      NODE_ENV: "production",
      CLIENT_SECRET: "short-secret",
      APP_SUB_PEPPER: "short-pepper-16c",
    });
    expect(shortProdSecrets.success).toBe(false);
  });

  it("requires webhook URLs to use https in production and tolerates http elsewhere", () => {
    const prod = {
      ...base,
      NODE_ENV: "production",
      API_ORIGIN: "https://auth.example.com",
      ALLOWED_ORIGINS: "https://app.example.com",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
    };
    for (const [key, extra] of [
      [
        "EMAIL_WEBHOOK_URL",
        {
          EMAIL_PROVIDER: "webhook",
          EMAIL_WEBHOOK_SECRET: "production-email-webhook-secret",
          EMAIL_QUEUE_ENCRYPTION_KEY: "production-email-queue-key-ok",
        },
      ],
      ["EVENT_WEBHOOK_URL", { EVENT_WEBHOOK_SECRET: "production-webhook-secret!" }],
    ] as const) {
      const insecure = envSchema.safeParse({
        ...prod,
        ...extra,
        [key]: "http://hooks.internal.example/hook",
      });
      expect(insecure.success).toBe(false);
      if (!insecure.success) {
        const paths = insecure.error.issues.map((issue) => issue.path.join("."));
        expect(paths).toContain(key);
      }
      // Even loopback http is rejected once NODE_ENV=production.
      const loopback = envSchema.safeParse({
        ...prod,
        ...extra,
        [key]: "http://localhost:8080/hook",
      });
      expect(loopback.success).toBe(false);
      const secure = envSchema.safeParse({
        ...prod,
        ...extra,
        [key]: "https://ops.example.com/hook",
      });
      expect(secure.success).toBe(true);
      // Non-production deployments may use plain http, e.g. localhost testing.
      for (const url of ["http://localhost:8080/hook", "http://127.0.0.1:4318/hook"]) {
        expect(
          envSchema.safeParse({ ...base, ...extra, [key]: url }).success,
        ).toBe(true);
      }
    }
  });

  it("rejects default and short OPERATOR_TOKEN in production", () => {
    const prod = {
      ...base,
      NODE_ENV: "production",
      API_ORIGIN: "https://auth.example.com",
      ALLOWED_ORIGINS: "https://app.example.com",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
      OPERATOR_TOKEN: "production-operator-token!!",
    };
    expect(envSchema.safeParse(prod).success).toBe(true);
    const defaulted = envSchema.safeParse({ ...prod, OPERATOR_TOKEN: undefined });
    expect(defaulted.success).toBe(false);
    if (!defaulted.success) {
      const paths = defaulted.error.issues.map((issue) => issue.path.join("."));
      expect(paths).toContain("OPERATOR_TOKEN");
    }
    expect(
      envSchema.safeParse({ ...prod, OPERATOR_TOKEN: "dev-operator-token-change-me!!" }).success,
    ).toBe(false);
    expect(
      envSchema.safeParse({ ...prod, OPERATOR_TOKEN: "sixteen-chars-here" }).success,
    ).toBe(false);
    expect(
      envSchema.parse({ ...base, OPERATOR_TOKEN: "sixteen-chars-here" }).OPERATOR_TOKEN,
    ).toBe("sixteen-chars-here");
    expect(envSchema.parse(base).OPERATOR_TOKEN).toBe("dev-operator-token-change-me!!");
  });

  it("rejects default and short JWKS_ENCRYPTION_KEY in production", () => {
    const prod = {
      ...base,
      NODE_ENV: "production",
      API_ORIGIN: "https://auth.example.com",
      ALLOWED_ORIGINS: "https://app.example.com",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
    };
    // Omitting the key falls back to the development default, which production
    // validation must reject like the other development secrets.
    const defaulted = envSchema.safeParse(prod);
    expect(defaulted.success).toBe(false);
    if (!defaulted.success) {
      const paths = defaulted.error.issues.map((issue) => issue.path.join("."));
      expect(paths).toContain("JWKS_ENCRYPTION_KEY");
    }
    expect(
      envSchema.safeParse({
        ...prod,
        JWKS_ENCRYPTION_KEY: "dev-jwks-key-change-me-32-bytes-min!!",
      }).success,
    ).toBe(false);
    // Between the 16-character schema minimum and the 24-character production
    // floor is rejected only in production.
    expect(
      envSchema.safeParse({ ...prod, JWKS_ENCRYPTION_KEY: "sixteen-chars-here" }).success,
    ).toBe(false);
    expect(
      envSchema.parse({ ...base, JWKS_ENCRYPTION_KEY: "sixteen-chars-here" })
        .JWKS_ENCRYPTION_KEY,
    ).toBe("sixteen-chars-here");
  });

  it("defaults JWKS_ENCRYPTION_KEY to the development value", () => {
    const env = envSchema.parse(base);
    expect(env.JWKS_ENCRYPTION_KEY).toBe("dev-jwks-key-change-me-32-bytes-min!!");
    expect(envSchema.safeParse({ ...base, JWKS_ENCRYPTION_KEY: "short" }).success).toBe(false);
  });

  it("defaults proof-of-work protection to disabled with all flow groups configured", () => {
    const env = envSchema.parse(base);
    expect(env.POW_ENABLED).toBe(false);
    expect(env.POW_DIFFICULTY).toBe(18);
    expect(env.POW_CHALLENGE_TTL_SECONDS).toBe(300);
    expect(env.POW_PROTECT).toBe("login,register,recovery,password,email");
  });

  it("validates POW difficulty, challenge TTL, and protect-list bounds", () => {
    expect(envSchema.safeParse({ ...base, POW_DIFFICULTY: 7 }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, POW_DIFFICULTY: 29 }).success).toBe(false);
    expect(envSchema.parse({ ...base, POW_DIFFICULTY: 20 }).POW_DIFFICULTY).toBe(20);
    expect(envSchema.safeParse({ ...base, POW_CHALLENGE_TTL_SECONDS: 59 }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, POW_CHALLENGE_TTL_SECONDS: 3601 }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, POW_PROTECT: "login,bogus" }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, POW_PROTECT: ", ," }).success).toBe(false);
  });

  it("parses POW_PROTECT flow groups case-insensitively without duplicates", () => {
    expect(parsePowProtect("Login, EMAIL,login")).toEqual(["login", "email"]);
    expect(() => parsePowProtect("login,nope")).toThrow(/unknown POW_PROTECT flow group/);
  });

  it("powProtectsGroup respects the master toggle and configured flow groups", () => {
    const env = envSchema.parse({ ...base, POW_ENABLED: "true", POW_PROTECT: "login,email" });
    expect(powProtectsGroup(env, "login")).toBe(true);
    expect(powProtectsGroup(env, "email")).toBe(true);
    expect(powProtectsGroup(env, "register")).toBe(false);
    expect(powProtectsGroup(env, "recovery")).toBe(false);
    expect(powProtectsGroup(env, "password")).toBe(false);
    expect(powProtectsGroup(envSchema.parse(base), "login")).toBe(false);
  });
it("accepts a valid CLIENT_IP_HEADER and treats empty as unset", () => {
    expect(envSchema.parse({ ...base, CLIENT_IP_HEADER: "cf-connecting-ip" }).CLIENT_IP_HEADER).toBe("cf-connecting-ip");
    expect(envSchema.parse({ ...base, CLIENT_IP_HEADER: "x-real-ip" }).CLIENT_IP_HEADER).toBe("x-real-ip");
    expect(envSchema.parse({ ...base, CLIENT_IP_HEADER: "" }).CLIENT_IP_HEADER).toBeUndefined();
    expect(envSchema.safeParse({ ...base, CLIENT_IP_HEADER: "x weird header" }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, CLIENT_IP_HEADER: `x-${"a".repeat(64)}` }).success).toBe(false);
  });

  it("rejects the removed TRUST_PROXY setting with a migration hint", () => {
    const parsed = envSchema.safeParse({ ...base, TRUST_PROXY: "true" });
    expect(parsed.success).toBe(false);
    if (!parsed.success) {
      const issue = parsed.error.issues.find((i) => i.path.join(".") === "TRUST_PROXY");
      expect(issue?.message).toContain("CLIENT_IP_HEADER");
    }
  });

  it("requires EVENT_WEBHOOK_SECRET when EVENT_WEBHOOK_URL is set", () => {
    const missingSecret = envSchema.safeParse({
      ...base,
      EVENT_WEBHOOK_URL: "https://ops.example.com/hooks/headless-auth",
    });
    expect(missingSecret.success).toBe(false);
    if (!missingSecret.success) {
      const paths = missingSecret.error.issues.map((issue) => issue.path.join("."));
      expect(paths).toContain("EVENT_WEBHOOK_SECRET");
    }
    // Secret alone, URL+secret together, and neither are all valid.
    expect(envSchema.parse(base).EVENT_WEBHOOK_URL).toBeUndefined();
    expect(envSchema.parse(base).EVENT_WEBHOOK_SECRET).toBeUndefined();
    expect(
      envSchema.parse({ ...base, EVENT_WEBHOOK_SECRET: "sixteen-chars-here" })
        .EVENT_WEBHOOK_SECRET,
    ).toBe("sixteen-chars-here");
    const paired = envSchema.parse({
      ...base,
      EVENT_WEBHOOK_URL: "https://ops.example.com/hooks/headless-auth",
      EVENT_WEBHOOK_SECRET: "sixteen-chars-here",
    });
    expect(paired.EVENT_WEBHOOK_URL).toBe("https://ops.example.com/hooks/headless-auth");
    expect(paired.EVENT_WEBHOOK_SECRET).toBe("sixteen-chars-here");
    // Below the 16-character schema floor or a non-URL endpoint is rejected.
    expect(envSchema.safeParse({ ...base, EVENT_WEBHOOK_SECRET: "short" }).success).toBe(false);
    expect(
      envSchema.safeParse({
        ...base,
        EVENT_WEBHOOK_URL: "not-a-url",
        EVENT_WEBHOOK_SECRET: "sixteen-chars-here",
      }).success,
    ).toBe(false);
  });

  it("rejects webhook URLs with a username or password, which fetch refuses to call", () => {
    const parse = (key: string, url: string) =>
      envSchema.safeParse({
        ...base,
        EMAIL_PROVIDER: "webhook",
        EMAIL_WEBHOOK_URL: "https://ops.example.com/mail",
        EMAIL_WEBHOOK_SECRET: "sixteen-chars-here",
        EVENT_WEBHOOK_SECRET: "sixteen-chars-here",
        [key]: url,
      });
    for (const key of ["EVENT_WEBHOOK_URL", "EMAIL_WEBHOOK_URL"]) {
      expect(parse(key, "https://ops.example.com/hook?key=abc").success).toBe(true);
      for (const url of ["https://ops:hunter2@ops.example.com/hook", "https://ops@ops.example.com/"]) {
        const result = parse(key, url);
        expect(result.error?.issues.map((issue) => issue.path.join("."))).toEqual([key]);
        expect(JSON.stringify(result.error?.issues)).not.toContain("hunter2");
      }
    }
  });

  it("requires a longer EVENT_WEBHOOK_SECRET in production", () => {
    const prod = {
      ...base,
      NODE_ENV: "production",
      API_ORIGIN: "https://auth.example.com",
      ALLOWED_ORIGINS: "https://app.example.com",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
    };
    // Between the 16-character schema minimum and the 24-character production
    // floor is accepted outside production and rejected inside it.
    const shortSecret = envSchema.safeParse({ ...prod, EVENT_WEBHOOK_SECRET: "sixteen-chars-here" });
    expect(shortSecret.success).toBe(false);
    if (!shortSecret.success) {
      const paths = shortSecret.error.issues.map((issue) => issue.path.join("."));
      expect(paths).toContain("EVENT_WEBHOOK_SECRET");
    }
    expect(
      envSchema.safeParse({
        ...prod,
        EVENT_WEBHOOK_URL: "https://ops.example.com/hooks/headless-auth",
        EVENT_WEBHOOK_SECRET: "production-webhook-secret!",
      }).success,
    ).toBe(true);
    // URL without the secret keeps failing in production too.
    expect(
      envSchema.safeParse({ ...prod, EVENT_WEBHOOK_URL: "https://ops.example.com/hooks" }).success,
    ).toBe(false);
  });

  it("validates DB_SCHEMA as a lowercase PostgreSQL identifier", () => {
    expect(envSchema.parse({ ...base, DB_SCHEMA: "headless_auth" }).DB_SCHEMA).toBe("headless_auth");
    expect(envSchema.parse({ ...base, DB_SCHEMA: "app_schema_2" }).DB_SCHEMA).toBe("app_schema_2");
    expect(envSchema.safeParse({ ...base, DB_SCHEMA: "Public" }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, DB_SCHEMA: "2bad" }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, DB_SCHEMA: "has-dash" }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, DB_SCHEMA: "x".repeat(64) }).success).toBe(false);
  });

  it("keeps TOTP off by default and demands its own key in production", () => {
    const defaults = envSchema.parse(base);
    expect(defaults.TOTP_ENABLED).toBe(false);
    expect(defaults.TOTP_ENCRYPTION_KEY.length).toBeGreaterThanOrEqual(16);

    const prod = {
      ...base,
      NODE_ENV: "production",
      API_ORIGIN: "https://auth.example.com",
      ALLOWED_ORIGINS: "https://app.example.com",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
    };
    // Off: the development default key is irrelevant.
    expect(envSchema.safeParse(prod).success).toBe(true);
    const enabled = envSchema.safeParse({ ...prod, TOTP_ENABLED: "true" });
    expect(enabled.success).toBe(false);
    if (!enabled.success) {
      expect(enabled.error.issues.map((i) => i.path.join("."))).toContain("TOTP_ENCRYPTION_KEY");
    }
    expect(
      envSchema.safeParse({
        ...prod,
        TOTP_ENABLED: "true",
        TOTP_ENCRYPTION_KEY: "production-totp-key-with-length",
      }).success,
    ).toBe(true);
  });

  describe("email delivery settings", () => {
    const prod = {
      ...base,
      NODE_ENV: "production",
      API_ORIGIN: "https://auth.example.com",
      ALLOWED_ORIGINS: "https://app.example.com",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
    };
    const issuePaths = (input: Record<string, unknown>) => {
      const parsed = envSchema.safeParse(input);
      return parsed.success ? [] : parsed.error.issues.map((i) => i.path.join("."));
    };

    it("requires a webhook signing secret with the webhook provider", () => {
      const input = {
        ...base,
        EMAIL_PROVIDER: "webhook",
        EMAIL_WEBHOOK_URL: "https://mailer.example.com/hook",
      };
      expect(issuePaths(input)).toContain("EMAIL_WEBHOOK_SECRET");
      expect(issuePaths({ ...input, EMAIL_WEBHOOK_SECRET: "short" })).toContain("EMAIL_WEBHOOK_SECRET");
      expect(issuePaths({ ...input, EMAIL_WEBHOOK_SECRET: "long-enough-secret-1" })).toEqual([]);
    });

    it("needs 24 characters for the webhook secret in production", () => {
      const input = {
        ...prod,
        EMAIL_AUTH_ENABLED: "true",
        EMAIL_PROVIDER: "webhook",
        EMAIL_WEBHOOK_URL: "https://mailer.example.com/hook",
        EMAIL_QUEUE_ENCRYPTION_KEY: "production-email-queue-key-ok",
      };
      expect(issuePaths({ ...input, EMAIL_WEBHOOK_SECRET: "only-twenty-chars-long" })).toContain(
        "EMAIL_WEBHOOK_SECRET",
      );
      expect(issuePaths({ ...input, EMAIL_WEBHOOK_SECRET: "production-email-webhook-secret" })).toEqual([]);
    });

    it("defaults the queue key for development and rejects it in production when email is on", () => {
      expect(envSchema.parse(base).EMAIL_QUEUE_ENCRYPTION_KEY).toBe(DEFAULT_EMAIL_QUEUE_ENCRYPTION_KEY);
      // Email off in production: the development default is harmless, nothing is queued.
      expect(issuePaths(prod)).toEqual([]);

      const on = { ...prod, EMAIL_PROVIDER: "console" };
      expect(issuePaths(on)).toContain("EMAIL_QUEUE_ENCRYPTION_KEY");
      expect(issuePaths({ ...on, EMAIL_QUEUE_ENCRYPTION_KEY: "too-short-for-prod" })).toContain(
        "EMAIL_QUEUE_ENCRYPTION_KEY",
      );
      expect(issuePaths({ ...on, EMAIL_QUEUE_ENCRYPTION_KEY: "production-email-queue-key-ok" })).toEqual([]);
    });
  });

  describe("email branding and link settings", () => {
    const prod = {
      ...base,
      NODE_ENV: "production",
      API_ORIGIN: "https://auth.example.com",
      ALLOWED_ORIGINS: "https://app.example.com",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
    };
    const paths = (input: Record<string, unknown>) => {
      const parsed = envSchema.safeParse(input);
      return parsed.success ? [] : parsed.error.issues.map((i) => i.path.join("."));
    };

    it("has sensible defaults and no link unless configured", () => {
      const env = envSchema.parse(base);
      expect(env.EMAIL_BRAND_NAME).toBeUndefined();
      expect(env.EMAIL_BRAND_COLOR).toBe("#2563eb");
      expect(env.EMAIL_BRAND_LOGO_WIDTH).toBe(120);
      expect(env.EMAIL_BUTTON_RADIUS).toBe(6);
      expect(env.EMAIL_LINK_URL).toBeUndefined();
      expect(env.EMAIL_TEMPLATES_FILE).toBeUndefined();
    });

    it("accepts a complete branding set", () => {
      expect(
        paths({
          ...base,
          EMAIL_BRAND_NAME: "Acme",
          EMAIL_BRAND_COLOR: "#112233",
          EMAIL_BRAND_LOGO_URL: "https://cdn.example.com/logo.png",
          EMAIL_BRAND_LOGO_WIDTH: "160",
          EMAIL_BRAND_FONT: "'Open Sans', Arial, sans-serif",
          EMAIL_FOOTER_TEXT: "Acme Inc.\n1 Main Street",
          EMAIL_BUTTON_COLOR: "#445566",
          EMAIL_BUTTON_TEXT_COLOR: "#ffffff",
          EMAIL_BUTTON_RADIUS: "0",
          EMAIL_LINK_URL: "https://app.example.com/auth",
          EMAIL_TEMPLATES_FILE: "/etc/headless-auth/email-templates.json",
        }),
      ).toEqual([]);
    });

    it.each([
      ["EMAIL_BRAND_COLOR", "red"],
      ["EMAIL_BRAND_COLOR", "#12345"],
      ["EMAIL_BUTTON_COLOR", "#fff;x"],
      ["EMAIL_BUTTON_TEXT_COLOR", "white"],
      ["EMAIL_BUTTON_RADIUS", "33"],
      ["EMAIL_BUTTON_RADIUS", "-1"],
      ["EMAIL_BRAND_LOGO_WIDTH", "15"],
      ["EMAIL_BRAND_LOGO_WIDTH", "401"],
      ["EMAIL_BRAND_FONT", "Arial; color:red"],
      ["EMAIL_BRAND_FONT", "Arial}"],
      ["EMAIL_BRAND_FONT", "Arial\nx"],
      ["EMAIL_BRAND_NAME", "Acme\r\nBcc: x@example.com"],
      ["EMAIL_FROM", "auth@example.com\nBcc: x@example.com"],
      ["EMAIL_FOOTER_TEXT", "x".repeat(301)],
      ["EMAIL_LINK_URL", "https://app.example.com/auth#fragment"],
      ["EMAIL_LINK_URL", "javascript:alert(1)"],
      ["EMAIL_BRAND_LOGO_URL", "javascript:alert(1)"],
    ])("rejects %s=%j", (key, value) => {
      expect(paths({ ...base, [key]: value })).toContain(key);
    });

    it("requires https for the link and logo in production, and allows http elsewhere", () => {
      const on = { ...prod, EMAIL_PROVIDER: "console", EMAIL_QUEUE_ENCRYPTION_KEY: "production-email-queue-key-ok" };
      expect(paths({ ...on, EMAIL_LINK_URL: "http://app.example.com/auth" })).toContain("EMAIL_LINK_URL");
      expect(paths({ ...on, EMAIL_LINK_URL: "https://app.example.com/auth" })).toEqual([]);
      expect(paths({ ...on, EMAIL_BRAND_LOGO_URL: "http://cdn.example.com/l.png" })).toContain(
        "EMAIL_BRAND_LOGO_URL",
      );
      expect(paths({ ...base, EMAIL_LINK_URL: "http://localhost:4000/auth" })).toEqual([]);
      expect(paths({ ...base, EMAIL_BRAND_LOGO_URL: "http://localhost:4000/logo.png" })).toEqual([]);
    });
  });

  describe("SMTP settings", () => {
    const smtp = {
      ...base,
      EMAIL_PROVIDER: "smtp",
      EMAIL_FROM: "Acme <auth@example.com>",
      EMAIL_SMTP_HOST: "smtp.mx.cloudflare.net",
    };
    const prod = {
      ...smtp,
      NODE_ENV: "production",
      API_ORIGIN: "https://auth.example.com",
      ALLOWED_ORIGINS: "https://app.example.com",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
      EMAIL_QUEUE_ENCRYPTION_KEY: "production-email-queue-key-ok",
    };
    const paths = (input: Record<string, unknown>) => {
      const parsed = envSchema.safeParse(input);
      return parsed.success ? [] : parsed.error.issues.map((i) => i.path.join("."));
    };

    it("defaults to port 465 and accepts a login", () => {
      expect(envSchema.parse(smtp).EMAIL_SMTP_PORT).toBe(465);
      expect(
        paths({ ...smtp, EMAIL_SMTP_PORT: "587", EMAIL_SMTP_USER: "api_token", EMAIL_SMTP_PASSWORD: "secret-token" }),
      ).toEqual([]);
    });

    it("needs a host and a sender", () => {
      expect(paths({ ...smtp, EMAIL_SMTP_HOST: undefined })).toContain("EMAIL_SMTP_HOST");
      expect(paths({ ...smtp, EMAIL_FROM: undefined })).toContain("EMAIL_FROM");
    });

    it("needs the user and the password together", () => {
      expect(paths({ ...smtp, EMAIL_SMTP_USER: "api_token" })).toContain("EMAIL_SMTP_PASSWORD");
      expect(paths({ ...smtp, EMAIL_SMTP_PASSWORD: "secret-token" })).toContain("EMAIL_SMTP_USER");
    });

    it("rejects a host that is really a URL, and a bad port", () => {
      expect(paths({ ...smtp, EMAIL_SMTP_HOST: "smtp://mail.example.com" })).toContain("EMAIL_SMTP_HOST");
      expect(paths({ ...smtp, EMAIL_SMTP_HOST: "mail.example.com:465" })).toContain("EMAIL_SMTP_HOST");
      expect(paths({ ...smtp, EMAIL_SMTP_PORT: "0" })).toContain("EMAIL_SMTP_PORT");
      expect(paths({ ...smtp, EMAIL_SMTP_PORT: "70000" })).toContain("EMAIL_SMTP_PORT");
    });

    it("counts as a real provider for email sign-in in production", () => {
      expect(paths({ ...prod, EMAIL_AUTH_ENABLED: "true" })).toEqual([]);
      expect(paths({ ...prod, EMAIL_AUTH_ENABLED: "true", EMAIL_QUEUE_ENCRYPTION_KEY: undefined })).toContain(
        "EMAIL_QUEUE_ENCRYPTION_KEY",
      );
    });
  });

  describe("quickstart secret guard, production HTTPS, and BIND_HOST", () => {
    const prod = {
      NODE_ENV: "production",
      API_ORIGIN: "https://auth.example.com",
      ALLOWED_ORIGINS: "https://app.example.com",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
    };

    it("requires https for API_ORIGIN and ALLOWED_ORIGINS in production", () => {
      for (const apiOrigin of ["http://auth.example.com", "http://localhost:3000"]) {
        const res = envSchema.safeParse({ ...prod, API_ORIGIN: apiOrigin });
        expect(res.success).toBe(false);
        if (!res.success) {
          expect(res.error.issues.map((i) => i.path.join("."))).toContain("API_ORIGIN");
        }
      }
      for (const allowed of [
        "http://app.example.com",
        "http://localhost:4000",
        "https://app.example.com,http://localhost:4000",
      ]) {
        const res = envSchema.safeParse({ ...prod, ALLOWED_ORIGINS: allowed });
        expect(res.success).toBe(false);
        if (!res.success) {
          expect(res.error.issues.map((i) => i.path.join("."))).toContain("ALLOWED_ORIGINS");
        }
      }
      expect(envSchema.safeParse(prod).success).toBe(true);
    });

    it("allows default secrets in development only with loopback origins", () => {
      expect(isLoopbackHost("localhost")).toBe(true);
      expect(isLoopbackHost("127.0.0.1")).toBe(true);
      expect(isLoopbackHost("[::1]")).toBe(true);
      expect(isLoopbackHost("::1")).toBe(true);
      expect(isLoopbackHost("app.localhost")).toBe(true);
      expect(isLoopbackHost("example.com")).toBe(false);

      expect(
        envSchema.safeParse({
          NODE_ENV: "development",
          API_ORIGIN: "http://localhost:3000",
          ALLOWED_ORIGINS: "http://127.0.0.1:4000,http://[::1]:5173",
        }).success,
      ).toBe(true);

      const nonLocalApi = envSchema.safeParse({
        NODE_ENV: "development",
        API_ORIGIN: "https://auth.example.com",
        ALLOWED_ORIGINS: "http://localhost:4000",
      });
      expect(nonLocalApi.success).toBe(false);
      if (!nonLocalApi.success) {
        const paths = nonLocalApi.error.issues.map((i) => i.path.join("."));
        expect(paths).toEqual(
          expect.arrayContaining([
            "CLIENT_SECRET",
            "OPERATOR_TOKEN",
            "APP_SUB_PEPPER",
            "JWKS_ENCRYPTION_KEY",
          ]),
        );
      }

      const nonLocalAllowed = envSchema.safeParse({
        NODE_ENV: "development",
        API_ORIGIN: "http://localhost:3000",
        ALLOWED_ORIGINS: "http://localhost:4000,https://app.example.com",
      });
      expect(nonLocalAllowed.success).toBe(false);

      expect(
        envSchema.safeParse({
          NODE_ENV: "development",
          API_ORIGIN: "https://auth.example.com",
          ALLOWED_ORIGINS: "https://app.example.com",
          CLIENT_SECRET: "custom-client-secret",
          OPERATOR_TOKEN: "custom-operator-token-min-16",
          APP_SUB_PEPPER: "custom-app-sub-pepper-min-16",
          JWKS_ENCRYPTION_KEY: "custom-jwks-key-min-16-chars",
        }).success,
      ).toBe(true);
    });

    it("reports defaulted secret names and respects optional features", () => {
      const defaults = envSchema.parse({ NODE_ENV: "test" });
      expect(defaultSecretEnvNames(defaults)).toEqual([
        "CLIENT_SECRET",
        "OPERATOR_TOKEN",
        "APP_SUB_PEPPER",
        "JWKS_ENCRYPTION_KEY",
      ]);

      const withFeatures = envSchema.parse({
        NODE_ENV: "test",
        TOTP_ENABLED: "true",
        EMAIL_PROVIDER: "console",
      });
      expect(defaultSecretEnvNames(withFeatures)).toEqual([
        "CLIENT_SECRET",
        "OPERATOR_TOKEN",
        "APP_SUB_PEPPER",
        "JWKS_ENCRYPTION_KEY",
        "TOTP_ENCRYPTION_KEY",
        "EMAIL_QUEUE_ENCRYPTION_KEY",
      ]);
    });

    it("parses and validates BIND_HOST", () => {
      expect(envSchema.parse(base).BIND_HOST).toBeUndefined();
      expect(envSchema.parse({ ...base, BIND_HOST: "" }).BIND_HOST).toBeUndefined();
      expect(envSchema.parse({ ...base, BIND_HOST: "  0.0.0.0  " }).BIND_HOST).toBe("0.0.0.0");
      expect(envSchema.parse({ ...base, BIND_HOST: "127.0.0.1" }).BIND_HOST).toBe("127.0.0.1");
      expect(envSchema.safeParse({ ...base, BIND_HOST: "bad host!" }).success).toBe(false);
    });

    it("validates stateless API key settings and audience separation", () => {
      const defaults = envSchema.parse(base);
      expect(defaults.API_KEYS_ENABLED).toBe(false);
      expect(defaults.API_KEY_DEFAULT_TTL_SECONDS).toBe(30 * 24 * 60 * 60);
      expect(defaults.API_KEY_MAX_TTL_SECONDS).toBe(90 * 24 * 60 * 60);
      expect(defaults.API_KEY_MAX_PER_USER).toBe(25);
      expect(defaults.API_KEY_SELF_SERVICE_ENABLED).toBe(false);
      expect(defaults.API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS).toBeUndefined();
      expect(defaults.API_KEY_SELF_SERVICE_MAX_TTL_SECONDS).toBe(30 * 24 * 60 * 60);
      expect(defaults.API_KEY_SELF_SERVICE_SCOPES).toBeUndefined();
      expect(resolveSelfServiceDefaultTtl(defaults)).toBe(7 * 24 * 60 * 60);
      expect(
        resolveSelfServiceDefaultTtl({
          API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS: undefined,
          API_KEY_SELF_SERVICE_MAX_TTL_SECONDS: 3600,
        }),
      ).toBe(3600);
      expect(
        resolveSelfServiceDefaultTtl({
          API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS: 1800,
          API_KEY_SELF_SERVICE_MAX_TTL_SECONDS: 86_400,
        }),
      ).toBe(1800);
      expect(parseApiKeySelfServiceScopes(undefined)).toEqual([]);
      expect(parseApiKeySelfServiceScopes(" read:items , write:items, read:items ")).toEqual([
        "read:items",
        "write:items",
      ]);
      expect(parseApiKeyAudiences(defaults.API_KEY_AUDIENCES, defaults.CLIENT_ID)).toEqual([
        "default:api",
      ]);
      expect(parseApiKeyAudiences(" aegis:api , llm0:inference, aegis:api ", "default")).toEqual([
        "aegis:api",
        "llm0:inference",
      ]);
      expect(
        envSchema.safeParse({
          ...base,
          API_KEY_AUDIENCES: "aegis:api,llm0:inference,llm0:admin",
        }).success,
      ).toBe(true);
      expect(
        envSchema.safeParse({
          ...base,
          API_KEY_MAX_TTL_SECONDS: 31_536_001,
        }).success,
      ).toBe(false);
      expect(
        envSchema.safeParse({
          ...base,
          API_KEY_DEFAULT_TTL_SECONDS: 7200,
          API_KEY_MAX_TTL_SECONDS: 3600,
        }).success,
      ).toBe(false);
      expect(
        envSchema.safeParse({
          ...base,
          API_KEY_SELF_SERVICE_ENABLED: true,
        }).success,
      ).toBe(false);
      // Explicit audience is required when self-service is enabled.
      expect(
        envSchema.safeParse({
          ...base,
          API_KEYS_ENABLED: true,
          API_KEY_SELF_SERVICE_ENABLED: true,
          API_KEY_AUDIENCES: "aegis:api",
        }).success,
      ).toBe(false);
      expect(
        envSchema.safeParse({
          ...base,
          API_KEYS_ENABLED: true,
          API_KEY_SELF_SERVICE_ENABLED: true,
          API_KEY_AUDIENCES: "aegis:api",
          API_KEY_SELF_SERVICE_AUDIENCE: "other:api",
        }).success,
      ).toBe(false);
      expect(
        envSchema.safeParse({
          ...base,
          API_KEYS_ENABLED: true,
          API_KEY_SELF_SERVICE_ENABLED: true,
          API_KEY_AUDIENCES: "aegis:api",
          API_KEY_SELF_SERVICE_AUDIENCE: "aegis:api",
          API_KEY_MAX_TTL_SECONDS: 7200,
          API_KEY_DEFAULT_TTL_SECONDS: 3600,
          API_KEY_SELF_SERVICE_MAX_TTL_SECONDS: 86400,
        }).success,
      ).toBe(false);
      expect(
        envSchema.safeParse({
          ...base,
          API_KEYS_ENABLED: true,
          API_KEY_SELF_SERVICE_ENABLED: true,
          API_KEY_AUDIENCES: "aegis:api",
          API_KEY_SELF_SERVICE_AUDIENCE: "aegis:api",
          API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS: 7200,
          API_KEY_SELF_SERVICE_MAX_TTL_SECONDS: 3600,
        }).success,
      ).toBe(false);
      expect(
        envSchema.safeParse({
          ...base,
          API_KEY_SELF_SERVICE_SCOPES: "Bad Scope!",
        }).success,
      ).toBe(false);
      expect(
        envSchema.safeParse({
          ...base,
          API_KEYS_ENABLED: true,
          API_KEY_SELF_SERVICE_ENABLED: true,
          API_KEY_AUDIENCES: "aegis:api",
          API_KEY_SELF_SERVICE_AUDIENCE: "aegis:api",
          API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS: 3600,
          API_KEY_SELF_SERVICE_SCOPES: "read:items,write:items",
          API_KEY_MAX_PER_USER: 5,
        }).success,
      ).toBe(true);
      expect(
        envSchema.safeParse({ ...base, CLIENT_ID: "my-app", API_KEY_AUDIENCES: "my-app" }).success,
      ).toBe(false);
      expect(
        envSchema.safeParse({
          ...base,
          API_KEY_AUDIENCES: `${base.API_ORIGIN}/v1/inline/account`,
        }).success,
      ).toBe(false);
      expect(
        envSchema.safeParse({ ...base, API_KEY_AUDIENCES: "bad audience" }).success,
      ).toBe(false);
    });
  });
});
