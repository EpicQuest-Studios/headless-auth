import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { envSchema, loadConfigFile, loadEnv } from "../src/index.js";

const tempDirs: string[] = [];

function writeTempYaml(filename: string, contents: string): string {
  const dir = mkdtempSync(join(tmpdir(), "headless-auth-config-"));
  tempDirs.push(dir);
  const path = join(dir, filename);
  writeFileSync(path, contents, "utf8");
  return path;
}

afterEach(() => {
  delete process.env.CONFIG_FILE;
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("infra/kubernetes/config.example.yaml", () => {
  it("starts in production with only the secrets added", () => {
    const example = fileURLToPath(
      new URL("../../../infra/kubernetes/config.example.yaml", import.meta.url),
    );
    const secret = "example-secret-0123456789-abcdef";
    const env = envSchema.parse({
      ...loadConfigFile(example),
      DATABASE_URL: "postgres://user:pass@db/auth",
      CLIENT_SECRET: secret,
      OPERATOR_TOKEN: secret,
      APP_SUB_PEPPER: secret,
      JWKS_ENCRYPTION_KEY: secret,
    });
    expect(env.NODE_ENV).toBe("production");
    expect(env.RP_ID).toBe("example.com");
    expect(env.TOKEN_RATE_LIMIT_PER_MINUTE).toBe(3000);
  });
});

describe("loadConfigFile", () => {
  it("maps nested non-secret YAML keys and lists to envSchema fields", () => {
    const file = writeTempYaml(
      "prd.yaml",
      `
env: production
server:
  port: 8080
  bindHost: 0.0.0.0
  clientIpHeader: x-real-ip
database:
  schema: auth
  poolMax: 12
auth:
  rpId: auth.example.com
  rpIdMode: configured
  rpName: Acme Auth
  apiOrigin: https://auth.example.com
  allowedOrigins:
    - https://app.example.com
    - https://admin.example.com
  registrationMode: invite
  passwordAuthEnabled: true
  emailAuthEnabled: true
  passwordMinLength: 14
  emailVerificationTtlSeconds: 600
  totpEnabled: true
  clientId: web-app
apiKeys:
  enabled: true
  defaultTtlSeconds: 86400
  maxTtlSeconds: 604800
  maxPerUser: 10
  selfServiceEnabled: true
  selfServiceAudience: aegis:api
  selfServiceDefaultTtlSeconds: 43200
  selfServiceMaxTtlSeconds: 86400
  selfServiceScopes:
    - read:items
    - write:items
  audiences:
    - aegis:api
    - llm0:inference
pow:
  enabled: true
  difficulty: 16
  challengeTtlSeconds: 180
  protect:
    - login
    - register
email:
  provider: smtp
  from: "Acme <auth@example.com>"
  linkUrl: https://app.example.com/auth
  brand:
    name: Acme
    color: "#112233"
    logoUrl: https://cdn.example.com/logo.png
    logoWidth: 140
    footerText: "Acme Inc."
  button:
    color: "#223344"
    textColor: "#ffffff"
    radius: 8
  smtp:
    host: smtp.example.com
    port: 465
    user: mailer
webhooks:
  url: https://hooks.example.com/events
telemetry:
  logLevel: warn
  otel: enabled
  otlpEndpoint: http://collector:4318
  serviceName: acme-auth
  resourceAttributes:
    deployment.environment: production
    service.namespace: auth
`,
    );

    const mapped = loadConfigFile(file);
    expect(mapped).toMatchObject({
      NODE_ENV: "production",
      PORT: 8080,
      BIND_HOST: "0.0.0.0",
      CLIENT_IP_HEADER: "x-real-ip",
      DB_SCHEMA: "auth",
      DB_POOL_MAX: 12,
      RP_ID: "auth.example.com",
      RP_ID_MODE: "configured",
      RP_NAME: "Acme Auth",
      API_ORIGIN: "https://auth.example.com",
      ALLOWED_ORIGINS: "https://app.example.com,https://admin.example.com",
      REGISTRATION_MODE: "invite",
      PASSWORD_AUTH_ENABLED: true,
      EMAIL_AUTH_ENABLED: true,
      PASSWORD_MIN_LENGTH: 14,
      EMAIL_VERIFICATION_TTL_SECONDS: 600,
      TOTP_ENABLED: true,
      CLIENT_ID: "web-app",
      API_KEYS_ENABLED: true,
      API_KEY_DEFAULT_TTL_SECONDS: 86400,
      API_KEY_MAX_TTL_SECONDS: 604800,
      API_KEY_MAX_PER_USER: 10,
      API_KEY_SELF_SERVICE_ENABLED: true,
      API_KEY_SELF_SERVICE_AUDIENCE: "aegis:api",
      API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS: 43200,
      API_KEY_SELF_SERVICE_MAX_TTL_SECONDS: 86400,
      API_KEY_SELF_SERVICE_SCOPES: "read:items,write:items",
      API_KEY_AUDIENCES: "aegis:api,llm0:inference",
      POW_ENABLED: true,
      POW_DIFFICULTY: 16,
      POW_CHALLENGE_TTL_SECONDS: 180,
      POW_PROTECT: "login,register",
      EMAIL_PROVIDER: "smtp",
      EMAIL_FROM: "Acme <auth@example.com>",
      EMAIL_LINK_URL: "https://app.example.com/auth",
      EMAIL_BRAND_NAME: "Acme",
      EMAIL_BRAND_COLOR: "#112233",
      EMAIL_BRAND_LOGO_URL: "https://cdn.example.com/logo.png",
      EMAIL_BRAND_LOGO_WIDTH: 140,
      EMAIL_FOOTER_TEXT: "Acme Inc.",
      EMAIL_BUTTON_COLOR: "#223344",
      EMAIL_BUTTON_TEXT_COLOR: "#ffffff",
      EMAIL_BUTTON_RADIUS: 8,
      EMAIL_SMTP_HOST: "smtp.example.com",
      EMAIL_SMTP_PORT: 465,
      EMAIL_SMTP_USER: "mailer",
      EVENT_WEBHOOK_URL: "https://hooks.example.com/events",
      LOG_LEVEL: "warn",
      HEADLESS_AUTH_OTEL: "enabled",
      OTEL_EXPORTER_OTLP_ENDPOINT: "http://collector:4318",
      OTEL_SERVICE_NAME: "acme-auth",
      OTEL_RESOURCE_ATTRIBUTES: "deployment.environment=production,service.namespace=auth",
    });
  });

  it("supports telemetry.resourceAttributes as a comma-separated string", () => {
    const file = writeTempYaml(
      "otel.yaml",
      `
telemetry:
  resourceAttributes: "deployment.environment=staging,service.version=1.2.3"
`,
    );

    expect(loadConfigFile(file)).toEqual({
      OTEL_RESOURCE_ATTRIBUTES: "deployment.environment=staging,service.version=1.2.3",
    });
  });

  it("rejects non-scalar values in telemetry.resourceAttributes", () => {
    const file = writeTempYaml(
      "bad-otel.yaml",
      `
telemetry:
  resourceAttributes:
    nested:
      nope: true
`,
    );

    expect(() => loadConfigFile(file)).toThrow(/telemetry\.resourceAttributes\.nested: map values must be scalars/);
  });

  it("rejects secret keys inside the YAML file", () => {
    const file = writeTempYaml(
      "bad.yaml",
      `
auth:
  rpName: Acme
  clientSecret: nope
operatorToken: also-nope
email:
  smtp:
    password: secret
`,
    );

    expect(() => loadConfigFile(file)).toThrow(/CLIENT_SECRET/);
    expect(() => loadConfigFile(file)).toThrow(/OPERATOR_TOKEN/);
    expect(() => loadConfigFile(file)).toThrow(/EMAIL_SMTP_PASSWORD/);
  });

  it("rejects unknown keys and DATABASE_URL in YAML", () => {
    const file = writeTempYaml(
      "unknown.yaml",
      `
database:
  url: postgres://user:pass@host:5432/db
server:
  bogusOption: true
`,
    );

    expect(() => loadConfigFile(file)).toThrow(/DATABASE_URL/);
    expect(() => loadConfigFile(file)).toThrow(/server\.bogusOption: unknown configuration key/);
  });

  it("returns empty object for an empty YAML file", () => {
    const file = writeTempYaml("empty.yaml", "# comments only\n");
    expect(loadConfigFile(file)).toEqual({});
  });

  it("rejects non-mapping YAML roots", () => {
    const file = writeTempYaml("array.yaml", "- one\n- two\n");
    expect(() => loadConfigFile(file)).toThrow(/root must be a YAML mapping/);
  });
});

describe("loadEnv with CONFIG_FILE", () => {
  it("loads YAML config and lets process.env and overrides take precedence", () => {
    const file = writeTempYaml(
      "config.yaml",
      `
server:
  port: 4001
auth:
  rpName: FromYaml
  allowedOrigins:
    - https://app.example.com
telemetry:
  logLevel: debug
`,
    );

    process.env.CONFIG_FILE = file;
    process.env.LOG_LEVEL = "error";
    try {
      const env = loadEnv({ RP_NAME: "FromOverride" });
      expect(env.PORT).toBe(4001);
      expect(env.LOG_LEVEL).toBe("error");
      expect(env.RP_NAME).toBe("FromOverride");
      expect(env.ALLOWED_ORIGINS).toBe("https://app.example.com");
    } finally {
      delete process.env.LOG_LEVEL;
    }
  });
});
