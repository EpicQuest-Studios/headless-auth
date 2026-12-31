import { readFileSync } from "node:fs";
import { parse } from "yaml";
import type { Env } from "./env.js";

/**
 * Secret environment variable names that must be supplied via environment
 * variables / secret stores (for example CI/CD masked variables or Kubernetes
 * Secrets) and are explicitly rejected inside a YAML config file.
 */
export const SECRET_CONFIG_KEYS = new Set([
  "DATABASE_URL",
  "CLIENT_SECRET",
  "OPERATOR_TOKEN",
  "APP_SUB_PEPPER",
  "JWKS_ENCRYPTION_KEY",
  "TOTP_ENCRYPTION_KEY",
  "EMAIL_QUEUE_ENCRYPTION_KEY",
  "EMAIL_SMTP_PASSWORD",
  "EMAIL_WEBHOOK_SECRET",
  "EVENT_WEBHOOK_SECRET",
]);

/** Nested YAML key path -> envSchema key. */
const NESTED_KEY_MAP: Readonly<Record<string, keyof Env>> = {
  env: "NODE_ENV",
  "server.port": "PORT",
  "server.bindHost": "BIND_HOST",
  "server.clientIpHeader": "CLIENT_IP_HEADER",
  "server.tokenRateLimitPerMinute": "TOKEN_RATE_LIMIT_PER_MINUTE",
  "database.schema": "DB_SCHEMA",
  "database.poolMax": "DB_POOL_MAX",
  "auth.rpId": "RP_ID",
  "auth.rpIdMode": "RP_ID_MODE",
  "auth.rpName": "RP_NAME",
  "auth.apiOrigin": "API_ORIGIN",
  "auth.allowedOrigins": "ALLOWED_ORIGINS",
  "auth.registrationMode": "REGISTRATION_MODE",
  "auth.passwordAuthEnabled": "PASSWORD_AUTH_ENABLED",
  "auth.emailAuthEnabled": "EMAIL_AUTH_ENABLED",
  "auth.passwordMinLength": "PASSWORD_MIN_LENGTH",
  "auth.passwordBlocklistFile": "PASSWORD_BLOCKLIST_FILE",
  "auth.emailVerificationTtlSeconds": "EMAIL_VERIFICATION_TTL_SECONDS",
  "auth.totpEnabled": "TOTP_ENABLED",
  "auth.clientId": "CLIENT_ID",
  "apiKeys.enabled": "API_KEYS_ENABLED",
  "apiKeys.defaultTtlSeconds": "API_KEY_DEFAULT_TTL_SECONDS",
  "apiKeys.maxTtlSeconds": "API_KEY_MAX_TTL_SECONDS",
  "apiKeys.maxPerUser": "API_KEY_MAX_PER_USER",
  "apiKeys.selfServiceEnabled": "API_KEY_SELF_SERVICE_ENABLED",
  "apiKeys.selfServiceAudience": "API_KEY_SELF_SERVICE_AUDIENCE",
  "apiKeys.selfServiceDefaultTtlSeconds": "API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS",
  "apiKeys.selfServiceMaxTtlSeconds": "API_KEY_SELF_SERVICE_MAX_TTL_SECONDS",
  "apiKeys.selfServiceScopes": "API_KEY_SELF_SERVICE_SCOPES",
  "apiKeys.audiences": "API_KEY_AUDIENCES",
  "pow.enabled": "POW_ENABLED",
  "pow.difficulty": "POW_DIFFICULTY",
  "pow.challengeTtlSeconds": "POW_CHALLENGE_TTL_SECONDS",
  "pow.protect": "POW_PROTECT",
  "email.provider": "EMAIL_PROVIDER",
  "email.from": "EMAIL_FROM",
  "email.linkUrl": "EMAIL_LINK_URL",
  "email.templatesFile": "EMAIL_TEMPLATES_FILE",
  "email.brand.name": "EMAIL_BRAND_NAME",
  "email.brand.color": "EMAIL_BRAND_COLOR",
  "email.brand.logoUrl": "EMAIL_BRAND_LOGO_URL",
  "email.brand.logoWidth": "EMAIL_BRAND_LOGO_WIDTH",
  "email.brand.font": "EMAIL_BRAND_FONT",
  "email.brand.footerText": "EMAIL_FOOTER_TEXT",
  "email.button.color": "EMAIL_BUTTON_COLOR",
  "email.button.textColor": "EMAIL_BUTTON_TEXT_COLOR",
  "email.button.radius": "EMAIL_BUTTON_RADIUS",
  "email.smtp.host": "EMAIL_SMTP_HOST",
  "email.smtp.port": "EMAIL_SMTP_PORT",
  "email.smtp.user": "EMAIL_SMTP_USER",
  "email.webhook.url": "EMAIL_WEBHOOK_URL",
  "webhooks.url": "EVENT_WEBHOOK_URL",
  "telemetry.logLevel": "LOG_LEVEL",
  "telemetry.otel": "HEADLESS_AUTH_OTEL",
  "telemetry.otlpEndpoint": "OTEL_EXPORTER_OTLP_ENDPOINT",
  "telemetry.serviceName": "OTEL_SERVICE_NAME",
  "telemetry.resourceAttributes": "OTEL_RESOURCE_ATTRIBUTES",
};

/** Secret YAML key paths (rejected explicitly so secrets stay out of config files). */
const FORBIDDEN_NESTED_SECRET_PATHS: Readonly<Record<string, string>> = {
  "database.url": "DATABASE_URL",
  "auth.clientSecret": "CLIENT_SECRET",
  "client.secret": "CLIENT_SECRET",
  clientSecret: "CLIENT_SECRET",
  "operator.token": "OPERATOR_TOKEN",
  operatorToken: "OPERATOR_TOKEN",
  appSubPepper: "APP_SUB_PEPPER",
  jwksEncryptionKey: "JWKS_ENCRYPTION_KEY",
  totpEncryptionKey: "TOTP_ENCRYPTION_KEY",
  emailQueueEncryptionKey: "EMAIL_QUEUE_ENCRYPTION_KEY",
  "email.queueEncryptionKey": "EMAIL_QUEUE_ENCRYPTION_KEY",
  "email.smtp.password": "EMAIL_SMTP_PASSWORD",
  "email.webhook.secret": "EMAIL_WEBHOOK_SECRET",
  "webhooks.secret": "EVENT_WEBHOOK_SECRET",
  eventWebhookSecret: "EVENT_WEBHOOK_SECRET",
};

const LIST_KEYS = new Set<keyof Env>([
  "ALLOWED_ORIGINS",
  "POW_PROTECT",
  "API_KEY_AUDIENCES",
  "API_KEY_SELF_SERVICE_SCOPES",
]);
const MAP_KEYS = new Set<string>(["telemetry.resourceAttributes"]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function flattenConfigObject(
  node: Record<string, unknown>,
  prefix: string,
  out: Array<{ path: string; value: unknown }>,
): void {
  for (const [key, value] of Object.entries(node)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (value === undefined || value === null) {
      continue;
    }
    if (isPlainObject(value) && !MAP_KEYS.has(path)) {
      flattenConfigObject(value, path, out);
    } else {
      out.push({ path, value });
    }
  }
}

/**
 * Load non-secret configuration from a YAML file and map it onto `envSchema`
 * keys. Throws if the file cannot be read, is invalid YAML, contains a secret
 * key, or contains an unknown key.
 */
export function loadConfigFile(filePath: string): Partial<Record<keyof Env, unknown>> {
  let raw: string;
  try {
    raw = readFileSync(filePath, "utf8");
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to read CONFIG_FILE (${filePath}): ${message}`);
  }

  let doc: unknown;
  try {
    doc = parse(raw);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid YAML in CONFIG_FILE (${filePath}): ${message}`);
  }

  if (doc === null || doc === undefined) {
    return {};
  }
  if (!isPlainObject(doc)) {
    throw new Error(`Invalid CONFIG_FILE (${filePath}): root must be a YAML mapping`);
  }

  const entries: Array<{ path: string; value: unknown }> = [];
  flattenConfigObject(doc, "", entries);

  const result: Partial<Record<keyof Env, unknown>> = {};
  const errors: string[] = [];

  for (const { path, value } of entries) {
    const forbiddenEnvName =
      SECRET_CONFIG_KEYS.has(path) ? path : FORBIDDEN_NESTED_SECRET_PATHS[path];
    if (forbiddenEnvName) {
      errors.push(
        `  ${path}: secrets must not be stored in CONFIG_FILE; provide ${forbiddenEnvName} as an environment variable / secret`,
      );
      continue;
    }

    const envKey = NESTED_KEY_MAP[path];
    if (!envKey) {
      errors.push(`  ${path}: unknown configuration key`);
      continue;
    }

    if (MAP_KEYS.has(path) && isPlainObject(value)) {
      const pairs: string[] = [];
      let valid = true;
      for (const [attrKey, attrValue] of Object.entries(value)) {
        if (attrValue === undefined || attrValue === null) continue;
        if (typeof attrValue === "object") {
          errors.push(`  ${path}.${attrKey}: map values must be scalars`);
          valid = false;
          continue;
        }
        pairs.push(`${attrKey}=${String(attrValue)}`);
      }
      if (valid && pairs.length > 0) {
        result[envKey] = pairs.join(",");
      }
      continue;
    }

    if (LIST_KEYS.has(envKey) && Array.isArray(value)) {
      if (!value.every((item) => typeof item === "string")) {
        errors.push(`  ${path}: list entries must be strings`);
        continue;
      }
      result[envKey] = value.map((item) => item.trim()).filter(Boolean).join(",");
      continue;
    }

    if (Array.isArray(value)) {
      errors.push(`  ${path}: expected a scalar value, got a list`);
      continue;
    }

    result[envKey] = value;
  }

  if (errors.length > 0) {
    throw new Error(`Invalid CONFIG_FILE (${filePath}):\n${errors.join("\n")}`);
  }

  return result;
}
