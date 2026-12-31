import { serve } from "@hono/node-server";
import { checkEnvNames, defaultSecretEnvNames, loadEnv } from "@headless-auth/config";
import { createDb, pruneExpired } from "@headless-auth/db";
import { buildApp } from "./app.js";
import { auditPruneOptions, ensureAuditChainState } from "./lib/audit.js";
import { buildEmailProvider, checkEmailTransport } from "./lib/email.js";
import { createEmailOutbox } from "./lib/email-outbox.js";
import { createEventOutbox } from "./lib/event-outbox.js";
import { ensureSigningKey } from "./lib/jwks.js";
import { assertTotpKeyConfigured } from "./lib/totp.js";
import { initOtelMetrics } from "./lib/otel.js";

const env = loadEnv();
const db = await createDb(env.DATABASE_URL, { postgresPoolMax: env.DB_POOL_MAX, postgresSchema: env.DB_SCHEMA });
await ensureSigningKey(db, env.JWKS_ENCRYPTION_KEY);
await ensureAuditChainState(db, env.JWKS_ENCRYPTION_KEY);
await assertTotpKeyConfigured(db, env);
const pruneOptions = auditPruneOptions(env.JWKS_ENCRYPTION_KEY);
await pruneExpired(db, undefined, pruneOptions);

let draining = false;
const otel = await initOtelMetrics({
  db,
  isDraining: () => draining,
  env: {
    ...process.env,
    NODE_ENV: env.NODE_ENV,
    HEADLESS_AUTH_OTEL: env.HEADLESS_AUTH_OTEL,
    ...(env.OTEL_EXPORTER_OTLP_ENDPOINT
      ? { OTEL_EXPORTER_OTLP_ENDPOINT: env.OTEL_EXPORTER_OTLP_ENDPOINT }
      : {}),
    ...(env.OTEL_SERVICE_NAME ? { OTEL_SERVICE_NAME: env.OTEL_SERVICE_NAME } : {}),
    ...(env.OTEL_RESOURCE_ATTRIBUTES
      ? { OTEL_RESOURCE_ATTRIBUTES: env.OTEL_RESOURCE_ATTRIBUTES }
      : {}),
  },
});
const { provider: emailProvider, verify: verifyEmail } = buildEmailProvider(env);
const emailOutbox = createEmailOutbox({
  db,
  provider: emailProvider,
  key: env.EMAIL_QUEUE_ENCRYPTION_KEY,
});
const eventOutbox = createEventOutbox({ db, env });
const app = buildApp({
  env,
  db,
  email: emailProvider,
  emailOutbox,
  eventOutbox,
  isDraining: () => draining,
});
emailOutbox.start();
eventOutbox.start();
if (verifyEmail) void checkEmailTransport(verifyEmail);

let janitorTask: Promise<void> | null = null;
const runJanitor = () => {
  if (janitorTask || draining) return;
  janitorTask = (async () => {
    try {
      await pruneExpired(db, undefined, pruneOptions);
    } catch (error) {
      console.error(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: "warn",
          service: "headless-auth-api",
          msg: "janitor_failed",
          error: error instanceof Error ? error.message : String(error),
        }),
      );
    }
  })().finally(() => {
    janitorTask = null;
  });
};

const janitor = setInterval(runJanitor, 60_000);
janitor.unref();

const hostname = env.BIND_HOST ?? (env.NODE_ENV === "development" ? "127.0.0.1" : "0.0.0.0");
const envNames = checkEnvNames(process.env);
// A misspelled one that got here has its setting in CONFIG_FILE.
const unknownSettings = [...envNames.misspelled.map(({ name }) => name), ...envNames.unknown];
if (unknownSettings.length > 0) {
  console.warn(
    JSON.stringify({
      ts: new Date().toISOString(),
      level: "warn",
      service: "headless-auth-api",
      msg: "unknown_settings_ignored",
      names: unknownSettings,
      hint: "No setting has these names; docs/configuration.md lists all of them",
    }),
  );
}
const defaultSecrets = defaultSecretEnvNames(env);
if (defaultSecrets.length > 0) {
  console.warn(
    JSON.stringify({
      ts: new Date().toISOString(),
      level: "warn",
      service: "headless-auth-api",
      msg: "development_default_secrets_active",
      defaults: defaultSecrets,
      hint: "Change these environment variables before exposing the service beyond localhost",
    }),
  );
}

const server = serve(
  { fetch: app.fetch, port: env.PORT, hostname },
  (info) => {
    console.log(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: "info",
        service: "headless-auth-api",
        msg: "listening",
        host: hostname,
        port: info.port,
        databaseDialect: db.dialect,
        database: db.inMemory ? ":memory:" : db.databasePath,
        issuer: env.API_ORIGIN,
        rpId: env.RP_ID,
        emailProvider: env.EMAIL_PROVIDER,
      }),
    );
  },
);

const closeServer = () =>
  new Promise<void>((resolve) => {
    server.close(() => resolve());
  });

const shutdown = async (signal: string) => {
  if (draining) return;
  draining = true;
  console.log(
    JSON.stringify({
      ts: new Date().toISOString(),
      level: "info",
      service: "headless-auth-api",
      msg: "shutting_down",
      signal,
    }),
  );
  clearInterval(janitor);
  await closeServer();
  // Let the batch in hand finish and hand unstarted rows back, so another replica sends them now.
  await Promise.all([emailOutbox.stop(5_000), eventOutbox.stop(5_000)]);
  if (janitorTask) await janitorTask;
  await otel.shutdown();
  await db.close();
  process.exit(0);
};

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
