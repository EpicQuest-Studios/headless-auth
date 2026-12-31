import { createHash, randomBytes } from "node:crypto";
import { envSchema, type Env } from "@headless-auth/config";
import { createDb, getUserByPairwiseSub, type Db } from "@headless-auth/db";
import { buildApp } from "../src/app.js";
import { issueAccountToken } from "../src/lib/account-token.js";
import { ensureAuditChainState } from "../src/lib/audit.js";
import { ensureSigningKey, loadSigningKey } from "../src/lib/jwks.js";
import { createEmailOutbox, type EmailOutbox } from "../src/lib/email-outbox.js";
import type { EmailMessage, EmailProvider } from "../src/lib/email.js";

export interface TestHarness {
  app: ReturnType<typeof buildApp>;
  db: Db;
  env: Env;
}

export async function createTestHarness(
  overrides: Partial<Record<keyof Env, unknown>> = {},
): Promise<TestHarness> {
  const env = envSchema.parse({
    NODE_ENV: "test",
    DATABASE_URL: ":memory:",
    API_ORIGIN: "http://localhost:3000",
    ALLOWED_ORIGINS: "http://localhost:3000,http://localhost:4000,http://localhost:5173",
    CLIENT_ID: "default",
    CLIENT_SECRET: "dev-client-secret-change-me",
    OPERATOR_TOKEN: "dev-operator-token-change-me!!",
    APP_SUB_PEPPER: "dev-only-change-me-32-bytes-minimum!!",
    JWKS_ENCRYPTION_KEY: "dev-jwks-key-change-me-32-bytes-min!!",
    CLIENT_IP_HEADER: "x-real-ip",
    ...overrides,
  });
  const db = await createDb(env.DATABASE_URL);
  await ensureSigningKey(db, env.JWKS_ENCRYPTION_KEY);
  await ensureAuditChainState(db, env.JWKS_ENCRYPTION_KEY);
  const app = buildApp({ env, db }, { rateLimiter: false });
  return { app, db, env };
}

/** `Authorization: Bearer <OPERATOR_TOKEN>` header value for operator endpoints. */
export function operatorAuth(h: TestHarness): string {
  return `Bearer ${h.env.OPERATOR_TOKEN}`;
}

/** An account token for `sub`, signed in `authAgeSeconds` ago. */
export async function mintAccountToken(
  h: TestHarness,
  input: { sub: string; acr?: string; amr?: string[]; authAgeSeconds?: number },
): Promise<string> {
  const key = await loadSigningKey(h.db, h.env.JWKS_ENCRYPTION_KEY);
  const { token } = await issueAccountToken(h.env, key!, {
    sub: input.sub,
    acr: input.acr ?? "urn:headless-auth:acr:passkey",
    amr: input.amr,
    epoch: (await getUserByPairwiseSub(h.db, input.sub))?.account_token_epoch ?? 0,
    authTime: Math.floor(Date.now() / 1000) - (input.authAgeSeconds ?? 0),
  });
  return token;
}

export function pkcePair() {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

export function jsonRequest(
  app: TestHarness["app"],
  path: string,
  body: unknown,
  init: { method?: string; origin?: string; headers?: Record<string, string> } = {},
) {
  return app.request(`http://test.local${path}`, {
    method: init.method ?? "POST",
    headers: {
      "content-type": "application/json",
      ...(init.origin ? { origin: init.origin } : {}),
      ...init.headers,
    },
    body: JSON.stringify(body),
  });
}

export interface CapturedEmail {
  provider: EmailProvider;
  outbox: EmailOutbox;
  /** Every mail the provider accepted, in order. */
  sent: { kind: string; message: EmailMessage }[];
}

/** An in-memory provider behind a real outbox on `db`, so routes exercise the queue. */
export function captureEmail(db: Db, env: Env): CapturedEmail {
  const sent: CapturedEmail["sent"] = [];
  const provider: EmailProvider = {
    name: "console",
    async send(message) {
      sent.push({ kind: message.kind, message });
    },
  };
  const outbox = createEmailOutbox({
    db,
    provider,
    key: env.EMAIL_QUEUE_ENCRYPTION_KEY,
    log: () => {},
  });
  return { provider, outbox, sent };
}

/** Make every `app.request` resolve only after the outbox has drained, so tests read mail deterministically. */
export function settleEmailAfterRequests<A extends { request: (...args: never[]) => unknown }>(
  app: A,
  outbox: EmailOutbox,
): A {
  const original = app.request.bind(app) as (...args: unknown[]) => Promise<unknown>;
  (app as { request: unknown }).request = async (...args: unknown[]) => {
    const response = await original(...args);
    await outbox.idle();
    return response;
  };
  return app;
}

export type EmailHarness = TestHarness & { email: CapturedEmail };

/** A harness with password and email sign-in on, whose requests resolve after mail is delivered. */
export async function createEmailHarness(
  overrides: Partial<Record<keyof Env, unknown>> = {},
  opts: { rateLimiter?: boolean } = {},
): Promise<EmailHarness> {
  const base = await createTestHarness({
    PASSWORD_AUTH_ENABLED: true,
    EMAIL_AUTH_ENABLED: true,
    EMAIL_PROVIDER: "console",
    ...overrides,
  });
  const email = captureEmail(base.db, base.env);
  const app = settleEmailAfterRequests(
    buildApp(
      { env: base.env, db: base.db, email: email.provider, emailOutbox: email.outbox },
      opts.rateLimiter ? {} : { rateLimiter: false },
    ),
    email.outbox,
  );
  return { ...base, app, email };
}
