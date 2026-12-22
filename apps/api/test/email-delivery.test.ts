import { describe, expect, it } from "vitest";
import { envSchema, type Env } from "@headless-auth/config";
import { createDb, getUserByEmail, insertUser, updateUserEmail, type Db } from "@headless-auth/db";
import { EmailSendError, type EmailMessage, type EmailProvider } from "@headless-auth/email";
import { buildApp } from "../src/app.js";
import { createEmailOutbox, type EmailOutbox } from "../src/lib/email-outbox.js";
import { ensureSigningKey } from "../src/lib/jwks.js";
import { jsonRequest, operatorAuth, pkcePair } from "./helpers.js";

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const PASSWORD = "correct horse battery staple";

interface Harness {
  app: ReturnType<typeof buildApp>;
  db: Db;
  env: Env;
  outbox: EmailOutbox;
  sent: EmailMessage[];
  logs: Record<string, unknown>[];
  setDown(down: boolean): void;
}

async function harness(
  extraEnv: Record<string, unknown> = {},
  opts: { rateLimited?: boolean } = {},
): Promise<Harness> {
  const env = envSchema.parse({
    NODE_ENV: "test",
    DATABASE_URL: ":memory:",
    API_ORIGIN: "http://localhost:3000",
    ALLOWED_ORIGINS: "http://localhost:3000,http://localhost:4000",
    CLIENT_ID: "default",
    CLIENT_SECRET: "dev-client-secret-change-me",
    OPERATOR_TOKEN: "dev-operator-token-change-me!!",
    APP_SUB_PEPPER: "dev-only-change-me-32-bytes-minimum!!",
    JWKS_ENCRYPTION_KEY: "dev-jwks-key-change-me-32-bytes-min!!",
    PASSWORD_AUTH_ENABLED: true,
    EMAIL_AUTH_ENABLED: true,
    EMAIL_PROVIDER: "webhook",
    EMAIL_WEBHOOK_URL: "https://mailer.example.com/hook",
    EMAIL_WEBHOOK_SECRET: "email-webhook-secret-0123456789",
    ...extraEnv,
  });
  const db = await createDb(":memory:");
  await ensureSigningKey(db, env.JWKS_ENCRYPTION_KEY);
  const sent: EmailMessage[] = [];
  let down = false;
  const provider: EmailProvider = {
    name: "webhook",
    async send(message) {
      if (down) throw new EmailSendError("http_503", { retryable: true });
      sent.push(message);
    },
  };
  const logs: Record<string, unknown>[] = [];
  const outbox = createEmailOutbox({
    db,
    provider,
    key: env.EMAIL_QUEUE_ENCRYPTION_KEY,
    random: () => 0.5,
    log: (entry) => logs.push(entry),
  });
  const app = buildApp(
    { env, db, email: provider, emailOutbox: outbox },
    opts.rateLimited ? {} : { rateLimiter: false },
  );
  return { app, db, env, outbox, sent, logs, setDown: (value) => (down = value) };
}

const post = (h: Harness, path: string, body: unknown) =>
  jsonRequest(h.app, path, body, { origin: RP_ORIGIN });

async function verifiedUser(h: Harness, email: string): Promise<string> {
  const id = crypto.randomUUID();
  await insertUser(h.db, { id, username: null, email: null, emailVerifiedAt: null });
  await updateUserEmail(h.db, id, email, Date.now());
  return id;
}

const outboxRows = async (h: Harness) =>
  (await h.db.get<{ n: number }>("SELECT CAST(count(*) AS integer) AS n FROM email_outbox"))!.n;

describe("auth email goes through the queue", () => {
  it("answers password-reset start identically with the provider down, and sends once it recovers", async () => {
    const h = await harness();
    await verifiedUser(h, "real@example.com");
    h.setDown(true);

    const real = await post(h, "/v1/inline/password/reset/start", { email: "real@example.com" });
    const unknown = await post(h, "/v1/inline/password/reset/start", { email: "nobody@example.com" });
    await h.outbox.idle();
    expect(real.status).toBe(202);
    expect(unknown.status).toBe(202);
    expect(await real.json()).toEqual(await unknown.json());
    expect(h.sent).toHaveLength(0);
    expect(await outboxRows(h)).toBe(1);

    h.setDown(false);
    const row = await h.db.get<{ next_attempt_at: number }>("SELECT next_attempt_at FROM email_outbox");
    await h.outbox.runOnce(row!.next_attempt_at);
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0]).toMatchObject({ kind: "password_reset", to: "real@example.com" });
    expect(h.sent[0]!.text).toContain(h.sent[0]!.code);
    expect(h.sent[0]!.code!.startsWith("prt_")).toBe(true);
    expect(await outboxRows(h)).toBe(0);
  });

  it("registers an account and returns 201 even when the provider is down", async () => {
    const h = await harness();
    h.setDown(true);
    const { challenge } = pkcePair();
    const res = await post(h, "/v1/inline/password/register", {
      client_id: h.env.CLIENT_ID,
      client_secret: h.env.CLIENT_SECRET,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      username: "newbie",
      email: "newbie@example.com",
      password: PASSWORD,
    });
    expect(res.status).toBe(201);
    expect(((await res.json()) as { email_verification_required: boolean }).email_verification_required).toBe(true);
    await h.outbox.idle();
    expect(await outboxRows(h)).toBe(1);

    h.setDown(false);
    const row = await h.db.get<{ next_attempt_at: number }>("SELECT next_attempt_at FROM email_outbox");
    await h.outbox.runOnce(row!.next_attempt_at);
    expect(h.sent.map((m) => m.kind)).toEqual(["verify_email"]);
    expect(h.sent[0]!.code!.startsWith("evt_")).toBe(true);
  });

  it("queues no mail for a registration that fails", async () => {
    const h = await harness();
    await insertUser(h.db, { id: crypto.randomUUID(), username: "taken" });
    const { challenge } = pkcePair();
    const res = await post(h, "/v1/inline/password/register", {
      client_id: h.env.CLIENT_ID,
      client_secret: h.env.CLIENT_SECRET,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      username: "taken",
      email: "second@example.com",
      password: PASSWORD,
    });
    expect(res.status).toBeGreaterThanOrEqual(400);
    await h.outbox.idle();
    expect(await outboxRows(h)).toBe(0);
    expect(h.sent).toHaveLength(0);
  });

  it("queues sign-in and verification mail with the matching kind and code prefix", async () => {
    const h = await harness();
    await verifiedUser(h, "login@example.com");
    const { challenge } = pkcePair();
    const res = await post(h, "/v1/inline/email/login/start", {
      client_id: h.env.CLIENT_ID,
      client_secret: h.env.CLIENT_SECRET,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      email: "login@example.com",
    });
    expect(res.status).toBe(202);
    await h.outbox.idle();
    expect(h.sent.map((m) => [m.kind, m.code!.slice(0, 4)])).toEqual([["email_login", "eml_"]]);
    expect(h.sent[0]!.subject.length).toBeGreaterThan(0);
    expect(h.sent[0]!.html).toContain(h.sent[0]!.code);
  });

  it("never logs or counts an address or a code", async () => {
    const h = await harness();
    await verifiedUser(h, "private.person@example.com");
    h.setDown(true);
    await post(h, "/v1/inline/password/reset/start", { email: "private.person@example.com" });
    await h.outbox.idle();
    const row = await h.db.get<{ next_attempt_at: number }>("SELECT next_attempt_at FROM email_outbox");
    h.setDown(false);
    await h.outbox.runOnce(row!.next_attempt_at);

    const metrics = await h.app.request("http://test.local/metrics", {
      headers: { authorization: operatorAuth({ env: h.env } as never) },
    });
    const text = await metrics.text();
    const everything = JSON.stringify(h.logs) + text;
    expect(everything).not.toContain("private.person");
    expect(everything).not.toContain(h.sent[0]!.code);
    expect(text).toContain(
      'headless_auth_email_submissions_total{kind="password_reset",provider="webhook",result="retry"} 1',
    );
    expect(text).toContain(
      'headless_auth_email_submissions_total{kind="password_reset",provider="webhook",result="accepted"} 1',
    );
    expect(text).toContain("headless_auth_email_outbox_pending 0");
    expect(text).toContain("headless_auth_email_outbox_oldest_age_seconds 0");
  });

  it("reports the whole queue backlog as gauges", async () => {
    const h = await harness();
    await verifiedUser(h, "backlog@example.com");
    h.setDown(true);
    await post(h, "/v1/inline/password/reset/start", { email: "backlog@example.com" });
    await h.outbox.idle();
    const metrics = await h.app.request("http://test.local/metrics", {
      headers: { authorization: operatorAuth({ env: h.env } as never) },
    });
    const text = await metrics.text();
    expect(text).toContain("# TYPE headless_auth_email_outbox_pending gauge");
    expect(text).toContain("headless_auth_email_outbox_pending 1");
  });

  it("builds the link from settings only, whatever Origin, Host or redirect_uri the request carries", async () => {
    const h = await harness({ EMAIL_LINK_URL: "https://app.example.com/auth" });
    await verifiedUser(h, "link@example.com");
    const { challenge } = pkcePair();
    const res = await h.app.request("http://evil.example/v1/inline/email/login/start", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: RP_ORIGIN,
        host: "evil.example",
        "x-forwarded-host": "evil.example",
      },
      body: JSON.stringify({
        client_id: h.env.CLIENT_ID,
        client_secret: h.env.CLIENT_SECRET,
        redirect_uri: REDIRECT_URI,
        code_challenge: challenge,
        email: "link@example.com",
      }),
    });
    expect(res.status).toBe(202);
    await h.outbox.idle();
    expect(h.sent).toHaveLength(1);
    const { link, html, text, code } = h.sent[0]!;
    expect(link).toBe(`https://app.example.com/auth#type=email_login&code=${code}`);
    for (const body of [link!, html, text]) {
      expect(body).not.toContain("evil.example");
      expect(body).not.toContain("localhost:4000");
    }
    expect(link).not.toContain("link%40example.com");
    expect(link).not.toContain("link@example.com");
  });

  it("creates the user lookup this test relies on", async () => {
    const h = await harness();
    await verifiedUser(h, "lookup@example.com");
    expect((await getUserByEmail(h.db, "lookup@example.com"))?.email_verified_at).not.toBeNull();
  });
});

describe("registration cannot be used to mail-bomb an address", () => {
  const register = (h: Harness, fields: Record<string, unknown>) =>
    post(h, "/v1/inline/password/register", {
      client_id: h.env.CLIENT_ID,
      client_secret: h.env.CLIENT_SECRET,
      redirect_uri: REDIRECT_URI,
      code_challenge: pkcePair().challenge,
      password: PASSWORD,
      ...fields,
    });

  it("allows 5 verification mails per address per 10 minutes, from any IP, then answers 429", async () => {
    const h = await harness({}, { rateLimited: true });
    const statuses: number[] = [];
    for (let i = 0; i < 7; i++) {
      const res = await register(h, { username: `bomb${i}`, email: "victim@example.com" });
      statuses.push(res.status);
      if (res.status === 429) expect(res.headers.get("retry-after")).toBe("600");
    }
    expect(statuses).toEqual([201, 201, 201, 201, 201, 429, 429]);
    await h.outbox.idle();
    expect(h.sent.filter((m) => m.to === "victim@example.com")).toHaveLength(5);
    expect(await outboxRows(h)).toBe(0);
  });

  it("counts the address case-insensitively", async () => {
    const h = await harness({}, { rateLimited: true });
    for (let i = 0; i < 5; i++) await register(h, { username: `case${i}`, email: "Victim@Example.com" });
    const res = await register(h, { username: "case-last", email: "victim@example.com" });
    expect(res.status).toBe(429);
  });

  it("allows 10 registrations per IP per 10 minutes, then answers 429", async () => {
    const h = await harness({}, { rateLimited: true });
    const statuses: number[] = [];
    for (let i = 0; i < 12; i++) {
      statuses.push((await register(h, { username: `bulk${i}`, email: `bulk${i}@example.com` })).status);
    }
    expect(statuses.slice(0, 10).every((s) => s === 201)).toBe(true);
    expect(statuses.slice(10)).toEqual([429, 429]);
  });

  it("does not apply the address limit to a registration without an email", async () => {
    const h = await harness({}, { rateLimited: true });
    for (let i = 0; i < 8; i++) {
      expect((await register(h, { username: `plain${i}` })).status).toBe(201);
    }
  });
});
