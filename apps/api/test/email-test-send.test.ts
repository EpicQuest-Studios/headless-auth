import { describe, expect, it } from "vitest";
import { envSchema, type Env } from "@headless-auth/config";
import { createDb, type Db } from "@headless-auth/db";
import { EmailSendError, type EmailMessage, type EmailProvider } from "@headless-auth/email";
import { buildApp } from "../src/app.js";
import { createEmailOutbox } from "../src/lib/email-outbox.js";
import { ensureSigningKey } from "../src/lib/jwks.js";

const ADDRESS = "ops.person@example.com";
const OPERATOR = "dev-operator-token-change-me!!";

interface Harness {
  app: ReturnType<typeof buildApp>;
  db: Db;
  env: Env;
  sent: EmailMessage[];
  fail(error: EmailSendError | null): void;
}

async function harness(
  opts: { rateLimiter?: boolean; provider?: "webhook" | "disabled"; env?: Record<string, unknown> } = {},
): Promise<Harness> {
  const env = envSchema.parse({
    NODE_ENV: "test",
    DATABASE_URL: ":memory:",
    API_ORIGIN: "http://localhost:3000",
    ALLOWED_ORIGINS: "http://localhost:3000,http://localhost:4000",
    CLIENT_ID: "default",
    CLIENT_SECRET: "dev-client-secret-change-me",
    OPERATOR_TOKEN: OPERATOR,
    APP_SUB_PEPPER: "dev-only-change-me-32-bytes-minimum!!",
    JWKS_ENCRYPTION_KEY: "dev-jwks-key-change-me-32-bytes-min!!",
    ...(opts.provider === "disabled"
      ? {}
      : {
          EMAIL_PROVIDER: "webhook",
          EMAIL_WEBHOOK_URL: "https://mailer.example.com/hook",
          EMAIL_WEBHOOK_SECRET: "email-webhook-secret-0123456789",
          EMAIL_BRAND_NAME: "Acme",
        }),
    ...opts.env,
  });
  const db = await createDb(":memory:");
  await ensureSigningKey(db, env.JWKS_ENCRYPTION_KEY);
  const sent: EmailMessage[] = [];
  let failure: EmailSendError | null = null;
  const provider: EmailProvider = {
    name: opts.provider ?? "webhook",
    async send(message) {
      if (failure) throw failure;
      sent.push(message);
    },
  };
  const outbox = createEmailOutbox({ db, provider, key: env.EMAIL_QUEUE_ENCRYPTION_KEY, log: () => {} });
  const app = buildApp(
    { env, db, email: provider, emailOutbox: outbox },
    opts.rateLimiter ? {} : { rateLimiter: false },
  );
  return { app, db, env, sent, fail: (error) => (failure = error) };
}

const send = (h: Harness, body: unknown, headers: Record<string, string> = { authorization: `Bearer ${OPERATOR}` }) =>
  h.app.request("http://test.local/v1/email/test", {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });

describe("POST /v1/email/test", () => {
  it("needs the operator token", async () => {
    const h = await harness();
    expect((await send(h, { to: ADDRESS }, {})).status).toBe(401);
    expect((await send(h, { to: ADDRESS }, { authorization: "Bearer wrong-token-wrong-token" })).status).toBe(401);
    const basic = `Basic ${Buffer.from(`${h.env.CLIENT_ID}:${h.env.CLIENT_SECRET}`).toString("base64")}`;
    expect((await send(h, { to: ADDRESS }, { authorization: basic })).status).toBe(401);
    expect(h.sent).toHaveLength(0);
  });

  it("sends one clearly marked sample straight through the provider and reports ok", async () => {
    const h = await harness();
    const res = await send(h, { to: ADDRESS });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
    expect(h.sent).toHaveLength(1);
    const mail = h.sent[0]!;
    expect(mail.to).toBe(ADDRESS);
    expect(mail.subject.startsWith("[Test] ")).toBe(true);
    expect(mail.subject).toContain("Acme");
    expect(mail.code!.startsWith("test_")).toBe(true);
    expect(mail.text).toContain(mail.code);
    expect(mail.html).toContain("Acme");
    // Not queued: it is sent and awaited, and leaves nothing behind.
    expect((await h.db.get<{ n: number }>("SELECT count(*) AS n FROM email_outbox"))!.n).toBe(0);
  });

  it("answers with a reason code and nothing else when the provider fails", async () => {
    const h = await harness();
    h.fail(new EmailSendError("smtp_535", { retryable: false }));
    const res = await send(h, { to: ADDRESS });
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(JSON.parse(text)).toEqual({ ok: false, reason: "smtp_535" });
    expect(text).not.toContain(ADDRESS);
    expect(text).not.toContain("secret");

    h.fail(new EmailSendError("network", { retryable: true }));
    expect(await (await send(h, { to: ADDRESS })).json()).toEqual({ ok: false, reason: "network" });
  });

  it("reports an unexpected provider error as one generic reason", async () => {
    const h = await harness();
    h.fail(Object.assign(new Error(`boom for ${ADDRESS}`), {}) as EmailSendError);
    const text = await (await send(h, { to: ADDRESS })).text();
    expect(JSON.parse(text)).toEqual({ ok: false, reason: "unexpected" });
    expect(text).not.toContain(ADDRESS);
  });

  it("says so when email delivery is disabled", async () => {
    const h = await harness({ provider: "disabled" });
    const res = await send(h, { to: ADDRESS });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: false, reason: "email_disabled" });
  });

  it("rejects a missing or malformed address", async () => {
    const h = await harness();
    for (const body of [{}, { to: "not-an-address" }, { to: "a@b.c\nBcc: x@example.com" }, { to: 5 }, { to: "x".repeat(300) + "@example.com" }]) {
      expect((await send(h, body)).status, JSON.stringify(body)).toBe(400);
    }
    expect(h.sent).toHaveLength(0);
  });

  it("allows three sends per ten minutes and then answers 429", async () => {
    const h = await harness({ rateLimiter: true });
    for (let i = 0; i < 3; i++) expect((await send(h, { to: ADDRESS })).status).toBe(200);
    const limited = await send(h, { to: ADDRESS });
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBeTruthy();
    expect(h.sent).toHaveLength(3);
  });

  it("is audited without the address, for both outcomes", async () => {
    const h = await harness();
    await send(h, { to: ADDRESS });
    h.fail(new EmailSendError("http_503", { retryable: true }));
    await send(h, { to: ADDRESS });
    const rows = await h.db.all<{ action: string; actor: string; target: string | null }>(
      "SELECT action, actor, target FROM audit_events WHERE action = 'email.test_sent' ORDER BY created_at, id",
    );
    expect(rows).toHaveLength(2);
    expect(rows.map((r) => r.actor)).toEqual(["operator", "operator"]);
    // Both rows can share a millisecond, so their order is not defined.
    expect(rows.map((r) => r.target).sort()).toEqual(["webhook:http_503", "webhook:ok"]);
    expect(JSON.stringify(rows)).not.toContain(ADDRESS);
  });
});
