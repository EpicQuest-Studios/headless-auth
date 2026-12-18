import { describe, expect, it, vi } from "vitest";
import { envSchema } from "@headless-auth/config";
import { buildEmailProvider, checkEmailTransport, createEmailProvider } from "../src/lib/email.js";

const PASSWORD = "very-secret-smtp-password-0123";
const message = {
  id: "0198f3a2-0000-7000-8000-000000000001",
  kind: "email_login",
  to: "person@example.com",
  subject: "Your sign-in code",
  text: "Use eml_SECRETCODE",
  html: "<p>Use eml_SECRETCODE</p>",
  code: "eml_SECRETCODE",
  expiresAt: Date.now() + 60_000,
};

const prodBase = {
  NODE_ENV: "production",
  API_ORIGIN: "https://auth.example.com",
  ALLOWED_ORIGINS: "https://app.example.com",
  CLIENT_SECRET: "production-client-secret",
  APP_SUB_PEPPER: "production-pepper-production-pepper",
  OPERATOR_TOKEN: "production-operator-token!!",
  JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
  EMAIL_QUEUE_ENCRYPTION_KEY: "production-email-queue-key-ok",
};

const smtpEnv = (overrides: Record<string, unknown> = {}) =>
  envSchema.parse({
    NODE_ENV: "test",
    EMAIL_PROVIDER: "smtp",
    EMAIL_FROM: "Acme <auth@example.com>",
    EMAIL_SMTP_HOST: "smtp.mx.cloudflare.net",
    ...overrides,
  });

function fakeTransporter(sendMail = vi.fn(async (_options: unknown) => ({ accepted: ["x"] }))) {
  const created: Record<string, unknown>[] = [];
  const verify = vi.fn(async () => true);
  const createTransport = vi.fn((options: Record<string, unknown>) => {
    created.push(options);
    return { sendMail, verify };
  });
  return { createTransport, created, sendMail, verify };
}

describe("SMTP provider settings", () => {
  it("uses implicit TLS on port 465 with a login and 10 second timeouts", () => {
    const fake = fakeTransporter();
    buildEmailProvider(
      smtpEnv({ EMAIL_SMTP_USER: "api_token", EMAIL_SMTP_PASSWORD: PASSWORD }),
      { createTransport: fake.createTransport },
    );
    expect(fake.created[0]).toMatchObject({
      host: "smtp.mx.cloudflare.net",
      port: 465,
      secure: true,
      auth: { user: "api_token", pass: PASSWORD },
      connectionTimeout: 10_000,
      greetingTimeout: 10_000,
      socketTimeout: 10_000,
    });
    expect(fake.created[0]!.requireTLS).toBeFalsy();
  });

  it("sends no login when none is configured", () => {
    const fake = fakeTransporter();
    buildEmailProvider(smtpEnv(), { createTransport: fake.createTransport });
    expect(fake.created[0]).not.toHaveProperty("auth");
  });

  it("requires STARTTLS on other ports in production, so plain SMTP is refused there", () => {
    const fake = fakeTransporter();
    buildEmailProvider(
      envSchema.parse({
        ...prodBase,
        EMAIL_PROVIDER: "smtp",
        EMAIL_FROM: "auth@example.com",
        EMAIL_SMTP_HOST: "smtp.example.com",
        EMAIL_SMTP_PORT: "587",
      }),
      { createTransport: fake.createTransport },
    );
    expect(fake.created[0]).toMatchObject({ port: 587, secure: false, requireTLS: true });
  });

  it("allows an unencrypted local catcher outside production", () => {
    const fake = fakeTransporter();
    buildEmailProvider(smtpEnv({ EMAIL_SMTP_HOST: "127.0.0.1", EMAIL_SMTP_PORT: "1025" }), {
      createTransport: fake.createTransport,
    });
    expect(fake.created[0]).toMatchObject({ port: 1025, secure: false });
    expect(fake.created[0]!.requireTLS).toBeFalsy();
  });

  it("hands the mail to the transport as an smtp provider", async () => {
    const fake = fakeTransporter();
    const { provider } = buildEmailProvider(smtpEnv(), { createTransport: fake.createTransport });
    expect(provider.name).toBe("smtp");
    await provider.send(message);
    expect(fake.sendMail).toHaveBeenCalledOnce();
    expect(fake.sendMail.mock.calls[0]![0]).toMatchObject({
      from: "Acme <auth@example.com>",
      to: "person@example.com",
      subject: "Your sign-in code",
      text: "Use eml_SECRETCODE",
    });
  });

  it("turns a transport failure into a classified error with no reply text", async () => {
    const fake = fakeTransporter(
      vi.fn(async (_options: unknown): Promise<{ accepted: string[] }> => {
        throw Object.assign(new Error("550 person@example.com unknown"), { responseCode: 550 });
      }),
    );
    const { provider } = buildEmailProvider(smtpEnv(), { createTransport: fake.createTransport });
    await expect(provider.send(message)).rejects.toMatchObject({ code: "smtp_550", retryable: false });
    await expect(provider.send(message)).rejects.not.toThrow(/person@example.com/);
  });

  it("exposes a connection check for boot", () => {
    const fake = fakeTransporter();
    const built = buildEmailProvider(smtpEnv(), { createTransport: fake.createTransport });
    expect(built.verify).toBeTypeOf("function");
    expect(buildEmailProvider(envSchema.parse({ NODE_ENV: "test" })).verify).toBeUndefined();
  });

  it("createEmailProvider still returns just the provider", () => {
    expect(createEmailProvider(envSchema.parse({ NODE_ENV: "test" })).name).toBe("disabled");
  });
});

describe("boot-time SMTP check", () => {
  it("logs a warning with the error code only, never the password or the reply", async () => {
    const logs: Record<string, unknown>[] = [];
    await checkEmailTransport(
      async () => {
        throw Object.assign(new Error(`535 login failed for api_token ${PASSWORD}`), {
          code: "EAUTH",
          responseCode: 535,
          response: `535 5.7.8 ${PASSWORD}`,
        });
      },
      (entry) => logs.push(entry),
    );
    expect(logs).toHaveLength(1);
    expect(logs[0]).toMatchObject({ level: "warn", msg: "email_smtp_check_failed", code: "smtp_535" });
    expect(JSON.stringify(logs)).not.toContain(PASSWORD);
    expect(JSON.stringify(logs)).not.toContain("api_token");
  });

  it("logs success without detail and never throws", async () => {
    const logs: Record<string, unknown>[] = [];
    await checkEmailTransport(async () => {}, (entry) => logs.push(entry));
    expect(logs).toEqual([expect.objectContaining({ level: "info", msg: "email_smtp_check_ok" })]);
    await expect(
      checkEmailTransport(
        async () => {
          throw "weird";
        },
        () => {},
      ),
    ).resolves.toBeUndefined();
  });
});
