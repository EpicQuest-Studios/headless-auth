import { describe, expect, it } from "vitest";
import { EmailSendError, createSmtpProvider, type EmailMessage, type SmtpTransport } from "../src/index.js";

const CODE = "prt_SECRETCODE0123456789abcdefghijk";
const ADDRESS = "alice.secret@example.com";

const message = (overrides: Partial<EmailMessage> = {}): EmailMessage => ({
  id: "0198f3a2-0000-7000-8000-000000000001",
  kind: "password_reset",
  to: ADDRESS,
  subject: "Reset your password",
  text: `Your code is ${CODE}`,
  html: `<p>Your code is ${CODE}</p>`,
  code: CODE,
  expiresAt: 1_900_000_000_000,
  ...overrides,
});

function transport(behaviour: (options: Record<string, unknown>) => unknown = () => ({ accepted: [ADDRESS] })) {
  const calls: Record<string, unknown>[] = [];
  const t: SmtpTransport = {
    async sendMail(options) {
      calls.push(options);
      return behaviour(options);
    },
  };
  return { t, calls };
}

const smtpError = (fields: Record<string, unknown>): Error =>
  Object.assign(new Error(`Mail command failed: 550 5.1.1 <${ADDRESS}> user unknown`), fields);

async function failure(error: unknown): Promise<EmailSendError> {
  const { t } = transport(() => {
    throw error;
  });
  try {
    await createSmtpProvider({ transport: t, from: "Acme <auth@example.com>" }).send(message());
  } catch (thrown) {
    expect(thrown).toBeInstanceOf(EmailSendError);
    return thrown as EmailSendError;
  }
  throw new Error("expected send to fail");
}

describe("SMTP provider", () => {
  it("sends from, to, subject, text and html with a stable Message-ID", async () => {
    const { t, calls } = transport();
    const provider = createSmtpProvider({ transport: t, from: "Acme <auth@example.com>" });
    expect(provider.name).toBe("smtp");
    await provider.send(message());
    await provider.send(message());
    expect(calls).toHaveLength(2);
    expect(calls[0]).toEqual({
      from: "Acme <auth@example.com>",
      to: ADDRESS,
      subject: "Reset your password",
      text: `Your code is ${CODE}`,
      html: `<p>Your code is ${CODE}</p>`,
      messageId: "<0198f3a2-0000-7000-8000-000000000001@example.com>",
    });
    expect(calls[1]!.messageId).toBe(calls[0]!.messageId);
  });

  it("prefers the message's own sender and takes the Message-ID domain from it", async () => {
    const { t, calls } = transport();
    await createSmtpProvider({ transport: t, from: "default@example.com" }).send(
      message({ from: "Support <help@other.example.org>" }),
    );
    expect(calls[0]!.from).toBe("Support <help@other.example.org>");
    expect(calls[0]!.messageId).toBe("<0198f3a2-0000-7000-8000-000000000001@other.example.org>");
  });

  it("refuses to be built without a sender", () => {
    expect(() => createSmtpProvider({ transport: transport().t, from: "" })).toThrow(/from/i);
  });

  it("treats 4xx replies as retryable and 5xx as permanent, keeping only the reply code", async () => {
    const temporary = await failure(smtpError({ responseCode: 451, code: "EENVELOPE" }));
    expect(temporary).toMatchObject({ retryable: true, code: "smtp_451" });
    const busy = await failure(smtpError({ responseCode: 421 }));
    expect(busy).toMatchObject({ retryable: true, code: "smtp_421" });
    const permanent = await failure(smtpError({ responseCode: 550, code: "EENVELOPE" }));
    expect(permanent).toMatchObject({ retryable: false, code: "smtp_550" });
    const rejectedLogin = await failure(smtpError({ responseCode: 535, code: "EAUTH" }));
    expect(rejectedLogin).toMatchObject({ retryable: false, code: "smtp_535" });
  });

  it("treats connection problems as retryable", async () => {
    for (const code of ["ECONNECTION", "ETIMEDOUT", "ESOCKET", "EDNS", "ECONNREFUSED", "ECONNRESET", "ENOTFOUND", "ETLS"]) {
      const error = await failure(Object.assign(new Error("boom"), { code }));
      expect(error, code).toMatchObject({ retryable: true, code: `smtp_${code.toLowerCase()}` });
    }
  });

  it("treats a rejected login without a reply code, bad envelopes and bad messages as permanent", async () => {
    for (const code of ["EAUTH", "EENVELOPE", "EMESSAGE"]) {
      const error = await failure(Object.assign(new Error("boom"), { code }));
      expect(error, code).toMatchObject({ retryable: false, code: `smtp_${code.toLowerCase()}` });
    }
  });

  it("treats anything unrecognised as retryable", async () => {
    expect(await failure(new Error("who knows"))).toMatchObject({ retryable: true, code: "smtp_error" });
    expect(await failure("a string")).toMatchObject({ retryable: true, code: "smtp_error" });
    expect(await failure(Object.assign(new Error("x"), { code: "SOMETHING NEW!" }))).toMatchObject({
      retryable: true,
      code: "smtp_error",
    });
  });

  it("never lets the server's reply, the address or the code into the error", async () => {
    const error = await failure(
      smtpError({
        responseCode: 550,
        code: "EENVELOPE",
        response: `550 5.1.1 <${ADDRESS}> user unknown ${CODE}`,
        command: `RCPT TO:<${ADDRESS}>`,
      }),
    );
    const everything = `${error.message} ${error.code} ${error.stack?.split("\n")[0]}`;
    expect(everything).not.toContain(ADDRESS);
    expect(everything).not.toContain("alice");
    expect(everything).not.toContain("user unknown");
    expect(everything).not.toContain(CODE);
    expect((error as { cause?: unknown }).cause).toBeUndefined();
  });

  it("reports each send to onRequest with codes only, and survives a hook that throws", async () => {
    const seen: Record<string, unknown>[] = [];
    const { t } = transport(() => {
      throw smtpError({ responseCode: 550 });
    });
    const provider = createSmtpProvider({
      transport: t,
      from: "auth@example.com",
      host: "smtp.example.com",
      hooks: {
        onRequest: (info) => {
          seen.push({ ...info });
          throw new Error("hook failure must be swallowed");
        },
      },
    });
    await expect(provider.send(message())).rejects.toBeInstanceOf(EmailSendError);
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({
      method: "SMTP",
      host: "smtp.example.com",
      route: "send",
      status: 550,
      errorType: "smtp_550",
    });
    expect(JSON.stringify(seen)).not.toContain(ADDRESS);
    expect(JSON.stringify(seen)).not.toContain(CODE);

    const ok = transport();
    const okSeen: Record<string, unknown>[] = [];
    await createSmtpProvider({
      transport: ok.t,
      from: "auth@example.com",
      host: "smtp.example.com",
      hooks: { onRequest: (info) => void okSeen.push({ ...info }) },
    }).send(message());
    expect(okSeen[0]).toMatchObject({ method: "SMTP", host: "smtp.example.com", route: "send" });
    expect(okSeen[0]!.errorType).toBeUndefined();
  });
});
