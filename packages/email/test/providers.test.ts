import { createHmac } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  EmailSendError,
  createConsoleProvider,
  createWebhookProvider,
  signWebhookPayload,
  type EmailMessage,
} from "../src/index.js";

const SECRET = "0123456789abcdef-secret";
const CODE = "eml_SECRETCODE0123456789abcdefghij";

function message(overrides: Partial<EmailMessage> = {}): EmailMessage {
  return {
    id: "0198f3a2-0000-7000-8000-000000000001",
    kind: "email_login",
    to: "alice@example.com",
    subject: "Your sign-in code",
    text: `Your code is ${CODE}`,
    html: `<p>Your code is ${CODE}</p>`,
    code: CODE,
    link: `https://app.example.com/auth#type=email_login&code=${CODE}`,
    expiresAt: 1_900_000_000_000,
    ...overrides,
  };
}

function expectedSignature(secret: string, t: number, body: string): string {
  return `t=${t},v1=${createHmac("sha256", secret).update(`${t}.${body}`).digest("hex")}`;
}

describe("signWebhookPayload", () => {
  it("signs `<t>.<body>` with HMAC-SHA256 in the t=,v1= format", () => {
    expect(signWebhookPayload(SECRET, 1_700_000_000, '{"a":1}')).toBe(
      expectedSignature(SECRET, 1_700_000_000, '{"a":1}'),
    );
  });

  it("changes when the body, timestamp or secret change", () => {
    const base = signWebhookPayload(SECRET, 1_700_000_000, "body");
    expect(signWebhookPayload(SECRET, 1_700_000_000, "body!")).not.toBe(base);
    expect(signWebhookPayload(SECRET, 1_700_000_001, "body")).not.toBe(base);
    expect(signWebhookPayload("another-secret-value", 1_700_000_000, "body")).not.toBe(base);
  });
});

describe("webhook provider", () => {
  afterEach(() => vi.useRealTimers());

  function stubFetch(response: Response | Error) {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init: init ?? {} });
      if (response instanceof Error) throw response;
      return response;
    }) as typeof fetch;
    return { calls, fetchImpl };
  }

  it("posts {kind, message} with a verifiable signature header", async () => {
    const { calls, fetchImpl } = stubFetch(new Response(null, { status: 204 }));
    const provider = createWebhookProvider({
      url: "https://mailer.example.com/hook",
      secret: SECRET,
      from: "Acme <auth@example.com>",
      fetch: fetchImpl,
    });
    await provider.send(message());

    expect(calls).toHaveLength(1);
    const { url, init } = calls[0]!;
    expect(url).toBe("https://mailer.example.com/hook");
    expect(init.method).toBe("POST");
    expect(init.redirect).toBe("error");
    const headers = init.headers as Record<string, string>;
    expect(headers["content-type"]).toBe("application/json");

    const body = String(init.body);
    const parsed = JSON.parse(body) as { kind: string; message: Record<string, unknown> };
    expect(parsed.kind).toBe("email_login");
    expect(parsed.message.code).toBe(CODE);
    expect(parsed.message.id).toBe("0198f3a2-0000-7000-8000-000000000001");
    expect(parsed.message.to).toBe("alice@example.com");
    expect(parsed.message.from).toBe("Acme <auth@example.com>");
    expect(parsed.message.link).toContain("type=email_login");

    const signature = headers["x-headless-auth-signature"]!;
    const match = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(signature);
    expect(match).not.toBeNull();
    expect(signature).toBe(expectedSignature(SECRET, Number(match![1]), body));
    // The timestamp is current, so receivers can enforce a 5 minute window.
    expect(Math.abs(Number(match![1]) - Date.now() / 1000)).toBeLessThan(10);
  });

  it("never sends the internal user id to the receiver", async () => {
    const { calls, fetchImpl } = stubFetch(new Response(null, { status: 200 }));
    const provider = createWebhookProvider({
      url: "https://mailer.example.com/hook",
      secret: SECRET,
      fetch: fetchImpl,
    });
    await provider.send(message({ userId: "0198f3a2-aaaa-7000-8000-internaluser1" }));
    const body = String(calls[0]!.init.body);
    expect(body).not.toContain("internaluser1");
    expect(JSON.parse(body).message).not.toHaveProperty("userId");
  });

  it("keeps a per-message `from` over the provider default", async () => {
    const { calls, fetchImpl } = stubFetch(new Response(null, { status: 200 }));
    const provider = createWebhookProvider({
      url: "https://mailer.example.com/hook",
      secret: SECRET,
      from: "default@example.com",
      fetch: fetchImpl,
    });
    await provider.send(message({ from: "special@example.com" }));
    const parsed = JSON.parse(String(calls[0]!.init.body)) as { message: { from: string } };
    expect(parsed.message.from).toBe("special@example.com");
  });

  it("refuses to be built without a url or a secret", () => {
    expect(() => createWebhookProvider({ url: "", secret: SECRET })).toThrow();
    expect(() => createWebhookProvider({ url: "https://m.example.com", secret: "" })).toThrow();
  });

  async function failure(response: Response | Error): Promise<EmailSendError> {
    const { fetchImpl } = stubFetch(response);
    const provider = createWebhookProvider({
      url: "https://mailer.example.com/hook",
      secret: SECRET,
      fetch: fetchImpl,
    });
    try {
      await provider.send(message());
    } catch (error) {
      expect(error).toBeInstanceOf(EmailSendError);
      return error as EmailSendError;
    }
    throw new Error("expected send to fail");
  }

  it("treats 5xx as retryable", async () => {
    const error = await failure(new Response("boom", { status: 503 }));
    expect(error.retryable).toBe(true);
    expect(error.code).toBe("http_503");
  });

  it("treats 429 as retryable and honours Retry-After, capped at 5 minutes", async () => {
    const short = await failure(new Response(null, { status: 429, headers: { "retry-after": "7" } }));
    expect(short.retryable).toBe(true);
    expect(short.retryAfterMs).toBe(7_000);

    const huge = await failure(new Response(null, { status: 429, headers: { "retry-after": "99999" } }));
    expect(huge.retryAfterMs).toBe(300_000);

    const none = await failure(new Response(null, { status: 429 }));
    expect(none.retryable).toBe(true);
    expect(none.retryAfterMs).toBeUndefined();
  });

  it("treats other 4xx as permanent", async () => {
    const error = await failure(new Response(null, { status: 404 }));
    expect(error.retryable).toBe(false);
    expect(error.code).toBe("http_404");
  });

  it("treats network errors and timeouts as retryable", async () => {
    const network = await failure(new TypeError("fetch failed"));
    expect(network.retryable).toBe(true);
    expect(network.code).toBe("network");

    const timeout = await failure(new DOMException("The operation timed out", "TimeoutError"));
    expect(timeout.retryable).toBe(true);
    expect(timeout.code).toBe("timeout");
  });

  it("treats a redirect as permanent (redirects are refused)", async () => {
    const error = await failure(new TypeError("redirect mode is set to error: https://x.example/y"));
    expect(error.retryable).toBe(false);
    expect(error.code).toBe("redirect");
  });

  it("never puts the response body, url or address in the error", async () => {
    const error = await failure(new Response("alice@example.com " + CODE, { status: 500 }));
    const text = `${error.message} ${error.code}`;
    expect(text).not.toContain("alice@example.com");
    expect(text).not.toContain(CODE);
    expect(text).not.toContain("mailer.example.com");
  });

  it("reports every request to onRequest without breaking when the hook throws", async () => {
    const seen: Record<string, unknown>[] = [];
    const { fetchImpl } = stubFetch(new Response(null, { status: 502 }));
    const provider = createWebhookProvider({
      url: "https://mailer.example.com/v1/hook",
      secret: SECRET,
      fetch: fetchImpl,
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
      method: "POST",
      host: "mailer.example.com",
      route: "/v1/hook",
      status: 502,
      errorType: "502",
    });
    expect(typeof seen[0]!.durationSeconds).toBe("number");
  });
});

describe("console provider", () => {
  it("prints metadata only: no code, text, html, link or address", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((line: unknown) => {
      lines.push(String(line));
    });
    try {
      const provider = createConsoleProvider({ from: "auth@example.com" });
      await provider.send(message());
    } finally {
      spy.mockRestore();
    }
    expect(lines).toHaveLength(1);
    const line = lines[0]!;
    expect(line).not.toContain(CODE);
    expect(line).not.toContain("SECRETCODE");
    expect(line).not.toContain("alice@example.com");
    expect(line).not.toContain("<p>");
    expect(line).not.toContain("type=email_login");
    const parsed = JSON.parse(line) as Record<string, unknown>;
    expect(parsed.provider).toBe("console");
    expect(parsed.kind).toBe("email_login");
    expect(JSON.stringify(parsed)).toContain("0198f3a2-0000-7000-8000-000000000001");
    expect(JSON.stringify(parsed)).toContain("example.com");
  });
});

describe("package boundaries", () => {
  it("imports no internal headless-auth package", () => {
    const dir = join(import.meta.dirname, "..", "src");
    for (const file of readdirSync(dir)) {
      const source = readFileSync(join(dir, file), "utf8");
      expect(source, file).not.toMatch(/from\s+["']@headless-auth\//);
    }
  });
});
