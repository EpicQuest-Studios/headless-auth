import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

type Sdk = typeof import("../src/index.js");
let sdk: Sdk;

let sent: { method: string; path: string; body: Record<string, unknown> }[];
let stored: Map<string, string>;

/** Answers requests in order and records what was sent. */
function serve(...replies: [status: number, body: unknown][]) {
  sent = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    sent.push({
      method: init.method ?? "GET",
      path: new URL(url).pathname.replace("/v1/inline/", ""),
      body: init.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {},
    });
    const [status, body] = replies.shift()!;
    return new Response(JSON.stringify(body), { status });
  });
}

beforeAll(async () => {
  vi.stubGlobal("HTMLElement", class {});
  sdk = await import("../src/index.js");
});
beforeEach(() => {
  stored = new Map();
  vi.stubGlobal("location", { origin: "https://rp.test" });
  vi.stubGlobal("sessionStorage", {
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => void stored.set(key, value),
    removeItem: (key: string) => void stored.delete(key),
  });
});
afterEach(() => vi.unstubAllGlobals());

const opts = { apiUrl: "http://api.test/", clientId: "default" };
const done = { ok: true, code: "pkc_1", redirect: "https://rp.test/callback?code=pkc_1" };
const totp = { ok: true, totp_required: true, totp_token: "tt_1", expires_in: 300 };
const failure = (code: string) => ({ error: { code, message: `${code} message` } });
const pkceFields = {
  client_id: "default",
  redirect_uri: "https://rp.test/callback",
  code_challenge: expect.stringMatching(/^[\w-]{43}$/),
  state: expect.any(String),
  nonce: expect.any(String),
};

describe("getInlineConfig", () => {
  it("returns what the deployment offers", async () => {
    serve([200, { methods: ["passkey"], registration: "open", password_min_length: 12, login_pow: false }]);
    expect(await sdk.getInlineConfig(opts)).toEqual({
      methods: ["passkey"],
      registration: "open",
      passwordMinLength: 12,
      loginPow: false,
    });
    expect(sent).toEqual([{ method: "GET", path: "config", body: {} }]);
  });

  it("throws the server's error", async () => {
    serve([403, failure("invalid_origin")]);
    await expect(sdk.getInlineConfig(opts)).rejects.toMatchObject({ code: "invalid_origin" });
  });
});

describe("password sign-in", () => {
  it("returns a result the callback page can complete", async () => {
    serve([200, done]);
    const result = await sdk.signInWithPasswordInline({ ...opts, identifier: "alice", password: "pw" });
    expect(sent[0]).toEqual({
      method: "POST",
      path: "password/login",
      body: expect.objectContaining({ ...pkceFields, identifier: "alice", password: "pw" }),
    });
    expect(result).toMatchObject({ code: "pkc_1", redirect: done.redirect });
    if (result.totpRequired) throw new Error("unexpected TOTP step");
    expect(sdk.consumePending(result.state)?.codeVerifier).toBe(result.codeVerifier);
  });

  it("remembers the device token and sends it with the next sign-in", async () => {
    const local = new Map<string, string>();
    vi.stubGlobal("localStorage", {
      getItem: (key: string) => local.get(key) ?? null,
      setItem: (key: string, value: string) => void local.set(key, value),
    });
    const signIn = () =>
      sdk.signInWithPasswordInline({ ...opts, identifier: "alice", password: "pw" });
    serve(
      [200, { ...totp, device_token: "dvt_1" }],
      [200, { ...done, device_token: "dvt_2" }],
      [401, failure("invalid_credentials")],
      [201, { ...done, device_token: "dvt_3" }],
      [200, { ok: true, password_reset: true, device_token: "dvt_4" }],
      [200, done],
    );
    await signIn();
    await signIn();
    await expect(signIn()).rejects.toThrow();
    await sdk.registerWithPasswordInline({ ...opts, username: "bob", password: "pw" });
    await sdk.confirmPasswordResetInline({ ...opts, email: "a@b.c", token: "prt_1", password: "pw" });
    await signIn();
    expect(sent.map(({ body }) => body.device_token)).toEqual([
      undefined,
      "dvt_1",
      "dvt_2",
      undefined,
      undefined,
      "dvt_4",
    ]);
  });

  it("leaves nothing in storage when the password is wrong", async () => {
    serve([401, failure("invalid_credentials")]);
    await expect(
      sdk.signInWithPasswordInline({ ...opts, identifier: "alice", password: "no" }),
    ).rejects.toMatchObject({ code: "invalid_credentials" });
    expect([...stored.keys()]).toEqual([]);
  });

  it("continues with a TOTP or recovery code", async () => {
    for (const [given, wanted] of [
      [{ code: "123456" }, { code: "123456" }],
      [{ recoveryCode: "pkr-1" }, { recovery_code: "pkr-1" }],
    ] as const) {
      serve([200, totp], [200, done]);
      const challenge = await sdk.signInWithPasswordInline({ ...opts, identifier: "a", password: "pw" });
      if (!challenge.totpRequired) throw new Error("expected a TOTP step");
      expect([...stored.keys()]).toEqual([]);

      const result = await sdk.verifyTotpInline({ ...opts, challenge, ...given });
      expect(sent[1]).toEqual({
        method: "POST",
        path: "totp/verify",
        body: {
          client_id: "default",
          redirect_uri: "https://rp.test/callback",
          totp_token: "tt_1",
          ...wanted,
        },
      });
      // The code is bound to the PKCE challenge of the first step.
      expect(result.codeVerifier).toBe(challenge.codeVerifier);
      expect(result.state).toBe(sent[0]!.body.state);
      expect(sdk.consumePending(result.state)?.codeVerifier).toBe(challenge.codeVerifier);
    }
  });
});

describe("password sign-up and reset", () => {
  it("reports when the email still has to be verified", async () => {
    serve([201, { ...done, email_verification_required: true }]);
    const result = await sdk.registerWithPasswordInline({
      ...opts,
      username: "alice",
      email: "a@example.com",
      password: "pw",
      inviteToken: "pki_1",
    });
    expect(sent[0]).toMatchObject({
      path: "password/register",
      body: { username: "alice", email: "a@example.com", password: "pw", invite_token: "pki_1" },
    });
    expect(result).toMatchObject({ code: "pkc_1", emailVerificationRequired: true });
  });

  it("requests a reset and sets the new password", async () => {
    serve([202, { ok: true }], [200, { ok: true, password_reset: true }]);
    await sdk.startPasswordResetInline({ ...opts, email: "a@example.com" });
    await sdk.confirmPasswordResetInline({
      ...opts,
      email: "a@example.com",
      token: " prt_1 ",
      password: "new",
    });
    expect(sent.map(({ path, body }) => [path, body])).toEqual([
      ["password/reset/start", { email: "a@example.com" }],
      ["password/reset/confirm", { email: "a@example.com", token: "prt_1", password: "new" }],
    ]);
  });

  it("surfaces an expired reset code", async () => {
    serve([400, failure("invalid_code")]);
    await expect(
      sdk.confirmPasswordResetInline({ ...opts, email: "a@b.co", token: "prt_1", password: "new" }),
    ).rejects.toMatchObject({ code: "invalid_code", message: "invalid_code message" });
  });
});

describe("email sign-in", () => {
  it("sends a code, then signs in with it", async () => {
    serve([202, { ok: true }], [200, done]);
    await sdk.startEmailSignInInline({ ...opts, email: "a@example.com" });
    expect([...stored.keys()]).toEqual([]);
    const result = await sdk.confirmEmailSignInInline({ ...opts, token: " eml_1 " });
    expect(sent[0]).toMatchObject({ path: "email/login/start", body: { email: "a@example.com" } });
    expect(sent[1]).toMatchObject({ path: "email/login/confirm", body: { ...pkceFields, token: "eml_1" } });
    if (result.totpRequired) throw new Error("unexpected TOTP step");
    expect(sdk.consumePending(result.state)?.codeVerifier).toBe(result.codeVerifier);
  });

  it("asks for the second factor when the account has one", async () => {
    serve([200, totp]);
    expect(await sdk.confirmEmailSignInInline({ ...opts, token: "eml_1" })).toMatchObject({
      totpRequired: true,
      totpToken: "tt_1",
      expiresIn: 300,
    });
  });
});
