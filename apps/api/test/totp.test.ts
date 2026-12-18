import { describe, expect, it, vi } from "vitest";
import { openSecret, signAssertion, totpCode, totpStep, uuidv7 } from "@headless-auth/crypto";
import { getTotpCredential, getUserByUsername, updateUserEmail, withTx } from "@headless-auth/db";
import { DEFAULT_TOTP_ENCRYPTION_KEY } from "@headless-auth/config";
import { buildApp } from "../src/app.js";
import { loadSigningKey } from "../src/lib/jwks.js";
import { assertTotpKeyConfigured } from "../src/lib/totp.js";
import {
  captureEmail,
  createTestHarness,
  jsonRequest,
  operatorAuth,
  pkcePair,
  settleEmailAfterRequests,
  type TestHarness,
} from "./helpers.js";

// Only the recovery ceremony below needs an authenticator.
vi.mock("@simplewebauthn/server", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@simplewebauthn/server")>()),
  verifyRegistrationResponse: vi.fn(async (opts: { response: { id: string } }) => ({
    verified: true,
    registrationInfo: {
      credential: { id: opts.response.id, publicKey: new Uint8Array([4, 1]), counter: 0 },
      credentialDeviceType: "singleDevice",
      credentialBackedUp: false,
      aaguid: "00000000-0000-0000-0000-000000000000",
    },
  })),
}));

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const PASSWORD = "correct horse battery staple";

const harness = (overrides: Parameters<typeof createTestHarness>[0] = {}) =>
  createTestHarness({ PASSWORD_AUTH_ENABLED: true, TOTP_ENABLED: true, ...overrides });

async function exchange(h: TestHarness, code: string, verifier: string): Promise<string> {
  const res = await jsonRequest(h.app, "/v1/token", {
    grant_type: "authorization_code",
    code,
    client_id: h.env.CLIENT_ID,
    client_secret: h.env.CLIENT_SECRET,
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
  });
  expect(res.status).toBe(200);
  return ((await res.json()) as { id_token: string }).id_token;
}

const claimsOf = (token: string) =>
  JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString("utf8")) as {
    sub: string;
    acr: string;
    amr?: string[];
  };

async function register(h: TestHarness, username: string) {
  const { verifier, challenge } = pkcePair();
  const res = await jsonRequest(
    h.app,
    "/v1/inline/password/register",
    { username, password: PASSWORD, redirect_uri: REDIRECT_URI, code_challenge: challenge },
    { origin: RP_ORIGIN },
  );
  expect(res.status).toBe(201);
  const { code } = (await res.json()) as { code: string };
  const token = await exchange(h, code, verifier);
  return { token, sub: claimsOf(token).sub };
}

function account(
  h: TestHarness,
  method: "GET" | "POST" | "DELETE",
  path: string,
  token: string,
  body?: unknown,
  headers: Record<string, string> = {},
) {
  return h.app.request(`http://test.local${path}`, {
    method,
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...headers },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
}

/** The code an authenticator app would show, `offset` steps from now. */
async function codeFor(h: TestHarness, username: string, offset = 0): Promise<string> {
  const user = await getUserByUsername(h.db, username);
  const row = await getTotpCredential(h.db, user!.id);
  const secret = openSecret(row!.secret, h.env.TOTP_ENCRYPTION_KEY, {
    context: "totp-secret",
    aad: user!.id,
  });
  return totpCode(secret, totpStep(Date.now()) + offset);
}

async function enroll(h: TestHarness, username: string, token: string) {
  const started = await account(h, "POST", "/v1/inline/account/totp/enroll", token);
  expect(started.status).toBe(200);
  const confirmed = await account(h, "POST", "/v1/inline/account/totp/confirm", token, {
    // One step back, so the current code is still unused for a following sign-in.
    code: await codeFor(h, username, -1),
  });
  expect(confirmed.status).toBe(200);
  return (await confirmed.json()) as { ok: true; recoveryCodes?: string[] };
}

async function totpEnabled(h: TestHarness, token: string): Promise<boolean> {
  const res = await account(h, "GET", "/v1/inline/account/credentials", token);
  return ((await res.json()) as { totpEnabled: boolean }).totpEnabled;
}

const errorCode = async (res: Response) =>
  ((await res.json()) as { error: { code: string } }).error.code;

async function staleToken(h: TestHarness, sub: string): Promise<string> {
  const key = await loadSigningKey(h.db, h.env.JWKS_ENCRYPTION_KEY);
  return signAssertion(key!, {
    iss: h.env.API_ORIGIN,
    aud: h.env.CLIENT_ID,
    sub,
    jti: uuidv7(),
    acr: "urn:headless-auth:acr:password",
    authRequestId: uuidv7(),
    authTime: Math.floor(Date.now() / 1000) - 1000,
  });
}

describe("TOTP set-up", () => {
  it("enables TOTP only once a code is confirmed, and returns recovery codes", async () => {
    const h = await harness();
    const { token } = await register(h, "ann");

    const started = await account(h, "POST", "/v1/inline/account/totp/enroll", token);
    expect(started.status).toBe(200);
    const body = (await started.json()) as { secret: string; otpauth_uri: string };
    expect(body.secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(body.otpauth_uri).toContain(`secret=${body.secret}`);
    expect(body.otpauth_uri).toContain("otpauth://totp/headless-auth:ann?");
    expect(await totpEnabled(h, token)).toBe(false);

    const confirmed = await account(h, "POST", "/v1/inline/account/totp/confirm", token, {
      code: await codeFor(h, "ann"),
    });
    expect(confirmed.status).toBe(200);
    const { recoveryCodes } = (await confirmed.json()) as { recoveryCodes: string[] };
    expect(recoveryCodes).toHaveLength(10);
    expect(await totpEnabled(h, token)).toBe(true);
    expect(
      await h.db.all("SELECT id FROM audit_events WHERE action = ?", "totp.enabled"),
    ).toHaveLength(1);
  });

  it("keeps unused recovery codes instead of reissuing them", async () => {
    const h = await harness();
    const { token } = await register(h, "ann");
    const rotated = await account(h, "POST", "/v1/inline/account/recovery-codes/rotate", token);
    expect(rotated.status).toBe(200);
    expect((await enroll(h, "ann", token)).recoveryCodes).toBeUndefined();
    expect(
      await h.db.all("SELECT id FROM recovery_codes WHERE consumed_at IS NULL"),
    ).toHaveLength(10);
  });

  it("rejects a wrong code and leaves TOTP off", async () => {
    const h = await harness();
    const { token } = await register(h, "ann");
    await account(h, "POST", "/v1/inline/account/totp/enroll", token);
    const wrong = await account(h, "POST", "/v1/inline/account/totp/confirm", token, {
      code: await codeFor(h, "ann", 5),
    });
    expect(wrong.status).toBe(401);
    expect(await errorCode(wrong)).toBe("invalid_code");
    expect(await totpEnabled(h, token)).toBe(false);
  });

  it("refuses set-up when disabled or already enabled", async () => {
    const off = await harness({ TOTP_ENABLED: false });
    const a = await register(off, "ann");
    const disabled = await account(off, "POST", "/v1/inline/account/totp/enroll", a.token);
    expect(disabled.status).toBe(404);
    expect(await errorCode(disabled)).toBe("feature_disabled");

    const h = await harness();
    const b = await register(h, "bob");
    await enroll(h, "bob", b.token);
    const again = await account(h, "POST", "/v1/inline/account/totp/enroll", b.token);
    expect(again.status).toBe(409);
    expect(await errorCode(again)).toBe("totp_already_enabled");
  });

  it("requires a fresh sign-in to set up or disable", async () => {
    const h = await harness();
    const { sub } = await register(h, "ann");
    const stale = await staleToken(h, sub);
    for (const [method, path] of [
      ["POST", "/v1/inline/account/totp/enroll"],
      ["POST", "/v1/inline/account/totp/confirm"],
      ["DELETE", "/v1/inline/account/totp"],
    ] as const) {
      const res = await account(h, method, path, stale, method === "POST" ? { code: "000000" } : undefined);
      expect(res.status).toBe(403);
      expect(await errorCode(res)).toBe("reauth_required");
    }
  });

  it("rate limits confirmation guesses per user across addresses", async () => {
    const h = await harness();
    const limited = { ...h, app: buildApp({ env: h.env, db: h.db }) };
    const { token } = await register(h, "ann");
    await account(h, "POST", "/v1/inline/account/totp/enroll", token);
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const res = await account(limited, "POST", "/v1/inline/account/totp/confirm", token, {
        code: await codeFor(h, "ann", 5),
      }, fromIp(i));
      statuses.push(res.status);
    }
    expect(statuses).toEqual([401, 401, 401, 401, 401, 429]);
  });

  it("lets the user disable TOTP", async () => {
    const h = await harness();
    const { token } = await register(h, "ann");
    const missing = await account(h, "DELETE", "/v1/inline/account/totp", token);
    expect(missing.status).toBe(404);
    expect(await errorCode(missing)).toBe("not_found");

    await enroll(h, "ann", token);
    const removed = await account(h, "DELETE", "/v1/inline/account/totp", token, {
      code: await codeFor(h, "ann"),
    });
    expect(removed.status).toBe(200);
    expect(await totpEnabled(h, token)).toBe(false);
  });

  it("lets an operator see and reset TOTP", async () => {
    const h = await harness();
    const { token, sub } = await register(h, "ann");
    await enroll(h, "ann", token);
    const operator = (method: "GET" | "DELETE", path: string, auth = operatorAuth(h)) =>
      h.app.request(`http://test.local${path}`, { method, headers: { authorization: auth } });

    const one = await (await operator("GET", `/v1/users/${sub}`)).json();
    expect(one).toMatchObject({ totpEnabled: true });
    const list = await (await operator("GET", "/v1/users")).json();
    expect(list).toMatchObject({ users: [{ sub, totpEnabled: true }] });

    expect((await operator("DELETE", `/v1/users/${sub}/totp`, "Bearer nope")).status).toBe(401);
    expect((await operator("DELETE", `/v1/users/${sub}/totp`)).status).toBe(200);
    expect((await operator("DELETE", `/v1/users/${sub}/totp`)).status).toBe(404);
    expect((await operator("DELETE", "/v1/users/unknown/totp")).status).toBe(404);
    expect(await (await operator("GET", `/v1/users/${sub}`)).json()).toMatchObject({
      totpEnabled: false,
    });
    expect(
      await h.db.all("SELECT actor FROM audit_events WHERE action = ?", "totp.reset"),
    ).toEqual([{ actor: "operator" }]);
  });
});

async function passwordStep(h: TestHarness, identifier: string, password = PASSWORD) {
  const { verifier, challenge } = pkcePair();
  const res = await jsonRequest(
    h.app,
    "/v1/inline/password/login",
    { identifier, password, redirect_uri: REDIRECT_URI, code_challenge: challenge, state: "st" },
    { origin: RP_ORIGIN },
  );
  const body = (await res.json()) as {
    code?: string;
    totp_required?: boolean;
    totp_token?: string;
    expires_in?: number;
  };
  return { res, body, verifier };
}

function verifyStep(
  h: TestHarness,
  token: string,
  factor: { code?: string; recovery_code?: string },
  redirectUri = REDIRECT_URI,
  headers: Record<string, string> = {},
) {
  return jsonRequest(
    h.app,
    "/v1/inline/totp/verify",
    { totp_token: token, redirect_uri: redirectUri, ...factor },
    { origin: RP_ORIGIN, headers },
  );
}

/** A different client address per request, so only per-user limits can trip. */
const fromIp = (n: number) => ({ "x-real-ip": `203.0.113.${n + 1}` });

/** An enrolled password user with a challenge already open. */
async function challenged(h: TestHarness, username = "ann") {
  const { token, sub } = await register(h, username);
  const { recoveryCodes } = await enroll(h, username, token);
  const step = await passwordStep(h, username);
  return { token, sub, recoveryCodes: recoveryCodes!, step, totpToken: step.body.totp_token! };
}

async function reopen(h: TestHarness, username = "ann"): Promise<string> {
  return (await passwordStep(h, username)).body.totp_token!;
}

describe("TOTP at sign-in", () => {
  it("asks an enrolled user for a code and marks the token as two-factor", async () => {
    const h = await harness();
    const { step, totpToken } = await challenged(h);
    expect(step.res.status).toBe(200);
    expect(step.body).toMatchObject({ ok: true, totp_required: true, expires_in: 300 });
    expect(step.body.code).toBeUndefined();
    expect(totpToken.startsWith("ttc_")).toBe(true);

    const code = await codeFor(h, "ann");
    const done = await verifyStep(h, totpToken, { code: `${code.slice(0, 3)} ${code.slice(3)}` });
    expect(done.status).toBe(200);
    const body = (await done.json()) as { code: string; state: string; acr: string; redirect: string };
    expect(body.state).toBe("st");
    expect(body.redirect).toContain(`code=${body.code}`);
    const claims = claimsOf(await exchange(h, body.code, step.verifier));
    expect(claims.acr).toBe("urn:headless-auth:acr:password");
    expect(claims.amr).toEqual(["pwd", "otp", "mfa"]);
  });

  it("leaves users without TOTP on the one-step flow", async () => {
    const h = await harness();
    await register(h, "bob");
    const step = await passwordStep(h, "bob");
    expect(step.body.totp_required).toBeUndefined();
    expect(claimsOf(await exchange(h, step.body.code!, step.verifier)).amr).toEqual(["pwd"]);
  });

  it("does not reveal enrolment to someone without the password", async () => {
    const h = await harness();
    await challenged(h);
    const wrong = await passwordStep(h, "ann", "not the password at all");
    expect(wrong.res.status).toBe(401);
    expect(wrong.body.totp_required).toBeUndefined();
  });

  it("never accepts the same code twice", async () => {
    const h = await harness();
    const { totpToken } = await challenged(h);
    const code = await codeFor(h, "ann");
    expect((await verifyStep(h, totpToken, { code })).status).toBe(200);
    const replay = await verifyStep(h, await reopen(h), { code });
    expect(replay.status).toBe(401);
    expect(await errorCode(replay)).toBe("invalid_code");
  });

  it("mints one authorization code when a challenge is verified twice at once", async () => {
    const h = await harness();
    const { totpToken, recoveryCodes } = await challenged(h);
    const results = await Promise.all([
      verifyStep(h, totpToken, { code: await codeFor(h, "ann") }),
      verifyStep(h, totpToken, { recovery_code: recoveryCodes[0]! }),
    ]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 401]);
    const lost = results.findIndex((r) => r.status === 401);
    expect(await errorCode(results[lost]!)).toBe("invalid_totp_token");
    const requestId = totpToken.slice("ttc_".length, totpToken.indexOf("."));
    expect(
      await h.db.all("SELECT id FROM authorization_codes WHERE auth_request_id = ?", requestId),
    ).toHaveLength(1);
    // The losing request spends nothing: at most the winner's recovery code is gone.
    expect(
      await h.db.all("SELECT id FROM recovery_codes WHERE consumed_at IS NOT NULL"),
    ).toHaveLength(lost === 1 ? 0 : 1);
  });

  it("lets one code finish only one of two challenges verified at once", async () => {
    const h = await harness();
    const { totpToken } = await challenged(h);
    const second = await reopen(h);
    const code = await codeFor(h, "ann");
    const results = await Promise.all([
      verifyStep(h, totpToken, { code }),
      verifyStep(h, second, { code }),
    ]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 401]);
  });

  it("accepts each recovery code once, and only the user's own", async () => {
    const h = await harness();
    const ann = await challenged(h, "ann");
    const bob = await challenged(h, "bob");

    const foreign = await verifyStep(h, ann.totpToken, { recovery_code: bob.recoveryCodes[0]! });
    expect(foreign.status).toBe(401);
    const ok = await verifyStep(h, ann.totpToken, { recovery_code: ann.recoveryCodes[0]! });
    expect(ok.status).toBe(200);
    const { code } = (await ok.json()) as { code: string };
    expect(claimsOf(await exchange(h, code, ann.step.verifier)).amr).toEqual(["pwd", "otp", "mfa"]);
    const spent = await verifyStep(h, await reopen(h), { recovery_code: ann.recoveryCodes[0]! });
    expect(spent.status).toBe(401);
  });

  it("wants exactly one of code or recovery_code", async () => {
    const h = await harness();
    const { totpToken, recoveryCodes } = await challenged(h);
    expect((await verifyStep(h, totpToken, {})).status).toBe(400);
    expect(
      (await verifyStep(h, totpToken, { code: "000000", recovery_code: recoveryCodes[0]! })).status,
    ).toBe(400);
  });

  it("rejects unknown, tampered, expired, redirected and reset challenges", async () => {
    const h = await harness();
    const { sub, totpToken } = await challenged(h);
    const code = await codeFor(h, "ann");
    const expectDead = async (res: Response) => {
      expect(res.status).toBe(401);
      expect(await errorCode(res)).toBe("invalid_totp_token");
    };
    await expectDead(await verifyStep(h, "ttc_nope", { code }));
    const forged = totpToken.slice(0, -1) + (totpToken.endsWith("A") ? "B" : "A");
    await expectDead(await verifyStep(h, forged, { code }));
    await expectDead(await verifyStep(h, totpToken, { code }, `${RP_ORIGIN}/other`));

    await h.db.run("UPDATE auth_requests SET expires_at = ? WHERE status = 'pending'", Date.now() - 1);
    await expectDead(await verifyStep(h, totpToken, { code }));

    const second = await reopen(h);
    await h.app.request(`http://test.local/v1/users/${sub}/totp`, {
      method: "DELETE",
      headers: { authorization: operatorAuth(h) },
    });
    await expectDead(await verifyStep(h, second, { code }));
  });

  it("kills an open challenge when the password is changed", async () => {
    const h = await harness();
    const { sub, totpToken } = await challenged(h);
    const changed = await jsonRequest(h.app, "/v1/inline/password/set", {
      client_id: h.env.CLIENT_ID,
      client_secret: h.env.CLIENT_SECRET,
      sub,
      password: "a completely new password",
    });
    expect(changed.status).toBe(200);
    const res = await verifyStep(h, totpToken, { code: await codeFor(h, "ann") });
    expect(res.status).toBe(401);
    expect(await errorCode(res)).toBe("invalid_totp_token");
  });

  it("does not approve a challenge that expires while the request is running", async () => {
    const h = await harness();
    const { totpToken, recoveryCodes } = await challenged(h);
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      // The limiter runs after the first expiry check and before the transaction.
      const stalls = {
        check: async (key: string) => {
          if (key.startsWith("acct:")) vi.setSystemTime(Date.now() + 301_000);
          return 1;
        },
      };
      const slow = { ...h, app: buildApp({ env: h.env, db: h.db }, { rateLimiter: stalls }) };
      const res = await verifyStep(slow, totpToken, { recovery_code: recoveryCodes[0]! });
      expect(res.status).toBe(401);
      expect(await errorCode(res)).toBe("invalid_totp_token");
    } finally {
      vi.useRealTimers();
    }
  });

  it("accepts a recovery code pasted with surrounding spaces", async () => {
    const h = await harness();
    const { totpToken, recoveryCodes } = await challenged(h);
    const res = await verifyStep(h, totpToken, { recovery_code: ` ${recoveryCodes[0]!}\n` });
    expect(res.status).toBe(200);
  });

  it("kills an open challenge on password reset", async () => {
    const h = await harness();
    const { totpToken } = await challenged(h);
    const user = await getUserByUsername(h.db, "ann");
    await updateUserEmail(h.db, user!.id, "ann@example.com", Date.now());

    const env = {
      ...h.env,
      EMAIL_AUTH_ENABLED: true,
    };
    const capture = captureEmail(h.db, env);
    const app = settleEmailAfterRequests(
      buildApp(
        { env, db: h.db, email: capture.provider, emailOutbox: capture.outbox },
        { rateLimiter: false },
      ),
      capture.outbox,
    );
    const post = (path: string, body: unknown) =>
      jsonRequest(app, path, body, { origin: RP_ORIGIN });
    expect((await post("/v1/inline/password/reset/start", { email: "ann@example.com" })).status).toBe(202);
    const confirmed = await post("/v1/inline/password/reset/confirm", {
      email: "ann@example.com",
      token: capture.sent[0]?.message.code,
      password: "a completely new password",
    });
    expect(confirmed.status).toBe(200);

    const res = await verifyStep(h, totpToken, { code: await codeFor(h, "ann") });
    expect(res.status).toBe(401);
    expect(await errorCode(res)).toBe("invalid_totp_token");
  });

  it("still asks enrolled users when set-up is switched off", async () => {
    const h = await harness();
    await challenged(h);
    const off = { ...h, app: buildApp({ env: { ...h.env, TOTP_ENABLED: false }, db: h.db }, { rateLimiter: false }) };
    const step = await passwordStep(off, "ann");
    expect(step.body.totp_required).toBe(true);
    expect((await verifyStep(off, step.body.totp_token!, { code: await codeFor(h, "ann") })).status).toBe(200);
  });

  it("limits guessing to five tries per user across addresses", async () => {
    const h = await harness();
    const { totpToken } = await challenged(h);
    const limited = { ...h, app: buildApp({ env: h.env, db: h.db }) };
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const code = await codeFor(h, "ann", 5);
      statuses.push((await verifyStep(limited, totpToken, { code }, REDIRECT_URI, fromIp(i))).status);
    }
    expect(statuses).toEqual([401, 401, 401, 401, 401, 429]);
  });

  it("caps a user's guesses per day, not only per five minutes", async () => {
    const h = await harness();
    const { recoveryCodes } = await challenged(h);
    const limited = { ...h, app: buildApp({ env: h.env, db: h.db }) };
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const base = Date.now();
      const statuses: number[] = [];
      // 4 guesses every 6 minutes stays under the short limit throughout.
      for (let round = 0; round < 7; round++) {
        vi.setSystemTime(base + round * 360_000);
        const totpToken = await reopen(h);
        for (let i = 0; i < 4; i++) {
          const code = await codeFor(h, "ann", 5);
          const res = await verifyStep(limited, totpToken, { code }, REDIRECT_URI, fromIp(statuses.length));
          statuses.push(res.status);
        }
      }
      expect(statuses.slice(0, 25)).toEqual(Array(25).fill(401));
      expect(statuses.slice(25)).toEqual(Array(3).fill(429));
      // Someone holding only the password must not be able to lock the owner out
      // of their recovery codes as well.
      const totpToken = await reopen(h);
      const recovered = await verifyStep(limited, totpToken, { recovery_code: recoveryCodes[0]! });
      expect(recovered.status).toBe(200);
    } finally {
      vi.useRealTimers();
    }
  });

  it("limits recovery code guesses to five per user", async () => {
    const h = await harness();
    const { totpToken } = await challenged(h);
    const limited = { ...h, app: buildApp({ env: h.env, db: h.db }) };
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const factor = { recovery_code: "pkr-wrong000-wrong000" };
      statuses.push((await verifyStep(limited, totpToken, factor, REDIRECT_URI, fromIp(i))).status);
    }
    expect(statuses).toEqual([401, 401, 401, 401, 401, 429]);
  });

  it("refuses a recovery ceremony that was opened before TOTP was enabled", async () => {
    const h = await harness();
    const { token } = await register(h, "ann");
    const rotated = await account(h, "POST", "/v1/inline/account/recovery-codes/rotate", token);
    const { recoveryCodes } = (await rotated.json()) as { recoveryCodes: string[] };
    const started = await jsonRequest(
      h.app,
      "/v1/inline/recover/options",
      {
        client_id: h.env.CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        code_challenge: pkcePair().challenge,
        recovery_code: recoveryCodes[0]!,
      },
      { origin: RP_ORIGIN },
    );
    expect(started.status).toBe(201);
    const { requestId, bindToken } = (await started.json()) as {
      requestId: string;
      bindToken: string;
    };

    await enroll(h, "ann", token);

    const finished = await jsonRequest(
      h.app,
      "/v1/inline/recover/verify",
      { requestId, bindToken, response: { id: "attacker-key", rawId: "attacker-key" } },
      { origin: RP_ORIGIN },
    );
    expect(finished.status).toBe(400);
    expect(await errorCode(finished)).toBe("invalid_code");
    expect(await h.db.all("SELECT id FROM webauthn_credentials")).toHaveLength(0);
  });

  it("does not let a recovery code alone replace password and TOTP", async () => {
    const h = await harness();
    const recover = (recoveryCode: string) =>
      jsonRequest(
        h.app,
        "/v1/inline/recover/options",
        {
          client_id: h.env.CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          code_challenge: pkcePair().challenge,
          recovery_code: recoveryCode,
        },
        { origin: RP_ORIGIN },
      );

    const ann = await challenged(h);
    const refused = await recover(ann.recoveryCodes[0]!);
    expect(refused.status).toBe(400);
    expect(await errorCode(refused)).toBe("invalid_code");

    // Without TOTP the same account may still recover to a new passkey.
    await account(h, "DELETE", "/v1/inline/account/totp", ann.token, {
      code: await codeFor(h, "ann"),
    });
    expect((await recover(ann.recoveryCodes[0]!)).status).toBe(201);
  });
});

describe("TOTP key in production", () => {
  const withDefaultKey = (h: TestHarness) =>
    ({ ...h.env, NODE_ENV: "production", TOTP_ENCRYPTION_KEY: DEFAULT_TOTP_ENCRYPTION_KEY }) as const;

  it("refuses the development key once someone has enrolled", async () => {
    const h = await harness();
    await expect(assertTotpKeyConfigured(h.db, withDefaultKey(h))).resolves.toBeUndefined();
    await challenged(h);
    await expect(assertTotpKeyConfigured(h.db, withDefaultKey(h))).rejects.toThrow(
      "TOTP_ENCRYPTION_KEY",
    );
    await expect(assertTotpKeyConfigured(h.db, h.env)).resolves.toBeUndefined();
  });
});

const TEST_POSTGRES_URL = process.env.TEST_POSTGRES_URL;

// Each case holds the user's row lock so both requests arrive before either can
// finish: the interleaving SQLite cannot produce.
(TEST_POSTGRES_URL ? describe : describe.skip)("TOTP races on PostgreSQL", () => {
  const pause = () => new Promise((resolve) => setTimeout(resolve, 400));

  async function whileUserLocked(
    h: TestHarness,
    userId: string,
    requests: (() => Response | Promise<Response>)[],
  ): Promise<Response[]> {
    let release!: () => void;
    let locked!: () => void;
    const released = new Promise<void>((resolve) => (release = resolve));
    const acquired = new Promise<void>((resolve) => (locked = resolve));
    const holder = withTx(h.db, async (tx) => {
      await tx.get("SELECT id FROM users WHERE id = ? FOR UPDATE", userId);
      locked();
      await released;
    });
    await acquired;
    const pending: Promise<Response>[] = [];
    for (const request of requests) {
      pending.push(Promise.resolve(request()));
      await pause();
    }
    release();
    await holder;
    return Promise.all(pending);
  }

  async function started() {
    // multipod.test.ts seals the shared database's signing key with this value.
    const h = await harness({
      DATABASE_URL: TEST_POSTGRES_URL!,
      JWKS_ENCRYPTION_KEY: "dev-only-change-me-32-bytes-minimum!!",
    });
    const username = `race-${uuidv7().slice(-12)}`;
    const { token } = await register(h, username);
    await account(h, "POST", "/v1/inline/account/totp/enroll", token);
    const userId = (await getUserByUsername(h.db, username))!.id;
    const confirm = async () => {
      const code = await codeFor(h, username);
      return account(h, "POST", "/v1/inline/account/totp/confirm", token, { code });
    };
    const rotate = () => account(h, "POST", "/v1/inline/account/recovery-codes/rotate", token);
    return { h, userId, confirm, rotate };
  }

  it("keeps ten active recovery codes when confirm and rotate overlap", async () => {
    const { h, userId, confirm, rotate } = await started();
    try {
      const results = await whileUserLocked(h, userId, [confirm, rotate]);
      expect(results.map((r) => r.status)).toEqual([200, 200]);
      expect(
        await h.db.all(
          "SELECT id FROM recovery_codes WHERE user_id = ? AND consumed_at IS NULL",
          userId,
        ),
      ).toHaveLength(10);
    } finally {
      await h.db.close();
    }
  }, 30_000);

  it("does not let a recovery ceremony slip past a confirm in progress", async () => {
    const { h, userId, confirm, rotate } = await started();
    try {
      const { recoveryCodes } = (await (await rotate()).json()) as { recoveryCodes: string[] };
      const options = await jsonRequest(
        h.app,
        "/v1/inline/recover/options",
        {
          client_id: h.env.CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          code_challenge: pkcePair().challenge,
          recovery_code: recoveryCodes[0]!,
        },
        { origin: RP_ORIGIN },
      );
      const { requestId, bindToken } = (await options.json()) as {
        requestId: string;
        bindToken: string;
      };
      const keyId = `attacker-${uuidv7()}`;
      const recover = () =>
        jsonRequest(
          h.app,
          "/v1/inline/recover/verify",
          { requestId, bindToken, response: { id: keyId, rawId: keyId } },
          { origin: RP_ORIGIN },
        );
      const [confirmed, recovered] = await whileUserLocked(h, userId, [confirm, recover]);
      expect(confirmed!.status).toBe(200);
      expect(recovered!.status).toBe(400);
      expect(
        await h.db.all("SELECT id FROM webauthn_credentials WHERE user_id = ?", userId),
      ).toHaveLength(0);
    } finally {
      await h.db.close();
    }
  }, 30_000);
});
