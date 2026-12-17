import { describe, expect, it } from "vitest";
import { openSecret, signAssertion, totpCode, totpStep, uuidv7 } from "@headless-auth/crypto";
import { getTotpCredential, getUserByUsername } from "@headless-auth/db";
import { buildApp } from "../src/app.js";
import { loadSigningKey } from "../src/lib/jwks.js";
import {
  createTestHarness,
  jsonRequest,
  operatorAuth,
  pkcePair,
  type TestHarness,
} from "./helpers.js";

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
) {
  return h.app.request(`http://test.local${path}`, {
    method,
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
}

/** The code an authenticator app would show, `offset` steps from now. */
async function codeFor(h: TestHarness, username: string, offset = 0): Promise<string> {
  const user = await getUserByUsername(h.db, username);
  const row = await getTotpCredential(h.db, user!.id);
  const secret = openSecret(row!.secret, h.env.TOTP_ENCRYPTION_KEY);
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

  it("rate limits confirmation guesses", async () => {
    const h = await harness();
    const limited = { ...h, app: buildApp({ env: h.env, db: h.db }) };
    const { token } = await register(h, "ann");
    await account(h, "POST", "/v1/inline/account/totp/enroll", token);
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const res = await account(limited, "POST", "/v1/inline/account/totp/confirm", token, {
        code: await codeFor(h, "ann", 5),
      });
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
    const removed = await account(h, "DELETE", "/v1/inline/account/totp", token);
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
