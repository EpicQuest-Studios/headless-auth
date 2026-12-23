import { randomBytes } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getTotpCredential, getUserByUsername, updateUserEmail } from "@headless-auth/db";
import { openSecret, totpCode, totpStep } from "@headless-auth/crypto";
import {
  createEmailHarness,
  jsonRequest,
  mintAccountToken,
  operatorAuth,
  pkcePair,
  type EmailHarness,
} from "./helpers.js";

vi.mock("@simplewebauthn/server", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@simplewebauthn/server")>()),
  verifyRegistrationResponse: vi.fn(async (opts: { response: { id: string } }) => ({
    verified: true,
    registrationInfo: {
      aaguid: "00000000-0000-0000-0000-000000000000",
      credential: {
        id: opts.response.id,
        publicKey: new Uint8Array([1, 2, 3]),
        counter: 0,
        transports: ["internal"],
      },
      credentialBackedUp: false,
      credentialDeviceType: "singleDevice",
    },
  })),
  verifyAuthenticationResponse: vi.fn(async () => ({
    verified: true,
    authenticationInfo: { newCounter: 1, credentialBackedUp: false },
  })),
}));

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const PASSWORD = "correct horse battery staple";
const EMAIL = "alice@example.com";

describe("suspending and reactivating users", () => {
  let h: EmailHarness;

  beforeEach(async () => {
    h = await createEmailHarness({ TOTP_ENABLED: true });
  });
  afterEach(async () => {
    vi.restoreAllMocks();
    await h.db.close();
  });

  const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
    jsonRequest(h.app, path, body, { origin: RP_ORIGIN, headers });
  const operator = (method: string, path: string) =>
    h.app.request(`http://test.local${path}`, {
      method,
      headers: { authorization: operatorAuth(h) },
    });
  const json = async <T>(res: Response) => (await res.json()) as T;

  function grant() {
    const { verifier, challenge } = pkcePair();
    return { verifier, init: { redirect_uri: REDIRECT_URI, code_challenge: challenge } };
  }

  const exchange = (code: string, verifier: string) =>
    post("/v1/token", {
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
      client_id: h.env.CLIENT_ID,
      client_secret: h.env.CLIENT_SECRET,
      scope: "account",
    });

  /** A password user with a verified email, plus the account token from signing up. */
  async function createAlice() {
    const g = grant();
    const res = await post("/v1/inline/password/register", {
      username: "alice",
      password: PASSWORD,
      ...g.init,
    });
    expect(res.status).toBe(201);
    const token = await exchange((await json<{ code: string }>(res)).code, g.verifier);
    const accountToken = (await json<{ account_token: string }>(token)).account_token;
    const user = (await getUserByUsername(h.db, "alice"))!;
    await updateUserEmail(h.db, user.id, EMAIL, Date.now());
    return { sub: user.pairwise_sub!, accountToken };
  }

  const login = (g = grant()) =>
    post("/v1/inline/password/login", { identifier: "alice", password: PASSWORD, ...g.init });

  it("blocks and restores password sign-in", async () => {
    const { sub } = await createAlice();

    const suspended = await operator("POST", `/v1/users/${sub}/suspend`);
    expect(suspended.status).toBe(200);
    expect(await suspended.json()).toEqual({ ok: true, sub, status: "suspended" });
    const blocked = await login();
    expect(blocked.status).toBe(401);
    // Indistinguishable from a wrong password.
    expect((await json<{ error: { code: string } }>(blocked)).error.code).toBe(
      "invalid_credentials",
    );

    const reactivated = await operator("POST", `/v1/users/${sub}/reactivate`);
    expect(await reactivated.json()).toEqual({ ok: true, sub, status: "active" });
    expect((await login()).status).toBe(200);
  });

  it("voids an authorization code issued before suspension, even after reactivation", async () => {
    const { sub } = await createAlice();
    const g = grant();
    const { code } = await json<{ code: string }>(await login(g));

    await operator("POST", `/v1/users/${sub}/suspend`);
    await operator("POST", `/v1/users/${sub}/reactivate`);
    expect((await exchange(code, g.verifier)).status).toBe(400);
  });

  it("rejects an account token issued before suspension", async () => {
    const { sub, accountToken } = await createAlice();
    await operator("POST", `/v1/users/${sub}/suspend`);
    const res = await h.app.request("http://test.local/v1/inline/account/credentials", {
      headers: { authorization: `Bearer ${accountToken}` },
    });
    expect(res.status).toBe(401);

    // Whoever held it does not get back in with the owner.
    await operator("POST", `/v1/users/${sub}/reactivate`);
    const later = await h.app.request("http://test.local/v1/inline/account/credentials", {
      headers: { authorization: `Bearer ${accountToken}` },
    });
    expect(later.status).toBe(401);
  });

  it("voids an email change that was waiting for its code", async () => {
    const { sub } = await createAlice();
    const change = {
      client_id: h.env.CLIENT_ID,
      client_secret: h.env.CLIENT_SECRET,
      sub,
      email: "other@example.com",
    };
    await post("/v1/inline/email/verify/start", change);
    const token = h.email.sent.at(-1)!.message.code;
    await operator("POST", `/v1/users/${sub}/suspend`);
    await operator("POST", `/v1/users/${sub}/reactivate`);
    const res = await post("/v1/inline/email/verify/confirm", { ...change, token });
    expect(res.status).toBe(400);
  });

  it("blocks passkey sign-in and recovery", async () => {
    const g = grant();
    const credentialId = randomBytes(16).toString("base64url");
    const response = { id: credentialId, rawId: credentialId };
    const client_id = h.env.CLIENT_ID;
    const begun = await json<{ requestId: string; bindToken: string }>(
      await post("/v1/inline/register/options", { client_id, ...g.init }),
    );
    const registered = await json<{ code: string; recoveryCodes: string[] }>(
      await post("/v1/inline/register/verify", { ...begun, response }),
    );
    const { id_token } = await json<{ id_token: string }>(
      await exchange(registered.code, g.verifier),
    );
    const { sub } = JSON.parse(
      Buffer.from(id_token.split(".")[1]!, "base64url").toString("utf8"),
    ) as { sub: string };

    await operator("POST", `/v1/users/${sub}/suspend`);

    const auth = await json<{ requestId: string; bindToken: string }>(
      await post("/v1/inline/auth/options", { client_id, ...grant().init }),
    );
    expect((await post("/v1/inline/auth/verify", { ...auth, response })).status).toBe(403);
    const recovery = await post("/v1/inline/recover/options", {
      client_id,
      recovery_code: registered.recoveryCodes[0],
      ...grant().init,
    });
    expect(recovery.status).toBe(400);
  });

  it("blocks email codes and password resets, including ones already sent", async () => {
    const { sub } = await createAlice();
    await post("/v1/inline/password/reset/start", { email: EMAIL });
    const resetCode = h.email.sent.at(-1)!.message.code;
    const g = grant();
    await post("/v1/inline/email/login/start", { email: EMAIL, ...g.init });
    const loginCode = h.email.sent.at(-1)!.message.code;

    await operator("POST", `/v1/users/${sub}/suspend`);
    await operator("POST", `/v1/users/${sub}/reactivate`);
    const confirmed = await post("/v1/inline/email/login/confirm", {
      email: EMAIL,
      token: loginCode,
      ...g.init,
    });
    expect(confirmed.status).toBe(400);
    const reset = await post("/v1/inline/password/reset/confirm", {
      email: EMAIL,
      token: resetCode,
      password: "a completely new password",
    });
    expect(reset.status).toBe(400);

    await operator("POST", `/v1/users/${sub}/suspend`);
    h.email.sent.length = 0;
    // Still a generic 202: the caller can't tell the account is suspended.
    expect((await post("/v1/inline/password/reset/start", { email: EMAIL })).status).toBe(202);
    expect(
      (await post("/v1/inline/email/login/start", { email: EMAIL, ...grant().init })).status,
    ).toBe(202);
    expect(h.email.sent).toHaveLength(0);
  });

  it("voids a sign-in that was waiting for its TOTP code", async () => {
    const { sub } = await createAlice();
    const emailed = { sub, acr: "urn:headless-auth:acr:email", amr: ["otp"] };
    const bearer = { authorization: `Bearer ${await mintAccountToken(h, emailed)}` };
    expect((await post("/v1/inline/account/totp/enroll", {}, bearer)).status).toBe(200);
    const user = (await getUserByUsername(h.db, "alice"))!;
    const secret = openSecret(
      (await getTotpCredential(h.db, user.id))!.secret,
      h.env.TOTP_ENCRYPTION_KEY,
      { context: "totp-secret", aad: user.id },
    );
    const codeAt = (offset: number) => totpCode(secret, totpStep(Date.now()) + offset);
    expect(
      (await post("/v1/inline/account/totp/confirm", { code: codeAt(0) }, bearer)).status,
    ).toBe(200);
    const { totp_token } = await json<{ totp_token: string }>(await login());
    expect(totp_token).toBeTruthy();

    await operator("POST", `/v1/users/${sub}/suspend`);
    await operator("POST", `/v1/users/${sub}/reactivate`);
    const verify = await post("/v1/inline/totp/verify", {
      totp_token,
      code: codeAt(1),
      redirect_uri: REDIRECT_URI,
    });
    expect(verify.status).toBe(401);
  });

  it("is idempotent, and audits only real changes", async () => {
    const { sub } = await createAlice();
    for (const action of ["suspend", "suspend", "reactivate", "reactivate"]) {
      expect((await operator("POST", `/v1/users/${sub}/${action}`)).status).toBe(200);
    }
    const { events } = await json<{ events: { action: string; actor: string; target: string }[] }>(
      await operator("GET", `/v1/audit?target=${sub}&order=asc`),
    );
    // Both can share a millisecond, so their order is not defined.
    const changes = events.filter((event) => event.action.startsWith("user."));
    expect(changes.sort((a, b) => a.action.localeCompare(b.action))).toMatchObject([
      { action: "user.reactivated", actor: "operator", target: sub },
      { action: "user.suspended", actor: "operator", target: sub },
    ]);
    const listed = await json<{ users: { sub: string }[] }>(
      await operator("GET", "/v1/users?status=suspended"),
    );
    expect(listed.users).toHaveLength(0);
  });

  it("notifies the event webhook so the app can end its sessions", async () => {
    const { sub } = await createAlice();
    h.env.EVENT_WEBHOOK_URL = "https://ops.example.com/hook";
    h.env.EVENT_WEBHOOK_SECRET = "test-webhook-secret-at-least-24c";
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}"));
    await operator("POST", `/v1/users/${sub}/suspend`);
    await operator("POST", `/v1/users/${sub}/suspend`);
    await vi.waitFor(() => expect(fetchSpy).toHaveBeenCalledOnce());
    const events = fetchSpy.mock.calls.map(([, init]) => JSON.parse(String(init!.body)));
    expect(events).toMatchObject([{ type: "user.suspended", sub, actor: "operator" }]);
  });

  it("requires the operator token and an existing user", async () => {
    const { sub, accountToken } = await createAlice();
    for (const action of ["suspend", "reactivate"]) {
      const res = await post(`/v1/users/${sub}/${action}`, {}, { authorization: `Bearer ${accountToken}` });
      expect(res.status).toBe(401);
      expect((await operator("POST", `/v1/users/unknown/${action}`)).status).toBe(404);
    }
  });
});
