import { afterEach, describe, expect, it } from "vitest";
import { openSecret, totpCode, totpStep } from "@headless-auth/crypto";
import { getTotpCredential, getUserByUsername } from "@headless-auth/db";
import {
  createEmailHarness,
  jsonRequest,
  mintAccountToken,
  pkcePair,
  type EmailHarness,
} from "./helpers.js";

const ORIGIN = "http://localhost:4000";
const PASSWORD = "correct horse battery staple";
const IP = "203.0.113.9";

let h: EmailHarness;
afterEach(() => h?.db.close());

const send = async (path: string, body: unknown, method = "POST", token?: string) => {
  const res = await jsonRequest(h.app, `/v1/inline/${path}`, body, {
    method,
    origin: ORIGIN,
    headers: {
      "x-real-ip": IP,
      "user-agent": "test-agent",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
};
const flow = () => ({ redirect_uri: `${ORIGIN}/callback`, code_challenge: pkcePair().challenge });
const login = (identifier: string, password: string) =>
  send("password/login", { ...flow(), identifier, password });

/** Registers alice and returns her sub. */
async function setUp(overrides = {}) {
  h = await createEmailHarness({ TOTP_ENABLED: true, ...overrides });
  await send("password/register", { ...flow(), username: "alice", password: PASSWORD });
  return (await getUserByUsername(h.db, "alice"))!.pairwise_sub!;
}
/** Sorted by action and actor: entries that share a millisecond have no defined order. */
const failures = () =>
  h.db.all(
    "SELECT action, target, actor, ip, ua FROM audit_events WHERE action LIKE '%_failed' ORDER BY action, actor",
  );
const row = (action: string, sub: string | null) => ({
  action,
  target: sub,
  actor: "anonymous",
  ip: IP,
  ua: "test-agent",
});

describe("failed sign-ins in the audit log", () => {
  it("records a wrong password for the account it was tried on", async () => {
    const sub = await setUp();
    expect((await login("alice", "wrong password")).status).toBe(401);
    expect(await failures()).toEqual([row("password.login_failed", sub)]);
    expect((await login("alice", PASSWORD)).status).toBe(200);
    expect(await failures()).toHaveLength(1);
  });

  it("records an unknown username without storing what was typed", async () => {
    await setUp();
    await login("typed-by-mistake", "wrong password");
    expect(await failures()).toEqual([row("password.login_failed", null)]);
    expect(JSON.stringify(await h.db.all("SELECT * FROM audit_events"))).not.toContain(
      "typed-by-mistake",
    );
  });

  it("records the right password for a suspended account", async () => {
    const sub = await setUp();
    await h.db.run("UPDATE users SET status = 'suspended'");
    expect((await login("alice", PASSWORD)).status).toBe(401);
    expect(await failures()).toEqual([row("password.login_failed", sub)]);
  });

  it("records wrong TOTP and recovery codes, at sign-in and when turning TOTP off", async () => {
    const sub = await setUp();
    const token = await mintAccountToken(h, { sub, acr: "urn:headless-auth:acr:password", amr: ["pwd", "mfa"] });
    await send("account/totp/enroll", {}, "POST", token);
    const userId = (await getUserByUsername(h.db, "alice"))!.id;
    const secret = openSecret((await getTotpCredential(h.db, userId))!.secret, h.env.TOTP_ENCRYPTION_KEY, {
      context: "totp-secret",
      aad: userId,
    });
    const code = totpCode(secret, totpStep(Date.now()));
    expect((await send("account/totp/confirm", { code }, "POST", token)).status).toBe(200);

    const totp_token = (await login("alice", PASSWORD)).body.totp_token;
    const verify = (factor: Record<string, string>) =>
      send("totp/verify", { totp_token, redirect_uri: `${ORIGIN}/callback`, ...factor });
    const wrong = code === "000000" ? "000001" : "000000";
    expect((await verify({ code: wrong })).status).toBe(401);
    expect((await verify({ recovery_code: "pkr-00000000-00000000" })).status).toBe(401);
    expect((await send("account/totp", { code: wrong }, "DELETE", token)).status).toBe(401);
    expect(
      (await send("account/totp", { recovery_code: "pkr-00000000-00000000" }, "DELETE", token)).status,
    ).toBe(401);

    expect(await failures()).toEqual([
      row("recovery_code.verify_failed", sub),
      { ...row("recovery_code.verify_failed", sub), actor: `user:${sub}` },
      row("totp.verify_failed", sub),
      { ...row("totp.verify_failed", sub), actor: `user:${sub}` },
    ]);
  });

  it("records a wrong recovery code at account recovery", async () => {
    await setUp();
    const recover = await send("recover/options", {
      ...flow(),
      client_id: h.env.CLIENT_ID,
      recovery_code: "pkr-00000000-00000000",
    });
    expect(recover.status).toBe(400);
    expect(await failures()).toEqual([row("recovery_code.verify_failed", null)]);
    expect(JSON.stringify(await h.db.all("SELECT * FROM audit_events"))).not.toContain("pkr-");
  });
});
