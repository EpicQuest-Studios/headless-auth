import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { getUserByEmail } from "@headless-auth/db";
import { buildApp } from "../src/app.js";
import {
  captureEmail,
  createTestHarness,
  jsonRequest,
  pkcePair,
  settleEmailAfterRequests,
  type CapturedEmail,
  type TestHarness,
} from "./helpers.js";

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const EMAIL = "victim@example.com";

interface Account {
  sub: string;
  idToken: string;
  /** The verification code this account's registration mailed. */
  code: string;
}

describe("email verification is bound to the account that asked for it", () => {
  let h: TestHarness & { email: CapturedEmail };

  async function start(opts: { rateLimiter?: boolean } = {}) {
    const base = await createTestHarness({
      PASSWORD_AUTH_ENABLED: true,
      EMAIL_AUTH_ENABLED: true,
      EMAIL_PROVIDER: "console",
    });
    const email = captureEmail(base.db, base.env);
    const app = settleEmailAfterRequests(
      buildApp(
        { env: base.env, db: base.db, email: email.provider, emailOutbox: email.outbox },
        opts.rateLimiter ? {} : { rateLimiter: false },
      ),
      email.outbox,
    );
    return { ...base, app, email };
  }

  beforeEach(async () => {
    h = await start();
  });
  afterEach(async () => {
    await h.db.close();
  });

  const rp = (sub: string) => ({
    client_id: h.env.CLIENT_ID,
    client_secret: h.env.CLIENT_SECRET,
    sub,
  });

  async function register(password: string, email = EMAIL, ip = "198.51.100.1"): Promise<Account> {
    const { verifier, challenge } = pkcePair();
    const headers = { "x-real-ip": ip };
    const res = await jsonRequest(
      h.app,
      "/v1/inline/password/register",
      { email, password, redirect_uri: REDIRECT_URI, code_challenge: challenge },
      { origin: RP_ORIGIN, headers },
    );
    expect(res.status).toBe(201);
    const { code } = (await res.json()) as { code: string };
    const exchanged = await jsonRequest(
      h.app,
      "/v1/token",
      { code, redirect_uri: REDIRECT_URI, code_verifier: verifier, ...rp("") },
      { headers },
    );
    expect(exchanged.status).toBe(200);
    const idToken = ((await exchanged.json()) as { id_token: string }).id_token;
    const claims = JSON.parse(
      Buffer.from(idToken.split(".")[1]!, "base64url").toString("utf8"),
    ) as { sub: string };
    return { sub: claims.sub, idToken, code: h.email.sent.at(-1)!.message.code };
  }

  const confirm = (body: Record<string, unknown>, headers: Record<string, string> = {}) =>
    jsonRequest(h.app, "/v1/inline/email/verify/confirm", { email: EMAIL, ...body }, {
      origin: RP_ORIGIN,
      headers,
    });
  const errorCode = async (res: Response) =>
    ((await res.json()) as { error: { code: string } }).error.code;

  it("refuses to confirm a code without proof of the account", async () => {
    const attacker = await register("attacker-password");
    const res = await confirm({ token: attacker.code });
    expect(res.status).toBe(401);
    expect(await errorCode(res)).toBe("unauthorized");
    expect(await getUserByEmail(h.db, EMAIL)).toBeUndefined();
  });

  it("refuses to resend anonymously, so the newest registration cannot capture the address", async () => {
    await register("victim-password");
    await register("attacker-password");
    h.email.sent.length = 0;
    const res = await jsonRequest(
      h.app,
      "/v1/inline/email/verify/start",
      { email: EMAIL },
      { origin: RP_ORIGIN },
    );
    expect(res.status).toBe(401);
    expect(h.email.sent).toHaveLength(0);
  });

  it("rejects another account's code without spending it", async () => {
    const victim = await register("victim-password");
    const attacker = await register("attacker-password");

    const viaRp = await confirm({ token: attacker.code, ...rp(victim.sub) });
    expect(viaRp.status).toBe(400);
    expect(await errorCode(viaRp)).toBe("invalid_code");
    const viaBearer = await confirm(
      { token: attacker.code },
      { authorization: `Bearer ${victim.idToken}` },
    );
    expect(viaBearer.status).toBe(400);
    expect(await getUserByEmail(h.db, EMAIL)).toBeUndefined();

    expect((await confirm({ token: attacker.code, ...rp(attacker.sub) })).status).toBe(200);
  });

  it("confirms the caller's own code with a bearer id_token", async () => {
    const victim = await register("victim-password");
    const res = await confirm(
      { token: victim.code },
      { authorization: `Bearer ${victim.idToken}` },
    );
    expect(res.status).toBe(200);
    expect((await getUserByEmail(h.db, EMAIL))?.pairwise_sub).toBe(victim.sub);
  });

  it("confirms with RP credentials plus sub, and rejects bad credentials or a missing sub", async () => {
    const victim = await register("victim-password");
    const { sub: _sub, ...noSub } = rp(victim.sub);
    expect((await confirm({ token: victim.code, ...noSub })).status).toBe(400);
    const wrong = await confirm({
      token: victim.code,
      ...rp(victim.sub),
      client_secret: "not-the-client-secret",
    });
    expect(wrong.status).toBe(401);
    expect(await errorCode(wrong)).toBe("invalid_client");

    expect((await confirm({ token: victim.code, ...rp(victim.sub) })).status).toBe(200);
    expect((await getUserByEmail(h.db, EMAIL))?.pairwise_sub).toBe(victim.sub);
  });

  it("does not apply the per-browser IP limit to an RP backend confirming many users", async () => {
    await h.db.close();
    h = await start({ rateLimiter: true });
    const backend = { "x-real-ip": "192.0.2.10" };
    for (let i = 0; i < 12; i++) {
      const email = `user${i}@example.com`;
      const user = await register("some-long-password", email, `198.51.100.${i + 1}`);
      const res = await confirm({ email, token: user.code, ...rp(user.sub) }, backend);
      expect(res.status).toBe(200);
    }
  });

  it("limits code guesses per account", async () => {
    await h.db.close();
    h = await start({ rateLimiter: true });
    const victim = await register("victim-password");
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const res = await confirm({ token: `evt_${"x".repeat(32)}`, ...rp(victim.sub) });
      statuses.push(res.status);
    }
    expect(statuses).toEqual([400, 400, 400, 400, 400, 429]);
  });
});
