import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  confirmTotpCredential,
  getUserByEmail,
  getUserByPairwiseSub,
  upsertPendingTotpCredential,
} from "@headless-auth/db";
import {
  createEmailHarness,
  jsonRequest,
  mintAccountToken,
  pkcePair,
  type EmailHarness,
} from "./helpers.js";

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const EMAIL = "victim@example.com";

interface Account {
  sub: string;
  accountToken: string;
  /** The verification code this account's registration mailed. */
  code: string;
}

describe("email verification is bound to the account that asked for it", () => {
  let h: EmailHarness;

  beforeEach(async () => {
    h = await createEmailHarness();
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
      { code, redirect_uri: REDIRECT_URI, code_verifier: verifier, scope: "account", ...rp("") },
      { headers },
    );
    expect(exchanged.status).toBe(200);
    const { account_token: accountToken } = (await exchanged.json()) as { account_token: string };
    const claims = JSON.parse(
      Buffer.from(accountToken.split(".")[1]!, "base64url").toString("utf8"),
    ) as { sub: string };
    return { sub: claims.sub, accountToken, code: h.email.sent.at(-1)!.message.code! };
  }

  const confirm = (body: Record<string, unknown>, headers: Record<string, string> = {}) =>
    jsonRequest(h.app, "/v1/inline/email/verify/confirm", { email: EMAIL, ...body }, {
      origin: RP_ORIGIN,
      headers,
    });
  const errorCode = async (res: Response) =>
    ((await res.json()) as { error: { code: string } }).error.code;

  it("refuses to confirm a code without proof of the account", async () => {
    const attacker = await register("lantern-violet-3071");
    const res = await confirm({ token: attacker.code });
    expect(res.status).toBe(401);
    expect(await errorCode(res)).toBe("unauthorized");
    expect(await getUserByEmail(h.db, EMAIL)).toBeUndefined();
  });

  it("refuses to resend anonymously, so the newest registration cannot capture the address", async () => {
    await register("tricycle-harbour-98");
    await register("lantern-violet-3071");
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
    const victim = await register("tricycle-harbour-98");
    const attacker = await register("lantern-violet-3071");

    const viaRp = await confirm({ token: attacker.code, ...rp(victim.sub) });
    expect(viaRp.status).toBe(400);
    expect(await errorCode(viaRp)).toBe("invalid_code");
    const viaBearer = await confirm(
      { token: attacker.code },
      { authorization: `Bearer ${victim.accountToken}` },
    );
    expect(viaBearer.status).toBe(400);
    expect(await getUserByEmail(h.db, EMAIL)).toBeUndefined();

    expect((await confirm({ token: attacker.code, ...rp(attacker.sub) })).status).toBe(200);
  });

  it("confirms the caller's own code with an account token", async () => {
    const victim = await register("tricycle-harbour-98");
    const res = await confirm(
      { token: victim.code },
      { authorization: `Bearer ${victim.accountToken}` },
    );
    expect(res.status).toBe(200);
    expect((await getUserByEmail(h.db, EMAIL))?.pairwise_sub).toBe(victim.sub);
  });

  it("needs the second factor to change the address once TOTP is on", async () => {
    const { sub, code } = await register("tricycle-harbour-98");
    const user = (await getUserByPairwiseSub(h.db, sub))!;
    await upsertPendingTotpCredential(h.db, { userId: user.id, secret: "sealed" });
    await confirmTotpCredential(h.db, user.id, "sealed", 1);
    const start = (headers: Record<string, string>) =>
      jsonRequest(h.app, "/v1/inline/email/verify/start", { email: "new@example.com" }, {
        origin: RP_ORIGIN,
        headers,
      });

    const acr = "urn:headless-auth:acr:password";
    const password = await mintAccountToken(h, { sub, acr, amr: ["pwd"] });
    const mailed = h.email.sent.length;
    for (const res of [
      await start({ authorization: `Bearer ${password}` }),
      await confirm({ token: code }, { authorization: `Bearer ${password}` }),
    ]) {
      expect([res.status, await errorCode(res)]).toEqual([403, "reauth_required"]);
    }
    expect(h.email.sent).toHaveLength(mailed);

    const both = await mintAccountToken(h, { sub, acr, amr: ["pwd", "otp", "mfa"] });
    expect((await confirm({ token: code }, { authorization: `Bearer ${both}` })).status).toBe(200);
    expect((await start({ authorization: `Bearer ${both}` })).status).toBe(202);
  });

  it("confirms with RP credentials plus sub, and rejects bad credentials or a missing sub", async () => {
    const victim = await register("tricycle-harbour-98");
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
    h = await createEmailHarness({}, { rateLimiter: true });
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
    h = await createEmailHarness({}, { rateLimiter: true });
    const victim = await register("tricycle-harbour-98");
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const res = await confirm({ token: `evt_${"x".repeat(32)}`, ...rp(victim.sub) });
      statuses.push(res.status);
    }
    expect(statuses).toEqual([400, 400, 400, 400, 400, 429]);
  });
});
