import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createLocalJWKSet, decodeJwt, decodeProtectedHeader, jwtVerify, type JSONWebKeySet } from "jose";
import { sealSecret, sha256, signAssertion, totpCode, totpStep, uuidv7 } from "@headless-auth/crypto";
import {
  confirmTotpCredential,
  getAuthorizationCodeByHash,
  getUserByPairwiseSub,
  insertCredential,
  upsertPendingTotpCredential,
} from "@headless-auth/db";
import { loadSigningKey } from "../src/lib/jwks.js";
import {
  createEmailHarness,
  jsonRequest,
  mintAccountToken,
  operatorAuth,
  pkcePair,
  type EmailHarness,
} from "./helpers.js";

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const PASSWORD = "correct horse battery staple";

interface TokenResponse {
  id_token: string;
  account_token?: string;
  account_token_expires_in?: number;
}

describe("account token", () => {
  let h: EmailHarness;
  beforeEach(async () => {
    h = await createEmailHarness({ TOTP_ENABLED: true });
  });
  afterEach(async () => {
    vi.useRealTimers();
    await h.db.close();
  });

  async function signUp(scope?: string): Promise<TokenResponse> {
    const { verifier, challenge } = pkcePair();
    const registered = await jsonRequest(
      h.app,
      "/v1/inline/password/register",
      {
        username: "alice",
        password: PASSWORD,
        redirect_uri: REDIRECT_URI,
        code_challenge: challenge,
      },
      { origin: RP_ORIGIN },
    );
    const { code } = (await registered.json()) as { code: string };
    const res = await jsonRequest(h.app, "/v1/token", {
      code,
      client_id: h.env.CLIENT_ID,
      client_secret: h.env.CLIENT_SECRET,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
      ...(scope === undefined ? {} : { scope }),
    });
    expect(res.status).toBe(200);
    return (await res.json()) as TokenResponse;
  }

  const inventory = (token: string) =>
    h.app.request("http://test.local/v1/inline/account/credentials", {
      headers: { authorization: `Bearer ${token}` },
    });
  const code = async (res: Response) =>
    ((await res.json()) as { error: { code: string } }).error.code;

  it("is issued only when the backend asks for the account scope", async () => {
    const plain = await signUp();
    expect(Object.keys(plain).sort()).toEqual(["expires_in", "id_token", "token_type"]);

    await h.db.run("DELETE FROM users");
    const scoped = await signUp("openid account");
    expect(scoped.account_token).toBeTruthy();
    // Counted from the sign-in, not from the exchange.
    expect(scoped.account_token_expires_in).toBeGreaterThan(890);
    expect(scoped.account_token_expires_in).toBeLessThanOrEqual(900);
    expect((await inventory(scoped.account_token!)).status).toBe(200);
  });

  it("carries who and how, and nothing personal", async () => {
    const { id_token, account_token } = await signUp("account");
    const id = decodeJwt(id_token);
    const account = decodeJwt(account_token!);
    expect(Object.keys(account).sort()).toEqual(
      ["acr", "amr", "aud", "auth_time", "epoch", "exp", "iat", "iss", "jti", "sub"],
    );
    expect(account).toMatchObject({
      sub: id.sub,
      acr: id.acr,
      amr: id.amr,
      auth_time: id.auth_time,
      exp: (id.auth_time as number) + 900,
    });
    expect(decodeProtectedHeader(account_token!).typ).toBe("account+jwt");
  });

  it("cannot be swapped with the id_token", async () => {
    const { id_token, account_token } = await signUp("account");

    // An id_token manages nothing.
    const bearer = { origin: RP_ORIGIN, headers: { authorization: `Bearer ${id_token}` } };
    for (const res of [
      await inventory(id_token),
      await jsonRequest(h.app, "/v1/inline/account", {}, { ...bearer, method: "DELETE" }),
      await jsonRequest(h.app, "/v1/inline/password/set", { password: `${PASSWORD}!` }, bearer),
      await jsonRequest(h.app, "/v1/inline/email/verify/start", { email: "a@example.com" }, bearer),
      await jsonRequest(
        h.app,
        "/v1/inline/credentials/add/options",
        {
          client_id: h.env.CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          code_challenge: pkcePair().challenge,
        },
        bearer,
      ),
    ]) {
      expect([res.status, await code(res)]).toEqual([401, "unauthorized"]);
    }

    // An account token does not pass the documented id_token verification.
    const jwks = createLocalJWKSet(
      (await (
        await h.app.request("http://test.local/.well-known/jwks.json")
      ).json()) as JSONWebKeySet,
    );
    await expect(
      jwtVerify(account_token!, jwks, { issuer: h.env.API_ORIGIN, audience: h.env.CLIENT_ID }),
    ).rejects.toThrow(/aud/);

    // Neither does the right audience alone make an account token.
    const key = (await loadSigningKey(h.db, h.env.JWKS_ENCRYPTION_KEY))!;
    const wrongType = await signAssertion(key, {
      iss: h.env.API_ORIGIN,
      aud: decodeJwt(account_token!).aud as string,
      sub: decodeJwt(id_token).sub!,
      jti: uuidv7(),
      acr: "urn:headless-auth:acr:passkey",
      authRequestId: uuidv7(),
    });
    expect((await inventory(wrongType)).status).toBe(401);
  });

  it("works for several changes until 15 minutes after the sign-in", async () => {
    const { account_token } = await signUp("account");
    const authTime = decodeJwt(account_token!).auth_time as number;
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime((authTime + 890) * 1000);
    expect((await inventory(account_token!)).status).toBe(200);
    const bearer = { origin: RP_ORIGIN, headers: { authorization: `Bearer ${account_token}` } };
    const set = await jsonRequest(
      h.app,
      "/v1/inline/password/set",
      { password: `${PASSWORD}!` },
      bearer,
    );
    expect(set.status).toBe(200);
    const renewed = ((await set.json()) as TokenResponse).account_token!;
    const enroll = await jsonRequest(
      h.app,
      "/v1/inline/account/totp/enroll",
      {},
      { origin: RP_ORIGIN, headers: { authorization: `Bearer ${renewed}` } },
    );
    expect(enroll.status).toBe(200);

    vi.setSystemTime((authTime + 901) * 1000);
    expect((await inventory(renewed)).status).toBe(401);
  });

  it("stops working at once when the user is suspended or erased", async () => {
    const { account_token } = await signUp("account");
    const { sub } = decodeJwt(account_token!) as { sub: string };
    const operator = (method: string, path: string) =>
      h.app.request(`http://test.local${path}`, {
        method,
        headers: { authorization: operatorAuth(h) },
      });
    await operator("POST", `/v1/users/${sub}/suspend`);
    expect((await inventory(account_token!)).status).toBe(401);
    await operator("POST", `/v1/users/${sub}/reactivate`);
    expect((await operator("DELETE", `/v1/users/${sub}`)).status).toBe(200);
    expect((await inventory(account_token!)).status).toBe(401);
  });

  it("stops working when the password is reset", async () => {
    const { id_token, account_token } = await signUp("account");
    const email = "alice@example.com";
    await h.db.run("UPDATE users SET email = ?, email_verified_at = 1", email);
    await jsonRequest(h.app, "/v1/inline/password/reset/start", { email });
    const reset = await jsonRequest(h.app, "/v1/inline/password/reset/confirm", {
      email,
      token: h.email.sent.at(-1)!.message.code,
      password: `${PASSWORD} again`,
    });
    expect(reset.status).toBe(200);
    expect((await inventory(account_token!)).status).toBe(401);
    // One from a sign-in after the reset is fine.
    const sub = decodeJwt(id_token).sub!;
    expect((await inventory(await mintAccountToken(h, { sub }))).status).toBe(200);
  });

  describe("when a way to sign in is replaced or removed", () => {
    const EMAIL = "alice@example.com";
    const TOTP_SECRET = Buffer.alloc(20, 7);
    let sub: string;
    let userId: string;
    /** A stolen token, and a code from a sign-in that was never exchanged. */
    let stolen: string;
    let unused: { code: string; verifier: string };

    beforeEach(async () => {
      sub = decodeJwt((await signUp()).id_token).sub!;
      userId = (await getUserByPairwiseSub(h.db, sub))!.id;
      await h.db.run("UPDATE users SET email = ?, email_verified_at = 1", EMAIL);
      for (const id of ["cred-1", "cred-2"]) {
        await insertCredential(h.db, {
          id: uuidv7(),
          userId,
          credentialId: id,
          publicKey: Buffer.from([1]),
          counter: 0,
          transports: [],
        });
      }
      stolen = await mintAccountToken(h, { sub, authAgeSeconds: 300 });
      const { verifier, challenge } = pkcePair();
      const login = await jsonRequest(
        h.app,
        "/v1/inline/password/login",
        {
          identifier: "alice",
          password: PASSWORD,
          redirect_uri: REDIRECT_URI,
          code_challenge: challenge,
        },
        { origin: RP_ORIGIN },
      );
      unused = { code: ((await login.json()) as { code: string }).code, verifier };
      expect(await getAuthorizationCodeByHash(h.db, sha256(unused.code))).toBeTruthy();
    });

    const exchange = () =>
      jsonRequest(h.app, "/v1/token", {
        code: unused.code,
        client_id: h.env.CLIENT_ID,
        client_secret: h.env.CLIENT_SECRET,
        redirect_uri: REDIRECT_URI,
        code_verifier: unused.verifier,
      });

    async function enableTotp() {
      const secret = sealSecret(TOTP_SECRET, h.env.TOTP_ENCRYPTION_KEY, {
        context: "totp-secret",
        aad: userId,
      });
      await upsertPendingTotpCredential(h.db, { userId, secret });
      await confirmTotpCredential(h.db, userId, secret, 1);
    }

    const byUser = async (token: string, method: string, path: string, body: unknown = {}) =>
      jsonRequest(h.app, path, body, {
        method,
        origin: RP_ORIGIN,
        headers: { authorization: `Bearer ${token}` },
      });
    const byOperator = async (method: string, path: string) =>
      h.app.request(`http://test.local${path}`, {
        method,
        headers: { authorization: operatorAuth(h) },
      });

    const own: [string, (token: string) => Promise<Response>][] = [
      [
        "the password is set",
        (token) =>
          byUser(token, "POST", "/v1/inline/password/set", { password: `${PASSWORD} again` }),
      ],
      [
        "a passkey is removed",
        (token) => byUser(token, "DELETE", "/v1/inline/account/credentials/cred-1"),
      ],
      [
        "TOTP is turned off",
        async (token) => {
          await enableTotp();
          return byUser(token, "DELETE", "/v1/inline/account/totp", {
            code: totpCode(TOTP_SECRET, totpStep(Date.now())),
          });
        },
      ],
      [
        "the email is replaced",
        async (token) => {
          const email = "new@example.com";
          await byUser(token, "POST", "/v1/inline/email/verify/start", { email });
          return byUser(token, "POST", "/v1/inline/email/verify/confirm", {
            email,
            token: h.email.sent.at(-1)!.message.code,
          });
        },
      ],
    ];

    it.each(own)("ends the others and renews the caller's: %s", async (_name, change) => {
      const mine = await mintAccountToken(h, { sub, authAgeSeconds: 60 });
      const res = await change(mine);
      expect(res.status).toBe(200);
      const body = (await res.json()) as TokenResponse;

      expect((await inventory(stolen)).status).toBe(401);
      expect((await inventory(mine)).status).toBe(401);
      expect((await exchange()).status).toBe(400);

      expect((await inventory(body.account_token!)).status).toBe(200);
      const [before, after] = [decodeJwt(mine), decodeJwt(body.account_token!)];
      for (const claim of ["sub", "acr", "amr", "auth_time", "exp", "aud", "iss"]) {
        expect(after[claim], claim).toEqual(before[claim]);
      }
      expect(body.account_token_expires_in).toBeGreaterThan(830);
      expect(body.account_token_expires_in).toBeLessThanOrEqual(840);
    });

    it.each<[string, () => Promise<Response>]>([
      [
        "an operator removes a passkey",
        () => byOperator("DELETE", `/v1/users/${sub}/credentials/cred-1`),
      ],
      [
        "an operator resets TOTP",
        async () => {
          await enableTotp();
          return byOperator("DELETE", `/v1/users/${sub}/totp`);
        },
      ],
      [
        "the backend sets a password",
        async () =>
          jsonRequest(h.app, "/v1/inline/password/set", {
            sub,
            password: `${PASSWORD} again`,
            client_id: h.env.CLIENT_ID,
            client_secret: h.env.CLIENT_SECRET,
          }),
      ],
    ])("ends all of them and hands out none: %s", async (_name, change) => {
      const res = await change();
      expect(res.status).toBe(200);
      expect(await res.json()).not.toHaveProperty("account_token");
      expect((await inventory(stolen)).status).toBe(401);
      expect((await exchange()).status).toBe(400);
    });

    it("leaves an emailed code alone, such as one sent at sign-up", async () => {
      const email = "new@example.com";
      const mine = await mintAccountToken(h, { sub });
      await byUser(mine, "POST", "/v1/inline/email/verify/start", { email });
      const token = h.email.sent.at(-1)!.message.code;
      const set = await byUser(mine, "POST", "/v1/inline/password/set", {
        password: `${PASSWORD} again`,
      });
      const renewed = ((await set.json()) as TokenResponse).account_token!;
      const confirmed = await byUser(renewed, "POST", "/v1/inline/email/verify/confirm", {
        email,
        token,
      });
      expect(confirmed.status).toBe(200);
    });

    it("keeps them when nothing was replaced: a first email", async () => {
      await h.db.run("UPDATE users SET email = NULL, email_verified_at = NULL");
      const email = "first@example.com";
      await byUser(stolen, "POST", "/v1/inline/email/verify/start", { email });
      const confirmed = await byUser(stolen, "POST", "/v1/inline/email/verify/confirm", {
        email,
        token: h.email.sent.at(-1)!.message.code,
      });
      expect(confirmed.status).toBe(200);
      expect(await confirmed.json()).not.toHaveProperty("account_token");
      expect((await inventory(stolen)).status).toBe(200);
    });
  });

  it("is what the test helper mints", async () => {
    const { account_token } = await signUp("account");
    const { sub } = decodeJwt(account_token!) as { sub: string };
    expect((await inventory(await mintAccountToken(h, { sub }))).status).toBe(200);
  });
});
