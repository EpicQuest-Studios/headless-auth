import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { totpCode, totpStep, uuidv7 } from "@headless-auth/crypto";
import { getUserByPairwiseSub, insertCredential, listCredentialsForUser } from "@headless-auth/db";
import {
  createEmailHarness,
  createTestHarness,
  jsonRequest,
  mintAccountToken,
  operatorAuth,
  pkcePair,
  type EmailHarness,
  type TestHarness,
} from "./helpers.js";

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const EMAIL = "ann@example.com";
const NEW_EMAIL = "thief@example.com";
const PASSWORD = "correct horse battery staple";

const SIGN_INS = {
  password: { acr: "urn:headless-auth:acr:password", amr: ["pwd"] },
  "password and TOTP": { acr: "urn:headless-auth:acr:password", amr: ["pwd", "otp", "mfa"] },
  "emailed code": { acr: "urn:headless-auth:acr:email", amr: ["otp"] },
  passkey: { acr: "urn:headless-auth:acr:passkey", amr: ["hwk", "user"] },
};

type Harness = TestHarness & Partial<Pick<EmailHarness, "email">>;

describe("changes that could lock the owner out", () => {
  let h: Harness;
  let sub: string;
  let userId: string;

  const use = async (harness: Harness) => {
    h = harness;
    const res = await jsonRequest(
      h.app,
      "/v1/users",
      { username: "ann", password: PASSWORD },
      { headers: { authorization: operatorAuth(h) } },
    );
    expect(res.status).toBe(201);
    sub = ((await res.json()) as { sub: string }).sub;
    userId = (await getUserByPairwiseSub(h.db, sub))!.id;
  };
  beforeEach(async () => use(await createEmailHarness({ TOTP_ENABLED: true })));
  afterEach(() => h.db.close());

  const addEmail = () =>
    h.db.run("UPDATE users SET email = ?, email_verified_at = 1 WHERE id = ?", EMAIL, userId);
  const addPasskey = (credentialId = "cred-1") =>
    insertCredential(h.db, {
      id: uuidv7(),
      userId,
      credentialId,
      publicKey: new Uint8Array([1]),
      counter: 0,
    });

  const token = (how: keyof typeof SIGN_INS) => mintAccountToken(h, { sub, ...SIGN_INS[how] });
  const call = async (bearer: string, method: string, path: string, body: unknown = {}) =>
    jsonRequest(h.app, path, body, {
      method,
      origin: RP_ORIGIN,
      headers: { authorization: `Bearer ${bearer}` },
    });

  const changes: Record<string, (bearer: string) => Promise<Response>> = {
    "start TOTP": (t) => call(t, "POST", "/v1/inline/account/totp/enroll"),
    "confirm TOTP": (t) => call(t, "POST", "/v1/inline/account/totp/confirm", { code: "000000" }),
    "start an email change": (t) =>
      call(t, "POST", "/v1/inline/email/verify/start", { email: NEW_EMAIL }),
    "confirm an email change": (t) =>
      call(t, "POST", "/v1/inline/email/verify/confirm", { email: NEW_EMAIL, token: "evt_nope" }),
    "add a passkey": (t) =>
      call(t, "POST", "/v1/inline/credentials/add/options", {
        client_id: h.env.CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        code_challenge: pkcePair().challenge,
      }),
    "remove a passkey": (t) => call(t, "DELETE", "/v1/inline/account/credentials/cred-1"),
    "make new recovery codes": (t) => call(t, "POST", "/v1/inline/account/recovery-codes/rotate"),
    // Last: it leaves no account for the others.
    "delete the account": (t) => call(t, "DELETE", "/v1/inline/account"),
  };
  const names = Object.keys(changes);
  const refusal = async (res: Response) => {
    const { error } = (await res.json()) as { error: { code: string; methods?: string[] } };
    return [res.status, error.code, error.methods];
  };

  it.each(names)("need more than the password if there is a verified email: %s", async (name) => {
    await addEmail();
    const res = await changes[name]!(await token("password"));
    expect(await refusal(res)).toEqual([403, "reauth_required", ["email"]]);
    expect(h.email!.sent).toHaveLength(0);
    expect(await getUserByPairwiseSub(h.db, sub)).toBeDefined();
  });

  it.each(names)("need more than the password if there is a passkey: %s", async (name) => {
    await addPasskey();
    const res = await changes[name]!(await token("password"));
    expect(await refusal(res)).toEqual([403, "reauth_required", ["passkey"]]);
    expect(await listCredentialsForUser(h.db, userId)).toHaveLength(1);
  });

  it.each(["password and TOTP", "emailed code", "passkey"] as const)(
    "work after a sign-in with %s",
    async (how) => {
      await addEmail();
      await addPasskey();
      await addPasskey("cred-2");
      for (const name of names) {
        const res = await changes[name]!(await token(how));
        expect(res.status, name).not.toBe(403);
      }
    },
  );

  it("work with the password when there is nothing stronger", async () => {
    for (const name of names) {
      const res = await changes[name]!(await token("password"));
      expect(res.status, name).not.toBe(403);
    }
  });

  it("do not count an email that cannot sign in because email sign-in is off", async () => {
    await h.db.close();
    await use(await createTestHarness({ PASSWORD_AUTH_ENABLED: true, TOTP_ENABLED: true }));
    await addEmail();
    const res = await changes["make new recovery codes"]!(await token("password"));
    expect(res.status).toBe(200);
  });

  it("are checked when TOTP is confirmed too, in case something stronger came later", async () => {
    const password = await token("password");
    const enroll = await changes["start TOTP"]!(password);
    const { secret } = (await enroll.json()) as { secret: string };
    await addEmail();
    const res = await call(password, "POST", "/v1/inline/account/totp/confirm", {
      code: totpCode(fromBase32(secret), totpStep(Date.now())),
    });
    expect((await refusal(res)).slice(0, 2)).toEqual([403, "reauth_required"]);
  });

  it("do not include setting a password", async () => {
    await addEmail();
    const set = await call(await token("password"), "POST", "/v1/inline/password/set", {
      password: `${PASSWORD} again`,
    });
    expect(set.status).toBe(200);
  });

  it("cannot be reached by renewing the token: it keeps its strength", async () => {
    await addEmail();
    const set = await call(await token("password"), "POST", "/v1/inline/password/set", {
      password: `${PASSWORD} again`,
    });
    const { account_token } = (await set.json()) as { account_token: string };
    for (const name of ["start TOTP", "delete the account"]) {
      expect((await changes[name]!(account_token)).status, name).toBe(403);
    }
  });
});

function fromBase32(text: string): Uint8Array {
  let bits = "";
  for (const char of text.replace(/=+$/, "")) {
    bits += "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(char).toString(2).padStart(5, "0");
  }
  return Uint8Array.from(bits.match(/.{8}/g)!, (byte) => Number.parseInt(byte, 2));
}
