import { randomBytes } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  derivePairwiseSub,
  openSecret,
  totpCode,
  totpStep,
  userIdBytes,
  uuidv7,
} from "@headless-auth/crypto";
import {
  createDb,
  deleteCredentialsForUserExcept,
  getPasswordCredentialByUserId,
  getTotpCredential,
  getUserById,
  insertCredential,
  insertUser,
  listCredentialsForUser,
  revokePendingAuthStateForUser,
  updateUserEmail,
  updateUserStatus,
  withTx,
  type Db,
  type UserRow,
} from "@headless-auth/db";
import { lockUser } from "../src/lib/tx.js";
import {
  createEmailHarness,
  jsonRequest,
  mintAccountToken,
  pkcePair,
  type EmailHarness,
} from "./helpers.js";

/** Runs once, right after a token or password was accepted and before the change it allows. */
const gap = vi.hoisted(() => ({ run: null as null | (() => Promise<unknown>) }));
const throughGap = vi.hoisted(() => async () => {
  const run = gap.run;
  gap.run = null;
  await run?.();
});

vi.mock("../src/lib/account-token.js", async (importOriginal) => {
  const mod = await importOriginal<typeof import("../src/lib/account-token.js")>();
  return {
    ...mod,
    authenticateAccountToken: async (...args: Parameters<typeof mod.authenticateAccountToken>) => {
      const result = await mod.authenticateAccountToken(...args);
      if (result.status === "authenticated") await throughGap();
      return result;
    },
  };
});
vi.mock("@headless-auth/crypto", async (importOriginal) => {
  const mod = await importOriginal<typeof import("@headless-auth/crypto")>();
  return {
    ...mod,
    hashPassword: async (password: string) => {
      const hash = await mod.hashPassword(password);
      await throughGap();
      return hash;
    },
    verifyPassword: async (password: string, hash: string) => {
      const valid = await mod.verifyPassword(password, hash);
      await throughGap();
      return valid;
    },
  };
});
vi.mock("@simplewebauthn/server", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@simplewebauthn/server")>()),
  verifyAuthenticationResponse: async () => ({
    verified: true,
    authenticationInfo: { newCounter: 0 },
  }),
}));

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const PASSWORD = "correct horse battery staple";
const EMAIL = "new@example.com";

async function seed(h: EmailHarness) {
  const id = uuidv7();
  const sub = derivePairwiseSub(h.env.APP_SUB_PEPPER, h.env.CLIENT_ID, userIdBytes(id));
  const username = `u${randomBytes(6).toString("hex")}`;
  await insertUser(h.db, { id, pairwiseSub: sub, username });
  const credentialIds = [randomBytes(16).toString("base64url"), randomBytes(16).toString("base64url")];
  for (const credentialId of credentialIds) {
    await insertCredential(h.db, {
      id: uuidv7(),
      userId: id,
      credentialId,
      publicKey: new Uint8Array([1]),
      counter: 0,
    });
  }
  return { id, sub, username, credentialIds };
}

const setPassword = (h: EmailHarness, sub: string) =>
  jsonRequest(h.app, "/v1/inline/password/set", {
    client_id: h.env.CLIENT_ID,
    client_secret: h.env.CLIENT_SECRET,
    sub,
    password: PASSWORD,
  });
const login = (h: EmailHarness, identifier: string, challenge = pkcePair().challenge) =>
  jsonRequest(
    h.app,
    "/v1/inline/password/login",
    { identifier, password: PASSWORD, redirect_uri: REDIRECT_URI, code_challenge: challenge },
    { origin: RP_ORIGIN },
  );
const errorCode = async (res: Response) =>
  ((await res.json()) as { error: { code: string } }).error.code;

describe("changes that overlap a recovery or suspension", () => {
  let h: EmailHarness;
  let user: Awaited<ReturnType<typeof seed>>;
  let headers: Record<string, string>;
  beforeEach(async () => {
    h = await createEmailHarness({ TOTP_ENABLED: true });
    user = await seed(h);
    headers = { authorization: `Bearer ${await mintAccountToken(h, { sub: user.sub })}` };
  });
  afterEach(async () => {
    gap.run = null;
    await h.db.close();
  });

  const call = (method: string, path: string, body: unknown = {}) =>
    jsonRequest(h.app, path, body, { method, origin: RP_ORIGIN, headers });
  /** Starts TOTP and returns the code that confirms it. */
  const enrollTotp = async () => {
    await call("POST", "/v1/inline/account/totp/enroll");
    const { secret } = (await getTotpCredential(h.db, user.id))!;
    const opened = openSecret(secret, h.env.TOTP_ENCRYPTION_KEY, { context: "totp-secret", aad: user.id });
    return totpCode(opened, totpStep(Date.now()));
  };
  /** Everything an account change could touch. */
  const snapshot = async () => ({
    user: (({ account_token_epoch: _epoch, status: _status, ...rest }: UserRow) => rest)(
      (await getUserById(h.db, user.id))!,
    ),
    passkeys: (await listCredentialsForUser(h.db, user.id)).length,
    password: await getPasswordCredentialByUserId(h.db, user.id),
    totp: await h.db.all("SELECT * FROM totp_credentials"),
    recovery: await h.db.all("SELECT * FROM recovery_codes"),
    requests: await h.db.all("SELECT id, status FROM auth_requests"),
    emailCodes: await h.db.all("SELECT * FROM email_verifications"),
  });

  const changes: [string, () => Promise<() => Response | Promise<Response>>][] = [
    ["setting a password", async () => () => call("POST", "/v1/inline/password/set", { password: PASSWORD })],
    ["removing a passkey", async () => () =>
      call("DELETE", `/v1/inline/account/credentials/${user.credentialIds[0]}`)],
    ["rotating recovery codes", async () => () => call("POST", "/v1/inline/account/recovery-codes/rotate")],
    ["starting TOTP", async () => () => call("POST", "/v1/inline/account/totp/enroll")],
    ["confirming TOTP", async () => {
      const code = await enrollTotp();
      return () => call("POST", "/v1/inline/account/totp/confirm", { code });
    }],
    ["turning TOTP off", async () => {
      const code = await enrollTotp();
      const confirmed = await call("POST", "/v1/inline/account/totp/confirm", { code });
      const { recoveryCodes } = (await confirmed.json()) as { recoveryCodes: string[] };
      return () => call("DELETE", "/v1/inline/account/totp", { recovery_code: recoveryCodes[0] });
    }],
    ["starting an email change", async () => () =>
      call("POST", "/v1/inline/email/verify/start", { email: EMAIL })],
    ["confirming an email change", async () => {
      await call("POST", "/v1/inline/email/verify/start", { email: EMAIL });
      const token = h.email.sent.at(-1)!.message.code;
      return () => call("POST", "/v1/inline/email/verify/confirm", { email: EMAIL, token });
    }],
    ["starting a passkey addition", async () => () =>
      call("POST", "/v1/inline/credentials/add/options", {
        client_id: h.env.CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        code_challenge: pkcePair().challenge,
      })],
    ["deleting the account", async () => () => call("DELETE", "/v1/inline/account")],
  ];

  describe.each(changes)("%s", (_name, prepare) => {
    it.each([
      ["the tokens were ended", "UPDATE users SET account_token_epoch = account_token_epoch + 1 WHERE id = ?"],
      ["the user was suspended", "UPDATE users SET status = 'suspended' WHERE id = ?"],
    ])("changes nothing once %s", async (_event, sql) => {
      const change = await prepare();
      const before = await snapshot();
      gap.run = () => h.db.run(sql, user.id);
      const res = await change();
      expect(gap.run).toBeNull();
      expect([res.status, await errorCode(res)]).toEqual([401, "unauthorized"]);
      expect(await snapshot()).toEqual(before);
    });
  });

  it("does not delete the account with a password sign-in once there is a verified email", async () => {
    await h.db.run("DELETE FROM webauthn_credentials WHERE user_id = ?", user.id);
    const password = { sub: user.sub, acr: "urn:headless-auth:acr:password", amr: ["pwd"] };
    headers = { authorization: `Bearer ${await mintAccountToken(h, password)}` };
    gap.run = () => updateUserEmail(h.db, user.id, EMAIL, Date.now());
    const res = await call("DELETE", "/v1/inline/account");
    expect(gap.run).toBeNull();
    expect([res.status, await errorCode(res)]).toEqual([403, "reauth_required"]);
    expect(await getUserById(h.db, user.id)).toBeDefined();
  });

  it("does not let your backend set a password for a user suspended meanwhile", async () => {
    gap.run = () => updateUserStatus(h.db, user.id, "suspended");
    const res = await setPassword(h, user.sub);
    expect([res.status, await errorCode(res)]).toEqual([404, "not_found"]);
    expect(await getPasswordCredentialByUserId(h.db, user.id)).toBeUndefined();
  });

  it("does not sign in with a password that a reset replaced meanwhile", async () => {
    await setPassword(h, user.sub);
    gap.run = () => revokePendingAuthStateForUser(h.db, user.id);
    const res = await login(h, user.username);
    expect([res.status, await errorCode(res)]).toEqual([401, "invalid_credentials"]);
    expect((await login(h, user.username)).status).toBe(200);
  });
});

const TEST_POSTGRES_URL = process.env.TEST_POSTGRES_URL;

describe.skipIf(!TEST_POSTGRES_URL)("overlaps on PostgreSQL", { timeout: 30_000 }, () => {
  let h: EmailHarness;
  let other: Db;
  let user: Awaited<ReturnType<typeof seed>>;
  beforeEach(async () => {
    h = await createEmailHarness({
      DATABASE_URL: TEST_POSTGRES_URL!,
      DB_POOL_MAX: 4,
      // multipod.test.ts seals the shared database's signing key with this value.
      JWKS_ENCRYPTION_KEY: "dev-only-change-me-32-bytes-minimum!!",
    });
    // Its own connection: a request started inside h.db's transaction would join it.
    other = await createDb(TEST_POSTGRES_URL!, { postgresPoolMax: 1 });
    user = await seed(h);
  }, 30_000);
  afterEach(async () => {
    await h.db.run("DELETE FROM users WHERE id = ?", user.id);
    await other.close();
    await h.db.close();
  });

  /** Starts `request` while `change` is made but not yet committed. */
  async function during(
    change: (tx: Db) => Promise<unknown>,
    request: () => Response | Promise<Response>,
  ) {
    let pending: Promise<Response> | undefined;
    let answered = false;
    await withTx(other, async (tx) => {
      await lockUser(tx, user.id);
      await change(tx);
      pending = Promise.resolve(request()).finally(() => (answered = true));
      await new Promise((resolve) => setTimeout(resolve, 400));
      // It has to wait for the change, not answer from the state before it.
      expect(answered).toBe(false);
    });
    return pending!;
  }

  it("does not exchange a code while the user is being suspended", async () => {
    await setPassword(h, user.sub);
    const { verifier, challenge } = pkcePair();
    const { code } = (await (await login(h, user.username, challenge)).json()) as { code: string };
    const res = await during(
      async (tx) => {
        await updateUserStatus(tx, user.id, "suspended");
        await revokePendingAuthStateForUser(tx, user.id);
      },
      () =>
        jsonRequest(h.app, "/v1/token", {
          code,
          client_id: h.env.CLIENT_ID,
          client_secret: h.env.CLIENT_SECRET,
          redirect_uri: REDIRECT_URI,
          code_verifier: verifier,
        }),
    );
    expect(res.status).toBe(400);
  });

  it.each([
    ["sign in", "auth"],
    ["add another passkey", "credentials/add"],
  ])("does not let a passkey %s while a recovery removes it", async (_name, flow) => {
    const begun = (await (
      await jsonRequest(
        h.app,
        `/v1/inline/${flow}/options`,
        {
          client_id: h.env.CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          code_challenge: pkcePair().challenge,
        },
        { origin: RP_ORIGIN },
      )
    ).json()) as { requestId: string; bindToken: string };
    const id = user.credentialIds[0]!;
    const res = await during(
      async (tx) => {
        await deleteCredentialsForUserExcept(tx, user.id, "none");
        await revokePendingAuthStateForUser(tx, user.id);
      },
      () =>
        jsonRequest(
          h.app,
          `/v1/inline/${flow}/verify`,
          { requestId: begun.requestId, bindToken: begun.bindToken, response: { id, rawId: id } },
          { origin: RP_ORIGIN },
        ),
    );
    expect([res.status, await errorCode(res)]).toEqual([400, "unknown_credential"]);
  });
});
