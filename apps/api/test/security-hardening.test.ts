import { createHash, randomBytes } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet } from "jose";
import { envSchema, type Env } from "@headless-auth/config";
import { openSecret, totpCode, totpStep, uuidv7 } from "@headless-auth/crypto";
import {
  createDb,
  getTotpCredential,
  getUserByUsername,
  insertAuditEvent,
  type Db,
} from "@headless-auth/db";
import { buildApp } from "../src/app.js";
import { audit } from "../src/lib/audit.js";
import { ensureSigningKey } from "../src/lib/jwks.js";
import {
  captureEmail,
  jsonRequest,
  mintAccountToken,
  operatorAuth,
  pkcePair,
  settleEmailAfterRequests,
  type CapturedEmail,
} from "./helpers.js";

const counters = vi.hoisted(() => new Map<string, number>());

vi.mock("@simplewebauthn/server", async (importOriginal) => {
  const mod = await importOriginal<typeof import("@simplewebauthn/server")>();
  return {
    ...mod,
    verifyRegistrationResponse: vi.fn(async (opts: { response: { id: string } }) => ({
      verified: true,
      registrationInfo: {
        fmt: "none",
        aaguid: "00000000-0000-0000-0000-000000000000",
        credential: {
          id: opts.response.id,
          publicKey: new Uint8Array([4, 1, 2, 3, 4]),
          counter: 0,
          transports: ["internal"],
        },
        credentialBackedUp: false,
        credentialDeviceType: "singleDevice",
        originVerified: true,
        rpIDVerified: true,
        attestationObject: new Uint8Array(),
      },
    })),
    verifyAuthenticationResponse: vi.fn(async (opts: { response: { id: string } }) => {
      const next = (counters.get(opts.response.id) ?? 0) + 1;
      counters.set(opts.response.id, next);
      return {
        verified: true,
        authenticationInfo: {
          newCounter: next,
          credentialID: opts.response.id,
          userVerified: true,
          credentialDeviceType: "singleDevice",
          credentialBackedUp: false,
          originVerified: true,
          rpIDVerified: true,
        },
      };
    }),
  };
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const PASSWORD = "correct horse battery staple";
const PASSWORD2 = "another very strong passphrase";

interface Harness {
  app: ReturnType<typeof buildApp>;
  db: Db;
  env: Env;
  email: CapturedEmail;
}

async function createHarness(
  overrides: Partial<Record<keyof Env, unknown>> = {},
  opts: { rateLimiter?: boolean } = {},
): Promise<Harness> {
  const env = envSchema.parse({
    NODE_ENV: "test",
    DATABASE_URL: ":memory:",
    API_ORIGIN: "http://localhost:3000",
    ALLOWED_ORIGINS: "http://localhost:3000,http://localhost:4000,http://localhost:5173",
    CLIENT_ID: "default",
    CLIENT_SECRET: "dev-client-secret-change-me",
    OPERATOR_TOKEN: "dev-operator-token-change-me!!",
    APP_SUB_PEPPER: "dev-only-change-me-32-bytes-minimum!!",
    JWKS_ENCRYPTION_KEY: "dev-jwks-key-change-me-32-bytes-min!!",
    CLIENT_IP_HEADER: "x-real-ip",
    PASSWORD_AUTH_ENABLED: true,
    EMAIL_AUTH_ENABLED: true,
    TOTP_ENABLED: true,
    EMAIL_PROVIDER: "webhook",
    EMAIL_WEBHOOK_URL: "https://mailer.example.com/hook",
    EMAIL_WEBHOOK_SECRET: "email-webhook-secret-0123456789",
    ...overrides,
  });
  const db = await createDb(env.DATABASE_URL);
  await ensureSigningKey(db, env.JWKS_ENCRYPTION_KEY);
  const email = captureEmail(db, env);
  const app = settleEmailAfterRequests(
    buildApp(
      { env, db, email: email.provider, emailOutbox: email.outbox },
      opts.rateLimiter ? {} : { rateLimiter: false },
    ),
    email.outbox,
  );
  return { app, db, env, email };
}

function solvePow(challenge: string, difficulty: number): string {
  for (let nonce = 0; ; nonce++) {
    const hash = createHash("sha256").update(`${challenge}.${nonce}`).digest();
    let bits = 0;
    for (const byte of hash) {
      if (byte === 0) {
        bits += 8;
        continue;
      }
      bits += Math.clz32(byte) - 24;
      break;
    }
    if (bits >= difficulty) return String(nonce);
  }
}

async function exchangeTokens(h: Harness, code: string, verifier: string) {
  const res = await jsonRequest(h.app, "/v1/token", {
    grant_type: "authorization_code",
    code,
    client_id: h.env.CLIENT_ID,
    client_secret: h.env.CLIENT_SECRET,
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
    scope: "account",
  });
  expect(res.status).toBe(200);
  return (await res.json()) as { id_token: string; account_token: string };
}

const exchange = async (h: Harness, code: string, verifier: string) =>
  (await exchangeTokens(h, code, verifier)).id_token;

const decodeClaims = (jwt: string) =>
  JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString("utf8")) as Record<string, unknown>;

async function registerPasskey(h: Harness, extraInit: Record<string, unknown> = {}) {
  const credentialId = randomBytes(16).toString("base64url");
  const { verifier, challenge } = pkcePair();
  const init = await jsonRequest(
    h.app,
    "/v1/inline/register/options",
    {
      client_id: h.env.CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      ...extraInit,
    },
    { origin: RP_ORIGIN },
  );
  expect(init.status).toBe(201);
  const initBody = (await init.json()) as { requestId: string; bindToken: string };
  const verify = await jsonRequest(
    h.app,
    "/v1/inline/register/verify",
    {
      requestId: initBody.requestId,
      bindToken: initBody.bindToken,
      response: { id: credentialId, rawId: credentialId },
    },
    { origin: RP_ORIGIN },
  );
  expect(verify.status).toBe(201);
  const body = (await verify.json()) as { code: string };
  return { credentialId, code: body.code, verifier };
}

async function registerVerifiedPasswordUser(h: Harness, username: string, email: string) {
  const { verifier, challenge } = pkcePair();
  const reg = await jsonRequest(
    h.app,
    "/v1/inline/password/register",
    {
      username,
      email,
      password: PASSWORD,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
    },
    { origin: RP_ORIGIN },
  );
  expect(reg.status).toBe(201);
  const regBody = (await reg.json()) as { code: string };
  const evt = [...h.email.sent].reverse().find((m) => m.message.to === email)!.message.code;
  const confirm = await jsonRequest(
    h.app,
    "/v1/inline/email/verify/confirm",
    { email, token: evt, ...(await rpActingFor(h, username)) },
    { origin: RP_ORIGIN },
  );
  expect(confirm.status).toBe(200);
  const { account_token: token } = await exchangeTokens(h, regBody.code, verifier);
  return { token, sub: String(decodeClaims(token).sub) };
}

/** RP client credentials acting for `username`, as an RP backend sends them. */
async function rpActingFor(h: Harness, username: string) {
  const user = await getUserByUsername(h.db, username);
  return {
    client_id: h.env.CLIENT_ID,
    client_secret: h.env.CLIENT_SECRET,
    sub: user!.pairwise_sub!,
  };
}

async function currentTotpCode(h: Harness, username: string, offset = 0): Promise<string> {
  const user = await getUserByUsername(h.db, username);
  const row = await getTotpCredential(h.db, user!.id);
  const secret = openSecret(row!.secret, h.env.TOTP_ENCRYPTION_KEY, {
    context: "totp-secret",
    aad: user!.id,
  });
  return totpCode(secret, totpStep(Date.now()) + offset);
}

describe("security hardening regressions", () => {
  it("M1: drops actor/actSub from inline flows and never mints act claims", async () => {
    const h = await createHarness();
    const discovery = (await (
      await h.app.request("http://test.local/.well-known/openid-configuration")
    ).json()) as { claims_supported: string[] };
    expect(discovery.claims_supported).not.toContain("act");

    const reg = await registerPasskey(h, { actor: "spoofed-actor", actSub: "spoofed-sub" });
    const regToken = await exchange(h, reg.code, reg.verifier);
    expect(decodeClaims(regToken).act).toBeUndefined();

    const { verifier, challenge } = pkcePair();
    const authInit = await jsonRequest(
      h.app,
      "/v1/inline/auth/options",
      {
        client_id: h.env.CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        code_challenge: challenge,
        actor: "forged-admin",
        actSub: "forged-admin",
      },
      { origin: RP_ORIGIN },
    );
    expect(authInit.status).toBe(200);
    const authInitBody = (await authInit.json()) as { requestId: string; bindToken: string };
    const authVerify = await jsonRequest(
      h.app,
      "/v1/inline/auth/verify",
      {
        requestId: authInitBody.requestId,
        bindToken: authInitBody.bindToken,
        response: { id: reg.credentialId, rawId: reg.credentialId },
      },
      { origin: RP_ORIGIN },
    );
    expect(authVerify.status).toBe(200);
    const authToken = await exchange(
      h,
      ((await authVerify.json()) as { code: string }).code,
      verifier,
    );
    expect(decodeClaims(authToken).act).toBeUndefined();
    await h.db.close();
  });

  it("L1: records auth_time at factor verification rather than token exchange", async () => {
    const h = await createHarness();
    const reg = await registerPasskey(h);
    await registerVerifiedPasswordUser(h, "timeuser", "timeuser@example.com");

    const base = 1_800_000_000_000;
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(base);

    const passkeyInit = await jsonRequest(
      h.app,
      "/v1/inline/auth/options",
      {
        client_id: h.env.CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        code_challenge: pkcePair().challenge,
      },
      { origin: RP_ORIGIN },
    );
    const pkPair = pkcePair();
    const passkeyInit2 = await jsonRequest(
      h.app,
      "/v1/inline/auth/options",
      {
        client_id: h.env.CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        code_challenge: pkPair.challenge,
      },
      { origin: RP_ORIGIN },
    );
    void passkeyInit;
    const pkInitBody = (await passkeyInit2.json()) as { requestId: string; bindToken: string };
    const pkVerify = await jsonRequest(
      h.app,
      "/v1/inline/auth/verify",
      {
        requestId: pkInitBody.requestId,
        bindToken: pkInitBody.bindToken,
        response: { id: reg.credentialId, rawId: reg.credentialId },
      },
      { origin: RP_ORIGIN },
    );
    expect(pkVerify.status).toBe(200);
    const pkCode = ((await pkVerify.json()) as { code: string }).code;

    // Advance 240s (authorization code lasts 300s) before exchanging at /v1/token.
    vi.setSystemTime(base + 240_000);
    const pkClaims = decodeClaims(await exchange(h, pkCode, pkPair.verifier)) as {
      auth_time: number;
      iat: number;
    };
    expect(pkClaims.auth_time).toBe(Math.floor(base / 1000));
    expect(pkClaims.iat - pkClaims.auth_time).toBe(240);

    // Same for password sign-in.
    const pwStart = base + 240_000;
    const pwPair = pkcePair();
    const pwLogin = await jsonRequest(
      h.app,
      "/v1/inline/password/login",
      {
        identifier: "timeuser",
        password: PASSWORD,
        redirect_uri: REDIRECT_URI,
        code_challenge: pwPair.challenge,
      },
      { origin: RP_ORIGIN },
    );
    expect(pwLogin.status).toBe(200);
    const pwCode = ((await pwLogin.json()) as { code: string }).code;

    vi.setSystemTime(pwStart + 240_000);
    const pwClaims = decodeClaims(await exchange(h, pwCode, pwPair.verifier)) as {
      auth_time: number;
      iat: number;
    };
    expect(pwClaims.auth_time).toBe(Math.floor(pwStart / 1000));
    expect(pwClaims.iat - pwClaims.auth_time).toBe(240);
    await h.db.close();
  });

  it("L4: rotates JWKS signing keys while preserving verification of active tokens until retirement", async () => {
    const h = await createHarness();
    const reg = await registerPasskey(h);
    const tokenA = await exchange(h, reg.code, reg.verifier);

    const listBefore = await h.app.request("http://test.local/v1/jwks/keys", {
      headers: { authorization: operatorAuth(h) },
    });
    expect(listBefore.status).toBe(200);
    const beforeBody = (await listBefore.json()) as {
      keys: { kid: string; status: string; alg: string }[];
    };
    expect(beforeBody.keys).toHaveLength(1);
    const kid1 = beforeBody.keys[0]!.kid;
    expect(beforeBody.keys[0]!.status).toBe("active");

    const rotated = await h.app.request("http://test.local/v1/jwks/rotate", {
      method: "POST",
      headers: { authorization: operatorAuth(h) },
    });
    expect(rotated.status).toBe(201);
    const rotBody = (await rotated.json()) as {
      activeKid: string;
      previousKids: string[];
      verifyingKids: string[];
    };
    const kid2 = rotBody.activeKid;
    expect(kid2).not.toBe(kid1);
    expect(rotBody.previousKids).toEqual([kid1]);
    expect(rotBody.verifyingKids).toEqual([kid1]);

    // Sign a new token with the rotated active key.
    const { verifier, challenge } = pkcePair();
    const init = await jsonRequest(
      h.app,
      "/v1/inline/auth/options",
      { client_id: h.env.CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: challenge },
      { origin: RP_ORIGIN },
    );
    const initBody = (await init.json()) as { requestId: string; bindToken: string };
    const verify = await jsonRequest(
      h.app,
      "/v1/inline/auth/verify",
      {
        requestId: initBody.requestId,
        bindToken: initBody.bindToken,
        response: { id: reg.credentialId, rawId: reg.credentialId },
      },
      { origin: RP_ORIGIN },
    );
    const tokenB = await exchange(h, ((await verify.json()) as { code: string }).code, verifier);
    const headerB = JSON.parse(Buffer.from(tokenB.split(".")[0]!, "base64url").toString("utf8")) as {
      kid: string;
    };
    expect(headerB.kid).toBe(kid2);

    // Public JWKS serves both keys so both tokenA and tokenB verify.
    const jwksBoth = createLocalJWKSet(
      (await (await h.app.request("http://test.local/.well-known/jwks.json")).json()) as JSONWebKeySet,
    );
    await expect(
      jwtVerify(tokenA, jwksBoth, { issuer: h.env.API_ORIGIN, audience: h.env.CLIENT_ID }),
    ).resolves.toBeTruthy();
    await expect(
      jwtVerify(tokenB, jwksBoth, { issuer: h.env.API_ORIGIN, audience: h.env.CLIENT_ID }),
    ).resolves.toBeTruthy();

    // Cannot retire the active key.
    const retireActive = await h.app.request(`http://test.local/v1/jwks/keys/${kid2}`, {
      method: "DELETE",
      headers: { authorization: operatorAuth(h) },
    });
    expect(retireActive.status).toBe(409);
    expect(((await retireActive.json()) as { error: { code: string } }).error.code).toBe("active_key");

    // Retiring the old verifying key removes it from JWKS.
    const retireOld = await h.app.request(`http://test.local/v1/jwks/keys/${kid1}`, {
      method: "DELETE",
      headers: { authorization: operatorAuth(h) },
    });
    expect(retireOld.status).toBe(200);

    const jwksAfter = createLocalJWKSet(
      (await (await h.app.request("http://test.local/.well-known/jwks.json")).json()) as JSONWebKeySet,
    );
    await expect(
      jwtVerify(tokenB, jwksAfter, { issuer: h.env.API_ORIGIN, audience: h.env.CLIENT_ID }),
    ).resolves.toBeTruthy();
    await expect(
      jwtVerify(tokenA, jwksAfter, { issuer: h.env.API_ORIGIN, audience: h.env.CLIENT_ID }),
    ).rejects.toThrow();

    const auditActions = (
      await h.db.all<{ action: string }>(
        "SELECT action FROM audit_events WHERE action IN ('jwks.rotated', 'jwks.key_retired') ORDER BY action",
      )
    ).map((r) => r.action);
    expect(auditActions).toEqual(["jwks.key_retired", "jwks.rotated"]);
    await h.db.close();
  });

  it("L5: gates PoW before global account buckets and isolates per-IP login lockouts", async () => {
    const hPow = await createHarness(
      { POW_ENABLED: "true", POW_DIFFICULTY: 8 },
      { rateLimiter: true },
    );
    const regChallenge = pkcePair();
    // Register a verified user with a solved PoW first.
    const preReg = await jsonRequest(
      hPow.app,
      "/v1/inline/password/register",
      {
        username: "powvictim",
        email: "victim@example.com",
        password: PASSWORD,
        redirect_uri: REDIRECT_URI,
        code_challenge: regChallenge.challenge,
      },
      { origin: RP_ORIGIN, headers: { "x-real-ip": "198.51.100.1" } },
    );
    const regPow = (await preReg.json()) as {
      error: { pow: { challengeId: string; challenge: string; difficulty: number } };
    };
    const solvedRegPow = `${regPow.error.pow.challengeId}.${solvePow(
      regPow.error.pow.challenge,
      regPow.error.pow.difficulty,
    )}`;
    expect(
      (
        await jsonRequest(
          hPow.app,
          "/v1/inline/password/register",
          {
            username: "powvictim",
            email: "victim@example.com",
            password: PASSWORD,
            redirect_uri: REDIRECT_URI,
            code_challenge: regChallenge.challenge,
            pow: solvedRegPow,
          },
          { origin: RP_ORIGIN, headers: { "x-real-ip": "198.51.100.1" } },
        )
      ).status,
    ).toBe(201);
    const evt = hPow.email.sent.find((m) => m.message.to === "victim@example.com")!.message.code;
    expect(
      (
        await jsonRequest(
          hPow.app,
          "/v1/inline/email/verify/confirm",
          {
            email: "victim@example.com",
            token: evt,
            ...(await rpActingFor(hPow, "powvictim")),
          },
          { origin: RP_ORIGIN },
        )
      ).status,
    ).toBe(200);

    // 6 un-PoWed requests must return 403 pow_required without burning victim's global account bucket.
    for (let i = 0; i < 6; i++) {
      const noPow = await jsonRequest(
        hPow.app,
        "/v1/inline/password/login",
        {
          identifier: "powvictim",
          password: "wrong",
          redirect_uri: REDIRECT_URI,
          code_challenge: pkcePair().challenge,
        },
        { origin: RP_ORIGIN, headers: { "x-real-ip": `198.51.100.${10 + i}` } },
      );
      expect(noPow.status).toBe(403);
      const emailNoPow = await jsonRequest(
        hPow.app,
        "/v1/inline/email/login/start",
        {
          email: "victim@example.com",
          redirect_uri: REDIRECT_URI,
          code_challenge: pkcePair().challenge,
        },
        { origin: RP_ORIGIN, headers: { "x-real-ip": `198.51.100.${30 + i}` } },
      );
      expect(emailNoPow.status).toBe(403);
    }

    // Legitimate user solving PoW still succeeds on both password login and email login start.
    const loginNeedPow = await jsonRequest(
      hPow.app,
      "/v1/inline/password/login",
      {
        identifier: "powvictim",
        password: PASSWORD,
        redirect_uri: REDIRECT_URI,
        code_challenge: pkcePair().challenge,
      },
      { origin: RP_ORIGIN, headers: { "x-real-ip": "198.51.100.50" } },
    );
    const lPow = ((await loginNeedPow.json()) as {
      error: { pow: { challengeId: string; challenge: string; difficulty: number } };
    }).error.pow;
    expect(
      (
        await jsonRequest(
          hPow.app,
          "/v1/inline/password/login",
          {
            identifier: "powvictim",
            password: PASSWORD,
            redirect_uri: REDIRECT_URI,
            code_challenge: pkcePair().challenge,
            pow: `${lPow.challengeId}.${solvePow(lPow.challenge, lPow.difficulty)}`,
          },
          { origin: RP_ORIGIN, headers: { "x-real-ip": "198.51.100.50" } },
        )
      ).status,
    ).toBe(200);

    const emailNeedPow = await jsonRequest(
      hPow.app,
      "/v1/inline/email/login/start",
      {
        email: "victim@example.com",
        redirect_uri: REDIRECT_URI,
        code_challenge: pkcePair().challenge,
      },
      { origin: RP_ORIGIN, headers: { "x-real-ip": "198.51.100.51" } },
    );
    const ePow = ((await emailNeedPow.json()) as {
      error: { pow: { challengeId: string; challenge: string; difficulty: number } };
    }).error.pow;
    expect(
      (
        await jsonRequest(
          hPow.app,
          "/v1/inline/email/login/start",
          {
            email: "victim@example.com",
            redirect_uri: REDIRECT_URI,
            code_challenge: pkcePair().challenge,
            pow: `${ePow.challengeId}.${solvePow(ePow.challenge, ePow.difficulty)}`,
          },
          { origin: RP_ORIGIN, headers: { "x-real-ip": "198.51.100.51" } },
        )
      ).status,
    ).toBe(202);
    await hPow.db.close();

    // Without PoW: 5 failures from IP1 lock IP1, while IP2 still logs in until the global 20/300s cap.
    const h = await createHarness({}, { rateLimiter: true });
    await registerVerifiedPasswordUser(h, "ipisolated", "ipisolated@example.com");
    for (let i = 0; i < 5; i++) {
      expect(
        (
          await jsonRequest(
            h.app,
            "/v1/inline/password/login",
            {
              identifier: "ipisolated",
              password: "wrong",
              redirect_uri: REDIRECT_URI,
              code_challenge: pkcePair().challenge,
            },
            { origin: RP_ORIGIN, headers: { "x-real-ip": "203.0.113.1" } },
          )
        ).status,
      ).toBe(401);
    }
    expect(
      (
        await jsonRequest(
          h.app,
          "/v1/inline/password/login",
          {
            identifier: "ipisolated",
            password: PASSWORD,
            redirect_uri: REDIRECT_URI,
            code_challenge: pkcePair().challenge,
          },
          { origin: RP_ORIGIN, headers: { "x-real-ip": "203.0.113.1" } },
        )
      ).status,
    ).toBe(429);
    expect(
      (
        await jsonRequest(
          h.app,
          "/v1/inline/password/login",
          {
            identifier: "ipisolated",
            password: PASSWORD,
            redirect_uri: REDIRECT_URI,
            code_challenge: pkcePair().challenge,
          },
          { origin: RP_ORIGIN, headers: { "x-real-ip": "203.0.113.2" } },
        )
      ).status,
    ).toBe(200);
    await h.db.close();
  });

  it("L7: invalidates older email-login and password-reset tokens when a new one is issued", async () => {
    const h = await createHarness();
    await registerVerifiedPasswordUser(h, "tokuser", "tokuser@example.com");
    h.email.sent.length = 0;

    for (let i = 0; i < 2; i++) {
      const start = await jsonRequest(
        h.app,
        "/v1/inline/email/login/start",
        {
          email: "tokuser@example.com",
          redirect_uri: REDIRECT_URI,
          code_challenge: pkcePair().challenge,
        },
        { origin: RP_ORIGIN },
      );
      expect(start.status).toBe(202);
    }
    const [otp1, otp2] = h.email.sent.map((m) => m.message.code);
    expect(
      (
        await jsonRequest(
          h.app,
          "/v1/inline/email/login/confirm",
          { token: otp1, redirect_uri: REDIRECT_URI, code_challenge: pkcePair().challenge },
          { origin: RP_ORIGIN },
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await jsonRequest(
          h.app,
          "/v1/inline/email/login/confirm",
          { token: otp2, redirect_uri: REDIRECT_URI, code_challenge: pkcePair().challenge },
          { origin: RP_ORIGIN },
        )
      ).status,
    ).toBe(200);

    h.email.sent.length = 0;
    for (let i = 0; i < 2; i++) {
      expect(
        (
          await jsonRequest(
            h.app,
            "/v1/inline/password/reset/start",
            { email: "tokuser@example.com" },
            { origin: RP_ORIGIN },
          )
        ).status,
      ).toBe(202);
    }
    const [prt1, prt2] = h.email.sent.map((m) => m.message.code);
    expect(
      (
        await jsonRequest(
          h.app,
          "/v1/inline/password/reset/confirm",
          { email: "tokuser@example.com", token: prt1, password: PASSWORD2 },
          { origin: RP_ORIGIN },
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await jsonRequest(
          h.app,
          "/v1/inline/password/reset/confirm",
          { email: "tokuser@example.com", token: prt2, password: PASSWORD2 },
          { origin: RP_ORIGIN },
        )
      ).status,
    ).toBe(200);
    await h.db.close();
  });

  it("L8: clears pending TOTP on password reset, keeps confirmed TOTP enforced, and emits password.set webhook", async () => {
    const webhookCalls: { url: string; body: string }[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        webhookCalls.push({ url, body: String(init?.body ?? "") });
        return new Response(null, { status: 202 });
      }),
    );
    const h = await createHarness({
      EVENT_WEBHOOK_URL: "https://ops.example.com/events",
      EVENT_WEBHOOK_SECRET: "event-webhook-secret-0123456789",
    });
    const { sub } = await registerVerifiedPasswordUser(h, "reset2fa", "reset2fa@example.com");
    // With a verified email, turning TOTP on takes more than a password sign-in.
    const token = await mintAccountToken(h, { sub, acr: "urn:headless-auth:acr:email", amr: ["otp"] });

    // Pending (unconfirmed) TOTP is cleared by password reset.
    expect(
      (
        await h.app.request("http://test.local/v1/inline/account/totp/enroll", {
          method: "POST",
          headers: { authorization: `Bearer ${token}` },
        })
      ).status,
    ).toBe(200);
    const userRow = (await getUserByUsername(h.db, "reset2fa"))!;
    expect(await getTotpCredential(h.db, userRow.id)).toBeDefined();

    expect(
      (
        await jsonRequest(
          h.app,
          "/v1/inline/password/reset/start",
          { email: "reset2fa@example.com" },
          { origin: RP_ORIGIN },
        )
      ).status,
    ).toBe(202);
    const prt1 = h.email.sent.at(-1)!.message.code;
    expect(
      (
        await jsonRequest(
          h.app,
          "/v1/inline/password/reset/confirm",
          { email: "reset2fa@example.com", token: prt1, password: PASSWORD2 },
          { origin: RP_ORIGIN },
        )
      ).status,
    ).toBe(200);
    expect(await getTotpCredential(h.db, userRow.id)).toBeUndefined();

    // Confirmed TOTP remains enforced after a subsequent password reset.
    // The reset ended the old account token, so the user signs in again.
    const fresh = await mintAccountToken(h, { sub });
    expect(
      (
        await h.app.request("http://test.local/v1/inline/account/totp/enroll", {
          method: "POST",
          headers: { authorization: `Bearer ${fresh}` },
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await h.app.request("http://test.local/v1/inline/account/totp/confirm", {
          method: "POST",
          headers: { authorization: `Bearer ${fresh}`, "content-type": "application/json" },
          body: JSON.stringify({ code: await currentTotpCode(h, "reset2fa", -1) }),
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await jsonRequest(
          h.app,
          "/v1/inline/password/reset/start",
          { email: "reset2fa@example.com" },
          { origin: RP_ORIGIN },
        )
      ).status,
    ).toBe(202);
    const prt2 = h.email.sent.at(-1)!.message.code;
    expect(
      (
        await jsonRequest(
          h.app,
          "/v1/inline/password/reset/confirm",
          { email: "reset2fa@example.com", token: prt2, password: PASSWORD },
          { origin: RP_ORIGIN },
        )
      ).status,
    ).toBe(200);
    const login = await jsonRequest(
      h.app,
      "/v1/inline/password/login",
      {
        identifier: "reset2fa",
        password: PASSWORD,
        redirect_uri: REDIRECT_URI,
        code_challenge: pkcePair().challenge,
      },
      { origin: RP_ORIGIN },
    );
    expect(((await login.json()) as { totp_required?: boolean }).totp_required).toBe(true);

    // password.set emits a signed security event webhook.
    const setRes = await jsonRequest(
      h.app,
      "/v1/inline/password/set",
      {
        client_id: h.env.CLIENT_ID,
        client_secret: h.env.CLIENT_SECRET,
        sub,
        password: PASSWORD2,
      },
      { origin: RP_ORIGIN },
    );
    expect(setRes.status).toBe(200);
    await vi.waitFor(() => {
      expect(webhookCalls.some((c) => JSON.parse(c.body).type === "password.set")).toBe(true);
    });
    await h.db.close();
  });

  it("L10: enforces factor re-entry to disable TOTP and blocks pre-MFA tokens on sensitive endpoints", async () => {
    const h = await createHarness();
    const { sub } = await registerVerifiedPasswordUser(h, "mfauser", "mfauser@example.com");
    const preMfaToken = await mintAccountToken(h, { sub, acr: "urn:headless-auth:acr:email", amr: ["otp"] });

    // Enroll and confirm TOTP after a sign-in with an emailed code, before there is any TOTP.
    expect(
      (
        await h.app.request("http://test.local/v1/inline/account/totp/enroll", {
          method: "POST",
          headers: { authorization: `Bearer ${preMfaToken}` },
        })
      ).status,
    ).toBe(200);
    const confirm = await h.app.request("http://test.local/v1/inline/account/totp/confirm", {
      method: "POST",
      headers: { authorization: `Bearer ${preMfaToken}`, "content-type": "application/json" },
      body: JSON.stringify({ code: await currentTotpCode(h, "mfauser", -1) }),
    });
    expect(confirm.status).toBe(200);
    const { recoveryCodes } = (await confirm.json()) as { recoveryCodes: string[] };

    // The earlier pre-MFA token (amr: ["otp"]) is now blocked on sensitive account/credential actions.
    for (const req of [
      h.app.request("http://test.local/v1/inline/account/recovery-codes/rotate", {
        method: "POST",
        headers: { authorization: `Bearer ${preMfaToken}` },
      }),
      h.app.request("http://test.local/v1/inline/account/credentials/missing-cred", {
        method: "DELETE",
        headers: { authorization: `Bearer ${preMfaToken}` },
      }),
      h.app.request("http://test.local/v1/inline/account", {
        method: "DELETE",
        headers: { authorization: `Bearer ${preMfaToken}` },
      }),
      jsonRequest(
        h.app,
        "/v1/inline/password/set",
        { password: PASSWORD2 },
        { origin: RP_ORIGIN, headers: { authorization: `Bearer ${preMfaToken}` } },
      ),
      jsonRequest(
        h.app,
        "/v1/inline/credentials/add/options",
        {
          client_id: h.env.CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          code_challenge: pkcePair().challenge,
        },
        { origin: RP_ORIGIN, headers: { authorization: `Bearer ${preMfaToken}` } },
      ),
    ]) {
      const res = await req;
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe("reauth_required");
    }

    // Complete an MFA login to obtain a post-MFA token.
    const pair = pkcePair();
    const step1 = await jsonRequest(
      h.app,
      "/v1/inline/password/login",
      {
        identifier: "mfauser",
        password: PASSWORD,
        redirect_uri: REDIRECT_URI,
        code_challenge: pair.challenge,
      },
      { origin: RP_ORIGIN },
    );
    const { totp_token } = (await step1.json()) as { totp_token: string };
    const step2 = await jsonRequest(
      h.app,
      "/v1/inline/totp/verify",
      {
        totp_token,
        redirect_uri: REDIRECT_URI,
        code: await currentTotpCode(h, "mfauser", 0),
      },
      { origin: RP_ORIGIN },
    );
    expect(step2.status).toBe(200);
    const { account_token: mfaToken } = await exchangeTokens(
      h,
      ((await step2.json()) as { code: string }).code,
      pair.verifier,
    );

    // Disabling TOTP rejects empty body (400) and wrong code (401), and accepts recovery code (200).
    const emptyDisable = await h.app.request("http://test.local/v1/inline/account/totp", {
      method: "DELETE",
      headers: { authorization: `Bearer ${mfaToken}` },
    });
    expect(emptyDisable.status).toBe(400);

    const wrongDisable = await h.app.request("http://test.local/v1/inline/account/totp", {
      method: "DELETE",
      headers: { authorization: `Bearer ${mfaToken}`, "content-type": "application/json" },
      body: JSON.stringify({ code: await currentTotpCode(h, "mfauser", 5) }),
    });
    expect(wrongDisable.status).toBe(401);

    const okDisable = await h.app.request("http://test.local/v1/inline/account/totp", {
      method: "DELETE",
      headers: { authorization: `Bearer ${mfaToken}`, "content-type": "application/json" },
      body: JSON.stringify({ recovery_code: recoveryCodes[0]! }),
    });
    expect(okDisable.status).toBe(200);
    await h.db.close();
  });

  it("L11 & L13: throttles/audits bad /metrics guesses and verifies audit integrity MACs", async () => {
    const h = await createHarness({}, { rateLimiter: true });

    const guessedToken = "guessed-operator-token-secret-xyz";
    const statuses: number[] = [];
    for (let i = 0; i < 11; i++) {
      const res = await h.app.request("http://test.local/metrics", {
        headers: {
          authorization: `Bearer ${guessedToken}`,
          "x-real-ip": "198.51.100.77",
        },
      });
      statuses.push(res.status);
    }
    expect(statuses.slice(0, 10)).toEqual(Array(10).fill(401));
    expect(statuses[10]).toBe(429);

    const failedAudits = await h.db.all<{ id: string; actor: string; target: string | null }>(
      "SELECT id, actor, target FROM audit_events WHERE action = 'operator.auth_failed'",
    );
    expect(failedAudits).toHaveLength(10);
    expect(JSON.stringify(failedAudits)).not.toContain(guessedToken);

    // API-created audit event reports integrity: "valid", tampered row reports "invalid".
    const roleRes = await jsonRequest(
      h.app,
      "/v1/roles",
      { name: "integrity-role" },
      { headers: { authorization: operatorAuth(h) } },
    );
    expect(roleRes.status).toBe(201);

    const legacyId = uuidv7();
    await insertAuditEvent(h.db, {
      id: legacyId,
      actor: "system",
      action: "legacy.event",
      createdAt: Date.now() - 10_000,
    });

    const auditBefore = (await (
      await h.app.request("http://test.local/v1/audit", {
        headers: { authorization: operatorAuth(h) },
      })
    ).json()) as { events: { id: string; action: string; integrity?: string }[] };

    const roleEvent = auditBefore.events.find((e) => e.action === "role.created");
    const legacyEvent = auditBefore.events.find((e) => e.id === legacyId);
    expect(roleEvent?.integrity).toBe("valid");
    expect(legacyEvent?.integrity).toBe("unauthenticated");

    await h.db.run("UPDATE audit_events SET action = 'role.tampered' WHERE id = ?", roleEvent!.id);
    const auditAfter = (await (
      await h.app.request("http://test.local/v1/audit", {
        headers: { authorization: operatorAuth(h) },
      })
    ).json()) as { events: { id: string; action: string; integrity?: string }[] };
    expect(auditAfter.events.find((e) => e.id === roleEvent!.id)?.integrity).toBe("invalid");
    await h.db.close();
  });

  it("tells audit entries signed with an earlier key from changed ones", async () => {
    const h = await createHarness();
    const integrity = async () => {
      const res = await h.app.request("http://test.local/v1/audit", {
        headers: { authorization: operatorAuth(h) },
      });
      const { events } = (await res.json()) as { events: { action: string; integrity: string }[] };
      return Object.fromEntries(events.map((event) => [event.action, event.integrity]));
    };
    const sign = (action: string, _macKey: string) =>
      audit(h.db, action, "role:admin", "operator", { _macKey });
    await sign("before.rotation", "the-key-before-the-last-rotation");
    await sign("after.rotation", h.env.JWKS_ENCRYPTION_KEY);
    await sign("changed.later", h.env.JWKS_ENCRYPTION_KEY);
    // Entries written before the key was recorded are checked with the current one.
    await sign("before.upgrade", h.env.JWKS_ENCRYPTION_KEY);
    await h.db.run("UPDATE audit_events SET integrity_key_id = NULL WHERE action = 'before.upgrade'");
    await h.db.run("UPDATE audit_events SET target = 'role:other' WHERE action = 'changed.later'");
    expect(await integrity()).toEqual({
      "before.rotation": "other_key",
      "after.rotation": "valid",
      "changed.later": "invalid",
      "before.upgrade": "valid",
    });
    await h.db.close();
  });
});
