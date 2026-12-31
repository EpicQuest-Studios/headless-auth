import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiKeyCreateResponseSchema, ApiKeyDescriptorSchema } from "@headless-auth/contracts";
import { hmacSha256, newRecoveryCode, newTotpSecret, sealSecret, sha256, totpCode, totpStep, uuidv7 } from "@headless-auth/crypto";
import {
  confirmTotpCredential,
  getUserByPairwiseSub,
  insertCredential,
  insertEmailVerification,
  insertRecoveryCodes,
  insertUser,
  upsertPendingTotpCredential,
} from "@headless-auth/db";
import { pairwiseSubForUser } from "../src/lib/user-resolution.js";
import {
  createEmailHarness,
  jsonRequest,
  mintAccountToken,
  operatorAuth,
  pkcePair,
  type EmailHarness,
} from "./helpers.js";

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
  };
});

afterEach(() => {
  vi.restoreAllMocks();
});

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const PASSWORD = "correct horse battery staple";

async function makeHarness(): Promise<EmailHarness> {
  return createEmailHarness({
    TOTP_ENABLED: true,
    API_KEYS_ENABLED: true,
    API_KEY_AUDIENCES: "app:user",
    API_KEY_SELF_SERVICE_ENABLED: true,
    API_KEY_SELF_SERVICE_AUDIENCE: "app:user",
  });
}

async function seedUser(h: EmailHarness, username: string, email?: string) {
  const id = uuidv7();
  const sub = pairwiseSubForUser({ db: h.db, env: h.env }, id);
  await insertUser(h.db, {
    id,
    pairwiseSub: sub,
    kind: "human",
    username,
    ...(email ? { email, emailVerifiedAt: Date.now() } : {}),
  });
  return { id, sub };
}

async function mintBoth(h: EmailHarness, sub: string) {
  const tok = await mintAccountToken(h, { sub });
  const selfRes = await jsonRequest(
    h.app,
    "/v1/inline/account/api-keys",
    { label: "self" },
    { headers: { authorization: `Bearer ${tok}` } },
  );
  expect(selfRes.status).toBe(201);
  const selfKey = ApiKeyCreateResponseSchema.parse(await selfRes.json());

  const opRes = await jsonRequest(
    h.app,
    "/v1/api-keys",
    { sub, label: "op" },
    { headers: { authorization: operatorAuth(h) } },
  );
  expect(opRes.status).toBe(201);
  const opKey = ApiKeyCreateResponseSchema.parse(await opRes.json());
  return { tok, selfKey, opKey };
}

async function statusOf(h: EmailHarness, id: string) {
  const res = await h.app.request(`http://test.local/v1/api-keys/${id}`, {
    headers: { authorization: operatorAuth(h) },
  });
  expect(res.status).toBe(200);
  return ApiKeyDescriptorSchema.parse(await res.json()).status;
}

describe("self-service API key revocation on credential recovery and security notice", () => {
  it("sends api_key_created notice on self-mint without leaking token, label, or audience", async () => {
    const h = await makeHarness();
    try {
      const { sub } = await seedUser(h, "notice-user", "notice@example.com");
      const tok = await mintAccountToken(h, { sub });
      const res = await jsonRequest(
        h.app,
        "/v1/inline/account/api-keys",
        { label: "ultra-secret-label-xyz" },
        { headers: { authorization: `Bearer ${tok}` } },
      );
      expect(res.status).toBe(201);
      const minted = ApiKeyCreateResponseSchema.parse(await res.json());
      const notices = h.email.sent.filter((m) => m.kind === "api_key_created");
      expect(notices).toHaveLength(1);
      const dump = JSON.stringify(notices[0]!.message);
      expect(dump).not.toContain(minted.token);
      expect(dump).not.toContain("ultra-secret-label-xyz");
      expect(dump).not.toContain("app:user");
    } finally {
      await h.db.close();
    }
  });

  it("revokes self_service keys while preserving operator keys across all 8 recovery flows", async () => {
    const h = await makeHarness();
    try {
      // 1. POST /v1/inline/password/set
      {
        const { sub } = await seedUser(h, "u-pwset", "pwset@example.com");
        const { selfKey, opKey } = await mintBoth(h, sub);
        const res = await jsonRequest(h.app, "/v1/inline/password/set", {
          sub,
          password: PASSWORD,
          client_id: h.env.CLIENT_ID,
          client_secret: h.env.CLIENT_SECRET,
        });
        expect(res.status).toBe(200);
        expect(await statusOf(h, selfKey.id)).toBe("revoked");
        expect(await statusOf(h, opKey.id)).toBe("active");
      }

      // 2. POST /v1/inline/password/reset/confirm
      {
        const { id, sub } = await seedUser(h, "u-pwreset", "pwreset@example.com");
        const { selfKey, opKey } = await mintBoth(h, sub);
        const code = `prt_${randomBytes(24).toString("base64url")}`;
        await insertEmailVerification(h.db, {
          id: uuidv7(),
          userId: id,
          email: "pwreset@example.com",
          purpose: "password_reset",
          tokenHash: sha256(code),
          expiresAt: Date.now() + 60_000,
        });
        const res = await jsonRequest(h.app, "/v1/inline/password/reset/confirm", {
          email: "pwreset@example.com",
          token: code,
          password: "another strong passphrase here",
        });
        expect(res.status).toBe(200);
        expect(await statusOf(h, selfKey.id)).toBe("revoked");
        expect(await statusOf(h, opKey.id)).toBe("active");
      }

      // 3. POST /v1/inline/recover/verify
      {
        const { id, sub } = await seedUser(h, "u-recover", "recover@example.com");
        const recCode = newRecoveryCode();
        await insertRecoveryCodes(h.db, id, [
          { id: uuidv7(), codeHmac: hmacSha256(h.env.APP_SUB_PEPPER, recCode) },
        ]);
        const { selfKey, opKey } = await mintBoth(h, sub);
        const pkce = pkcePair();
        const optRes = await jsonRequest(
          h.app,
          "/v1/inline/recover/options",
          {
            client_id: h.env.CLIENT_ID,
            redirect_uri: REDIRECT_URI,
            code_challenge: pkce.challenge,
            recovery_code: recCode,
          },
          { origin: RP_ORIGIN },
        );
        expect(optRes.status).toBe(201);
        const optBody = (await optRes.json()) as {
          requestId: string;
          bindToken: string;
          options: { challenge: string };
        };
        const clientData = Buffer.from(
          JSON.stringify({
            type: "webauthn.create",
            challenge: optBody.options.challenge,
            origin: RP_ORIGIN,
          }),
        ).toString("base64url");
        const credId = randomBytes(16).toString("base64url");
        const verRes = await jsonRequest(
          h.app,
          "/v1/inline/recover/verify",
          {
            requestId: optBody.requestId,
            bindToken: optBody.bindToken,
            response: {
              id: credId,
              rawId: credId,
              type: "public-key",
              response: {
                clientDataJSON: clientData,
                attestationObject: Buffer.from([1, 2, 3]).toString("base64url"),
              },
              clientExtensionResults: {},
            },
          },
          { origin: RP_ORIGIN },
        );
        expect(verRes.status).toBe(200);
        expect(await statusOf(h, selfKey.id)).toBe("revoked");
        expect(await statusOf(h, opKey.id)).toBe("active");
      }

      // 4. DELETE /v1/inline/account/credentials/:credentialId
      {
        const { id, sub } = await seedUser(h, "u-selfcred", "selfcred@example.com");
        await insertCredential(h.db, {
          id: uuidv7(),
          userId: id,
          credentialId: "c-self-1",
          publicKey: new Uint8Array([1, 2, 3]),
          counter: 0,
        });
        await insertCredential(h.db, {
          id: uuidv7(),
          userId: id,
          credentialId: "c-self-2",
          publicKey: new Uint8Array([4, 5, 6]),
          counter: 0,
        });
        const { tok, selfKey, opKey } = await mintBoth(h, sub);
        const res = await h.app.request("http://test.local/v1/inline/account/credentials/c-self-1", {
          method: "DELETE",
          headers: { authorization: `Bearer ${tok}` },
        });
        expect(res.status).toBe(200);
        expect(await statusOf(h, selfKey.id)).toBe("revoked");
        expect(await statusOf(h, opKey.id)).toBe("active");
      }

      // 5. DELETE /v1/users/:sub/credentials/:credentialId
      {
        const { id, sub } = await seedUser(h, "u-opcred", "opcred@example.com");
        await insertCredential(h.db, {
          id: uuidv7(),
          userId: id,
          credentialId: "c-op-1",
          publicKey: new Uint8Array([1, 2, 3]),
          counter: 0,
        });
        await insertCredential(h.db, {
          id: uuidv7(),
          userId: id,
          credentialId: "c-op-2",
          publicKey: new Uint8Array([4, 5, 6]),
          counter: 0,
        });
        const { selfKey, opKey } = await mintBoth(h, sub);
        const res = await h.app.request(
          `http://test.local/v1/users/${sub}/credentials/c-op-1`,
          { method: "DELETE", headers: { authorization: operatorAuth(h) } },
        );
        expect(res.status).toBe(200);
        expect(await statusOf(h, selfKey.id)).toBe("revoked");
        expect(await statusOf(h, opKey.id)).toBe("active");
      }

      // 6. DELETE /v1/inline/account/totp
      {
        const { id, sub } = await seedUser(h, "u-selftotp", "selftotp@example.com");
        const secret = newTotpSecret();
        const sealed = sealSecret(secret, h.env.TOTP_ENCRYPTION_KEY, {
          context: "totp-secret",
          aad: id,
        });
        await upsertPendingTotpCredential(h.db, { userId: id, secret: sealed });
        const step = totpStep(Date.now());
        await confirmTotpCredential(h.db, id, sealed, step - 2);
        const { tok, selfKey, opKey } = await mintBoth(h, sub);
        const res = await jsonRequest(
          h.app,
          "/v1/inline/account/totp",
          { code: totpCode(secret, step) },
          { method: "DELETE", headers: { authorization: `Bearer ${tok}` } },
        );
        expect(res.status).toBe(200);
        expect(await statusOf(h, selfKey.id)).toBe("revoked");
        expect(await statusOf(h, opKey.id)).toBe("active");
      }

      // 7. DELETE /v1/users/:sub/totp
      {
        const { id, sub } = await seedUser(h, "u-optotp", "optotp@example.com");
        const sealed = sealSecret(newTotpSecret(), h.env.TOTP_ENCRYPTION_KEY, {
          context: "totp-secret",
          aad: id,
        });
        await upsertPendingTotpCredential(h.db, { userId: id, secret: sealed });
        await confirmTotpCredential(h.db, id, sealed, 1);
        const { selfKey, opKey } = await mintBoth(h, sub);
        const res = await h.app.request(`http://test.local/v1/users/${sub}/totp`, {
          method: "DELETE",
          headers: { authorization: operatorAuth(h) },
        });
        expect(res.status).toBe(200);
        expect(await statusOf(h, selfKey.id)).toBe("revoked");
        expect(await statusOf(h, opKey.id)).toBe("active");
      }

      // 8. POST /v1/inline/email/verify/confirm (replacing verified email)
      {
        const { id, sub } = await seedUser(h, "u-email", "old@example.com");
        const userRow = await getUserByPairwiseSub(h.db, sub);
        expect(userRow?.email_verified_at).not.toBeNull();
        const { selfKey, opKey } = await mintBoth(h, sub);
        const code = `eml_${randomBytes(24).toString("base64url")}`;
        await insertEmailVerification(h.db, {
          id: uuidv7(),
          userId: id,
          email: "new@example.com",
          purpose: "verify_email",
          tokenHash: sha256(code),
          expiresAt: Date.now() + 60_000,
        });
        const acctTok = await mintAccountToken(h, { sub });
        const res = await jsonRequest(
          h.app,
          "/v1/inline/email/verify/confirm",
          { email: "new@example.com", token: code },
          { headers: { authorization: `Bearer ${acctTok}` } },
        );
        expect(res.status).toBe(200);
        expect(await statusOf(h, selfKey.id)).toBe("revoked");
        expect(await statusOf(h, opKey.id)).toBe("active");
      }
    } finally {
      await h.db.close();
    }
  });
});
