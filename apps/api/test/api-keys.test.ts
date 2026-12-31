import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, type JSONWebKeySet } from "jose";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ACR_PASSWORD,
  ApiKeyCreateResponseSchema,
  ApiKeyDescriptorSchema,
  ApiKeyListResponseSchema,
  ApiKeyRotateResponseSchema,
  JwksKeyListResponseSchema,
  RevokedApiKeyListResponseSchema,
  StatsResponseSchema,
  UserDescriptorSchema,
  UserListResponseSchema,
} from "@headless-auth/contracts";
import { API_KEY_TOKEN_TYP, newTotpSecret, sealSecret, signAssertion, uuidv7 } from "@headless-auth/crypto";
import {
  confirmTotpCredential,
  getApiKeyById,
  getUserByPairwiseSub,
  insertCredential,
  insertUser,
  pruneExpired,
  upsertPendingTotpCredential,
} from "@headless-auth/db";
import { loadSigningKey } from "../src/lib/jwks.js";
import { pairwiseSubForUser } from "../src/lib/user-resolution.js";
import {
  createTestHarness,
  jsonRequest,
  mintAccountToken,
  operatorAuth,
  type TestHarness,
} from "./helpers.js";

const HOOK_URL = "https://ops.example.com/hooks/headless-auth";
const HOOK_SECRET = "test-webhook-secret-at-least-24c";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function opHeaders(h: TestHarness): Record<string, string> {
  return { authorization: operatorAuth(h) };
}

async function createServiceUser(h: TestHarness, username = "billing-worker"): Promise<string> {
  const res = await jsonRequest(
    h.app,
    "/v1/users",
    { kind: "service", username },
    { headers: opHeaders(h) },
  );
  expect(res.status).toBe(201);
  const body = (await res.json()) as { sub: string; kind: string };
  expect(body.kind).toBe("service");
  return body.sub;
}

async function loadJwks(h: TestHarness) {
  const res = await h.app.request("http://test.local/.well-known/jwks.json");
  expect(res.status).toBe(200);
  return createLocalJWKSet((await res.json()) as JSONWebKeySet);
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("stateless API keys and service accounts", () => {
  it("gates /v1/api-keys* and service accounts behind API_KEYS_ENABLED while keeping unauthenticated 401", async () => {
    const h = await createTestHarness({ API_KEYS_ENABLED: false });
    try {
      for (const [method, path] of [
        ["POST", "/v1/api-keys"],
        ["GET", "/v1/api-keys"],
        ["GET", "/v1/api-keys/revoked"],
        ["GET", "/v1/api-keys/00000000-0000-0000-0000-000000000000"],
        ["DELETE", "/v1/api-keys/00000000-0000-0000-0000-000000000000"],
      ] as const) {
        const unauth = await h.app.request(`http://test.local${path}`, { method });
        expect(unauth.status, `unauth ${method} ${path}`).toBe(401);

        const disabled = await h.app.request(`http://test.local${path}`, {
          method,
          headers: opHeaders(h),
          ...(method === "POST"
            ? {
                headers: { ...opHeaders(h), "content-type": "application/json" },
                body: JSON.stringify({ sub: "any" }),
              }
            : {}),
        });
        expect(disabled.status, `disabled ${method} ${path}`).toBe(404);
        const body = (await disabled.json()) as { error: { code: string } };
        expect(body.error.code).toBe("feature_disabled");
      }

      const svcDisabled = await jsonRequest(
        h.app,
        "/v1/users",
        { kind: "service", username: "bot" },
        { headers: opHeaders(h) },
      );
      expect(svcDisabled.status).toBe(404);
      expect(((await svcDisabled.json()) as { error: { code: string } }).error.code).toBe(
        "feature_disabled",
      );
    } finally {
      await h.db.close();
    }
  });

  it("creates isolated service accounts protected from orphan reaping and human login routes", async () => {
    const h = await createTestHarness({
      API_KEYS_ENABLED: true,
      PASSWORD_AUTH_ENABLED: true,
      EMAIL_AUTH_ENABLED: true,
    });
    try {
      // Service accounts reject password/email fields.
      for (const extra of [
        { password: "correct horse battery staple" },
        { email: "bot@example.com", email_verified: true },
        { email: "bot@example.com" },
      ]) {
        const bad = await jsonRequest(
          h.app,
          "/v1/users",
          { kind: "service", username: "bad-bot", ...extra },
          { headers: opHeaders(h) },
        );
        expect(bad.status).toBe(400);
      }

      // /v1/users/import does not allow kind: "service".
      const imp = await jsonRequest(
        h.app,
        "/v1/users/import",
        { users: [{ kind: "service", username: "imp-bot" }] },
        { headers: opHeaders(h) },
      );
      expect(imp.status).toBe(200);
      const impBody = (await imp.json()) as { invalid: number; results: { status: string }[] };
      expect(impBody.invalid).toBe(1);
      expect(impBody.results[0]?.status).toBe("invalid");

      const serviceSub = await createServiceUser(h, "svc-worker");
      const humanRes = await jsonRequest(
        h.app,
        "/v1/users",
        { username: "alice", password: "correct horse battery staple" },
        { headers: opHeaders(h) },
      );
      expect(humanRes.status).toBe(201);

      // Filter GET /v1/users by kind.
      const svcList = UserListResponseSchema.parse(
        await (
          await h.app.request("http://test.local/v1/users?kind=service", { headers: opHeaders(h) })
        ).json(),
      );
      expect(svcList.users.map((u) => u.username)).toEqual(["svc-worker"]);
      expect(svcList.users[0]?.kind).toBe("service");

      const humanList = UserListResponseSchema.parse(
        await (
          await h.app.request("http://test.local/v1/users?kind=human", { headers: opHeaders(h) })
        ).json(),
      );
      expect(humanList.users.map((u) => u.username)).toEqual(["alice"]);

      // Password login against a service account returns generic 401.
      const loginRes = await jsonRequest(
        h.app,
        "/v1/inline/password/login",
        {
          redirect_uri: "http://localhost:4000/callback",
          code_challenge: "a".repeat(43),
          identifier: "svc-worker",
          password: "correct horse battery staple",
        },
        { origin: "http://localhost:4000" },
      );
      expect(loginRes.status).toBe(401);
      expect(((await loginRes.json()) as { error: { code: string } }).error.code).toBe(
        "invalid_credentials",
      );

      // RP-credentialed password/set and email/verify/start refuse service accounts.
      const setPw = await jsonRequest(h.app, "/v1/inline/password/set", {
        sub: serviceSub,
        password: "correct horse battery staple",
        client_id: h.env.CLIENT_ID,
        client_secret: h.env.CLIENT_SECRET,
      });
      expect(setPw.status).toBe(409);
      expect(((await setPw.json()) as { error: { code: string } }).error.code).toBe(
        "service_account",
      );

      const verifyEmail = await jsonRequest(h.app, "/v1/inline/email/verify/start", {
        sub: serviceSub,
        email: "bot@example.com",
        client_id: h.env.CLIENT_ID,
        client_secret: h.env.CLIENT_SECRET,
      });
      expect(verifyEmail.status).toBe(409);
      expect(((await verifyEmail.json()) as { error: { code: string } }).error.code).toBe(
        "service_account",
      );

      // Janitor preserves service accounts (even without keys) and human users with API keys.
      const humanOnlyKeyId = uuidv7();
      const humanOnlyKeySub = pairwiseSubForUser(h, humanOnlyKeyId);
      const oldTs = Date.now() - 48 * 60 * 60 * 1000;
      await insertUser(h.db, {
        id: humanOnlyKeyId,
        pairwiseSub: humanOnlyKeySub,
        kind: "human",
        createdAt: oldTs,
      });
      const mintedForHuman = await jsonRequest(
        h.app,
        "/v1/api-keys",
        { sub: humanOnlyKeySub },
        { headers: opHeaders(h) },
      );
      expect(mintedForHuman.status).toBe(201);

      const svcOldId = uuidv7();
      await insertUser(h.db, { id: svcOldId, kind: "service", createdAt: oldTs });

      const report = await pruneExpired(h.db, Date.now());
      expect(report.orphanUsers).toBe(0);
    } finally {
      await h.db.close();
    }
  });

  it("mints verifiable api_key+jwt tokens, enforces audience/roles/ext, and prevents cross-token confusion", async () => {
    const h = await createTestHarness({
      API_KEYS_ENABLED: true,
      API_KEY_AUDIENCES: "llm0:inference,llm0:admin",
      API_KEY_MAX_TTL_SECONDS: 86_400,
      API_KEY_DEFAULT_TTL_SECONDS: 3_600,
    });
    try {
      const sub = await createServiceUser(h, "llm0-worker");

      // Setup direct + inherited RBAC roles.
      await jsonRequest(h.app, "/v1/roles", { name: "analyst" }, { headers: opHeaders(h) });
      await jsonRequest(h.app, "/v1/roles", { name: "billing:read" }, { headers: opHeaders(h) });
      await jsonRequest(h.app, "/v1/groups", { name: "tenant:acme" }, { headers: opHeaders(h) });
      await h.app.request("http://test.local/v1/groups/tenant:acme/roles/billing:read", {
        method: "PUT",
        headers: opHeaders(h),
      });
      await h.app.request(`http://test.local/v1/users/${sub}/roles/analyst`, {
        method: "PUT",
        headers: opHeaders(h),
      });
      await h.app.request(`http://test.local/v1/users/${sub}/groups/tenant:acme`, {
        method: "PUT",
        headers: opHeaders(h),
      });

      // Invalid audience, unassigned role, excessive TTL, and invalid ext are rejected.
      const badAud = await jsonRequest(
        h.app,
        "/v1/api-keys",
        { sub, audience: "unknown:plane" },
        { headers: opHeaders(h) },
      );
      expect(badAud.status).toBe(400);
      expect(((await badAud.json()) as { error: { code: string } }).error.code).toBe(
        "invalid_audience",
      );

      const badRole = await jsonRequest(
        h.app,
        "/v1/api-keys",
        { sub, roles: ["analyst", "superadmin"] },
        { headers: opHeaders(h) },
      );
      expect(badRole.status).toBe(400);
      expect(((await badRole.json()) as { error: { code: string } }).error.code).toBe(
        "role_not_assigned",
      );

      const badTtl = await jsonRequest(
        h.app,
        "/v1/api-keys",
        { sub, expires_in_seconds: 86_401 },
        { headers: opHeaders(h) },
      );
      expect(badTtl.status).toBe(400);

      const badExt = await jsonRequest(
        h.app,
        "/v1/api-keys",
        { sub, ext: { a: { b: { c: 1 } } } },
        { headers: opHeaders(h) },
      );
      expect(badExt.status).toBe(400);

      // Mint with attenuated role subset, RFC 9068 scopes, and bounded ext.
      const mintRes = await jsonRequest(
        h.app,
        "/v1/api-keys",
        {
          sub,
          audience: "llm0:inference",
          label: "prod-secret-label-do-not-emit",
          roles: ["billing:read"],
          groups: ["tenant:acme"],
          scopes: ["inference:chat", "inference:models", "inference:chat"],
          ext: { tenant: "acme", allowed_models: ["spanish-tutor"], rpm_limit: 60 },
        },
        { headers: opHeaders(h) },
      );
      expect(mintRes.status).toBe(201);
      const minted = ApiKeyCreateResponseSchema.parse(await mintRes.json());
      expect(minted.id).toMatch(UUID_RE);
      expect(minted.roles).toEqual(["billing:read"]);
      expect(minted.groups).toEqual(["tenant:acme"]);
      expect(minted.scopes).toEqual(["inference:chat", "inference:models"]);
      expect(minted.label).toBe("prod-secret-label-do-not-emit");

      // Offline JWKS verification with strict typ + audience checks.
      const jwks = await loadJwks(h);
      const header = decodeProtectedHeader(minted.token);
      expect(header.alg).toBe("ES256");
      expect(header.typ).toBe(API_KEY_TOKEN_TYP);
      expect(header.kid).toBe(minted.signingKid);

      const { payload } = await jwtVerify(minted.token, jwks, {
        algorithms: ["ES256"],
        typ: API_KEY_TOKEN_TYP,
        issuer: h.env.API_ORIGIN,
        audience: "llm0:inference",
        requiredClaims: ["exp", "iat", "nbf", "sub", "jti"],
      });
      expect(payload.nbf).toBe(payload.iat);
      expect(payload.jti).toBe(minted.id);
      expect(payload.sub).toBe(sub);
      expect(payload.preferred_username).toBe("llm0-worker");
      expect(payload.roles).toEqual(["billing:read"]);
      expect(payload.groups).toEqual(["tenant:acme"]);
      expect(payload.scope).toBe("inference:chat inference:models");
      expect(payload.ext).toEqual({
        tenant: "acme",
        allowed_models: ["spanish-tutor"],
        rpm_limit: 60,
      });
      // Strictly omitted claims.
      for (const omitted of ["label", "nonce", "auth_time", "rid", "epoch", "email", "email_verified"]) {
        expect(payload[omitted]).toBeUndefined();
      }

      // Wrong audience rejected.
      await expect(
        jwtVerify(minted.token, jwks, {
          algorithms: ["ES256"],
          typ: API_KEY_TOKEN_TYP,
          issuer: h.env.API_ORIGIN,
          audience: "llm0:admin",
        }),
      ).rejects.toThrow();

      // Cross-token confusion: api_key+jwt rejected on account, operator, and /v1/api-keys endpoints.
      for (const path of ["/v1/inline/account/credentials", "/v1/users", "/v1/api-keys"]) {
        const res = await h.app.request(`http://test.local${path}`, {
          headers: { authorization: `Bearer ${minted.token}` },
        });
        expect(res.status, path).toBe(401);
      }

      // id_token and account_token fail strict api_key+jwt verification.
      const signingKey = (await loadSigningKey(h.db, h.env.JWKS_ENCRYPTION_KEY))!;
      const idToken = await signAssertion(signingKey, {
        iss: h.env.API_ORIGIN,
        aud: h.env.CLIENT_ID,
        sub,
        jti: uuidv7(),
        acr: "urn:headless-auth:acr:passkey",
        authRequestId: uuidv7(),
      });
      await expect(
        jwtVerify(idToken, jwks, {
          typ: API_KEY_TOKEN_TYP,
          issuer: h.env.API_ORIGIN,
          audience: "llm0:inference",
        }),
      ).rejects.toThrow();

      const accountToken = await mintAccountToken(h, { sub });
      await expect(
        jwtVerify(accountToken, jwks, {
          typ: API_KEY_TOKEN_TYP,
          issuer: h.env.API_ORIGIN,
          audience: "llm0:inference",
        }),
      ).rejects.toThrow();

      // Raw token never appears in GET endpoints or audit events.
      const fetched = ApiKeyDescriptorSchema.parse(
        await (
          await h.app.request(`http://test.local/v1/api-keys/${minted.id}`, {
            headers: opHeaders(h),
          })
        ).json(),
      );
      expect(JSON.stringify(fetched)).not.toContain(minted.token);

      const auditText = await (
        await h.app.request("http://test.local/v1/audit", { headers: opHeaders(h) })
      ).text();
      expect(auditText).toContain("api_key.created");
      expect(auditText).not.toContain(minted.token);

      // Operator/RP/token cannot call /v1/api-keys with non-operator tokens.
      for (const badAuth of [
        `Basic ${Buffer.from(`${h.env.CLIENT_ID}:${h.env.CLIENT_SECRET}`).toString("base64")}`,
        `Bearer ${idToken}`,
        `Bearer ${accountToken}`,
        `Bearer ${minted.token}`,
      ]) {
        const res = await h.app.request("http://test.local/v1/api-keys", {
          headers: { authorization: badAuth },
        });
        expect(res.status).toBe(401);
      }

      // Discovery advertises API key metadata.
      const discovery = (await (
        await h.app.request("http://test.local/.well-known/openid-configuration")
      ).json()) as {
        api_key_typ?: string;
        api_key_audiences?: string[];
        api_key_signing_alg_values_supported?: string[];
      };
      expect(discovery.api_key_typ).toBe(API_KEY_TOKEN_TYP);
      expect(discovery.api_key_audiences).toEqual(["llm0:inference", "llm0:admin"]);
      expect(discovery.api_key_signing_alg_values_supported).toEqual(["ES256"]);

      // Stats and metrics expose api_keys_active.
      const stats = StatsResponseSchema.parse(
        await (
          await h.app.request("http://test.local/v1/stats", { headers: opHeaders(h) })
        ).json(),
      );
      expect(stats.counts.api_keys_active).toBe(1);
      const metrics = await (
        await h.app.request("http://test.local/metrics", { headers: opHeaders(h) })
      ).text();
      expect(metrics).toContain("headless_auth_api_keys_active_total 1");
      const userDesc = UserDescriptorSchema.parse(
        await (
          await h.app.request(`http://test.local/v1/users/${sub}`, { headers: opHeaders(h) })
        ).json(),
      );
      expect(userDesc.kind).toBe("service");
      expect(userDesc.apiKeyCount).toBe(1);
    } finally {
      await h.db.close();
    }
  });

  it("handles revocation, suspension, GDPR erasure tombstones, pagination, and webhooks", async () => {
    const h = await createTestHarness({
      API_KEYS_ENABLED: true,
      EVENT_WEBHOOK_URL: HOOK_URL,
      EVENT_WEBHOOK_SECRET: HOOK_SECRET,
    });
    const delivered: { type: string; sub: string | null; data?: Record<string, unknown> }[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      delivered.push(JSON.parse(String(init?.body)));
      return new Response("{}", { status: 200 });
    });

    try {
      const sub1 = await createServiceUser(h, "svc-one");
      const sub2 = await createServiceUser(h, "svc-two");

      const mint = async (sub: string, label: string, ttl = 3600) => {
        const res = await jsonRequest(
          h.app,
          "/v1/api-keys",
          { sub, label, scopes: ["read"], ext: { env: "prod" }, expires_in_seconds: ttl },
          { headers: opHeaders(h) },
        );
        expect(res.status).toBe(201);
        return ApiKeyCreateResponseSchema.parse(await res.json());
      };

      const k1 = await mint(sub1, "key-1");
      const k2 = await mint(sub1, "key-2");
      const k3 = await mint(sub2, "key-3");

      // Paginate GET /v1/api-keys.
      const seenIds: string[] = [];
      let cursor: string | undefined;
      do {
        const url = `http://test.local/v1/api-keys?limit=2${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`;
        const page = ApiKeyListResponseSchema.parse(
          await (await h.app.request(url, { headers: opHeaders(h) })).json(),
        );
        seenIds.push(...page.apiKeys.map((k) => k.id));
        cursor = page.nextCursor ?? undefined;
      } while (cursor);
      expect(new Set(seenIds)).toEqual(new Set([k1.id, k2.id, k3.id]));

      // Invalid cursor returns 400.
      const badCursor = await h.app.request("http://test.local/v1/api-keys/revoked?cursor=bad!!!", {
        headers: opHeaders(h),
      });
      expect(badCursor.status).toBe(400);

      // Explicit revoke emits webhook with non-empty sub and rejects repeat revoke.
      const rev1 = await h.app.request(`http://test.local/v1/api-keys/${k1.id}`, {
        method: "DELETE",
        headers: opHeaders(h),
      });
      expect(rev1.status).toBe(200);
      const rev1Repeat = await h.app.request(`http://test.local/v1/api-keys/${k1.id}`, {
        method: "DELETE",
        headers: opHeaders(h),
      });
      expect(rev1Repeat.status).toBe(409);

      await vi.waitFor(() =>
        expect(delivered.some((e) => e.type === "api_key.revoked" && e.sub === sub1)).toBe(true),
      );
      const revokedEvent = delivered.find((e) => e.type === "api_key.revoked")!;
      expect(revokedEvent.data?.keyId).toBe(k1.id);
      expect(JSON.stringify(delivered)).not.toContain(k1.token);

      // Suspending sub1 revokes k2 immediately and blocks new mints with 409 user_suspended.
      const susp = await h.app.request(`http://test.local/v1/users/${sub1}/suspend`, {
        method: "POST",
        headers: opHeaders(h),
      });
      expect(susp.status).toBe(200);
      const mintSuspended = await jsonRequest(
        h.app,
        "/v1/api-keys",
        { sub: sub1 },
        { headers: opHeaders(h) },
      );
      expect(mintSuspended.status).toBe(409);
      expect(((await mintSuspended.json()) as { error: { code: string } }).error.code).toBe(
        "user_suspended",
      );

      // Reactivating sub1 does NOT restore k2, though new mints succeed.
      const react = await h.app.request(`http://test.local/v1/users/${sub1}/reactivate`, {
        method: "POST",
        headers: opHeaders(h),
      });
      expect(react.status).toBe(200);
      const k2AfterReact = ApiKeyDescriptorSchema.parse(
        await (
          await h.app.request(`http://test.local/v1/api-keys/${k2.id}`, {
            headers: opHeaders(h),
          })
        ).json(),
      );
      expect(k2AfterReact.status).toBe("revoked");
      const kAfterReact = await mint(sub1, "post-reactivate");
      expect(kAfterReact.status).toBe("active");

      // Erasing sub2 scrubs k3 metadata, clears user_id, keeps tombstone in /v1/api-keys/revoked.
      const erase = await h.app.request(`http://test.local/v1/users/${sub2}`, {
        method: "DELETE",
        headers: opHeaders(h),
      });
      expect(erase.status).toBe(200);

      const tombstone = await getApiKeyById(h.db, k3.id);
      expect(tombstone).toBeDefined();
      expect(tombstone!.user_id).toBeNull();
      expect(tombstone!.label).toBeNull();
      expect(tombstone!.roles).toBe("[]");
      expect(tombstone!.groups).toBe("[]");
      expect(tombstone!.scopes).toBe("[]");
      expect(tombstone!.ext).toBe("{}");
      expect(tombstone!.revoked_at).not.toBeNull();

      // Tombstone hidden from inventory & single lookup.
      const getTomb = await h.app.request(`http://test.local/v1/api-keys/${k3.id}`, {
        headers: opHeaders(h),
      });
      expect(getTomb.status).toBe(404);
      const listAfter = ApiKeyListResponseSchema.parse(
        await (
          await h.app.request("http://test.local/v1/api-keys", { headers: opHeaders(h) })
        ).json(),
      );
      expect(listAfter.apiKeys.map((k) => k.id)).not.toContain(k3.id);

      // Paginated /v1/api-keys/revoked includes explicit revoke (k1), suspend revoke (k2), and erasure tombstone (k3).
      const revokedJtis: string[] = [];
      let revCursor: string | undefined;
      do {
        const url = `http://test.local/v1/api-keys/revoked?limit=2${revCursor ? `&cursor=${encodeURIComponent(revCursor)}` : ""}`;
        const page = RevokedApiKeyListResponseSchema.parse(
          await (await h.app.request(url, { headers: opHeaders(h) })).json(),
        );
        revokedJtis.push(...page.revoked.map((r) => r.jti));
        revCursor = page.nextCursor ?? undefined;
      } while (revCursor);
      expect(new Set(revokedJtis)).toEqual(new Set([k1.id, k2.id, k3.id]));

      // Janitor deletes expired erasure tombstones immediately.
      await pruneExpired(h.db, Date.now() + 7200 * 1000);
      expect(await getApiKeyById(h.db, k3.id)).toBeUndefined();
    } finally {
      await h.db.close();
    }
  });

  it("bypasses the 15s signing cache on mint and guards JWKS key retirement", async () => {
    const h = await createTestHarness({ API_KEYS_ENABLED: true });
    try {
      const sub = await createServiceUser(h, "rot-worker");
      const mint1 = ApiKeyCreateResponseSchema.parse(
        await (
          await jsonRequest(h.app, "/v1/api-keys", { sub }, { headers: opHeaders(h) })
        ).json(),
      );
      const oldKid = mint1.signingKid;

      // Rotate JWKS key.
      const rotRes = await h.app.request("http://test.local/v1/jwks/rotate", {
        method: "POST",
        headers: opHeaders(h),
      });
      expect(rotRes.status).toBe(201);
      const { activeKid: newKid } = (await rotRes.json()) as { activeKid: string };
      expect(newKid).not.toBe(oldKid);

      // Immediately minting a new key must use newKid (never stale cache).
      const mint2 = ApiKeyCreateResponseSchema.parse(
        await (
          await jsonRequest(h.app, "/v1/api-keys", { sub }, { headers: opHeaders(h) })
        ).json(),
      );
      expect(mint2.signingKid).toBe(newKid);

      // Both tokens verify while oldKid is verifying.
      const jwksBoth = await loadJwks(h);
      await expect(
        jwtVerify(mint1.token, jwksBoth, {
          typ: API_KEY_TOKEN_TYP,
          issuer: h.env.API_ORIGIN,
          audience: `${h.env.CLIENT_ID}:api`,
        }),
      ).resolves.toBeTruthy();

      // GET /v1/jwks/keys reports activeApiKeyCount per kid.
      const keysBody = JwksKeyListResponseSchema.parse(
        await (
          await h.app.request("http://test.local/v1/jwks/keys", { headers: opHeaders(h) })
        ).json(),
      );
      expect(keysBody.keys.find((k) => k.kid === oldKid)?.activeApiKeyCount).toBe(1);
      expect(keysBody.keys.find((k) => k.kid === newKid)?.activeApiKeyCount).toBe(1);

      // Retiring oldKid refuses with 409 key_in_use.
      const retireBlocked = await h.app.request(`http://test.local/v1/jwks/keys/${oldKid}`, {
        method: "DELETE",
        headers: opHeaders(h),
      });
      expect(retireBlocked.status).toBe(409);
      expect(((await retireBlocked.json()) as { error: { code: string } }).error.code).toBe(
        "key_in_use",
      );

      // ?force=invalid returns 400.
      const badForce = await h.app.request(
        `http://test.local/v1/jwks/keys/${oldKid}?force=maybe`,
        { method: "DELETE", headers: opHeaders(h) },
      );
      expect(badForce.status).toBe(400);

      // ?force=true retires oldKid and invalidates mint1 offline.
      const retireForced = await h.app.request(
        `http://test.local/v1/jwks/keys/${oldKid}?force=true`,
        { method: "DELETE", headers: opHeaders(h) },
      );
      expect(retireForced.status).toBe(200);

      const jwksAfter = await loadJwks(h);
      await expect(
        jwtVerify(mint1.token, jwksAfter, {
          typ: API_KEY_TOKEN_TYP,
          issuer: h.env.API_ORIGIN,
          audience: `${h.env.CLIENT_ID}:api`,
        }),
      ).rejects.toThrow();
      await expect(
        jwtVerify(mint2.token, jwksAfter, {
          typ: API_KEY_TOKEN_TYP,
          issuer: h.env.API_ORIGIN,
          audience: `${h.env.CLIENT_ID}:api`,
        }),
      ).resolves.toBeTruthy();
    } finally {
      await h.db.close();
    }
  });

  it("defaults to least privilege, supports groups attenuation and inherit_*, and enforces API_KEY_MAX_PER_USER", async () => {
    const h = await createTestHarness({
      API_KEYS_ENABLED: true,
      API_KEY_MAX_PER_USER: 2,
    });
    try {
      const sub = await createServiceUser(h, "least-priv-worker");
      await jsonRequest(h.app, "/v1/roles", { name: "reader" }, { headers: opHeaders(h) });
      await jsonRequest(h.app, "/v1/roles", { name: "grp-role" }, { headers: opHeaders(h) });
      await jsonRequest(h.app, "/v1/groups", { name: "team-a" }, { headers: opHeaders(h) });
      await h.app.request("http://test.local/v1/groups/team-a/roles/grp-role", {
        method: "PUT",
        headers: opHeaders(h),
      });
      await h.app.request(`http://test.local/v1/users/${sub}/roles/reader`, {
        method: "PUT",
        headers: opHeaders(h),
      });
      await h.app.request(`http://test.local/v1/users/${sub}/groups/team-a`, {
        method: "PUT",
        headers: opHeaders(h),
      });

      const jwks = await loadJwks(h);

      // Omitting roles and groups yields empty claims (least privilege).
      const plain = ApiKeyCreateResponseSchema.parse(
        await (
          await jsonRequest(h.app, "/v1/api-keys", { sub }, { headers: opHeaders(h) })
        ).json(),
      );
      expect(plain.roles).toEqual([]);
      expect(plain.groups).toEqual([]);
      const plainVerified = await jwtVerify(plain.token, jwks, {
        typ: API_KEY_TOKEN_TYP,
        issuer: h.env.API_ORIGIN,
        audience: `${h.env.CLIENT_ID}:api`,
        requiredClaims: ["exp", "iat", "nbf", "sub", "jti"],
      });
      expect(plainVerified.payload.nbf).toBe(plainVerified.payload.iat);
      expect(plainVerified.payload.roles).toBeUndefined();
      expect(plainVerified.payload.groups).toBeUndefined();

      // Unassigned group is rejected with group_not_assigned.
      const badGroup = await jsonRequest(
        h.app,
        "/v1/api-keys",
        { sub, groups: ["team-nope"] },
        { headers: opHeaders(h) },
      );
      expect(badGroup.status).toBe(400);
      expect(((await badGroup.json()) as { error: { code: string } }).error.code).toBe(
        "group_not_assigned",
      );

      // Mutual exclusion between explicit lists and inherit_* flags.
      for (const payload of [
        { sub, roles: ["reader"], inherit_roles: true },
        { sub, groups: ["team-a"], inherit_groups: true },
      ]) {
        const res = await jsonRequest(h.app, "/v1/api-keys", payload, { headers: opHeaders(h) });
        expect(res.status).toBe(400);
      }

      // inherit_roles + inherit_groups opt in to full effective snapshot.
      const full = ApiKeyCreateResponseSchema.parse(
        await (
          await jsonRequest(
            h.app,
            "/v1/api-keys",
            { sub, inherit_roles: true, inherit_groups: true },
            { headers: opHeaders(h) },
          )
        ).json(),
      );
      expect(full.roles).toEqual(["grp-role", "reader"]);
      expect(full.groups).toEqual(["team-a"]);

      // Cap of 2 active keys enforced.
      const overCap = await jsonRequest(h.app, "/v1/api-keys", { sub }, { headers: opHeaders(h) });
      expect(overCap.status).toBe(409);
      expect(((await overCap.json()) as { error: { code: string } }).error.code).toBe(
        "api_key_limit_reached",
      );

      // Revoking one frees a slot.
      const rev = await h.app.request(`http://test.local/v1/api-keys/${plain.id}`, {
        method: "DELETE",
        headers: opHeaders(h),
      });
      expect(rev.status).toBe(200);
      const retry = await jsonRequest(h.app, "/v1/api-keys", { sub }, { headers: opHeaders(h) });
      expect(retry.status).toBe(201);
    } finally {
      await h.db.close();
    }
  });

  it("surgically auto-revokes API keys on RBAC removal across all 5 delete routes and supports bulk kill-switch", async () => {
    const h = await createTestHarness({
      API_KEYS_ENABLED: true,
      EVENT_WEBHOOK_URL: HOOK_URL,
      EVENT_WEBHOOK_SECRET: HOOK_SECRET,
    });
    const delivered: { type: string; sub: string | null; data?: Record<string, unknown> }[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      delivered.push(JSON.parse(String(init?.body)));
      return new Response("{}", { status: 200 });
    });

    try {
      const sub1 = await createServiceUser(h, "rbac-svc-1");
      const sub2 = await createServiceUser(h, "rbac-svc-2");

      for (const r of ["r_direct", "r_a_inh", "r_b_inh", "r_del", "r_gdel_inh"]) {
        await jsonRequest(h.app, "/v1/roles", { name: r }, { headers: opHeaders(h) });
      }
      for (const g of ["grp_a", "grp_b", "grp_del"]) {
        await jsonRequest(h.app, "/v1/groups", { name: g }, { headers: opHeaders(h) });
      }
      await h.app.request("http://test.local/v1/groups/grp_a/roles/r_a_inh", {
        method: "PUT",
        headers: opHeaders(h),
      });
      await h.app.request("http://test.local/v1/groups/grp_b/roles/r_b_inh", {
        method: "PUT",
        headers: opHeaders(h),
      });
      await h.app.request("http://test.local/v1/groups/grp_del/roles/r_gdel_inh", {
        method: "PUT",
        headers: opHeaders(h),
      });
      for (const r of ["r_direct", "r_del"]) {
        await h.app.request(`http://test.local/v1/users/${sub1}/roles/${r}`, {
          method: "PUT",
          headers: opHeaders(h),
        });
      }
      for (const g of ["grp_a", "grp_b", "grp_del"]) {
        await h.app.request(`http://test.local/v1/users/${sub1}/groups/${g}`, {
          method: "PUT",
          headers: opHeaders(h),
        });
      }
      await h.app.request(`http://test.local/v1/users/${sub2}/groups/grp_b`, {
        method: "PUT",
        headers: opHeaders(h),
      });

      const mint = async (sub: string, body: Record<string, unknown>) => {
        const res = await jsonRequest(h.app, "/v1/api-keys", { sub, ...body }, { headers: opHeaders(h) });
        expect(res.status).toBe(201);
        return ApiKeyCreateResponseSchema.parse(await res.json());
      };
      const statusOf = async (id: string) =>
        ApiKeyDescriptorSchema.parse(
          await (
            await h.app.request(`http://test.local/v1/api-keys/${id}`, { headers: opHeaders(h) })
          ).json(),
        ).status;

      const kPlain = await mint(sub1, {});
      const kDirect = await mint(sub1, { roles: ["r_direct"] });
      const kGrpA = await mint(sub1, { groups: ["grp_a"] });
      const kInhA = await mint(sub1, { roles: ["r_a_inh"] });
      const kInhB1 = await mint(sub1, { roles: ["r_b_inh"] });
      const kInhB2 = await mint(sub2, { roles: ["r_b_inh"] });
      const kGrpB1 = await mint(sub1, { groups: ["grp_b"] });
      const kDelRole = await mint(sub1, { roles: ["r_del"] });
      const kDelGrp = await mint(sub1, { groups: ["grp_del"] });
      const kDelGrpInh = await mint(sub1, { roles: ["r_gdel_inh"] });

      // 1. DELETE /v1/users/:sub/roles/:name
      expect(
        (
          await h.app.request(`http://test.local/v1/users/${sub1}/roles/r_direct`, {
            method: "DELETE",
            headers: opHeaders(h),
          })
        ).status,
      ).toBe(200);
      expect(await statusOf(kDirect.id)).toBe("revoked");
      expect(await statusOf(kPlain.id)).toBe("active");

      // 2. DELETE /v1/users/:sub/groups/:name
      expect(
        (
          await h.app.request(`http://test.local/v1/users/${sub1}/groups/grp_a`, {
            method: "DELETE",
            headers: opHeaders(h),
          })
        ).status,
      ).toBe(200);
      expect(await statusOf(kGrpA.id)).toBe("revoked");
      expect(await statusOf(kInhA.id)).toBe("revoked");
      expect(await statusOf(kGrpB1.id)).toBe("active");

      // 3. DELETE /v1/groups/:name/roles/:role
      expect(
        (
          await h.app.request("http://test.local/v1/groups/grp_b/roles/r_b_inh", {
            method: "DELETE",
            headers: opHeaders(h),
          })
        ).status,
      ).toBe(200);
      expect(await statusOf(kInhB1.id)).toBe("revoked");
      expect(await statusOf(kInhB2.id)).toBe("revoked");
      expect(await statusOf(kGrpB1.id)).toBe("active");

      // 4. DELETE /v1/roles/:name
      expect(
        (
          await h.app.request("http://test.local/v1/roles/r_del", {
            method: "DELETE",
            headers: opHeaders(h),
          })
        ).status,
      ).toBe(200);
      expect(await statusOf(kDelRole.id)).toBe("revoked");
      expect(await statusOf(kPlain.id)).toBe("active");

      // 5. DELETE /v1/groups/:name
      expect(
        (
          await h.app.request("http://test.local/v1/groups/grp_del", {
            method: "DELETE",
            headers: opHeaders(h),
          })
        ).status,
      ).toBe(200);
      expect(await statusOf(kDelGrp.id)).toBe("revoked");
      expect(await statusOf(kDelGrpInh.id)).toBe("revoked");
      expect(await statusOf(kPlain.id)).toBe("active");

      // Verify webhooks carry reason: "rbac_changed" and revoked feed includes all 8.
      await vi.waitFor(() =>
        expect(
          delivered.filter(
            (e) => e.type === "api_key.revoked" && e.data?.reason === "rbac_changed",
          ).length,
        ).toBe(8),
      );
      const revFeed = RevokedApiKeyListResponseSchema.parse(
        await (
          await h.app.request("http://test.local/v1/api-keys/revoked", { headers: opHeaders(h) })
        ).json(),
      );
      expect(new Set(revFeed.revoked.map((r) => r.jti))).toEqual(
        new Set([
          kDirect.id,
          kGrpA.id,
          kInhA.id,
          kInhB1.id,
          kInhB2.id,
          kDelRole.id,
          kDelGrp.id,
          kDelGrpInh.id,
        ]),
      );

      // Bulk kill-switch revokes only sub1's remaining active keys (kPlain, kGrpB1).
      const sub2Extra = await mint(sub2, {});
      const killRes = await h.app.request(`http://test.local/v1/users/${sub1}/api-keys`, {
        method: "DELETE",
        headers: opHeaders(h),
      });
      expect(killRes.status).toBe(200);
      expect((await killRes.json()) as { revoked: number }).toMatchObject({ ok: true, revoked: 2 });
      expect(await statusOf(kPlain.id)).toBe("revoked");
      expect(await statusOf(kGrpB1.id)).toBe("revoked");
      expect(await statusOf(sub2Extra.id)).toBe("active");
    } finally {
      await h.db.close();
    }
  });

  it("rotates API keys with overlap or revoke_old at cap, guards stale RBAC, and reports expiry warnings", async () => {
    const h = await createTestHarness({
      API_KEYS_ENABLED: true,
      API_KEY_MAX_PER_USER: 2,
      API_KEY_MAX_TTL_SECONDS: 30 * 24 * 60 * 60,
    });
    try {
      const sub = await createServiceUser(h, "rotate-svc");
      await jsonRequest(h.app, "/v1/roles", { name: "reader" }, { headers: opHeaders(h) });
      await jsonRequest(h.app, "/v1/groups", { name: "team" }, { headers: opHeaders(h) });
      await h.app.request(`http://test.local/v1/users/${sub}/roles/reader`, {
        method: "PUT",
        headers: opHeaders(h),
      });
      await h.app.request(`http://test.local/v1/users/${sub}/groups/team`, {
        method: "PUT",
        headers: opHeaders(h),
      });

      const k1 = ApiKeyCreateResponseSchema.parse(
        await (
          await jsonRequest(
            h.app,
            "/v1/api-keys",
            {
              sub,
              label: "k1",
              roles: ["reader"],
              groups: ["team"],
              scopes: ["read"],
              ext: { env: "prod" },
              expires_in_seconds: 3_600,
            },
            { headers: opHeaders(h) },
          )
        ).json(),
      );
      const k2 = ApiKeyCreateResponseSchema.parse(
        await (
          await jsonRequest(
            h.app,
            "/v1/api-keys",
            { sub, label: "k2", expires_in_seconds: 15 * 24 * 60 * 60 },
            { headers: opHeaders(h) },
          )
        ).json(),
      );

      // Overlap rotation hits cap.
      const overlapAtCap = await jsonRequest(
        h.app,
        `/v1/api-keys/${k1.id}/rotate`,
        {},
        { headers: opHeaders(h) },
      );
      expect(overlapAtCap.status).toBe(409);
      expect(((await overlapAtCap.json()) as { error: { code: string } }).error.code).toBe(
        "api_key_limit_reached",
      );

      // revoke_old: true succeeds even at cap and preserves attributes.
      const rotSwapRes = await jsonRequest(
        h.app,
        `/v1/api-keys/${k1.id}/rotate`,
        { revoke_old: true, expires_in_seconds: 7_200 },
        { headers: opHeaders(h) },
      );
      expect(rotSwapRes.status).toBe(201);
      const rotSwap = ApiKeyRotateResponseSchema.parse(await rotSwapRes.json());
      expect(rotSwap.previousKey.id).toBe(k1.id);
      expect(rotSwap.previousKey.status).toBe("revoked");
      expect(rotSwap.key.roles).toEqual(["reader"]);
      expect(rotSwap.key.groups).toEqual(["team"]);
      expect(rotSwap.key.scopes).toEqual(["read"]);
      expect(rotSwap.key.ext).toEqual({ env: "prod" });
      expect(rotSwap.key.label).toBe("k1");

      // Rotating a revoked key returns 409; non-UUID returns 404.
      expect(
        (
          await jsonRequest(h.app, `/v1/api-keys/${k1.id}/rotate`, {}, { headers: opHeaders(h) })
        ).status,
      ).toBe(409);
      expect(
        (
          await jsonRequest(h.app, "/v1/api-keys/not-a-uuid/rotate", {}, { headers: opHeaders(h) })
        ).status,
      ).toBe(404);

      // expiring_within_seconds filter + stats + metrics gauge.
      const expiring = ApiKeyListResponseSchema.parse(
        await (
          await h.app.request("http://test.local/v1/api-keys?expiring_within_seconds=10800", {
            headers: opHeaders(h),
          })
        ).json(),
      );
      expect(expiring.apiKeys.map((k) => k.id)).toEqual([rotSwap.key.id]);
      const stats = StatsResponseSchema.parse(
        await (
          await h.app.request("http://test.local/v1/stats", { headers: opHeaders(h) })
        ).json(),
      );
      expect(stats.counts.api_keys_expiring_7d).toBe(1);
      const metrics = await (
        await h.app.request("http://test.local/metrics", { headers: opHeaders(h) })
      ).text();
      expect(metrics).toContain("headless_auth_api_keys_expiring_7d_total 1");

      // Revoke k2 and verify overlap rotation works under cap.
      await h.app.request(`http://test.local/v1/api-keys/${k2.id}`, {
        method: "DELETE",
        headers: opHeaders(h),
      });
      const overlapRes = await jsonRequest(
        h.app,
        `/v1/api-keys/${rotSwap.key.id}/rotate`,
        { label: "k1-next" },
        { headers: opHeaders(h) },
      );
      expect(overlapRes.status).toBe(201);
      const overlap = ApiKeyRotateResponseSchema.parse(await overlapRes.json());
      expect(overlap.previousKey.status).toBe("active");
      expect(overlap.key.label).toBe("k1-next");

      // Defensive stale-RBAC check during rotate.
      await h.db.run(
        "UPDATE api_keys SET roles = ? WHERE id = ?",
        JSON.stringify(["ghost-role"]),
        overlap.key.id,
      );
      const staleRole = await jsonRequest(
        h.app,
        `/v1/api-keys/${overlap.key.id}/rotate`,
        {},
        { headers: opHeaders(h) },
      );
      expect(staleRole.status).toBe(400);
      expect(((await staleRole.json()) as { error: { code: string } }).error.code).toBe(
        "role_not_assigned",
      );

      await h.db.run(
        "UPDATE api_keys SET roles = '[]', groups = ? WHERE id = ?",
        JSON.stringify(["ghost-group"]),
        overlap.key.id,
      );
      const staleGroup = await jsonRequest(
        h.app,
        `/v1/api-keys/${overlap.key.id}/rotate`,
        {},
        { headers: opHeaders(h) },
      );
      expect(staleGroup.status).toBe(400);
      expect(((await staleGroup.json()) as { error: { code: string } }).error.code).toBe(
        "group_not_assigned",
      );
    } finally {
      await h.db.close();
    }
  });

  it("supports opt-in self-service human API keys behind account_token, MFA, and strong sign-in checks", async () => {
    // 1. Feature gate when API_KEY_SELF_SERVICE_ENABLED is false.
    const hOff = await createTestHarness({
      API_KEYS_ENABLED: true,
      API_KEY_SELF_SERVICE_ENABLED: false,
    });
    try {
      const userId = uuidv7();
      const sub = pairwiseSubForUser(hOff, userId);
      await insertUser(hOff.db, { id: userId, pairwiseSub: sub, kind: "human", username: "alice" });
      const tok = await mintAccountToken(hOff, { sub });
      for (const [method, path] of [
        ["GET", "/v1/inline/account/api-keys"],
        ["POST", "/v1/inline/account/api-keys"],
        ["DELETE", "/v1/inline/account/api-keys/00000000-0000-0000-0000-000000000000"],
      ] as const) {
        const unauth = await hOff.app.request(`http://test.local${path}`, { method });
        expect(unauth.status).toBe(401);
        const disabled = await hOff.app.request(`http://test.local${path}`, {
          method,
          headers: {
            authorization: `Bearer ${tok}`,
            ...(method === "POST" ? { "content-type": "application/json" } : {}),
          },
          ...(method === "POST" ? { body: JSON.stringify({}) } : {}),
        });
        expect(disabled.status).toBe(404);
        expect(((await disabled.json()) as { error: { code: string } }).error.code).toBe(
          "feature_disabled",
        );
      }
    } finally {
      await hOff.db.close();
    }

    // 2. Full self-service lifecycle.
    const h = await createTestHarness({
      API_KEYS_ENABLED: true,
      API_KEY_AUDIENCES: "app:user",
      API_KEY_SELF_SERVICE_ENABLED: true,
      API_KEY_SELF_SERVICE_AUDIENCE: "app:user",
      API_KEY_SELF_SERVICE_MAX_TTL_SECONDS: 7_200,
    });
    try {
      const discovery = (await (
        await h.app.request("http://test.local/.well-known/openid-configuration")
      ).json()) as { api_key_self_service_enabled?: boolean };
      expect(discovery.api_key_self_service_enabled).toBe(true);

      const aliceId = uuidv7();
      const aliceSub = pairwiseSubForUser(h, aliceId);
      await insertUser(h.db, { id: aliceId, pairwiseSub: aliceSub, kind: "human", username: "alice" });
      const bobId = uuidv7();
      const bobSub = pairwiseSubForUser(h, bobId);
      await insertUser(h.db, { id: bobId, pairwiseSub: bobSub, kind: "human", username: "bob" });

      await jsonRequest(h.app, "/v1/groups", { name: "team" }, { headers: opHeaders(h) });
      await h.app.request(`http://test.local/v1/users/${aliceSub}/groups/team`, {
        method: "PUT",
        headers: opHeaders(h),
      });

      const aliceTok = await mintAccountToken(h, { sub: aliceSub });
      const bobTok = await mintAccountToken(h, { sub: bobSub });

      // Forbidden fields rejected with 400.
      for (const badBody of [
        { sub: bobSub },
        { audience: "admin:all" },
        { scopes: ["write:all"] },
        { ext: { plan: "enterprise" } },
        { expires_in_seconds: 7_201 },
      ]) {
        const res = await jsonRequest(h.app, "/v1/inline/account/api-keys", badBody, {
          headers: { authorization: `Bearer ${aliceTok}` },
        });
        expect(res.status, JSON.stringify(badBody)).toBe(400);
      }

      // Alice mints with explicit group attenuation.
      const mintRes = await jsonRequest(
        h.app,
        "/v1/inline/account/api-keys",
        { label: "laptop-cli", groups: ["team"], expires_in_seconds: 3_600 },
        { headers: { authorization: `Bearer ${aliceTok}` } },
      );
      expect(mintRes.status).toBe(201);
      const created = ApiKeyCreateResponseSchema.parse(await mintRes.json());
      expect(created.audience).toBe("app:user");
      expect(created.roles).toEqual([]);
      expect(created.groups).toEqual(["team"]);
      expect(created.scopes).toEqual([]);
      expect(created.ext).toEqual({});

      const jwks = await loadJwks(h);
      const verified = await jwtVerify(created.token, jwks, {
        typ: API_KEY_TOKEN_TYP,
        issuer: h.env.API_ORIGIN,
        audience: "app:user",
        requiredClaims: ["exp", "iat", "nbf", "sub", "jti"],
      });
      expect(verified.payload.nbf).toBe(verified.payload.iat);
      expect(verified.payload.groups).toEqual(["team"]);
      expect(verified.payload.scope).toBeUndefined();
      expect(verified.payload.ext).toBeUndefined();

      // Cross-user isolation: Bob cannot list or delete Alice's key.
      const bobList = ApiKeyListResponseSchema.parse(
        await (
          await h.app.request("http://test.local/v1/inline/account/api-keys", {
            headers: { authorization: `Bearer ${bobTok}` },
          })
        ).json(),
      );
      expect(bobList.apiKeys).toEqual([]);
      expect(
        (
          await h.app.request(`http://test.local/v1/inline/account/api-keys/${created.id}`, {
            method: "DELETE",
            headers: { authorization: `Bearer ${bobTok}` },
          })
        ).status,
      ).toBe(404);
      expect(
        (
          await h.app.request("http://test.local/v1/inline/account/api-keys/not-a-uuid", {
            method: "DELETE",
            headers: { authorization: `Bearer ${aliceTok}` },
          })
        ).status,
      ).toBe(404);

      // Strong sign-in check: password-only token refused when passkey exists.
      await insertCredential(h.db, {
        id: uuidv7(),
        userId: aliceId,
        credentialId: "cred-alice-1",
        publicKey: new Uint8Array([1, 2, 3]),
        counter: 0,
      });
      const alicePwdTok = await mintAccountToken(h, {
        sub: aliceSub,
        acr: ACR_PASSWORD,
        amr: ["pwd"],
      });
      const weakMint = await jsonRequest(
        h.app,
        "/v1/inline/account/api-keys",
        { label: "weak" },
        { headers: { authorization: `Bearer ${alicePwdTok}` } },
      );
      expect(weakMint.status).toBe(403);
      expect(((await weakMint.json()) as { error: { code: string } }).error.code).toBe(
        "reauth_required",
      );

      // MFA check: password-only token refused when TOTP is confirmed; pwd+mfa succeeds.
      const aliceUser = await getUserByPairwiseSub(h.db, aliceSub);
      expect(aliceUser).toBeDefined();
      const bobTotpSecret = sealSecret(newTotpSecret(), h.env.JWKS_ENCRYPTION_KEY);
      await upsertPendingTotpCredential(h.db, { userId: bobId, secret: bobTotpSecret });
      await confirmTotpCredential(h.db, bobId, bobTotpSecret, 1);
      const bobPwdTok = await mintAccountToken(h, {
        sub: bobSub,
        acr: ACR_PASSWORD,
        amr: ["pwd"],
      });
      const noMfa = await jsonRequest(
        h.app,
        "/v1/inline/account/api-keys",
        { label: "no-mfa" },
        { headers: { authorization: `Bearer ${bobPwdTok}` } },
      );
      expect(noMfa.status).toBe(403);
      expect(((await noMfa.json()) as { error: { code: string } }).error.code).toBe(
        "reauth_required",
      );

      const bobMfaTok = await mintAccountToken(h, {
        sub: bobSub,
        acr: ACR_PASSWORD,
        amr: ["pwd", "mfa"],
      });
      const withMfa = await jsonRequest(
        h.app,
        "/v1/inline/account/api-keys",
        { label: "with-mfa" },
        { headers: { authorization: `Bearer ${bobMfaTok}` } },
      );
      expect(withMfa.status).toBe(201);

      // Alice deletes her own key.
      const delOwn = await h.app.request(
        `http://test.local/v1/inline/account/api-keys/${created.id}`,
        { method: "DELETE", headers: { authorization: `Bearer ${aliceTok}` } },
      );
      expect(delOwn.status).toBe(200);
    } finally {
      await h.db.close();
    }
  });

  it("enforces self-service default TTL, scope allowlist, origin filtering, and rotation re-validation", async () => {
    const h = await createTestHarness({
      API_KEYS_ENABLED: true,
      API_KEY_AUDIENCES: "app:user,app:old",
      API_KEY_SELF_SERVICE_ENABLED: true,
      API_KEY_SELF_SERVICE_AUDIENCE: "app:user",
      API_KEY_SELF_SERVICE_MAX_TTL_SECONDS: 90 * 24 * 60 * 60,
      API_KEY_SELF_SERVICE_SCOPES: "read:items,write:items",
    });
    try {
      const discovery = (await (
        await h.app.request("http://test.local/.well-known/openid-configuration")
      ).json()) as { api_key_self_service_scopes?: string[] };
      expect(discovery.api_key_self_service_scopes).toEqual(["read:items", "write:items"]);

      const userId = uuidv7();
      const sub = pairwiseSubForUser(h, userId);
      await insertUser(h.db, { id: userId, pairwiseSub: sub, kind: "human", username: "carol" });
      const tok = await mintAccountToken(h, { sub });

      // Default TTL stays 7 days even when max TTL is 90 days.
      const before = Math.floor(Date.now() / 1000);
      const selfRes = await jsonRequest(
        h.app,
        "/v1/inline/account/api-keys",
        { label: "self-scoped", scopes: ["read:items"] },
        { headers: { authorization: `Bearer ${tok}` } },
      );
      expect(selfRes.status).toBe(201);
      const selfKey = ApiKeyCreateResponseSchema.parse(await selfRes.json());
      expect(selfKey.origin).toBe("self_service");
      expect(selfKey.scopes).toEqual(["read:items"]);
      const ttl = Math.round(selfKey.expiresAt / 1000) - before;
      expect(ttl).toBeGreaterThanOrEqual(7 * 24 * 60 * 60 - 5);
      expect(ttl).toBeLessThanOrEqual(7 * 24 * 60 * 60 + 5);

      // Disallowed scope returns 400 invalid_scope.
      const badScope = await jsonRequest(
        h.app,
        "/v1/inline/account/api-keys",
        { label: "nope", scopes: ["admin:all"] },
        { headers: { authorization: `Bearer ${tok}` } },
      );
      expect(badScope.status).toBe(400);
      expect(((await badScope.json()) as { error: { code: string } }).error.code).toBe(
        "invalid_scope",
      );

      // Operator key carries origin: "operator"; ?origin= filters cleanly.
      const opRes = await jsonRequest(
        h.app,
        "/v1/api-keys",
        { sub, audience: "app:old", label: "op-key" },
        { headers: opHeaders(h) },
      );
      expect(opRes.status).toBe(201);
      const opKey = ApiKeyCreateResponseSchema.parse(await opRes.json());
      expect(opKey.origin).toBe("operator");

      const selfList = ApiKeyListResponseSchema.parse(
        await (
          await h.app.request("http://test.local/v1/api-keys?origin=self_service", {
            headers: opHeaders(h),
          })
        ).json(),
      );
      expect(selfList.apiKeys.map((k) => k.id)).toEqual([selfKey.id]);

      const opList = ApiKeyListResponseSchema.parse(
        await (
          await h.app.request("http://test.local/v1/api-keys?origin=operator", {
            headers: opHeaders(h),
          })
        ).json(),
      );
      expect(opList.apiKeys.map((k) => k.id)).toEqual([opKey.id]);

      // Rotation preserves origin.
      const rotSelf = ApiKeyRotateResponseSchema.parse(
        await (
          await jsonRequest(
            h.app,
            `/v1/api-keys/${selfKey.id}/rotate`,
            {},
            { headers: opHeaders(h) },
          )
        ).json(),
      );
      expect(rotSelf.key.origin).toBe("self_service");

      // Rotation re-validates audience against current API_KEY_AUDIENCES.
      (h.env as { API_KEY_AUDIENCES: string }).API_KEY_AUDIENCES = "app:user";
      const removedAud = await jsonRequest(
        h.app,
        `/v1/api-keys/${opKey.id}/rotate`,
        {},
        { headers: opHeaders(h) },
      );
      expect(removedAud.status).toBe(400);
      expect(((await removedAud.json()) as { error: { code: string } }).error.code).toBe(
        "invalid_audience",
      );

      // Rotation re-validates stored scopes/ext schema.
      await h.db.run(
        "UPDATE api_keys SET scopes = ? WHERE id = ?",
        JSON.stringify(["INVALID SCOPE!"]),
        selfKey.id,
      );
      const badStoredScope = await jsonRequest(
        h.app,
        `/v1/api-keys/${selfKey.id}/rotate`,
        {},
        { headers: opHeaders(h) },
      );
      expect(badStoredScope.status).toBe(400);
    } finally {
      await h.db.close();
    }
  });
});
