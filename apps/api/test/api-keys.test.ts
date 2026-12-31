import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, type JSONWebKeySet } from "jose";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ApiKeyCreateResponseSchema,
  ApiKeyDescriptorSchema,
  ApiKeyListResponseSchema,
  JwksKeyListResponseSchema,
  RevokedApiKeyListResponseSchema,
  StatsResponseSchema,
  UserDescriptorSchema,
  UserListResponseSchema,
} from "@headless-auth/contracts";
import { API_KEY_TOKEN_TYP, signAssertion, uuidv7 } from "@headless-auth/crypto";
import {
  getApiKeyById,
  insertUser,
  pruneExpired,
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
          scopes: ["inference:chat", "inference:models", "inference:chat"],
          ext: { tenant: "acme", allowed_models: ["spanish-tutor"], rpm_limit: 60 },
        },
        { headers: opHeaders(h) },
      );
      expect(mintRes.status).toBe(201);
      const minted = ApiKeyCreateResponseSchema.parse(await mintRes.json());
      expect(minted.id).toMatch(UUID_RE);
      expect(minted.roles).toEqual(["billing:read"]);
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
        requiredClaims: ["exp", "iat", "sub", "jti"],
      });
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
});
