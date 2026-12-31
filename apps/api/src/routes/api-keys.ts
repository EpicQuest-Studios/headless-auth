import { Hono } from "hono";
import { z } from "zod";
import { parseApiKeyAudiences } from "@headless-auth/config";
import {
  ApiKeyCreateRequestSchema,
  ApiKeyExtSchema,
  ApiKeyRotateRequestSchema,
  ApiKeyScopeSchema,
} from "@headless-auth/contracts";
import {
  getApiKeyById,
  getUserById,
  listEffectiveRolesForUser,
  listGroupsForUser,
  queryApiKeys,
  queryRevokedActiveApiKeys,
  revokeActiveApiKeysForUser,
  revokeApiKey,
} from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import {
  API_KEY_UUID_RE,
  apiKeyDescriptor,
  mintApiKeyInTx,
  parseJsonObject,
  parseJsonStringArray,
} from "../lib/api-key-lifecycle.js";
import { audit, reqMeta } from "../lib/audit.js";
import { ensureSigningKey } from "../lib/jwks.js";
import { kickOutboxes } from "../lib/kick-outboxes.js";
import { cursorQueryParam, limitQueryParam, orderQueryParam } from "../lib/list-query.js";
import { authenticateOperator } from "../lib/operator-auth.js";
import { abortTx, lockUser, transact } from "../lib/tx.js";
import { pairwiseSubForUser, resolveUserBySub } from "../lib/user-resolution.js";

const err = (code: string, message: string) => ({
  error: { code, message },
  error_description: message,
});

const ApiKeyListQuerySchema = z.object({
  limit: limitQueryParam,
  cursor: cursorQueryParam,
  sort: z.enum(["created_at", "expires_at"]).optional(),
  order: orderQueryParam,
  sub: z.string().min(1).max(256).optional(),
  status: z.enum(["active", "expired", "revoked"]).optional(),
  audience: z.string().min(1).max(256).optional(),
  origin: z.enum(["operator", "self_service"]).optional(),
  signing_kid: z.string().min(1).max(256).optional(),
  expiring_within_seconds: z.coerce.number().int().min(1).max(31_536_000).optional(),
});

const RevokedApiKeyListQuerySchema = z.object({
  limit: limitQueryParam,
  cursor: cursorQueryParam,
  order: orderQueryParam,
  since: z.coerce.number().int().nonnegative().optional(),
  audience: z.string().min(1).max(256).optional(),
});

function mintErrorResponse(error: string) {
  if (error === "not_found") return { status: 404 as const, body: err("not_found", "user not found") };
  if (error === "user_suspended") {
    return {
      status: 409 as const,
      body: err("user_suspended", "cannot mint an API key for a suspended user"),
    };
  }
  if (error === "api_key_limit_reached") {
    return {
      status: 409 as const,
      body: err("api_key_limit_reached", "user has reached the maximum number of active API keys"),
    };
  }
  if (error === "role_not_assigned") {
    return {
      status: 400 as const,
      body: err("role_not_assigned", "requested roles must be assigned to the user"),
    };
  }
  if (error === "group_not_assigned") {
    return {
      status: 400 as const,
      body: err("group_not_assigned", "requested groups must be assigned to the user"),
    };
  }
  if (error === "invalid_audience") {
    return {
      status: 400 as const,
      body: err("invalid_audience", "audience is not in API_KEY_AUDIENCES"),
    };
  }
  if (error === "bad_request") {
    return {
      status: 400 as const,
      body: err("bad_request", "API key scopes or ext no longer satisfy current policy"),
    };
  }
  return null;
}

/**
 * Operator-authenticated stateless API key management surface.
 * Raw ES256 `api_key+jwt` tokens are returned exactly once on creation or
 * rotation and are never stored, logged, or echoed by any other endpoint or event.
 */
export function apiKeyRoutes(deps: AppDeps) {
  const app = new Hono();

  const authorizeAndCheckEnabled = (c: Parameters<typeof authenticateOperator>[0]) => {
    if (!authenticateOperator(c, deps).authorized) {
      return { status: 401 as const, body: err("unauthorized", "invalid operator token") };
    }
    if (!deps.env.API_KEYS_ENABLED) {
      return { status: 404 as const, body: err("feature_disabled", "API keys are disabled") };
    }
    return null;
  };

  app.post("/v1/api-keys", async (c) => {
    const gate = authorizeAndCheckEnabled(c);
    if (gate) return c.json(gate.body, gate.status);

    const body = ApiKeyCreateRequestSchema.parse(await c.req.json());
    const ttlSeconds = body.expires_in_seconds ?? deps.env.API_KEY_DEFAULT_TTL_SECONDS;
    if (ttlSeconds > deps.env.API_KEY_MAX_TTL_SECONDS) {
      return c.json(
        err(
          "bad_request",
          `expires_in_seconds exceeds configured maximum of ${deps.env.API_KEY_MAX_TTL_SECONDS}`,
        ),
        400,
      );
    }

    const allowedAudiences = parseApiKeyAudiences(deps.env.API_KEY_AUDIENCES, deps.env.CLIENT_ID);
    const audience = body.audience ?? allowedAudiences[0]!;
    if (!allowedAudiences.includes(audience)) {
      return c.json(err("invalid_audience", "audience is not in API_KEY_AUDIENCES"), 400);
    }

    const user = await resolveUserBySub(deps, body.sub);
    if (!user) return c.json(err("not_found", "user not found"), 404);

    const meta = reqMeta(c, deps.env);
    const attemptMint = () =>
      transact(deps.db, async (tx) => {
        await lockUser(tx, user.id);
        const fresh = await getUserById(tx, user.id);
        if (!fresh) abortTx("not_found");
        if (fresh.status !== "active") abortTx("user_suspended");
        return mintApiKeyInTx(deps, tx, {
          user: fresh,
          audience,
          label: body.label,
          roles: body.roles,
          groups: body.groups,
          inheritRoles: body.inherit_roles,
          inheritGroups: body.inherit_groups,
          scopes: body.scopes,
          ext: body.ext,
          ttlSeconds,
          actor: "operator",
          meta,
        });
      });

    let result = await attemptMint();
    if ("error" in result && result.error === "no_signing_key") {
      await ensureSigningKey(deps.db, deps.env.JWKS_ENCRYPTION_KEY);
      result = await attemptMint();
    }

    if ("error" in result) {
      const mapped = mintErrorResponse(result.error);
      if (mapped) return c.json(mapped.body, mapped.status);
      throw new Error(`unexpected API key mint failure: ${result.error}`);
    }

    kickOutboxes(deps);
    return c.json(
      { ...result.descriptor, token: result.token, token_type: "Bearer" as const },
      201,
    );
  });

  app.get("/v1/api-keys", async (c) => {
    const gate = authorizeAndCheckEnabled(c);
    if (gate) return c.json(gate.body, gate.status);

    const query = ApiKeyListQuerySchema.parse({
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
      sort: c.req.query("sort"),
      order: c.req.query("order"),
      sub: c.req.query("sub"),
      status: c.req.query("status"),
      audience: c.req.query("audience"),
      origin: c.req.query("origin"),
      signing_kid: c.req.query("signing_kid"),
      expiring_within_seconds: c.req.query("expiring_within_seconds"),
    });

    let userId: string | undefined;
    if (query.sub !== undefined) {
      const user = await resolveUserBySub(deps, query.sub);
      if (!user) return c.json({ apiKeys: [], nextCursor: null });
      userId = user.id;
    }

    const page = await queryApiKeys(deps.db, {
      limit: query.limit,
      cursor: query.cursor,
      sort: query.sort,
      order: query.order,
      userId,
      status: query.status,
      audience: query.audience,
      origin: query.origin,
      signingKid: query.signing_kid,
      expiringWithinSeconds: query.expiring_within_seconds,
    });
    const at = Date.now();
    return c.json({
      apiKeys: page.rows.map((row) => apiKeyDescriptor(deps, row, at)),
      nextCursor: page.nextCursor,
    });
  });

  // Registered before /v1/api-keys/:id so "revoked" is never captured as an id.
  app.get("/v1/api-keys/revoked", async (c) => {
    const gate = authorizeAndCheckEnabled(c);
    if (gate) return c.json(gate.body, gate.status);

    const query = RevokedApiKeyListQuerySchema.parse({
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
      order: c.req.query("order"),
      since: c.req.query("since"),
      audience: c.req.query("audience"),
    });
    const page = await queryRevokedActiveApiKeys(deps.db, query);
    return c.json({
      revoked: page.rows.map((row) => ({
        jti: row.id,
        audience: row.audience,
        expiresAt: row.expires_at,
        revokedAt: row.revoked_at,
      })),
      nextCursor: page.nextCursor,
    });
  });

  app.get("/v1/api-keys/:id", async (c) => {
    const gate = authorizeAndCheckEnabled(c);
    if (gate) return c.json(gate.body, gate.status);

    const id = c.req.param("id");
    if (!API_KEY_UUID_RE.test(id)) {
      return c.json(err("not_found", "API key not found"), 404);
    }
    const row = await getApiKeyById(deps.db, id);
    if (!row || row.user_id === null) {
      return c.json(err("not_found", "API key not found"), 404);
    }
    return c.json(apiKeyDescriptor(deps, row));
  });

  app.post("/v1/api-keys/:id/rotate", async (c) => {
    const gate = authorizeAndCheckEnabled(c);
    if (gate) return c.json(gate.body, gate.status);

    const id = c.req.param("id");
    if (!API_KEY_UUID_RE.test(id)) {
      return c.json(err("not_found", "API key not found"), 404);
    }
    const body = ApiKeyRotateRequestSchema.parse(await c.req.json().catch(() => ({})));
    const ttlSeconds = body.expires_in_seconds ?? deps.env.API_KEY_DEFAULT_TTL_SECONDS;
    if (ttlSeconds > deps.env.API_KEY_MAX_TTL_SECONDS) {
      return c.json(
        err(
          "bad_request",
          `expires_in_seconds exceeds configured maximum of ${deps.env.API_KEY_MAX_TTL_SECONDS}`,
        ),
        400,
      );
    }

    const meta = reqMeta(c, deps.env);
    const attemptRotate = () =>
      transact(deps.db, async (tx) => {
        const old = await getApiKeyById(tx, id);
        if (!old || old.user_id === null) abortTx("not_found");
        await lockUser(tx, old.user_id);
        const freshOld = await getApiKeyById(tx, id);
        if (!freshOld || freshOld.user_id === null) abortTx("not_found");
        const nowMs = Date.now();
        if (freshOld.revoked_at !== null || freshOld.expires_at <= nowMs) {
          abortTx("conflict");
        }
        const user = await getUserById(tx, freshOld.user_id);
        if (!user) abortTx("not_found");
        if (user.status !== "active") abortTx("user_suspended");

        const allowedAudiences = parseApiKeyAudiences(deps.env.API_KEY_AUDIENCES, deps.env.CLIENT_ID);
        if (!allowedAudiences.includes(freshOld.audience)) abortTx("invalid_audience");

        const parsedScopes = z.array(ApiKeyScopeSchema).max(32).safeParse(parseJsonStringArray(freshOld.scopes));
        const parsedExt = ApiKeyExtSchema.safeParse(parseJsonObject(freshOld.ext));
        if (!parsedScopes.success || !parsedExt.success) abortTx("bad_request");

        const roles = parseJsonStringArray(freshOld.roles);
        const groups = parseJsonStringArray(freshOld.groups);
        const effectiveRoles = new Set(await listEffectiveRolesForUser(tx, user.id));
        const userGroups = new Set(await listGroupsForUser(tx, user.id));
        if (roles.some((role) => !effectiveRoles.has(role))) abortTx("role_not_assigned");
        if (groups.some((group) => !userGroups.has(group))) abortTx("group_not_assigned");

        let previousRevokedAt: number | null = null;
        if (body.revoke_old === true) {
          if (!(await revokeApiKey(tx, freshOld.id, nowMs))) abortTx("conflict");
          previousRevokedAt = nowMs;
          const sub = pairwiseSubForUser(deps, user.id);
          await audit(tx, "api_key.revoked", `user:${sub} key:${freshOld.id}`, "operator", meta);
          await deps.eventOutbox!.enqueue(tx, {
            type: "api_key.revoked",
            sub,
            actor: "operator",
            data: {
              keyId: freshOld.id,
              audience: freshOld.audience,
              expiresAt: freshOld.expires_at,
              reason: "rotated",
            },
          });
        }

        const minted = await mintApiKeyInTx(deps, tx, {
          user,
          audience: freshOld.audience,
          origin: freshOld.origin,
          label: body.label ?? freshOld.label,
          roles,
          groups,
          scopes: parsedScopes.data,
          ext: parsedExt.data,
          ttlSeconds,
          actor: "operator",
          meta,
          skipCapCheck: body.revoke_old === true,
        });

        return {
          key: { ...minted.descriptor, token: minted.token, token_type: "Bearer" as const },
          previousKey: {
            id: freshOld.id,
            status: previousRevokedAt !== null ? ("revoked" as const) : ("active" as const),
            expiresAt: freshOld.expires_at,
            revokedAt: previousRevokedAt,
          },
        };
      });

    let result = await attemptRotate();
    if ("error" in result && result.error === "no_signing_key") {
      await ensureSigningKey(deps.db, deps.env.JWKS_ENCRYPTION_KEY);
      result = await attemptRotate();
    }

    if ("error" in result) {
      if (result.error === "conflict") {
        return c.json(err("conflict", "only active unexpired API keys can be rotated"), 409);
      }
      const mapped = mintErrorResponse(result.error);
      if (mapped) return c.json(mapped.body, mapped.status);
      throw new Error(`unexpected API key rotate failure: ${result.error}`);
    }

    kickOutboxes(deps);
    return c.json(result, 201);
  });

  app.delete("/v1/api-keys/:id", async (c) => {
    const gate = authorizeAndCheckEnabled(c);
    if (gate) return c.json(gate.body, gate.status);

    const id = c.req.param("id");
    if (!API_KEY_UUID_RE.test(id)) {
      return c.json(err("not_found", "API key not found"), 404);
    }
    const meta = reqMeta(c, deps.env);
    const result = await transact(deps.db, async (tx) => {
      const row = await getApiKeyById(tx, id);
      if (!row || row.user_id === null) abortTx("not_found");
      if (row.revoked_at !== null) abortTx("conflict");
      const revokedAt = Date.now();
      if (!(await revokeApiKey(tx, id, revokedAt))) abortTx("conflict");
      const sub = pairwiseSubForUser(deps, row.user_id);
      await audit(tx, "api_key.revoked", `user:${sub} key:${id}`, "operator", meta);
      await deps.eventOutbox!.enqueue(tx, {
        type: "api_key.revoked",
        sub,
        actor: "operator",
        data: { keyId: id, audience: row.audience, expiresAt: row.expires_at },
      });
      return { id, revokedAt };
    });

    if ("error" in result) {
      if (result.error === "not_found") return c.json(err("not_found", "API key not found"), 404);
      return c.json(err("conflict", "API key is already revoked"), 409);
    }
    kickOutboxes(deps);
    return c.json({ ok: true, id: result.id, revokedAt: result.revokedAt });
  });

  // Bulk kill-switch for one user's active API keys.
  app.delete("/v1/users/:sub/api-keys", async (c) => {
    const gate = authorizeAndCheckEnabled(c);
    if (gate) return c.json(gate.body, gate.status);

    const sub = c.req.param("sub");
    const user = await resolveUserBySub(deps, sub);
    if (!user) return c.json(err("not_found", "user not found"), 404);

    const meta = reqMeta(c, deps.env);
    const result = await transact(deps.db, async (tx) => {
      await lockUser(tx, user.id);
      if (!(await getUserById(tx, user.id))) abortTx("not_found");
      const revokedAt = Date.now();
      const rows = await revokeActiveApiKeysForUser(tx, user.id, revokedAt);
      if (rows.length > 0) {
        await audit(
          tx,
          "api_key.revoked_all",
          `user:${sub} count:${rows.length}`,
          "operator",
          meta,
        );
        for (const row of rows) {
          await deps.eventOutbox!.enqueue(tx, {
            type: "api_key.revoked",
            sub,
            actor: "operator",
            data: {
              keyId: row.id,
              audience: row.audience,
              expiresAt: row.expires_at,
              reason: "revoked_all",
            },
          });
        }
      }
      return { revoked: rows.length, revokedAt };
    });
    if ("error" in result) return c.json(err("not_found", "user not found"), 404);
    if (result.revoked > 0) kickOutboxes(deps);
    return c.json({ ok: true, sub, revoked: result.revoked, revokedAt: result.revokedAt });
  });

  return app;
}
