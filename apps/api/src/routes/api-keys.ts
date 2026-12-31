import { Hono } from "hono";
import { z } from "zod";
import { parseApiKeyAudiences } from "@headless-auth/config";
import { ApiKeyCreateRequestSchema } from "@headless-auth/contracts";
import { signApiKeyToken, uuidv7 } from "@headless-auth/crypto";
import {
  getApiKeyById,
  getUserById,
  insertApiKey,
  listEffectiveRolesForUser,
  listGroupsForUser,
  queryApiKeys,
  queryRevokedActiveApiKeys,
  revokeApiKey,
  type ApiKeyRow,
} from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { audit, reqMeta } from "../lib/audit.js";
import { ensureSigningKey, loadActiveSigningKeyInTx } from "../lib/jwks.js";
import { kickOutboxes } from "../lib/kick-outboxes.js";
import { cursorQueryParam, limitQueryParam, orderQueryParam } from "../lib/list-query.js";
import { authenticateOperator } from "../lib/operator-auth.js";
import { abortTx, lockUser, transact } from "../lib/tx.js";
import { pairwiseSubForUser, resolveUserBySub } from "../lib/user-resolution.js";

const err = (code: string, message: string) => ({
  error: { code, message },
  error_description: message,
});

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const ApiKeyListQuerySchema = z.object({
  limit: limitQueryParam,
  cursor: cursorQueryParam,
  sort: z.enum(["created_at", "expires_at"]).optional(),
  order: orderQueryParam,
  sub: z.string().min(1).max(256).optional(),
  status: z.enum(["active", "expired", "revoked"]).optional(),
  audience: z.string().min(1).max(256).optional(),
  signing_kid: z.string().min(1).max(256).optional(),
});

const RevokedApiKeyListQuerySchema = z.object({
  limit: limitQueryParam,
  cursor: cursorQueryParam,
  order: orderQueryParam,
  since: z.coerce.number().int().nonnegative().optional(),
  audience: z.string().min(1).max(256).optional(),
});

function parseJsonStringArray(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === "string") : [];
  } catch {
    return [];
  }
}

function parseJsonObject(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function apiKeyDescriptor(deps: AppDeps, row: ApiKeyRow, at = Date.now()) {
  const status =
    row.revoked_at !== null
      ? ("revoked" as const)
      : row.expires_at <= at
        ? ("expired" as const)
        : ("active" as const);
  return {
    id: row.id,
    sub: pairwiseSubForUser(deps, row.user_id!),
    audience: row.audience,
    signingKid: row.signing_kid,
    label: row.label,
    roles: parseJsonStringArray(row.roles),
    scopes: parseJsonStringArray(row.scopes),
    ext: parseJsonObject(row.ext),
    status,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
  };
}

/**
 * Operator-authenticated stateless API key management surface.
 * Raw ES256 `api_key+jwt` tokens are returned exactly once on creation and are
 * never stored, logged, or echoed by any other endpoint or event.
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

    const scopes = [...new Set(body.scopes ?? [])].sort();
    const user = await resolveUserBySub(deps, body.sub);
    if (!user) return c.json(err("not_found", "user not found"), 404);

    const meta = reqMeta(c, deps.env);
    const attemptMint = () =>
      transact(deps.db, async (tx) => {
        await lockUser(tx, user.id);
        const fresh = await getUserById(tx, user.id);
        if (!fresh) abortTx("not_found");
        if (fresh.status !== "active") abortTx("user_suspended");

        const effectiveRoles = await listEffectiveRolesForUser(tx, fresh.id);
        const groups = await listGroupsForUser(tx, fresh.id);
        let mintedRoles: string[];
        if (body.roles !== undefined) {
          const requested = [...new Set(body.roles)].sort();
          const effectiveSet = new Set(effectiveRoles);
          if (requested.some((role) => !effectiveSet.has(role))) {
            abortTx("role_not_assigned");
          }
          mintedRoles = requested;
        } else {
          mintedRoles = effectiveRoles;
        }

        const signingKey = await loadActiveSigningKeyInTx(tx, deps.env.JWKS_ENCRYPTION_KEY);
        if (!signingKey) abortTx("no_signing_key");

        const createdAt = Date.now();
        const expiresAtSec = Math.floor(createdAt / 1000) + ttlSeconds;
        const expiresAt = expiresAtSec * 1000;
        const id = uuidv7();
        const sub = pairwiseSubForUser(deps, fresh.id);

        const token = await signApiKeyToken(signingKey, {
          iss: deps.env.API_ORIGIN,
          aud: audience,
          sub,
          jti: id,
          preferredUsername: fresh.username ?? undefined,
          roles: mintedRoles,
          groups,
          scope: scopes.length > 0 ? scopes.join(" ") : undefined,
          ext: body.ext,
          expiresAt: expiresAtSec,
        });

        await insertApiKey(tx, {
          id,
          userId: fresh.id,
          signingKid: signingKey.kid,
          audience,
          label: body.label ?? null,
          roles: JSON.stringify(mintedRoles),
          scopes: JSON.stringify(scopes),
          ext: JSON.stringify(body.ext ?? {}),
          createdAt,
          expiresAt,
        });
        await audit(tx, "api_key.created", `user:${sub} key:${id}`, "operator", meta);
        await deps.eventOutbox!.enqueue(tx, {
          type: "api_key.created",
          sub,
          actor: "operator",
          data: { keyId: id, audience, expiresAt },
        });

        return {
          descriptor: {
            id,
            sub,
            audience,
            signingKid: signingKey.kid,
            label: body.label ?? null,
            roles: mintedRoles,
            scopes,
            ext: body.ext ?? {},
            status: "active" as const,
            createdAt,
            expiresAt,
            revokedAt: null,
          },
          token,
        };
      });

    let result = await attemptMint();
    if ("error" in result && result.error === "no_signing_key") {
      await ensureSigningKey(deps.db, deps.env.JWKS_ENCRYPTION_KEY);
      result = await attemptMint();
    }

    if ("error" in result) {
      if (result.error === "not_found") return c.json(err("not_found", "user not found"), 404);
      if (result.error === "user_suspended") {
        return c.json(err("user_suspended", "cannot mint an API key for a suspended user"), 409);
      }
      if (result.error === "role_not_assigned") {
        return c.json(
          err("role_not_assigned", "requested roles must be assigned to the user"),
          400,
        );
      }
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
      signing_kid: c.req.query("signing_kid"),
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
      signingKid: query.signing_kid,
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
    if (!UUID_RE.test(id)) {
      return c.json(err("not_found", "API key not found"), 404);
    }
    const row = await getApiKeyById(deps.db, id);
    if (!row || row.user_id === null) {
      return c.json(err("not_found", "API key not found"), 404);
    }
    return c.json(apiKeyDescriptor(deps, row));
  });

  app.delete("/v1/api-keys/:id", async (c) => {
    const gate = authorizeAndCheckEnabled(c);
    if (gate) return c.json(gate.body, gate.status);

    const id = c.req.param("id");
    if (!UUID_RE.test(id)) {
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

  return app;
}
