import { Hono } from "hono";
import { z } from "zod";
import {
  auditMacKeyId,
  derivePairwiseSub,
  userIdBytes,
  verifyAuditEventMac,
} from "@headless-auth/crypto";
import {
  queryAuditEvents,
  queryUsers,
  tableCounts,
  type AuditEventRow,
  type UserQueryRow,
} from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { authenticateOperator } from "../lib/operator-auth.js";
import { cursorQueryParam, limitQueryParam, orderQueryParam } from "../lib/list-query.js";

const err = (code: string, message: string) => ({
  error: { code, message },
  error_description: message,
});

const UsersQuerySchema = z.object({
  limit: limitQueryParam,
  cursor: cursorQueryParam,
  sort: z.enum(["created_at", "username", "email"]).optional(),
  order: orderQueryParam,
  status: z.string().min(1).max(64).optional(),
  kind: z.enum(["human", "service"]).optional(),
  q: z.string().min(1).max(256).optional(),
});

const AuditQuerySchema = z.object({
  limit: limitQueryParam,
  cursor: cursorQueryParam,
  order: orderQueryParam,
  action: z.string().min(1).max(128).optional(),
  actor: z.string().min(1).max(256).optional(),
  target: z.string().min(1).max(512).optional(),
  from: z.coerce.number().int().nonnegative().optional(),
  to: z.coerce.number().int().nonnegative().optional(),
}).refine(
  (query) => query.from === undefined || query.to === undefined || query.from <= query.to,
  { message: "from must be less than or equal to to", path: ["from"] },
);

function userDescriptor(deps: AppDeps, row: UserQueryRow) {
  return {
    sub: derivePairwiseSub(
      deps.env.APP_SUB_PEPPER,
      deps.env.CLIENT_ID,
      userIdBytes(row.id),
    ),
    kind: row.kind,
    username: row.username,
    email: row.email,
    emailVerified: row.email !== null && row.email_verified_at !== null,
    status: row.status,
    createdAt: row.created_at,
    hasPassword: row.hasPassword,
    passkeyCount: row.passkeyCount,
    totpEnabled: row.totpEnabled,
    apiKeyCount: row.apiKeyCount,
  };
}

function auditIntegrity(row: AuditEventRow, macKey: string, keyId: string) {
  if (row.integrity_mac === null) return "unauthenticated" as const;
  if (row.integrity_key_id !== null && row.integrity_key_id !== keyId) return "other_key" as const;
  const event = {
    id: row.id,
    actor: row.actor,
    action: row.action,
    target: row.target,
    ip: row.ip,
    ua: row.ua,
    createdAt: row.created_at,
  };
  return verifyAuditEventMac(macKey, event, row.integrity_mac)
    ? ("valid" as const)
    : ("invalid" as const);
}

function auditDescriptor(row: AuditEventRow, macKey: string, keyId: string) {
  return {
    id: row.id,
    actor: row.actor,
    action: row.action,
    target: row.target,
    ip: row.ip,
    ua: row.ua,
    createdAt: row.created_at,
    integrity: auditIntegrity(row, macKey, keyId),
  };
}

export function adminRoutes(deps: AppDeps) {
  const app = new Hono();

  app.get("/v1/users", async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const query = UsersQuerySchema.parse({
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
      sort: c.req.query("sort"),
      order: c.req.query("order"),
      status: c.req.query("status"),
      kind: c.req.query("kind"),
      q: c.req.query("q"),
    });
    const page = await queryUsers(deps.db, query);
    return c.json({
      users: page.rows.map((row) => userDescriptor(deps, row)),
      nextCursor: page.nextCursor,
    });
  });

  app.get("/v1/audit", async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const query = AuditQuerySchema.parse({
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
      order: c.req.query("order"),
      action: c.req.query("action"),
      actor: c.req.query("actor"),
      target: c.req.query("target"),
      from: c.req.query("from"),
      to: c.req.query("to"),
    });
    const page = await queryAuditEvents(deps.db, query);
    const macKey = deps.env.JWKS_ENCRYPTION_KEY;
    const keyId = auditMacKeyId(macKey);
    return c.json({
      events: page.rows.map((row) => auditDescriptor(row, macKey, keyId)),
      nextCursor: page.nextCursor,
    });
  });

  app.get("/v1/stats", async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    return c.json({ counts: await tableCounts(deps.db) });
  });

  return app;
}
