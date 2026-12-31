import { Hono } from "hono";
import { z } from "zod";
import {
  auditMacKeyId,
  derivePairwiseSub,
  userIdBytes,
  verifyAuditEventMac,
} from "@headless-auth/crypto";
import {
  countUnchainedAuditEvents,
  getAuditChainState,
  listChainedAuditEvents,
  queryAuditEvents,
  queryUsers,
  tableCounts,
  withTx,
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
    chainSeq: row.chain_seq,
    prevMac: row.prev_mac,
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

  app.get("/v1/audit/verify", async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const { state, rows, unchained } = await withTx(deps.db, async (tx) => {
      if (tx.dialect === "postgres") {
        await tx.exec("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
      }
      const chainState = await getAuditChainState(tx);
      const chainedRows = await listChainedAuditEvents(tx);
      const unchainedCount = await countUnchainedAuditEvents(tx);
      return { state: chainState, rows: chainedRows, unchained: unchainedCount };
    });
    const prunedThroughSeq = state?.pruned_through_seq ?? 0;
    const expectedLastSeq = state?.last_seq ?? 0;
    const expectedLastMac = state?.last_mac ?? null;

    if (rows.length === 0 && expectedLastSeq === 0) {
      return c.json({
        status: "empty" as const,
        checked: 0,
        unchained,
        otherKey: 0,
        headSeq: null,
        tailSeq: null,
        prunedThroughSeq,
        breaks: [],
      });
    }

    const macKey = deps.env.JWKS_ENCRYPTION_KEY;
    const keyId = auditMacKeyId(macKey);
    const breaks: {
      seq: number | null;
      eventId: string | null;
      reason:
        | "invalid_mac"
        | "missing_mac"
        | "seq_gap"
        | "prev_mac_mismatch"
        | "head_mismatch"
        | "tail_mismatch";
    }[] = [];
    let otherKey = 0;

    if (rows.length === 0) {
      if (expectedLastSeq > prunedThroughSeq) {
        breaks.push({ seq: expectedLastSeq, eventId: null, reason: "tail_mismatch" });
      }
    } else {
      const first = rows[0]!;
      const expectedFirstSeq = prunedThroughSeq + 1;
      const expectedFirstPrevMac =
        prunedThroughSeq === 0 ? "genesis" : state?.pruned_through_mac ?? null;
      if (first.chain_seq !== expectedFirstSeq || first.prev_mac !== expectedFirstPrevMac) {
        breaks.push({ seq: first.chain_seq, eventId: first.id, reason: "head_mismatch" });
      }

      let prev: AuditEventRow | null = null;
      for (const row of rows) {
        if (prev !== null) {
          if (row.chain_seq !== (prev.chain_seq ?? 0) + 1) {
            breaks.push({ seq: row.chain_seq, eventId: row.id, reason: "seq_gap" });
          }
          if (row.prev_mac !== prev.integrity_mac) {
            breaks.push({ seq: row.chain_seq, eventId: row.id, reason: "prev_mac_mismatch" });
          }
        }
        const check = auditIntegrity(row, macKey, keyId);
        if (check === "unauthenticated") {
          breaks.push({ seq: row.chain_seq, eventId: row.id, reason: "missing_mac" });
        } else if (check === "invalid") {
          breaks.push({ seq: row.chain_seq, eventId: row.id, reason: "invalid_mac" });
        } else if (check === "other_key") {
          otherKey += 1;
        }
        prev = row;
      }

      const last = rows[rows.length - 1]!;
      if (last.chain_seq !== expectedLastSeq || last.integrity_mac !== expectedLastMac) {
        breaks.push({ seq: last.chain_seq, eventId: last.id, reason: "tail_mismatch" });
      }
    }

    const status =
      breaks.length > 0
        ? ("broken" as const)
        : otherKey > 0
          ? ("other_key" as const)
          : ("valid" as const);

    return c.json({
      status,
      checked: rows.length,
      unchained,
      otherKey,
      headSeq: rows[0]?.chain_seq ?? null,
      tailSeq: rows[rows.length - 1]?.chain_seq ?? null,
      prunedThroughSeq,
      breaks,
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
