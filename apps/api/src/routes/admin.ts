import { Hono } from "hono";
import { z } from "zod";
import {
  auditMacKeyId,
  derivePairwiseSub,
  userIdBytes,
  verifyAuditChainStateMac,
  verifyAuditEventMac,
} from "@headless-auth/crypto";
import {
  getAuditChainState,
  listChainedAuditEventsBatch,
  listUnchainedAuditEventsBatch,
  queryAuditEvents,
  queryUsers,
  tableCounts,
  withTx,
  type AuditChainStateRow,
  type AuditEventRow,
  type Db,
  type UserQueryRow,
} from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { authenticateOperator } from "../lib/operator-auth.js";
import { cursorQueryParam, limitQueryParam, orderQueryParam } from "../lib/list-query.js";

const VERIFY_BATCH_SIZE = 1000;
const VERIFY_MAX_BREAKS = 1000;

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

const AuditVerifyQuerySchema = z
  .object({
    anchor_seq: z.coerce.number().int().positive().optional(),
    anchor_mac: z
      .string()
      .regex(/^[0-9a-f]{64}$/i, "anchor_mac must be 64 hex characters")
      .optional(),
  })
  .refine(
    (q) => (q.anchor_seq === undefined) === (q.anchor_mac === undefined),
    { message: "supply both anchor_seq and anchor_mac, or neither", path: ["anchor_seq"] },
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

function isStateMacValid(
  state: AuditChainStateRow,
  macKey: string,
  keyId: string,
): boolean {
  return (
    state.current_key_id === keyId &&
    state.state_mac !== null &&
    verifyAuditChainStateMac(
      macKey,
      {
        lastSeq: state.last_seq,
        lastMac: state.last_mac,
        prunedThroughSeq: state.pruned_through_seq,
        prunedThroughMac: state.pruned_through_mac,
        currentKeyId: state.current_key_id,
        currentKeyStartSeq: state.current_key_start_seq,
        legacyOtherKeyUnchained: state.legacy_other_key_unchained,
      },
      state.state_mac,
    )
  );
}

function auditIntegrity(
  row: AuditEventRow,
  macKey: string,
  keyId: string,
  currentKeyStartSeq: number | null,
) {
  if (row.integrity_mac === null) return "unauthenticated" as const;
  if (row.integrity_key_id !== null && row.integrity_key_id !== keyId) {
    // Any key mismatch at or after the sealed current-key start boundary is tampering.
    if (row.chain_seq !== null && currentKeyStartSeq !== null && row.chain_seq >= currentKeyStartSeq) {
      return "invalid" as const;
    }
    return "other_key" as const;
  }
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

function auditDescriptor(
  row: AuditEventRow,
  macKey: string,
  keyId: string,
  currentKeyStartSeq: number | null,
) {
  return {
    id: row.id,
    actor: row.actor,
    action: row.action,
    target: row.target,
    ip: row.ip,
    ua: row.ua,
    createdAt: row.created_at,
    integrity: auditIntegrity(row, macKey, keyId, currentKeyStartSeq),
  };
}

type BreakReason =
  | "invalid_mac"
  | "missing_mac"
  | "seq_gap"
  | "prev_mac_mismatch"
  | "head_mismatch"
  | "tail_mismatch"
  | "state_mac_invalid"
  | "unexpected_key_id"
  | "unexpected_unchained"
  | "anchor_mismatch";

async function scanAuditChain(
  reader: Db,
  macKey: string,
  keyId: string,
  anchor: { seq: number; mac: string } | null,
  boundedToState: boolean,
) {
  const state = await getAuditChainState(reader);
  const expectedLastSeq = state?.last_seq ?? 0;
  const expectedLastMac = state?.last_mac ?? null;
  const prunedThroughSeq = state?.pruned_through_seq ?? 0;
  const prunedThroughMac = state?.pruned_through_mac ?? null;
  const currentKeyStartSeq = state ? state.current_key_start_seq : null;

  const breaks: { seq: number | null; eventId: string | null; reason: BreakReason }[] = [];
  let breaksTruncated = false;
  const pushBreak = (item: { seq: number | null; eventId: string | null; reason: BreakReason }) => {
    if (breaks.length < VERIFY_MAX_BREAKS) {
      breaks.push(item);
    } else {
      breaksTruncated = true;
    }
  };

  let stateTrusted = false;
  if (state) {
    if (isStateMacValid(state, macKey, keyId)) {
      stateTrusted = true;
    } else {
      pushBreak({ seq: null, eventId: null, reason: "state_mac_invalid" });
    }
  }

  let checked = 0;
  let otherKey = 0;
  let otherKeyFromSeq: number | null = null;
  let otherKeyToSeq: number | null = null;
  let headSeq: number | null = null;
  let tailSeq: number | null = null;
  let tailMac: string | null = null;
  let lastEventId: string | null = null;
  let anchorRowMac: string | null = null;

  const maxSeq =
    boundedToState && expectedLastSeq > 0 ? expectedLastSeq : Number.MAX_SAFE_INTEGER;
  let afterSeq = 0;
  let prev: AuditEventRow | null = null;

  for (;;) {
    const batch = await listChainedAuditEventsBatch(reader, afterSeq, maxSeq, VERIFY_BATCH_SIZE);
    if (batch.length === 0) break;
    for (const row of batch) {
      const seq = row.chain_seq ?? 0;
      afterSeq = seq;
      checked += 1;

      if (prev === null) {
        headSeq = seq;
        const expectedFirstSeq = prunedThroughSeq + 1;
        const expectedFirstPrevMac = prunedThroughSeq === 0 ? "genesis" : prunedThroughMac;
        if (seq !== expectedFirstSeq || row.prev_mac !== expectedFirstPrevMac) {
          pushBreak({ seq, eventId: row.id, reason: "head_mismatch" });
        }
      } else {
        if (seq !== (prev.chain_seq ?? 0) + 1) {
          pushBreak({ seq, eventId: row.id, reason: "seq_gap" });
        }
        if (row.prev_mac !== prev.integrity_mac) {
          pushBreak({ seq, eventId: row.id, reason: "prev_mac_mismatch" });
        }
      }

      if (row.integrity_mac === null) {
        pushBreak({ seq, eventId: row.id, reason: "missing_mac" });
      } else {
        const mustUseCurrentKey =
          !stateTrusted || currentKeyStartSeq === null || seq >= currentKeyStartSeq;
        if (row.integrity_key_id !== null && row.integrity_key_id !== keyId) {
          if (mustUseCurrentKey) {
            pushBreak({ seq, eventId: row.id, reason: "unexpected_key_id" });
          } else {
            otherKey += 1;
            if (otherKeyFromSeq === null || seq < otherKeyFromSeq) otherKeyFromSeq = seq;
            if (otherKeyToSeq === null || seq > otherKeyToSeq) otherKeyToSeq = seq;
          }
        } else {
          const valid = verifyAuditEventMac(
            macKey,
            {
              id: row.id,
              actor: row.actor,
              action: row.action,
              target: row.target,
              ip: row.ip,
              ua: row.ua,
              createdAt: row.created_at,
              chainSeq: row.chain_seq,
              prevMac: row.prev_mac,
            },
            row.integrity_mac,
          );
          if (!valid) {
            pushBreak({ seq, eventId: row.id, reason: "invalid_mac" });
          }
        }
      }

      if (anchor && seq === anchor.seq) {
        anchorRowMac = row.integrity_mac;
      }
      tailSeq = seq;
      tailMac = row.integrity_mac;
      lastEventId = row.id;
      prev = row;
    }
    if (batch.length < VERIFY_BATCH_SIZE) break;
  }

  if (checked === 0 && expectedLastSeq > prunedThroughSeq) {
    pushBreak({ seq: expectedLastSeq, eventId: null, reason: "tail_mismatch" });
  } else if (checked > 0 && (tailSeq !== expectedLastSeq || tailMac !== expectedLastMac)) {
    pushBreak({ seq: tailSeq, eventId: lastEventId, reason: "tail_mismatch" });
  }

  // Verify every legacy unchained row (chain_seq IS NULL) with v1 MAC rules.
  let unchained = 0;
  let otherKeyUnchained = 0;
  let afterId: string | null = null;
  for (;;) {
    const batch = await listUnchainedAuditEventsBatch(reader, afterId, VERIFY_BATCH_SIZE);
    if (batch.length === 0) break;
    for (const row of batch) {
      afterId = row.id;
      if (row.integrity_mac === null) {
        unchained += 1;
        pushBreak({ seq: null, eventId: row.id, reason: "missing_mac" });
      } else if (row.integrity_key_id !== null && row.integrity_key_id !== keyId) {
        unchained += 1;
        otherKeyUnchained += 1;
      } else {
        unchained += 1;
        const valid = verifyAuditEventMac(
          macKey,
          {
            id: row.id,
            actor: row.actor,
            action: row.action,
            target: row.target,
            ip: row.ip,
            ua: row.ua,
            createdAt: row.created_at,
            chainSeq: null,
            prevMac: null,
          },
          row.integrity_mac,
        );
        if (!valid) {
          pushBreak({ seq: null, eventId: row.id, reason: "invalid_mac" });
        }
      }
    }
    if (batch.length < VERIFY_BATCH_SIZE) break;
  }

  if (otherKeyUnchained > (state?.legacy_other_key_unchained ?? 0)) {
    pushBreak({ seq: null, eventId: null, reason: "unexpected_unchained" });
  }

  let anchorStatus: "matched" | "pruned" | "mismatch" | null = null;
  if (anchor) {
    if (expectedLastSeq < anchor.seq) {
      anchorStatus = "mismatch";
      pushBreak({ seq: anchor.seq, eventId: null, reason: "anchor_mismatch" });
    } else if (anchor.seq === prunedThroughSeq) {
      if (prunedThroughMac === anchor.mac.toLowerCase()) {
        anchorStatus = "matched";
      } else {
        anchorStatus = "mismatch";
        pushBreak({ seq: anchor.seq, eventId: null, reason: "anchor_mismatch" });
      }
    } else if (anchor.seq < prunedThroughSeq) {
      anchorStatus = "pruned";
    } else if (anchorRowMac?.toLowerCase() === anchor.mac.toLowerCase()) {
      anchorStatus = "matched";
    } else {
      anchorStatus = "mismatch";
      pushBreak({ seq: anchor.seq, eventId: null, reason: "anchor_mismatch" });
    }
  }

  const status =
    breaks.length > 0
      ? ("broken" as const)
      : checked === 0 && expectedLastSeq === 0 && unchained === 0
        ? ("empty" as const)
        : unchained > 0
          ? ("partial" as const)
          : otherKey > 0
            ? ("other_key" as const)
            : ("valid" as const);

  return {
    prunedThroughSeq,
    response: {
      status,
      checked,
      unchained,
      otherKey,
      headSeq,
      tailSeq,
      tailMac: tailMac ?? (expectedLastSeq === prunedThroughSeq ? prunedThroughMac : null),
      prunedThroughSeq,
      currentKeyStartSeq,
      otherKeyFromSeq,
      otherKeyToSeq,
      anchorStatus,
      breaksTruncated,
      breaks,
    },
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
    const macKey = deps.env.JWKS_ENCRYPTION_KEY;
    const keyId = auditMacKeyId(macKey);
    const [page, chainState] = await Promise.all([
      queryAuditEvents(deps.db, query),
      getAuditChainState(deps.db),
    ]);
    const currentKeyStartSeq =
      chainState && isStateMacValid(chainState, macKey, keyId)
        ? chainState.current_key_start_seq
        : null;
    return c.json({
      events: page.rows.map((row) => auditDescriptor(row, macKey, keyId, currentKeyStartSeq)),
      nextCursor: page.nextCursor,
    });
  });

  app.get("/v1/audit/verify", async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const query = AuditVerifyQuerySchema.parse({
      anchor_seq: c.req.query("anchor_seq"),
      anchor_mac: c.req.query("anchor_mac"),
    });
    const anchor =
      query.anchor_seq !== undefined && query.anchor_mac !== undefined
        ? { seq: query.anchor_seq, mac: query.anchor_mac.toLowerCase() }
        : null;

    const macKey = deps.env.JWKS_ENCRYPTION_KEY;
    const keyId = auditMacKeyId(macKey);

    if (deps.db.dialect === "postgres") {
      const result = await withTx(deps.db, async (tx) => {
        await tx.exec("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
        return scanAuditChain(tx, macKey, keyId, anchor, false);
      });
      return c.json(result.response);
    }

    // SQLite: scan in bounded keyset batches without holding a write transaction.
    let result = await scanAuditChain(deps.db, macKey, keyId, anchor, true);
    const afterState = await getAuditChainState(deps.db);
    if ((afterState?.pruned_through_seq ?? 0) !== result.prunedThroughSeq) {
      result = await scanAuditChain(deps.db, macKey, keyId, anchor, true);
    }
    const finalState = await getAuditChainState(deps.db);
    const finalLastSeq = finalState?.last_seq ?? 0;
    const stray = await listChainedAuditEventsBatch(
      deps.db,
      finalLastSeq,
      Number.MAX_SAFE_INTEGER,
      1,
    );
    if (stray.length > 0 && ((await getAuditChainState(deps.db))?.last_seq ?? 0) === finalLastSeq) {
      if (result.response.breaks.length < VERIFY_MAX_BREAKS) {
        result.response.breaks.push({
          seq: stray[0]!.chain_seq,
          eventId: stray[0]!.id,
          reason: "tail_mismatch",
        });
      } else {
        result.response.breaksTruncated = true;
      }
      result.response.status = "broken";
    }
    return c.json(result.response);
  });

  app.get("/v1/stats", async (c) => {
    if (!authenticateOperator(c, deps).authorized) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    return c.json({ counts: await tableCounts(deps.db) });
  });

  return app;
}
