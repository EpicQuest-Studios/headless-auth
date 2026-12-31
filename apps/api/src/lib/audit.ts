import { isIP } from "node:net";
import type { Env } from "@headless-auth/config";
import {
  auditMacKeyId,
  computeAuditChainStateMac,
  computeAuditEventMac,
  uuidv7,
  verifyAuditEventMac,
} from "@headless-auth/crypto";
import {
  appendChainedAuditEventsBatch,
  bufferInTx,
  initializeOrRotateAuditChainState,
  insertAuditEvent,
  type ChainedAuditEntryInput,
  type Db,
  type PruneOptions,
} from "@headless-auth/db";
import type { Context } from "hono";
import type { AppDeps } from "../app.js";

export interface AuditMeta {
  ip?: string | null | undefined;
  ua?: string | null | undefined;
  _macKey?: string | undefined;
}

const AUDIT_TX_BUFFER_KEY = Symbol("headless-auth-audit-tx-buffer");

interface BufferedAuditItem {
  entry: ChainedAuditEntryInput;
  macKey: string;
}

async function flushAuditBuffer(tx: Db, items: BufferedAuditItem[]): Promise<void> {
  // Batch contiguous runs sharing the same key so every transaction takes the
  // audit_chain_state leaf lock once right before COMMIT.
  let i = 0;
  while (i < items.length) {
    const macKey = items[i]!.macKey;
    const keyId = auditMacKeyId(macKey);
    const batch: ChainedAuditEntryInput[] = [];
    while (i < items.length && items[i]!.macKey === macKey) {
      batch.push(items[i]!.entry);
      i += 1;
    }
    await appendChainedAuditEventsBatch(tx, batch, {
      keyId,
      signEntry: (entry, chainSeq, prevMac) =>
        computeAuditEventMac(macKey, {
          id: entry.id,
          actor: entry.actor,
          action: entry.action,
          target: entry.target ?? null,
          ip: entry.ip ?? null,
          ua: entry.ua ?? null,
          createdAt: entry.createdAt,
          chainSeq,
          prevMac,
        }),
      signState: (state) => computeAuditChainStateMac(macKey, state),
    });
  }
}

/** Build janitor options that keep `audit_chain_state.state_mac` valid across pruning. */
export function auditPruneOptions(macKey: string): PruneOptions {
  return {
    auditMacKeyId: auditMacKeyId(macKey),
    signAuditChainState: (state) => computeAuditChainStateMac(macKey, state),
  };
}

/**
 * Initialize or seal rotation boundaries in `audit_chain_state` on boot.
 * Seals `current_key_id`, `current_key_start_seq`, and `legacy_other_key_unchained`
 * under `state_mac` so per-row `integrity_key_id` downgrades are rejected.
 */
export async function ensureAuditChainState(db: Db, macKey: string): Promise<void> {
  const keyId = auditMacKeyId(macKey);
  await initializeOrRotateAuditChainState(db, {
    keyId,
    checkpointId: () => uuidv7(),
    verifyEntry: (row) =>
      row.integrity_mac !== null &&
      verifyAuditEventMac(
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
      ),
    signEntry: (entry, chainSeq, prevMac) =>
      computeAuditEventMac(macKey, {
        id: entry.id,
        actor: entry.actor,
        action: entry.action,
        target: entry.target ?? null,
        ip: entry.ip ?? null,
        ua: entry.ua ?? null,
        createdAt: entry.createdAt,
        chainSeq,
        prevMac,
      }),
    signState: (state) => computeAuditChainStateMac(macKey, state),
  });
}

function sanitizeIp(raw: string | undefined | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 128) return null;
  const unwrapped =
    trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  return isIP(unwrapped) !== 0 ? unwrapped : null;
}

export function reqMeta(
  c: {
    req: { header: (name: string) => string | undefined };
    env?: unknown;
  },
  env?: (Pick<Env, "CLIENT_IP_HEADER"> & Partial<Pick<Env, "JWKS_ENCRYPTION_KEY">>) | undefined,
): AuditMeta {
  const socketIp = sanitizeIp(
    (c.env as { incoming?: { socket?: { remoteAddress?: string } } } | undefined)?.incoming?.socket
      ?.remoteAddress,
  );
  // Exactly one operator-configured header is ever trusted: the one the edge
  // proxy is expected to overwrite (for example cf-connecting-ip). Every other
  // client-supplied forwarded header is ignored, so spoofing x-real-ip or
  // x-forwarded-for cannot influence rate limiting or audit entries.
  const configuredHeader = env?.CLIENT_IP_HEADER;
  const headerIp = configuredHeader ? sanitizeIp(c.req.header(configuredHeader)) : null;
  const ip = headerIp ?? socketIp ?? null;
  const ua = c.req.header("user-agent") ?? null;
  return {
    ip,
    ua,
    ...(env?.JWKS_ENCRYPTION_KEY ? { _macKey: env.JWKS_ENCRYPTION_KEY } : {}),
  };
}

export async function audit(
  db: Db,
  action: string,
  target?: string | undefined,
  actor = "system",
  meta?: AuditMeta,
): Promise<void> {
  const id = uuidv7();
  const createdAt = Date.now();
  const normalizedTarget = target ?? null;
  const ip = meta?.ip ? meta.ip.slice(0, 128) : null;
  const ua = meta?.ua ? meta.ua.slice(0, 512) : null;
  if (meta?._macKey) {
    await bufferInTx(
      db,
      AUDIT_TX_BUFFER_KEY,
      {
        entry: { id, actor, action, target: normalizedTarget, ip, ua, createdAt },
        macKey: meta._macKey,
      },
      flushAuditBuffer,
    );
    return;
  }
  await insertAuditEvent(db, {
    id,
    actor,
    action,
    target: normalizedTarget,
    ip,
    ua,
    createdAt,
    integrityMac: null,
    integrityKeyId: null,
  });
}

export type FailedFactor =
  | "password.login_failed"
  | "totp.verify_failed"
  | "recovery_code.verify_failed";

/**
 * Record a wrong password or code. Call it after the transaction, which rolls
 * back on failure. `sub` is null when nothing matched: what was typed may be a
 * password in the wrong field, so it is never stored.
 */
export async function auditFailure(
  deps: Pick<AppDeps, "db" | "env">,
  c: Context,
  action: FailedFactor,
  sub: string | null,
  actor = "anonymous",
): Promise<void> {
  await audit(deps.db, action, sub ?? undefined, actor, reqMeta(c, deps.env));
}
