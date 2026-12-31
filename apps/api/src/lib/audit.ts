import { isIP } from "node:net";
import type { Env } from "@headless-auth/config";
import { auditMacKeyId, computeAuditEventMac, uuidv7 } from "@headless-auth/crypto";
import { appendChainedAuditEvent, insertAuditEvent, type Db } from "@headless-auth/db";
import type { Context } from "hono";
import type { AppDeps } from "../app.js";

export interface AuditMeta {
  ip?: string | null | undefined;
  ua?: string | null | undefined;
  _macKey?: string | undefined;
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
    const macKey = meta._macKey;
    const keyId = auditMacKeyId(macKey);
    await appendChainedAuditEvent(
      db,
      { id, actor, action, target: normalizedTarget, ip, ua, createdAt },
      (chainSeq, prevMac) => ({
        mac: computeAuditEventMac(macKey, {
          id,
          actor,
          action,
          target: normalizedTarget,
          ip,
          ua,
          createdAt,
          chainSeq,
          prevMac,
        }),
        keyId,
      }),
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
