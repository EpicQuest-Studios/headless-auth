import type { Context } from "hono";
import { powProtectsGroup, type PowFlowGroup } from "@headless-auth/config";
import { hmacSha256, randomBytesBase64url, safeEqual, sha256, uuidv7 } from "@headless-auth/crypto";
import { consumePowChallenge, getPowChallenge, insertPowChallenge } from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { reqMeta } from "./audit.js";
import { rateLimitExceeded } from "./route-rate-limit.js";

/** Public descriptor of a single-use proof-of-work challenge. */
export interface PowChallengeDescriptor {
  challengeId: string;
  challenge: string;
  difficulty: number;
  expiresAt: number;
}

function computeIpTag(deps: Pick<AppDeps, "env">, ip: string): string {
  return hmacSha256(deps.env.APP_SUB_PEPPER, "pow-ip-v1", ip).toString("base64url").slice(0, 16);
}

export async function issuePowChallenge(
  deps: AppDeps,
  opts?: { ip?: string | null; group?: PowFlowGroup | "any" },
): Promise<PowChallengeDescriptor> {
  const group = opts?.group ?? "any";
  const ipTag = computeIpTag(deps, opts?.ip ?? "unknown");
  const descriptor: PowChallengeDescriptor = {
    challengeId: uuidv7(),
    challenge: `p1:${group}:${ipTag}:${randomBytesBase64url(16)}`,
    difficulty: deps.env.POW_DIFFICULTY,
    expiresAt: Date.now() + deps.env.POW_CHALLENGE_TTL_SECONDS * 1000,
  };
  await insertPowChallenge(deps.db, {
    id: descriptor.challengeId,
    challenge: descriptor.challenge,
    difficulty: descriptor.difficulty,
    expiresAt: descriptor.expiresAt,
  });
  return descriptor;
}

/** Count leading zero bits of a hash, byte-wise. */
export function countLeadingZeroBits(hash: Uint8Array): number {
  let bits = 0;
  for (const byte of hash) {
    if (byte === 0) {
      bits += 8;
      continue;
    }
    bits += Math.clz32(byte) - 24;
    break;
  }
  return bits;
}

/** Canonical solution digest both sides compute: SHA-256 of "<challenge>.<nonce>" as UTF-8. */
export function powSolutionHash(challenge: string, nonce: string): Uint8Array {
  return sha256(`${challenge}.${nonce}`);
}

type PowCheck = { ok: true } | { ok: false; code: "pow_required" | "pow_invalid"; message: string };

function invalid(message: string): PowCheck {
  return { ok: false, code: "pow_invalid", message };
}

/**
 * Verify a "<challengeId>.<nonce>" proof-of-work solution and atomically consume
 * the challenge exactly once, so one paid solution authorizes exactly one request.
 */
async function checkPowSolution(
  deps: AppDeps,
  powField: string | undefined,
  opts: { ip: string; group: PowFlowGroup },
): Promise<PowCheck> {
  if (!powField) {
    return { ok: false, code: "pow_required", message: "proof-of-work solution required" };
  }
  const dot = powField.indexOf(".");
  if (dot <= 0 || dot === powField.length - 1) {
    return invalid("malformed proof-of-work solution");
  }
  const challengeId = powField.slice(0, dot);
  const nonce = powField.slice(dot + 1);
  if (!/^\d{1,20}$/.test(nonce)) {
    return invalid("malformed proof-of-work nonce");
  }
  const row = await getPowChallenge(deps.db, challengeId);
  if (!row) {
    return invalid("unknown proof-of-work challenge");
  }
  if (row.consumed_at !== null) {
    return invalid("proof-of-work challenge already used");
  }
  if (row.expires_at <= Date.now()) {
    return invalid("proof-of-work challenge expired");
  }
  if (row.challenge.startsWith("p1:")) {
    const parts = row.challenge.split(":");
    if (parts.length !== 4) {
      return invalid("malformed proof-of-work challenge");
    }
    const [, boundGroup, boundIpTag] = parts;
    if (boundGroup !== "any" && boundGroup !== opts.group) {
      return invalid("proof-of-work challenge is not valid for this request");
    }
    const expectedIpTag = computeIpTag(deps, opts.ip);
    if (
      !boundIpTag ||
      !safeEqual(Buffer.from(boundIpTag, "utf8"), Buffer.from(expectedIpTag, "utf8"))
    ) {
      return invalid("proof-of-work challenge is not valid for this request");
    }
  }
  if (countLeadingZeroBits(powSolutionHash(row.challenge, nonce)) < row.difficulty) {
    return invalid("proof-of-work solution does not meet the required difficulty");
  }
  if (!(await consumePowChallenge(deps.db, row.id))) {
    return invalid("proof-of-work challenge already used");
  }
  return { ok: true };
}

/**
 * Gate a protected endpoint behind proof-of-work when the deployment enables it
 * for this flow group. Returns null when the request may proceed; otherwise a
 * ready 403 response whose error envelope embeds a freshly-issued challenge so
 * clients can solve and retry without an extra roundtrip.
 */
export async function requirePow(
  deps: AppDeps,
  c: Context,
  powField: string | undefined,
  group: PowFlowGroup,
): Promise<Response | null> {
  if (!powProtectsGroup(deps.env, group)) return null;
  const ip = reqMeta(c, deps.env).ip ?? "unknown";
  const check = await checkPowSolution(deps, powField, { ip, group });
  if (check.ok) return null;
  if (
    await rateLimitExceeded(deps, c, [
      { key: "pow-issue", limit: 30, windowSeconds: 300 },
    ])
  ) {
    c.header("retry-after", "300");
    return c.json({ error: { code: "rate_limited", message: "too many requests" } }, 429);
  }
  const pow = await issuePowChallenge(deps, { ip, group });
  return c.json({ error: { code: check.code, message: check.message, pow } }, 403);
}
