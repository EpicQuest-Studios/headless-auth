import { Hono } from "hono";
import { isOriginAllowed, normalizeOrigin } from "@headless-auth/config";
import { ACR_EMAIL, ACR_PASSWORD, InlineTotpVerifyRequestSchema } from "@headless-auth/contracts";
import {
  hmacSha256,
  matchTotpStep,
  openSecret,
  safeEqual,
  sha256Base64url,
  uuidv7,
} from "@headless-auth/crypto";
import {
  advanceTotpStep,
  consumeRecoveryCode,
  findActiveRecoveryCodeByHmac,
  getAuthRequest,
  getTotpCredential,
  getUserById,
  insertAuthorizationCode,
  setAuthRequestStatus,
  updateAuthRequest,
} from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { audit, reqMeta } from "../lib/audit.js";
import { rateLimitExceeded } from "../lib/route-rate-limit.js";
import { abortTx, transact } from "../lib/tx.js";
import { pairwiseSubForUser } from "../lib/user-resolution.js";
import {
  mintAuthorizationCode,
  redirectWithCode,
  validateClientAndRedirect,
  type InlineCtx,
} from "./inline.js";

const err = (code: string, message: string) => ({ error: { code, message } });
const TOKEN_RE = /^ttc_([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.[A-Za-z0-9_-]{43}$/;
const deadChallenge = err("invalid_totp_token", "sign-in expired; start again");

function normalizeBody(raw: unknown): unknown {
  if (!raw || typeof raw !== "object") return raw;
  const record = raw as Record<string, unknown>;
  return {
    ...record,
    client_id: record.client_id ?? record.clientId,
    totp_token: record.totp_token ?? record.totpToken,
    redirect_uri: record.redirect_uri ?? record.redirectUri,
    recovery_code: record.recovery_code ?? record.recoveryCode,
  };
}

export function totpRoutes(deps: AppDeps) {
  const app = new Hono();

  app.use("/v1/inline/totp/*", async (c, next) => {
    const requestOrigin = c.req.header("origin");
    if (requestOrigin && isOriginAllowed(deps.env, requestOrigin)) {
      c.header("access-control-allow-origin", normalizeOrigin(requestOrigin).origin);
      c.header("access-control-allow-methods", "POST, OPTIONS");
      c.header("access-control-allow-headers", "content-type");
      c.header("access-control-max-age", "600");
      c.header("vary", "Origin");
    }
    if (c.req.method === "OPTIONS") return c.body(null, 204);
    await next();
  });

  // Second step of password and email-code sign-in. Not gated by TOTP_ENABLED:
  // an enrolled user keeps their protection when set-up is switched off.
  app.post("/v1/inline/totp/verify", async (c) => {
    const body = InlineTotpVerifyRequestSchema.parse(normalizeBody(await c.req.json()));
    const validation = validateClientAndRedirect(deps, {
      clientId: body.client_id ?? deps.env.CLIENT_ID,
      redirectUri: body.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    if (!("redirectOrigin" in validation)) {
      return c.json(err(validation.error, "request rejected"), validation.status);
    }
    const limited = (retryAfter = "300") => {
      c.header("retry-after", retryAfter);
      return c.json(err("rate_limited", "too many requests"), 429);
    };
    if (
      await rateLimitExceeded(deps, c, [{ key: "totp-verify", limit: 10, windowSeconds: 300 }])
    ) {
      return limited();
    }

    const requestId = TOKEN_RE.exec(body.totp_token)?.[1];
    const request = requestId ? await getAuthRequest(deps.db, requestId) : undefined;
    const ctx = request ? (JSON.parse(request.context) as InlineCtx) : undefined;
    if (
      !request ||
      !ctx ||
      !request.user_id ||
      (request.kind !== "password_login" && request.kind !== "email_login") ||
      request.status !== "pending" ||
      request.expires_at <= Date.now() ||
      request.origin !== validation.redirectOrigin ||
      ctx.redirectUri !== body.redirect_uri ||
      !safeEqual(
        Buffer.from(sha256Base64url(body.totp_token)),
        Buffer.from(request.session_binding ?? ""),
      )
    ) {
      return c.json(deadChallenge, 401);
    }
    const userId = request.user_id;
    // Recovery codes are 96-bit, so they need no daily cap. Their own bucket also
    // leaves the owner a way in when someone else has used up the day's guesses.
    const factor = body.recovery_code !== undefined ? "totp-recovery" : "totp-verify";
    if (
      await rateLimitExceeded(deps, c, [
        { key: `${factor}:${userId}`, limit: 5, windowSeconds: 300, perIp: false },
      ])
    ) {
      return limited();
    }
    // The short window alone would still allow ~1,400 guesses a day.
    if (
      body.recovery_code === undefined &&
      (await rateLimitExceeded(deps, c, [
        { key: `totp-verify-day:${userId}`, limit: 25, windowSeconds: 86_400, perIp: false },
      ]))
    ) {
      return limited("86400");
    }

    const result = await transact(deps.db, async (tx) => {
      const user = await getUserById(tx, userId);
      const credential = await getTotpCredential(tx, userId);
      // An operator reset leaves nothing to verify against: start over. The
      // expiry is re-read against the clock, which moved since the first check.
      if (
        !user ||
        user.status !== "active" ||
        !credential?.confirmed_at ||
        request.expires_at <= Date.now()
      ) {
        abortTx("invalid_totp_token");
      }

      let secondFactor: "totp" | "recovery";
      if (body.recovery_code !== undefined) {
        const recovery = await findActiveRecoveryCodeByHmac(
          tx,
          hmacSha256(deps.env.APP_SUB_PEPPER, body.recovery_code.trim()),
        );
        if (!recovery || recovery.user_id !== userId || !(await consumeRecoveryCode(tx, recovery.id))) {
          abortTx("invalid_code");
        }
        secondFactor = "recovery";
      } else {
        const step = matchTotpStep(
          openSecret(credential.secret, deps.env.TOTP_ENCRYPTION_KEY, {
            context: "totp-secret",
            aad: userId,
          }),
          (body.code ?? "").replace(/\s+/g, ""),
          Date.now(),
          credential.last_used_step,
        );
        if (step === null || !(await advanceTotpStep(tx, userId, credential.secret, step))) {
          abortTx("invalid_code");
        }
        secondFactor = "totp";
      }

      const authTime = Math.floor(Date.now() / 1000);
      if (
        !(await updateAuthRequest(tx, request.id, {
          expectedSessionBinding: request.session_binding,
          context: { ...ctx, secondFactor, authTime },
        }))
      ) {
        abortTx("invalid_totp_token");
      }
      // The pending -> approved move is what makes one challenge yield one code.
      if (!(await setAuthRequestStatus(tx, request.id, "approved", "pending"))) {
        abortTx("invalid_totp_token");
      }
      const { code, codeHash } = mintAuthorizationCode();
      await insertAuthorizationCode(tx, {
        id: uuidv7(),
        authRequestId: request.id,
        codeHash,
        expiresAt: Date.now() + 5 * 60_000,
      });
      const sub = pairwiseSubForUser(deps, userId);
      const action = request.kind === "email_login" ? "email.login" : "password.login";
      await audit(tx, action, sub, `user:${sub}`, reqMeta(c, deps.env));
      return { code };
    });

    if ("error" in result) {
      return result.error === "invalid_totp_token"
        ? c.json(deadChallenge, 401)
        : c.json(err("invalid_code", "code is invalid"), 401);
    }
    return c.json({
      ok: true,
      acr: request.kind === "email_login" ? ACR_EMAIL : ACR_PASSWORD,
      code: result.code,
      state: ctx.state,
      redirect: redirectWithCode(ctx, result.code),
      redirect_uri: body.redirect_uri,
    });
  });

  return app;
}
