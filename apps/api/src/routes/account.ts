import { Hono, type Context } from "hono";
import { isOriginAllowed, normalizeOrigin } from "@headless-auth/config";
import {
  confirmTotpCredential,
  consumeActiveRecoveryCodesForUser,
  consumeRecoveryCode,
  countActiveRecoveryCodesForUser,
  deleteTotpCredential,
  findActiveRecoveryCodeByHmac,
  getTotpCredential,
  upsertPendingTotpCredential,
  deleteCredentialForUser,
  deleteUser,
  getPasswordCredentialByUserId,
  getUserById,
  insertRecoveryCodes,
  listCredentialsForUser,
} from "@headless-auth/db";
import { TotpConfirmRequestSchema, TotpDisableRequestSchema } from "@headless-auth/contracts";
import {
  base32Encode,
  hmacSha256,
  matchTotpStep,
  newRecoveryCode,
  newTotpSecret,
  openSecret,
  otpauthUri,
  sealSecret,
  uuidv7,
} from "@headless-auth/crypto";
import type { AppDeps } from "../app.js";
import { audit, reqMeta } from "../lib/audit.js";
import {
  authenticateBearerIdToken,
  mfaReauthFailure,
  staleAuthFailure,
} from "../lib/id-token-auth.js";
import { rateLimitExceeded } from "../lib/route-rate-limit.js";
import { userRequiresTotp } from "../lib/totp.js";
import { abortTx, lockUser, transact } from "../lib/tx.js";
import { emitSecurityEvent } from "../lib/webhooks.js";
import { credentialDescriptor } from "./token.js";

const err = (code: string, message: string) => ({ error: { code, message } });

async function requireAccountUser(deps: AppDeps, c: Context) {
  const bearer = await authenticateBearerIdToken(deps, c.req.header("authorization"));
  if (bearer.status !== "authenticated" || typeof bearer.claims.sub !== "string") {
    return {
      failure: c.json(err("unauthorized", "a valid bearer id_token is required"), 401),
    } as const;
  }
  return { user: bearer.user, sub: bearer.claims.sub, claims: bearer.claims } as const;
}

// User-scoped self-service account management: every endpoint authenticates
// the end user with Authorization: Bearer <id_token> verified against this
// service's public JWKS (iss=API_ORIGIN, aud=CLIENT_ID, active user). No
// operator token and no RP client credentials are accepted here.
export function accountRoutes(deps: AppDeps) {
  const app = new Hono();

  // Same allowlist-driven CORS as the other inline surfaces, but this surface
  // also serves GET/DELETE so preflights must advertise those methods.
  app.use("/v1/inline/account/*", async (c, next) => {
    const requestOrigin = c.req.header("origin");
    if (requestOrigin && isOriginAllowed(deps.env, requestOrigin)) {
      c.header("access-control-allow-origin", normalizeOrigin(requestOrigin).origin);
      c.header("access-control-allow-methods", "GET, POST, DELETE, OPTIONS");
      c.header("access-control-allow-headers", "content-type, authorization");
      c.header("access-control-max-age", "600");
      c.header("vary", "Origin");
    }
    if (c.req.method === "OPTIONS") return c.body(null, 204);
    await next();
  });

  // Own-account inventory: safe credential metadata plus password presence —
  // public keys, counters, and hashes never leave the service.
  app.get("/v1/inline/account/credentials", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;

    const credentials = await listCredentialsForUser(deps.db, auth.user.id);
    const password = await getPasswordCredentialByUserId(deps.db, auth.user.id);
    return c.json({
      sub: auth.sub,
      username: auth.user.username,
      email: auth.user.email,
      emailVerified: auth.user.email !== null && auth.user.email_verified_at !== null,
      hasPassword: password !== undefined,
      totpEnabled: await userRequiresTotp(deps.db, auth.user.id),
      credentials: credentials.map(credentialDescriptor),
    });
  });

  // Revoke one of the user's own passkeys. The last sign-in method is
  // protected: a password credential — or, when EMAIL_AUTH_ENABLED is on, a
  // verified email that can still receive sign-in OTPs — must remain;
  // otherwise erasing it is an account-deletion decision (DELETE
  // /v1/inline/account), not a credential-revocation one.
  app.delete("/v1/inline/account/credentials/:credentialId", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const stale = staleAuthFailure(c, auth.claims);
    if (stale) return stale;
    const mfa = await mfaReauthFailure(deps, c, auth.user.id, auth.claims);
    if (mfa) return mfa;

    const credentialId = c.req.param("credentialId");
    const result = await transact(deps.db, async (tx) => {
      // Locking the user row on PostgreSQL serializes concurrent revocations so
      // two simultaneous deletes cannot both pass the last-credential check.
      if (tx.dialect === "postgres") {
        await tx.get("SELECT id FROM users WHERE id = ? FOR UPDATE", auth.user.id);
      }
      const credentials = await listCredentialsForUser(tx, auth.user.id);
      const target = credentials.find((row) => row.credential_id === credentialId);
      if (!target) abortTx("not_found");
      if (credentials.length <= 1) {
        const password = await getPasswordCredentialByUserId(tx, auth.user.id);
        const emailOtpSignIn =
          deps.env.EMAIL_AUTH_ENABLED &&
          auth.user.email !== null &&
          auth.user.email_verified_at !== null;
        if (!password && !emailOtpSignIn) abortTx("last_credential");
      }
      if (!(await deleteCredentialForUser(tx, auth.user.id, credentialId))) {
        abortTx("not_found");
      }
      await audit(
        tx,
        "credential.revoked",
        auth.sub,
        `user:${auth.sub}`,
        reqMeta(c, deps.env),
      );
      return { remaining: credentials.length - 1 };
    });

    if ("error" in result) {
      if (result.error === "last_credential") {
        return c.json(
          err(
            "last_credential",
            "cannot revoke the last credential; add another sign-in method or use DELETE /v1/inline/account for erasure",
          ),
          409,
        );
      }
      return c.json(err("not_found", "credential not found"), 404);
    }
    void emitSecurityEvent(deps, {
      type: "credential.revoked",
      sub: auth.sub,
      actor: `user:${auth.sub}`,
      data: { credentialId },
    });
    return c.json({ ok: true, remainingCredentials: result.remaining });
  });

  // Rotate the account's recovery-code set: all active codes are consumed and
  // exactly ten fresh pkr-… codes are returned once in this response.
  app.post("/v1/inline/account/recovery-codes/rotate", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const stale = staleAuthFailure(c, auth.claims);
    if (stale) return stale;
    const mfa = await mfaReauthFailure(deps, c, auth.user.id, auth.claims);
    if (mfa) return mfa;

    const result = await transact(deps.db, async (tx) => {
      await lockUser(tx, auth.user.id);
      const user = await getUserById(tx, auth.user.id);
      if (!user || user.status !== "active") abortTx("unauthorized");
      await consumeActiveRecoveryCodesForUser(tx, user.id);
      const recoveryCodes = Array.from({ length: 10 }, () => newRecoveryCode());
      await insertRecoveryCodes(
        tx,
        user.id,
        recoveryCodes.map((code) => ({
          id: uuidv7(),
          codeHmac: hmacSha256(deps.env.APP_SUB_PEPPER, code),
        })),
      );
      await audit(
        tx,
        "recovery_codes.rotated",
        auth.sub,
        `user:${auth.sub}`,
        reqMeta(c, deps.env),
      );
      return { recoveryCodes };
    });

    if ("error" in result) {
      return c.json(err("unauthorized", "a valid bearer id_token is required"), 401);
    }
    return c.json({ recoveryCodes: result.recoveryCodes });
  });

  // Start TOTP set-up: a fresh secret, not yet enforced until confirmed.
  app.post("/v1/inline/account/totp/enroll", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const stale = staleAuthFailure(c, auth.claims);
    if (stale) return stale;
    if (!deps.env.TOTP_ENABLED) {
      return c.json(err("feature_disabled", "TOTP set-up is disabled"), 404);
    }

    const secret = newTotpSecret();
    const stored = await upsertPendingTotpCredential(deps.db, {
      userId: auth.user.id,
      secret: sealSecret(secret, deps.env.TOTP_ENCRYPTION_KEY, {
        context: "totp-secret",
        aad: auth.user.id,
      }),
    });
    if (!stored) {
      return c.json(err("totp_already_enabled", "TOTP is already enabled"), 409);
    }
    return c.json({
      secret: base32Encode(secret),
      otpauth_uri: otpauthUri({
        secret,
        issuer: deps.env.RP_NAME,
        account: auth.user.username ?? auth.user.email ?? auth.sub,
      }),
    });
  });

  // Proving one code turns TOTP on. Recovery codes are issued only when the
  // account has none left, so a saved set is never silently voided.
  app.post("/v1/inline/account/totp/confirm", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const stale = staleAuthFailure(c, auth.claims);
    if (stale) return stale;
    if (!deps.env.TOTP_ENABLED) {
      return c.json(err("feature_disabled", "TOTP set-up is disabled"), 404);
    }
    const body = TotpConfirmRequestSchema.parse(await c.req.json());
    if (
      await rateLimitExceeded(deps, c, [
        { key: "totp-confirm", limit: 10, windowSeconds: 300 },
        { key: `totp-confirm:${auth.user.id}`, limit: 5, windowSeconds: 300, perIp: false },
      ])
    ) {
      c.header("retry-after", "300");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const pending = await getTotpCredential(deps.db, auth.user.id);
    if (pending && pending.confirmed_at !== null) {
      return c.json(err("totp_already_enabled", "TOTP is already enabled"), 409);
    }
    const step = pending
      ? matchTotpStep(
          openSecret(pending.secret, deps.env.TOTP_ENCRYPTION_KEY, {
            context: "totp-secret",
            aad: auth.user.id,
          }),
          body.code.replace(/\s+/g, ""),
          Date.now(),
          null,
        )
      : null;
    if (!pending || step === null) return c.json(err("invalid_code", "code is invalid"), 401);

    const result = await transact(deps.db, async (tx) => {
      // Serializes with rotate and recovery, which also write this user's codes.
      await lockUser(tx, auth.user.id);
      if (!(await confirmTotpCredential(tx, auth.user.id, pending.secret, step))) {
        abortTx("invalid_code");
      }
      let recoveryCodes: string[] | undefined;
      if ((await countActiveRecoveryCodesForUser(tx, auth.user.id)) === 0) {
        recoveryCodes = Array.from({ length: 10 }, () => newRecoveryCode());
        await insertRecoveryCodes(
          tx,
          auth.user.id,
          recoveryCodes.map((code) => ({
            id: uuidv7(),
            codeHmac: hmacSha256(deps.env.APP_SUB_PEPPER, code),
          })),
        );
      }
      await audit(tx, "totp.enabled", auth.sub, `user:${auth.sub}`, reqMeta(c, deps.env));
      return { recoveryCodes };
    });

    if ("error" in result) return c.json(err("invalid_code", "code is invalid"), 401);
    return c.json({
      ok: true,
      ...(result.recoveryCodes ? { recoveryCodes: result.recoveryCodes } : {}),
    });
  });

  app.delete("/v1/inline/account/totp", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const stale = staleAuthFailure(c, auth.claims);
    if (stale) return stale;

    const existing = await getTotpCredential(deps.db, auth.user.id);
    if (!existing?.confirmed_at) {
      return c.json(err("not_found", "TOTP is not enabled"), 404);
    }

    const rawText = await c.req.text();
    const rawJson: unknown = rawText.trim() === "" ? {} : JSON.parse(rawText);
    const normalized =
      rawJson && typeof rawJson === "object" && !Array.isArray(rawJson)
        ? {
            ...(rawJson as Record<string, unknown>),
            recovery_code:
              (rawJson as Record<string, unknown>).recovery_code ??
              (rawJson as Record<string, unknown>).recoveryCode,
          }
        : rawJson;
    const body = TotpDisableRequestSchema.parse(normalized);

    const limited = (retryAfter = "300") => {
      c.header("retry-after", retryAfter);
      return c.json(err("rate_limited", "too many requests"), 429);
    };
    if (
      await rateLimitExceeded(deps, c, [
        { key: "totp-disable", limit: 10, windowSeconds: 300 },
        { key: `totp-disable:${auth.user.id}`, limit: 5, windowSeconds: 300, perIp: false },
      ])
    ) {
      return limited();
    }
    if (
      body.code !== undefined &&
      (await rateLimitExceeded(deps, c, [
        { key: `totp-verify-day:${auth.user.id}`, limit: 25, windowSeconds: 86_400, perIp: false },
      ]))
    ) {
      return limited("86400");
    }

    const result = await transact(deps.db, async (tx) => {
      await lockUser(tx, auth.user.id);
      const credential = await getTotpCredential(tx, auth.user.id);
      if (!credential?.confirmed_at) abortTx("not_found");

      if (body.recovery_code !== undefined) {
        const recovery = await findActiveRecoveryCodeByHmac(
          tx,
          hmacSha256(deps.env.APP_SUB_PEPPER, body.recovery_code.trim()),
        );
        if (
          !recovery ||
          recovery.user_id !== auth.user.id ||
          !(await consumeRecoveryCode(tx, recovery.id))
        ) {
          abortTx("invalid_code");
        }
      } else {
        const step = matchTotpStep(
          openSecret(credential.secret, deps.env.TOTP_ENCRYPTION_KEY, {
            context: "totp-secret",
            aad: auth.user.id,
          }),
          (body.code ?? "").replace(/\s+/g, ""),
          Date.now(),
          credential.last_used_step,
        );
        if (step === null) abortTx("invalid_code");
      }

      if (!(await deleteTotpCredential(tx, auth.user.id))) abortTx("not_found");
      await audit(tx, "totp.disabled", auth.sub, `user:${auth.sub}`, reqMeta(c, deps.env));
      return { ok: true };
    });
    if ("error" in result) {
      if (result.error === "invalid_code") {
        return c.json(err("invalid_code", "code is invalid"), 401);
      }
      return c.json(err("not_found", "TOTP is not enabled"), 404);
    }
    void emitSecurityEvent(deps, {
      type: "totp.disabled",
      sub: auth.sub,
      actor: `user:${auth.sub}`,
    });
    return c.json({ ok: true });
  });

  // Self-service GDPR Art. 17 erasure. The users-row delete cascades passkeys,
  // the password credential, recovery codes, email verification rows, and RBAC
  // assignments; auth_requests keep no user link. Irreversible — a fresh
  // auth_time is mandatory.
  app.delete("/v1/inline/account", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const stale = staleAuthFailure(c, auth.claims);
    if (stale) return stale;
    const mfa = await mfaReauthFailure(deps, c, auth.user.id, auth.claims);
    if (mfa) return mfa;

    const result = await transact(deps.db, async (tx) => {
      if (tx.dialect === "postgres") {
        await tx.get("SELECT id FROM users WHERE id = ? FOR UPDATE", auth.user.id);
      }
      if (!(await deleteUser(tx, auth.user.id))) abortTx("not_found");
      await audit(
        tx,
        "user.erased",
        auth.sub,
        `user:${auth.sub}`,
        reqMeta(c, deps.env),
      );
      return { erased: true };
    });

    if ("error" in result) {
      return c.json(err("not_found", "user not found"), 404);
    }
    void emitSecurityEvent(deps, {
      type: "user.erased",
      sub: auth.sub,
      actor: `user:${auth.sub}`,
    });
    return c.json({ ok: true, erased: true });
  });

  return app;
}
