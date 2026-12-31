import { Hono, type Context } from "hono";
import {
  isOriginAllowed,
  normalizeOrigin,
  parseApiKeySelfServiceScopes,
  resolveSelfServiceDefaultTtl,
} from "@headless-auth/config";
import {
  confirmTotpCredential,
  consumeActiveRecoveryCodesForUser,
  consumeRecoveryCode,
  countActiveRecoveryCodesForUser,
  deleteTotpCredential,
  findActiveRecoveryCodeByHmac,
  getApiKeyById,
  getTotpCredential,
  upsertPendingTotpCredential,
  deleteCredentialForUser,
  deleteUser,
  endSignInsForUser,
  getPasswordCredentialByUserId,
  insertRecoveryCodes,
  listCredentialsForUser,
  queryApiKeys,
  revokeApiKey,
} from "@headless-auth/db";
import {
  AccountApiKeyCreateRequestSchema,
  TotpConfirmRequestSchema,
  TotpDisableRequestSchema,
} from "@headless-auth/contracts";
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
import { z } from "zod";
import type { AppDeps } from "../app.js";
import {
  API_KEY_UUID_RE,
  apiKeyDescriptor,
  mintApiKeyInTx,
  revokeSelfServiceApiKeysForUser,
} from "../lib/api-key-lifecycle.js";
import { audit, auditFailure, reqMeta } from "../lib/audit.js";
import { ensureSigningKey } from "../lib/jwks.js";
import { cursorQueryParam, limitQueryParam, orderQueryParam } from "../lib/list-query.js";
import {
  authenticateAccountToken,
  mfaReauthFailure,
  renewAccountToken,
  requireSecondFactor,
  requireStrongSignIn,
  strongSignInFailure,
  strongSignInRequired,
} from "../lib/account-token.js";
import { rateLimitExceeded } from "../lib/route-rate-limit.js";
import { queueSecurityNotice } from "../lib/security-notices.js";
import { userRequiresTotp } from "../lib/totp.js";
import { abortTx, lockActiveUser, transact } from "../lib/tx.js";
import { kickOutboxes } from "../lib/kick-outboxes.js";
import { credentialDescriptor } from "./token.js";

const AccountApiKeyListQuerySchema = z.object({
  limit: limitQueryParam,
  cursor: cursorQueryParam,
  sort: z.enum(["created_at", "expires_at"]).optional(),
  order: orderQueryParam,
  status: z.enum(["active", "expired", "revoked"]).optional(),
});

const err = (code: string, message: string) => ({ error: { code, message } });

const unauthorized = (c: Context) =>
  c.json(err("unauthorized", "a valid account token is required; sign in again"), 401);

/** The answer when a change was refused inside its transaction, for a reason of the caller's. */
const callerRefused = (c: Context, error: string) =>
  error === "unauthorized"
    ? unauthorized(c)
    : error === "reauth_required"
      ? strongSignInRequired(c)
      : null;

async function requireAccountUser(deps: AppDeps, c: Context) {
  const bearer = await authenticateAccountToken(deps, c.req.header("authorization"));
  if (bearer.status !== "authenticated" || typeof bearer.claims.sub !== "string") {
    return { failure: unauthorized(c) } as const;
  }
  return { user: bearer.user, sub: bearer.claims.sub, claims: bearer.claims } as const;
}

// User-scoped self-service account management: every endpoint authenticates
// the end user with Authorization: Bearer <account_token>, which expires 15
// minutes after the sign-in. No id_token, operator token, or RP client
// credentials are accepted here.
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
    const mfa = await mfaReauthFailure(deps, c, auth.user.id, auth.claims);
    if (mfa) return mfa;
    const weak = await strongSignInFailure(deps, c, auth.user, auth.claims);
    if (weak) return weak;

    const credentialId = c.req.param("credentialId");
    const result = await transact(deps.db, async (tx) => {
      // The lock also serializes concurrent revocations, so two simultaneous
      // deletes cannot both pass the last-credential check.
      const user = await lockActiveUser(tx, auth.user.id, auth.user.account_token_epoch);
      await requireStrongSignIn(tx, deps.env, user, auth.claims);
      const credentials = await listCredentialsForUser(tx, auth.user.id);
      const target = credentials.find((row) => row.credential_id === credentialId);
      if (!target) abortTx("not_found");
      if (credentials.length <= 1) {
        const password = await getPasswordCredentialByUserId(tx, auth.user.id);
        const emailOtpSignIn =
          deps.env.EMAIL_AUTH_ENABLED &&
          user.email !== null &&
          user.email_verified_at !== null;
        if (!password && !emailOtpSignIn) abortTx("last_credential");
      }
      if (!(await deleteCredentialForUser(tx, auth.user.id, credentialId))) {
        abortTx("not_found");
      }
      const epoch = await endSignInsForUser(tx, auth.user.id);
      await revokeSelfServiceApiKeysForUser(
        deps,
        tx,
        auth.user.id,
        auth.sub,
        `user:${auth.sub}`,
        reqMeta(c, deps.env),
      );
      await audit(
        tx,
        "credential.revoked",
        auth.sub,
        `user:${auth.sub}`,
        reqMeta(c, deps.env),
      );
      await deps.eventOutbox!.enqueue(tx, {
        type: "credential.revoked",
        sub: auth.sub,
        actor: `user:${auth.sub}`,
        data: { credentialId },
      });
      await queueSecurityNotice(deps, tx, "passkey_removed", auth.user);
      return { remaining: credentials.length - 1, epoch };
    });

    const refused = "error" in result ? callerRefused(c, result.error) : null;
    if (refused) return refused;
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
    kickOutboxes(deps);
    return c.json({
      ok: true,
      remainingCredentials: result.remaining,
      ...(await renewAccountToken(deps, auth.claims, result.epoch)),
    });
  });

  // Rotate the account's recovery-code set: all active codes are consumed and
  // exactly ten fresh pkr-… codes are returned once in this response.
  app.post("/v1/inline/account/recovery-codes/rotate", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const mfa = await mfaReauthFailure(deps, c, auth.user.id, auth.claims);
    if (mfa) return mfa;
    const weak = await strongSignInFailure(deps, c, auth.user, auth.claims);
    if (weak) return weak;

    const result = await transact(deps.db, async (tx) => {
      const user = await lockActiveUser(tx, auth.user.id, auth.user.account_token_epoch);
      await requireStrongSignIn(tx, deps.env, user, auth.claims);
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
      await queueSecurityNotice(deps, tx, "recovery_codes_rotated", user);
      return { recoveryCodes };
    });

    if ("error" in result) return callerRefused(c, result.error) ?? unauthorized(c);
    kickOutboxes(deps);
    return c.json({ recoveryCodes: result.recoveryCodes });
  });

  // Start TOTP set-up: a fresh secret, not yet enforced until confirmed.
  app.post("/v1/inline/account/totp/enroll", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    if (!deps.env.TOTP_ENABLED) {
      return c.json(err("feature_disabled", "TOTP set-up is disabled"), 404);
    }
    const weak = await strongSignInFailure(deps, c, auth.user, auth.claims);
    if (weak) return weak;

    const secret = newTotpSecret();
    const result = await transact(deps.db, async (tx) => {
      const user = await lockActiveUser(tx, auth.user.id, auth.user.account_token_epoch);
      await requireStrongSignIn(tx, deps.env, user, auth.claims);
      const stored = await upsertPendingTotpCredential(tx, {
        userId: auth.user.id,
        secret: sealSecret(secret, deps.env.TOTP_ENCRYPTION_KEY, {
          context: "totp-secret",
          aad: auth.user.id,
        }),
      });
      if (!stored) abortTx("totp_already_enabled");
      return { ok: true };
    });
    const refused = "error" in result ? callerRefused(c, result.error) : null;
    if (refused) return refused;
    if ("error" in result) {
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
    if (!deps.env.TOTP_ENABLED) {
      return c.json(err("feature_disabled", "TOTP set-up is disabled"), 404);
    }
    const weak = await strongSignInFailure(deps, c, auth.user, auth.claims);
    if (weak) return weak;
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
      const user = await lockActiveUser(tx, auth.user.id, auth.user.account_token_epoch);
      await requireStrongSignIn(tx, deps.env, user, auth.claims);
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
      await queueSecurityNotice(deps, tx, "totp_enabled", user);
      return { recoveryCodes };
    });

    const refused = "error" in result ? callerRefused(c, result.error) : null;
    if (refused) return refused;
    if ("error" in result) return c.json(err("invalid_code", "code is invalid"), 401);
    kickOutboxes(deps);
    return c.json({
      ok: true,
      ...(result.recoveryCodes ? { recoveryCodes: result.recoveryCodes } : {}),
    });
  });

  app.delete("/v1/inline/account/totp", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;

    const existing = await getTotpCredential(deps.db, auth.user.id);
    if (!existing?.confirmed_at) {
      return c.json(err("not_found", "TOTP is not enabled"), 404);
    }

    const rawText = await c.req.text();
    const rawJson: unknown = rawText.trim() === "" ? {} : JSON.parse(rawText);
    const body = TotpDisableRequestSchema.parse(rawJson);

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
      await lockActiveUser(tx, auth.user.id, auth.user.account_token_epoch);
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
      const epoch = await endSignInsForUser(tx, auth.user.id);
      await revokeSelfServiceApiKeysForUser(
        deps,
        tx,
        auth.user.id,
        auth.sub,
        `user:${auth.sub}`,
        reqMeta(c, deps.env),
      );
      await audit(tx, "totp.disabled", auth.sub, `user:${auth.sub}`, reqMeta(c, deps.env));
      await deps.eventOutbox!.enqueue(tx, {
        type: "totp.disabled",
        sub: auth.sub,
        actor: `user:${auth.sub}`,
      });
      await queueSecurityNotice(deps, tx, "totp_disabled", auth.user);
      return { epoch };
    });
    if ("error" in result && result.error === "unauthorized") return unauthorized(c);
    if ("error" in result) {
      if (result.error === "invalid_code") {
        await auditFailure(
          deps,
          c,
          body.recovery_code === undefined ? "totp.verify_failed" : "recovery_code.verify_failed",
          auth.sub,
          `user:${auth.sub}`,
        );
        return c.json(err("invalid_code", "code is invalid"), 401);
      }
      return c.json(err("not_found", "TOTP is not enabled"), 404);
    }
    kickOutboxes(deps);
    return c.json({ ok: true, ...(await renewAccountToken(deps, auth.claims, result.epoch)) });
  });

  // Self-service GDPR Art. 17 erasure. The users-row delete cascades passkeys,
  // the password credential, recovery codes, email verification rows, and RBAC
  // assignments; auth_requests keep no user link. Irreversible.
  app.delete("/v1/inline/account", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const mfa = await mfaReauthFailure(deps, c, auth.user.id, auth.claims);
    if (mfa) return mfa;
    const weak = await strongSignInFailure(deps, c, auth.user, auth.claims);
    if (weak) return weak;

    const result = await transact(deps.db, async (tx) => {
      const user = await lockActiveUser(tx, auth.user.id, auth.user.account_token_epoch);
      await requireStrongSignIn(tx, deps.env, user, auth.claims);
      if (!(await deleteUser(tx, auth.user.id))) abortTx("not_found");
      await audit(
        tx,
        "user.erased",
        auth.sub,
        `user:${auth.sub}`,
        reqMeta(c, deps.env),
      );
      await deps.eventOutbox!.enqueue(tx, {
        type: "user.erased",
        sub: auth.sub,
        actor: `user:${auth.sub}`,
      });
      return { erased: true };
    });

    const refused = "error" in result ? callerRefused(c, result.error) : null;
    if (refused) return refused;
    if ("error" in result) {
      return c.json(err("not_found", "user not found"), 404);
    }
    kickOutboxes(deps);
    return c.json({ ok: true, erased: true });
  });

  // ── Optional self-service human API keys (API_KEY_SELF_SERVICE_ENABLED) ───
  const selfServiceDisabled = (c: Context) =>
    !deps.env.API_KEYS_ENABLED || !deps.env.API_KEY_SELF_SERVICE_ENABLED
      ? c.json(err("feature_disabled", "self-service API keys are disabled"), 404)
      : null;

  app.get("/v1/inline/account/api-keys", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const disabled = selfServiceDisabled(c);
    if (disabled) return disabled;

    const query = AccountApiKeyListQuerySchema.parse({
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
      sort: c.req.query("sort"),
      order: c.req.query("order"),
      status: c.req.query("status"),
    });
    const page = await queryApiKeys(deps.db, {
      limit: query.limit,
      cursor: query.cursor,
      sort: query.sort,
      order: query.order,
      userId: auth.user.id,
      status: query.status,
    });
    const at = Date.now();
    return c.json({
      apiKeys: page.rows.map((row) => apiKeyDescriptor(deps, row, at)),
      nextCursor: page.nextCursor,
    });
  });

  app.post("/v1/inline/account/api-keys", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const disabled = selfServiceDisabled(c);
    if (disabled) return disabled;
    const mfa = await mfaReauthFailure(deps, c, auth.user.id, auth.claims);
    if (mfa) return mfa;
    const weak = await strongSignInFailure(deps, c, auth.user, auth.claims);
    if (weak) return weak;

    const body = AccountApiKeyCreateRequestSchema.parse(await c.req.json());
    const ttlSeconds = body.expires_in_seconds ?? resolveSelfServiceDefaultTtl(deps.env);
    if (ttlSeconds > deps.env.API_KEY_SELF_SERVICE_MAX_TTL_SECONDS) {
      return c.json(
        err(
          "bad_request",
          `expires_in_seconds exceeds configured maximum of ${deps.env.API_KEY_SELF_SERVICE_MAX_TTL_SECONDS}`,
        ),
        400,
      );
    }

    const audience = deps.env.API_KEY_SELF_SERVICE_AUDIENCE;
    if (!audience) {
      return c.json(
        err("feature_disabled", "API_KEY_SELF_SERVICE_AUDIENCE is not configured"),
        404,
      );
    }

    const allowedScopes = new Set(parseApiKeySelfServiceScopes(deps.env.API_KEY_SELF_SERVICE_SCOPES));
    const requestedScopes = [...new Set(body.scopes ?? [])].sort();
    if (requestedScopes.some((scope) => !allowedScopes.has(scope))) {
      return c.json(
        err("invalid_scope", "requested scopes are not allowed for self-service API keys"),
        400,
      );
    }

    const meta = reqMeta(c, deps.env);

    const attemptMint = () =>
      transact(deps.db, async (tx) => {
        const user = await lockActiveUser(tx, auth.user.id, auth.user.account_token_epoch);
        await requireSecondFactor(tx, user, auth.claims);
        await requireStrongSignIn(tx, deps.env, user, auth.claims);
        const minted = await mintApiKeyInTx(deps, tx, {
          user,
          audience,
          origin: "self_service",
          label: body.label,
          roles: body.roles,
          groups: body.groups,
          inheritRoles: body.inherit_roles,
          inheritGroups: body.inherit_groups,
          scopes: requestedScopes,
          ext: undefined,
          ttlSeconds,
          actor: `user:${auth.sub}`,
          meta,
        });
        await queueSecurityNotice(deps, tx, "api_key_created", user);
        return minted;
      });

    let result = await attemptMint();
    if ("error" in result && result.error === "no_signing_key") {
      await ensureSigningKey(deps.db, deps.env.JWKS_ENCRYPTION_KEY);
      result = await attemptMint();
    }

    const refused = "error" in result ? callerRefused(c, result.error) : null;
    if (refused) return refused;
    if ("error" in result) {
      if (result.error === "api_key_limit_reached") {
        return c.json(
          err("api_key_limit_reached", "you have reached the maximum number of active API keys"),
          409,
        );
      }
      if (result.error === "role_not_assigned") {
        return c.json(
          err("role_not_assigned", "requested roles must be assigned to your account"),
          400,
        );
      }
      if (result.error === "group_not_assigned") {
        return c.json(
          err("group_not_assigned", "requested groups must be assigned to your account"),
          400,
        );
      }
      throw new Error(`unexpected self-service API key mint failure: ${result.error}`);
    }

    kickOutboxes(deps);
    return c.json(
      { ...result.descriptor, token: result.token, token_type: "Bearer" as const },
      201,
    );
  });

  app.delete("/v1/inline/account/api-keys/:id", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const disabled = selfServiceDisabled(c);
    if (disabled) return disabled;

    const id = c.req.param("id");
    if (!API_KEY_UUID_RE.test(id)) {
      return c.json(err("not_found", "API key not found"), 404);
    }

    const meta = reqMeta(c, deps.env);
    const result = await transact(deps.db, async (tx) => {
      await lockActiveUser(tx, auth.user.id, auth.user.account_token_epoch);
      const row = await getApiKeyById(tx, id);
      if (!row || row.user_id !== auth.user.id) abortTx("not_found");
      if (row.revoked_at !== null) abortTx("conflict");
      const revokedAt = Date.now();
      if (!(await revokeApiKey(tx, id, revokedAt))) abortTx("conflict");
      await audit(tx, "api_key.revoked", `user:${auth.sub} key:${id}`, `user:${auth.sub}`, meta);
      await deps.eventOutbox!.enqueue(tx, {
        type: "api_key.revoked",
        sub: auth.sub,
        actor: `user:${auth.sub}`,
        data: { keyId: id, audience: row.audience, expiresAt: row.expires_at },
      });
      return { id, revokedAt };
    });

    const refused = "error" in result ? callerRefused(c, result.error) : null;
    if (refused) return refused;
    if ("error" in result) {
      if (result.error === "not_found") return c.json(err("not_found", "API key not found"), 404);
      return c.json(err("conflict", "API key is already revoked"), 409);
    }
    kickOutboxes(deps);
    return c.json({ ok: true, id: result.id, revokedAt: result.revokedAt });
  });

  return app;
}
