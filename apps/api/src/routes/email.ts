import { Hono, type Context } from "hono";
import type { JWTPayload } from "jose";
import {
  ACR_EMAIL,
  EmailVerificationConfirmRequestSchema,
  EmailVerificationStartRequestSchema,
  InlineEmailLoginConfirmRequestSchema,
  InlineEmailLoginStartRequestSchema,
} from "@headless-auth/contracts";
import { normalizeEmail, sealSecret, sha256, uuidv7 } from "@headless-auth/crypto";
import {
  withTx,
  consumeEmailVerificationByTokenHash,
  endSignInsForUser,
  getUserByEmail,
  insertAuthRequest,
  insertAuthorizationCode,
  insertEmailVerification,
  invalidateActiveEmailVerificationsForUserAndPurpose,
  updateUserEmail,
  type UserRow,
} from "@headless-auth/db";
import { isOriginAllowed, normalizeOrigin } from "@headless-auth/config";
import type { AppDeps } from "../app.js";
import { audit, reqMeta } from "../lib/audit.js";
import { bodyClientCredentialsValid } from "../lib/body-client-auth.js";
import {
  mayNotifyAddressOwner,
  consumeEmailCode,
  newEmailChallenge,
  queueEmailChallenge,
  queueEmailVerification,
} from "../lib/email-challenges.js";
import {
  authenticateAccountToken,
  mfaReauthFailure,
  renewAccountToken,
  requireStrongSignIn,
  strongSignInFailure,
  strongSignInRequired,
} from "../lib/account-token.js";
import { rateLimitExceeded } from "../lib/route-rate-limit.js";
import { requirePow } from "../lib/pow.js";
import { equalizeTiming } from "../lib/timing.js";
import { queueSecurityNotice } from "../lib/security-notices.js";
import { revokeSelfServiceApiKeysForUser } from "../lib/api-key-lifecycle.js";
import { kickOutboxes } from "../lib/kick-outboxes.js";
import { startTotpChallenge, TOTP_CHALLENGE_TTL_SECONDS, userRequiresTotp } from "../lib/totp.js";
import { abortTx, lockActiveUser, transact } from "../lib/tx.js";
import { pairwiseSubForUser, resolveUserBySub } from "../lib/user-resolution.js";
import {
  mintAuthorizationCode,
  redirectWithCode,
  validateRedirectUri,
  type InlineCtx,
} from "./inline.js";

const err = (code: string, message: string) => ({ error: { code, message } });
const VERIFY_EMAIL_PURPOSE = "verify_email";
const EMAIL_LOGIN_PURPOSE = "email_login";

/** `claims` are those of the account token; a backend with client credentials has none. */
interface VerificationCaller {
  user: UserRow;
  claims?: JWTPayload;
}

function normalizeVerificationBody(raw: unknown): unknown {
  if (!raw || typeof raw !== "object") return raw;
  const record = raw as Record<string, unknown>;
  return {
    ...record,
    ...(typeof record.email === "string" ? { email: normalizeEmail(record.email) } : {}),
  };
}

function compactContext(ctx: InlineCtx): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(ctx).filter(([, value]) => value !== undefined),
  );
}

function redirectValidationErrorResponse(
  c: Context,
  validation: ReturnType<typeof validateRedirectUri>,
) {
  if (!("error" in validation)) return null;
  const message =
    validation.error === "invalid_origin"
      ? "Origin header must match redirect_uri origin"
      : "redirect_uri origin is not allowed";
  return c.json(err(validation.error, message), validation.status);
}

function hashIdentifier(value: string): string {
  return sha256(value).toString("base64url");
}

export function emailRoutes(deps: AppDeps) {
  const app = new Hono();

  const verificationRateLimited = (c: Context) => {
    c.header("retry-after", "600");
    return c.json(err("rate_limited", "too many requests"), 429);
  };

  /**
   * The account an email verification acts on, proven by an account token or by RP
   * credentials plus `sub`. The emailed code alone is not enough: it proves who reads
   * the inbox, not whose account asked, so a stranger's registration could otherwise
   * claim the address when its owner follows the link.
   */
  async function authenticateVerificationCaller(
    c: Context,
    body: {
      sub?: string | undefined;
      client_id?: string | undefined;
      client_secret?: string | undefined;
    },
    bucket: string,
  ): Promise<VerificationCaller | { failure: Response }> {
    const authorization = c.req.header("authorization");
    const rpAuthenticated = bodyClientCredentialsValid(deps, body, authorization);
    // An RP backend acts for all its users from one address, so it has no per-IP cap here.
    if (
      !rpAuthenticated &&
      (await rateLimitExceeded(deps, c, [{ key: bucket, limit: 10, windowSeconds: 600 }]))
    ) {
      return { failure: verificationRateLimited(c) };
    }

    const bearer = await authenticateAccountToken(deps, authorization);
    if (bearer.status === "invalid") {
      return { failure: c.json(err("unauthorized", "invalid account token"), 401) };
    }
    if (bearer.status === "authenticated") {
      // The address can sign in and reset the password, so changing it is as sensitive.
      const failure =
        (await mfaReauthFailure(deps, c, bearer.user.id, bearer.claims)) ??
        (await strongSignInFailure(deps, c, bearer.user, bearer.claims));
      return failure ? { failure } : { user: bearer.user, claims: bearer.claims };
    }

    if (!rpAuthenticated) {
      const triedRpCredentials =
        body.client_id !== undefined ||
        body.client_secret !== undefined ||
        authorization?.startsWith("Basic ") === true;
      return {
        failure: triedRpCredentials
          ? c.json(err("invalid_client", "unknown client credentials"), 401)
          : c.json(
              err(
                "unauthorized",
                "an account token or relying-party credentials with sub are required",
              ),
              401,
            ),
      };
    }
    if (!body.sub) {
      return {
        failure: c.json(
          err("bad_request", "sub is required with relying-party credentials"),
          400,
        ),
      };
    }
    const user = await resolveUserBySub(deps, body.sub);
    if (!user || user.status !== "active") {
      return { failure: c.json(err("not_found", "user not found"), 404) };
    }
    if (user.kind === "service") {
      return {
        failure: c.json(
          err("service_account", "service accounts cannot attach an email address"),
          409,
        ),
      };
    }
    return { user };
  }

  /** For {@link lockActiveUser}: only an account token is tied to an epoch. */
  const epochOf = (caller: VerificationCaller) =>
    caller.claims ? caller.user.account_token_epoch : undefined;
  const callerRefused = (c: Context, caller: VerificationCaller, error: string) => {
    if (error === "reauth_required") return strongSignInRequired(c);
    return caller.claims
      ? c.json(err("unauthorized", "invalid account token"), 401)
      : c.json(err("not_found", "user not found"), 404);
  };

  app.use("/v1/inline/email/*", async (c, next) => {
    const requestOrigin = c.req.header("origin");
    if (requestOrigin && isOriginAllowed(deps.env, requestOrigin)) {
      c.header("access-control-allow-origin", normalizeOrigin(requestOrigin).origin);
      c.header("access-control-allow-methods", "POST, OPTIONS");
      c.header("access-control-allow-headers", "content-type, authorization");
      c.header("access-control-max-age", "600");
      c.header("vary", "Origin");
    }
    if (c.req.method === "OPTIONS") return c.body(null, 204);
    await next();
  });

  app.use("/v1/inline/email/*", async (c, next) => {
    if (!deps.env.EMAIL_AUTH_ENABLED) {
      return c.json(err("feature_disabled", "email authentication is disabled"), 403);
    }
    await next();
  });

  app.post("/v1/inline/email/login/start", async (c) => {
    const body = InlineEmailLoginStartRequestSchema.parse(
      normalizeVerificationBody(await c.req.json()),
    );
    const validation = validateRedirectUri(deps, {
      redirectUri: body.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    const failure = redirectValidationErrorResponse(c, validation);
    if (failure) return failure;

    const email = normalizeEmail(body.email);
    const emailHash = hashIdentifier(email);
    if (
      await rateLimitExceeded(deps, c, [
        { key: "email-login-start", limit: 10, windowSeconds: 600 },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const powFailure = await requirePow(deps, c, body.pow, "email");
    if (powFailure) return powFailure;

    if (
      await rateLimitExceeded(deps, c, [
        { key: `email-login-start:${emailHash}`, limit: 5, windowSeconds: 600, perIp: false },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const startedAt = performance.now();
    const user = await getUserByEmail(deps.db, email);
    if (user?.status === "active" && user.email_verified_at !== null) {
      const challenge = newEmailChallenge("eml", deps.env.EMAIL_VERIFICATION_TTL_SECONDS);
      await withTx(deps.db, async (tx) => {
        await invalidateActiveEmailVerificationsForUserAndPurpose(
          tx,
          user.id,
          EMAIL_LOGIN_PURPOSE,
        );
        await insertEmailVerification(tx, {
          id: challenge.id,
          userId: user.id,
          email,
          purpose: EMAIL_LOGIN_PURPOSE,
          tokenHash: challenge.tokenHash,
          expiresAt: challenge.expiresAt,
        });
        await queueEmailChallenge(deps, tx, {
          kind: "email_login",
          to: email,
          userId: user.id,
          challenge,
        });
      });
      deps.emailOutbox!.kick();
      const sub = pairwiseSubForUser(deps, user.id);
      await audit(deps.db, "email.login_started", sub, `user:${sub}`, reqMeta(c, deps.env));
    } else {
      const dummy = newEmailChallenge("eml", deps.env.EMAIL_VERIFICATION_TTL_SECONDS);
      sealSecret(Buffer.from(dummy.token, "utf8"), deps.env.EMAIL_QUEUE_ENCRYPTION_KEY, {
        context: "email-outbox",
        aad: `${dummy.id}:email_login`,
      });
    }
    await equalizeTiming(startedAt);

    return c.json({ ok: true }, 202);
  });

  app.post("/v1/inline/email/login/confirm", async (c) => {
    const body = InlineEmailLoginConfirmRequestSchema.parse(
      normalizeVerificationBody(await c.req.json()),
    );
    const validation = validateRedirectUri(deps, {
      redirectUri: body.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    const failure = redirectValidationErrorResponse(c, validation);
    if (failure) return failure;
    if (!("redirectOrigin" in validation)) throw new Error("unreachable");

    if (
      await rateLimitExceeded(deps, c, [
        { key: "email-login-confirm", limit: 10, windowSeconds: 600 },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const ctx: InlineCtx = {
      redirectUri: body.redirect_uri,
      state: body.state,
      nonce: body.nonce,
      codeChallenge: body.code_challenge,
    };
    const result = await transact(deps.db, async (tx) => {
      const user = await consumeEmailCode(tx, body.token, EMAIL_LOGIN_PURPOSE);
      if (!user) abortTx("invalid_code");

      const sub = pairwiseSubForUser(deps, user.id);
      if (await userRequiresTotp(tx, user.id)) {
        const totpToken = await startTotpChallenge(tx, {
          userId: user.id,
          kind: "email_login",
          origin: validation.redirectOrigin,
          context: { ...compactContext(ctx), codeChallenge: ctx.codeChallenge },
        });
        await audit(tx, "totp.challenged", sub, `user:${sub}`, reqMeta(c, deps.env));
        return { totpToken };
      }

      const requestId = uuidv7();
      await insertAuthRequest(tx, {
        id: requestId,
        userId: user.id,
        kind: "email_login",
        challenge: sha256(ctx.codeChallenge),
        origin: validation.redirectOrigin,
        context: compactContext({ ...ctx, authTime: Math.floor(Date.now() / 1000) }),
        status: "approved",
        expiresAt: Date.now() + 5 * 60_000,
      });
      const { code, codeHash } = mintAuthorizationCode();
      await insertAuthorizationCode(tx, {
        id: uuidv7(),
        authRequestId: requestId,
        codeHash,
        expiresAt: Date.now() + 5 * 60_000,
      });
      await audit(tx, "email.login", sub, `user:${sub}`, reqMeta(c, deps.env));
      return { code };
    });

    if ("error" in result) {
      return c.json(err("invalid_code", "email login code is invalid or expired"), 400);
    }
    if ("totpToken" in result) {
      return c.json({
        ok: true,
        totp_required: true,
        totp_token: result.totpToken,
        expires_in: TOTP_CHALLENGE_TTL_SECONDS,
        state: body.state,
        redirect_uri: body.redirect_uri,
      });
    }
    return c.json({
      ok: true,
      acr: ACR_EMAIL,
      code: result.code,
      state: body.state,
      redirect: redirectWithCode(ctx, result.code),
      redirect_uri: body.redirect_uri,
    });
  });

  app.post("/v1/inline/email/verify/start", async (c) => {
    const body = EmailVerificationStartRequestSchema.parse(
      normalizeVerificationBody(await c.req.json()),
    );
    const caller = await authenticateVerificationCaller(c, body, "email-verify-start");
    if ("failure" in caller) return caller.failure;
    const target = caller.user;

    const email = normalizeEmail(body.email);
    if (
      await rateLimitExceeded(deps, c, [
        {
          key: `email-verify-start:${hashIdentifier(email)}`,
          limit: 5,
          windowSeconds: 600,
          perIp: false,
        },
      ])
    ) {
      return verificationRateLimited(c);
    }

    const startedAt = performance.now();
    const notifyOwner = await mayNotifyAddressOwner(deps, c, email);
    const challenge = newEmailChallenge("evt", deps.env.EMAIL_VERIFICATION_TTL_SECONDS);
    const started = await transact(deps.db, async (tx) => {
      const user = await lockActiveUser(tx, target.id, epochOf(caller));
      if (caller.claims) await requireStrongSignIn(tx, deps.env, user, caller.claims);
      await invalidateActiveEmailVerificationsForUserAndPurpose(
        tx,
        target.id,
        VERIFY_EMAIL_PURPOSE,
      );
      await queueEmailVerification(deps, tx, { userId: target.id, email, challenge, notifyOwner });
      return { ok: true };
    });
    if ("error" in started) return callerRefused(c, caller, started.error);
    deps.emailOutbox!.kick();
    const sub = pairwiseSubForUser(deps, target.id);
    await audit(
      deps.db,
      "email.verification_started",
      sub,
      `user:${sub}`,
      reqMeta(c, deps.env),
    );
    await equalizeTiming(startedAt);
    return c.json({ ok: true }, 202);
  });

  app.post("/v1/inline/email/verify/confirm", async (c) => {
    const body = EmailVerificationConfirmRequestSchema.parse(
      normalizeVerificationBody(await c.req.json()),
    );
    const caller = await authenticateVerificationCaller(c, body, "email-verify-confirm");
    if ("failure" in caller) return caller.failure;
    // Per account, not per address: nobody else can use up the owner's attempts.
    if (
      await rateLimitExceeded(deps, c, [
        {
          key: `email-verify-confirm:${caller.user.id}`,
          limit: 5,
          windowSeconds: 600,
          perIp: false,
        },
      ])
    ) {
      return verificationRateLimited(c);
    }

    const email = normalizeEmail(body.email);
    const result = await transact(deps.db, async (tx) => {
      const user = await lockActiveUser(tx, caller.user.id, epochOf(caller));
      if (caller.claims) await requireStrongSignIn(tx, deps.env, user, caller.claims);
      const verification = await consumeEmailVerificationByTokenHash(
        tx,
        sha256(body.token),
        VERIFY_EMAIL_PURPOSE,
      );
      // Aborting rolls the consume back, so the code stays usable by its own account.
      if (
        !verification ||
        normalizeEmail(verification.email) !== email ||
        verification.user_id !== caller.user.id
      ) {
        abortTx("invalid_code");
      }
      // Only someone who reads this inbox has the code, so the answer reveals nothing.
      const owner = await getUserByEmail(tx, email);
      if (owner && owner.id !== user.id) abortTx("conflict");
      if (!(await updateUserEmail(tx, user.id, email, Date.now()))) abortTx("invalid_request");
      const sub = pairwiseSubForUser(deps, user.id);
      await audit(tx, "email.verified", sub, `user:${sub}`, reqMeta(c, deps.env));
      // The old address hears about it: whoever took the account controls the new one.
      if (user.email !== email) await queueSecurityNotice(deps, tx, "email_changed", user);
      // The old address could sign in and reset the password; a first one replaces nothing.
      const replaced = user.email_verified_at !== null && user.email !== email;
      if (replaced) {
        await revokeSelfServiceApiKeysForUser(
          deps,
          tx,
          user.id,
          sub,
          `user:${sub}`,
          reqMeta(c, deps.env),
        );
      }
      return { email, epoch: replaced ? await endSignInsForUser(tx, user.id) : null };
    });

    if ("error" in result) {
      if (result.error === "unauthorized" || result.error === "reauth_required") {
        return callerRefused(c, caller, result.error);
      }
      if (result.error === "conflict" || result.error === "email_taken") {
        return c.json(err("conflict", "email is already verified on another user"), 409);
      }
      return c.json(err("invalid_code", "email verification code is invalid or expired"), 400);
    }
    kickOutboxes(deps);
    return c.json({
      ok: true,
      email: result.email,
      email_verified: true,
      ...(caller.claims && result.epoch !== null
        ? await renewAccountToken(deps, caller.claims, result.epoch)
        : {}),
    });
  });

  return app;
}
