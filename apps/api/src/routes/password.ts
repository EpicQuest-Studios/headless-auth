import { Hono, type Context } from "hono";
import { isOriginAllowed, normalizeOrigin } from "@headless-auth/config";
import {
  InlinePasswordLoginRequestSchema,
  InlinePasswordRegisterRequestSchema,
  InlinePasswordSetRequestSchema,
  PasswordResetConfirmRequestSchema,
  PasswordResetStartRequestSchema,
  ACR_PASSWORD,
} from "@headless-auth/contracts";
import {
  hashPassword,
  normalizeEmail,
  normalizeUsername,
  sealSecret,
  sha256,
  uuidv7,
  verifyDummyPassword,
  passwordHashNeedsUpgrade,
  verifyPassword,
} from "@headless-auth/crypto";
import {
  withTx,
  consumeRegistrationInvite,
  endSignInsForUser,
  findActiveRegistrationInviteByTokenHash,
  getPasswordCredentialByUserId,
  getUserByEmail,
  getUserById,
  getUserByUsername,
  insertAuthRequest,
  insertAuthorizationCode,
  insertEmailVerification,
  insertUser,
  invalidateActiveEmailVerificationsForUserAndPurpose,
  revokePendingAuthStateForUser,
  updateUserUsername,
  replacePasswordHash,
  upsertPasswordCredential,
  type Db,
  type UserRow,
} from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { audit, auditFailure, reqMeta } from "../lib/audit.js";
import { bodyClientCredentialsValid } from "../lib/body-client-auth.js";
import { issueDeviceToken, knownDevice } from "../lib/device-token.js";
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
} from "../lib/account-token.js";
import { PASSWORD_FAILURE_TEXT } from "../lib/password-policy.js";
import { rateLimitExceeded } from "../lib/route-rate-limit.js";
import { requirePow } from "../lib/pow.js";
import { equalizeTiming } from "../lib/timing.js";
import { queueSecurityNotice } from "../lib/security-notices.js";
import { revokeSelfServiceApiKeysForUser } from "../lib/api-key-lifecycle.js";
import { startTotpChallenge, TOTP_CHALLENGE_TTL_SECONDS, userRequiresTotp } from "../lib/totp.js";
import { abortTx, lockActiveUser, lockUser, transact } from "../lib/tx.js";
import { pairwiseSubForUser, resolveUserBySub } from "../lib/user-resolution.js";
import { kickOutboxes } from "../lib/kick-outboxes.js";
import {
  mintAuthorizationCode,
  redirectWithCode,
  validateClientAndRedirect,
  type InlineCtx,
} from "./inline.js";

const err = (code: string, message: string) => ({ error: { code, message } });
const PASSWORD_RESET_PURPOSE = "password_reset";

function normalizePasswordBody(raw: unknown): unknown {
  if (!raw || typeof raw !== "object") return raw;
  const record = raw as Record<string, unknown>;
  return {
    ...record,
    ...(typeof record.username === "string" ? { username: normalizeUsername(record.username) } : {}),
    ...(typeof record.email === "string" ? { email: normalizeEmail(record.email) } : {}),
    ...(typeof record.identifier === "string"
      ? { identifier: normalizeUsername(record.identifier) }
      : {}),
  };
}

function compactContext(ctx: InlineCtx): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(ctx).filter(([, value]) => value !== undefined),
  );
}

function validationErrorResponse(
  c: Context,
  validation: ReturnType<typeof validateClientAndRedirect>,
) {
  if (!("error" in validation)) return null;
  const message =
    validation.error === "invalid_client"
      ? "unknown client"
      : validation.error === "invalid_origin"
        ? "Origin header must match redirect_uri origin"
        : "redirect_uri origin is not allowed";
  return c.json(err(validation.error, message), validation.status);
}

function hashIdentifier(value: string): string {
  return sha256(value).toString("base64url");
}

async function insertPasswordAuthorizationGrant(
  tx: Db,
  input: {
    user: UserRow;
    kind: "password_register" | "password_login";
    redirectOrigin: string;
    ctx: InlineCtx;
  },
): Promise<{ code: string; requestId: string }> {
  const requestId = uuidv7();
  await insertAuthRequest(tx, {
    id: requestId,
    userId: input.user.id,
    kind: input.kind,
    challenge: sha256(input.ctx.codeChallenge),
    origin: input.redirectOrigin,
    context: compactContext({ ...input.ctx, authTime: Math.floor(Date.now() / 1000) }),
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
  return { code, requestId };
}

function registrationErrorStatus(code: string): 400 | 403 | 409 {
  if (code === "username_taken") return 409;
  if (["registration_closed", "invite_required", "invalid_invite"].includes(code)) return 403;
  return 400;
}

export function passwordRoutes(deps: AppDeps) {
  const app = new Hono();

  app.use("/v1/inline/password/*", async (c, next) => {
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

  app.use("/v1/inline/password/*", async (c, next) => {
    if (!deps.env.PASSWORD_AUTH_ENABLED) {
      return c.json(err("feature_disabled", "password authentication is disabled"), 404);
    }
    await next();
  });

  app.post("/v1/inline/password/register", async (c) => {
    const body = InlinePasswordRegisterRequestSchema.parse(
      normalizePasswordBody(await c.req.json()),
    );
    const validation = validateClientAndRedirect(deps, {
      clientId: body.client_id ?? deps.env.CLIENT_ID,
      redirectUri: body.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    const failure = validationErrorResponse(c, validation);
    if (failure) return failure;
    if (!("redirectOrigin" in validation)) throw new Error("unreachable");

    if (deps.env.REGISTRATION_MODE === "closed") {
      return c.json(err("registration_closed", "registration is closed"), 403);
    }
    const refused = deps.passwordPolicy!.check(body.password, [body.username, body.email]);
    if (refused) return c.json(err(refused, PASSWORD_FAILURE_TEXT[refused]), 400);

    // An address that belongs to someone else gets the same answer as a free one, and
    // its owner is told by mail. Without email sign-in the address is not used at all.
    // A registration with an email queues a mail to an address the
    // caller does not own, so it is limited per address (across all IPs) after PoW
    // as well as per IP before PoW.
    const mailsAddress = body.email !== undefined && deps.env.EMAIL_AUTH_ENABLED;
    if (
      await rateLimitExceeded(deps, c, [
        { key: "password-register", limit: 10, windowSeconds: 600 },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    let inviteId: string | undefined;
    if (deps.env.REGISTRATION_MODE === "invite") {
      if (!body.invite_token) {
        return c.json(err("invite_required", "a valid invite token is required for registration"), 403);
      }
      const invite = await findActiveRegistrationInviteByTokenHash(
        deps.db,
        sha256(body.invite_token),
      );
      if (!invite) {
        return c.json(
          err("invalid_invite", "invite token is invalid, expired, revoked, or already used"),
          403,
        );
      }
      inviteId = invite.id;
    }

    const powFailure = await requirePow(deps, c, body.pow, "register");
    if (powFailure) return powFailure;

    if (
      mailsAddress &&
      (await rateLimitExceeded(deps, c, [
        {
          key: `password-register:${hashIdentifier(normalizeEmail(body.email!))}`,
          limit: 5,
          windowSeconds: 600,
          perIp: false,
        },
      ]))
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const passwordHash = await hashPassword(body.password);
    const emailVerification =
      body.email && deps.env.EMAIL_AUTH_ENABLED
        ? newEmailChallenge("evt", deps.env.EMAIL_VERIFICATION_TTL_SECONDS)
        : null;
    const startedAt = performance.now();
    const notifyOwner = emailVerification !== null && (await mayNotifyAddressOwner(deps, c, body.email!));
    const ctx: InlineCtx = {
      redirectUri: body.redirect_uri,
      state: body.state,
      nonce: body.nonce,
      codeChallenge: body.code_challenge,
    };

    const result = await transact(deps.db, async (tx) => {
      if (body.username && (await getUserByUsername(tx, body.username))) {
        abortTx("username_taken");
      }

      const userId = uuidv7();
      await insertUser(tx, {
        id: userId,
        username: body.username ?? null,
        pairwiseSub: pairwiseSubForUser(deps, userId),
        email: null,
        emailVerifiedAt: null,
      });
      await upsertPasswordCredential(tx, {
        id: uuidv7(),
        userId,
        passwordHash,
      });
      if (deps.env.REGISTRATION_MODE === "invite") {
        if (!inviteId) abortTx("invite_required");
        if (!(await consumeRegistrationInvite(tx, inviteId, userId))) {
          abortTx("invalid_invite");
        }
      }
      const user = await getUserById(tx, userId);
      if (!user) abortTx("invalid_request");
      const grant = await insertPasswordAuthorizationGrant(tx, {
        user,
        kind: "password_register",
        redirectOrigin: validation.redirectOrigin,
        ctx,
      });
      if (body.email && emailVerification) {
        await queueEmailVerification(deps, tx, {
          userId,
          email: body.email,
          challenge: emailVerification,
          notifyOwner,
        });
      }
      const sub = pairwiseSubForUser(deps, userId);
      await audit(tx, "password.registered", sub, `user:${sub}`, reqMeta(c, deps.env));
      return { user, grant };
    });

    if ("error" in result) {
      return c.json(
        err(result.error, "password registration failed"),
        registrationErrorStatus(result.error),
      );
    }

    if (emailVerification) {
      deps.emailOutbox!.kick();
      await equalizeTiming(startedAt);
    }

    const redirect = redirectWithCode(ctx, result.grant.code);
    return c.json(
      {
        ok: true,
        acr: ACR_PASSWORD,
        code: result.grant.code,
        state: body.state,
        redirect,
        redirect_uri: body.redirect_uri,
        device_token: issueDeviceToken(deps, { userId: result.user.id, passwordHash }),
        email_verification_required: Boolean(body.email && deps.env.EMAIL_AUTH_ENABLED),
      },
      201,
    );
  });

  app.post("/v1/inline/password/login", async (c) => {
    const body = InlinePasswordLoginRequestSchema.parse(
      normalizePasswordBody(await c.req.json()),
    );
    const validation = validateClientAndRedirect(deps, {
      clientId: body.client_id ?? deps.env.CLIENT_ID,
      redirectUri: body.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    const failure = validationErrorResponse(c, validation);
    if (failure) return failure;
    if (!("redirectOrigin" in validation)) throw new Error("unreachable");

    const identifier = normalizeUsername(body.identifier);
    const identifierHash = hashIdentifier(identifier);
    if (
      await rateLimitExceeded(deps, c, [
        { key: "password-login", limit: 10, windowSeconds: 300 },
        {
          key: `password-login:${identifierHash}`,
          limit: 5,
          windowSeconds: 300,
          perIp: true,
        },
      ])
    ) {
      c.header("retry-after", "300");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const powFailure = await requirePow(deps, c, body.pow, "password");
    if (powFailure) return powFailure;

    let user: UserRow | undefined;
    if (identifier.includes("@")) {
      const candidate = await getUserByEmail(deps.db, normalizeEmail(identifier));
      if (
        candidate?.kind === "human" &&
        candidate.email_verified_at !== null &&
        candidate.email_verified_at !== undefined
      ) {
        user = candidate;
      }
    } else {
      const candidate = await getUserByUsername(deps.db, identifier);
      if (candidate?.kind === "human") {
        user = candidate;
      }
    }
    const credential = user ? await getPasswordCredentialByUserId(deps.db, user.id) : undefined;

    // Anyone can use up the limit for an account. A device that signed in before
    // counts separately, so that does not lock the owner out.
    const device = knownDevice(
      deps,
      body.device_token,
      user && credential ? { userId: user.id, passwordHash: credential.password_hash } : null,
    );
    if (
      await rateLimitExceeded(deps, c, [
        device
          ? { key: `password-login-device:${device}`, limit: 10, windowSeconds: 300, perIp: false }
          : { key: `password-login:${identifierHash}`, limit: 20, windowSeconds: 300, perIp: false },
      ])
    ) {
      c.header("retry-after", "300");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    let passwordValid = false;
    if (user?.status === "active" && credential) {
      passwordValid = await verifyPassword(body.password, credential.password_hash);
    } else {
      await verifyDummyPassword(body.password);
    }
    if (!passwordValid || !user) {
      await auditFailure(
        deps,
        c,
        "password.login_failed",
        user ? pairwiseSubForUser(deps, user.id) : null,
      );
      return c.json(err("invalid_credentials", "invalid username, email, or password"), 401);
    }
    // Imported bcrypt and weak argon2id hashes are replaced once the password is known.
    if (credential && passwordHashNeedsUpgrade(body.password, credential.password_hash)) {
      await replacePasswordHash(
        deps.db,
        user.id,
        credential.password_hash,
        await hashPassword(body.password),
      );
    }

    const ctx: InlineCtx = {
      redirectUri: body.redirect_uri,
      state: body.state,
      nonce: body.nonce,
      codeChallenge: body.code_challenge,
    };
    const result = await transact(deps.db, async (tx) => {
      await lockUser(tx, user.id);
      const freshUser = await getUserById(tx, user.id);
      if (!freshUser || freshUser.status !== "active") abortTx("invalid_credentials");
      // A reset or recovery since the password was read: it may be the old one.
      if (freshUser.account_token_epoch !== user.account_token_epoch) abortTx("invalid_credentials");
      // Read again: the hash may just have been upgraded.
      const current = await getPasswordCredentialByUserId(tx, freshUser.id);
      if (!current) abortTx("invalid_credentials");
      const deviceToken = issueDeviceToken(deps, {
        userId: freshUser.id,
        passwordHash: current.password_hash,
      });
      const sub = pairwiseSubForUser(deps, freshUser.id);
      if (await userRequiresTotp(tx, freshUser.id)) {
        const totpToken = await startTotpChallenge(tx, {
          userId: freshUser.id,
          kind: "password_login",
          origin: validation.redirectOrigin,
          context: { ...compactContext(ctx), codeChallenge: ctx.codeChallenge },
        });
        await audit(tx, "totp.challenged", sub, `user:${sub}`, reqMeta(c, deps.env));
        return { totpToken, deviceToken };
      }
      const grant = await insertPasswordAuthorizationGrant(tx, {
        user: freshUser,
        kind: "password_login",
        redirectOrigin: validation.redirectOrigin,
        ctx,
      });
      await audit(tx, "password.login", sub, `user:${sub}`, reqMeta(c, deps.env));
      return { grant, deviceToken };
    });

    if ("error" in result) {
      return c.json(err("invalid_credentials", "invalid username, email, or password"), 401);
    }
    if ("totpToken" in result) {
      return c.json({
        ok: true,
        totp_required: true,
        totp_token: result.totpToken,
        expires_in: TOTP_CHALLENGE_TTL_SECONDS,
        device_token: result.deviceToken,
        state: body.state,
        redirect_uri: body.redirect_uri,
      });
    }
    return c.json({
      ok: true,
      acr: ACR_PASSWORD,
      code: result.grant.code,
      state: body.state,
      redirect: redirectWithCode(ctx, result.grant.code),
      redirect_uri: body.redirect_uri,
      device_token: result.deviceToken,
    });
  });

  app.post("/v1/inline/password/set", async (c) => {
    const body = InlinePasswordSetRequestSchema.parse(
      normalizePasswordBody(await c.req.json()),
    );
    const refused = deps.passwordPolicy!.check(body.password, [body.username]);
    if (refused) return c.json(err(refused, PASSWORD_FAILURE_TEXT[refused]), 400);

    const authorization = c.req.header("authorization");
    const bearer = await authenticateAccountToken(deps, authorization);
    if (bearer.status === "invalid") {
      return c.json(err("unauthorized", "invalid account token"), 401);
    }

    let user: UserRow | undefined;
    if (bearer.status === "authenticated") {
      const mfa = await mfaReauthFailure(deps, c, bearer.user.id, bearer.claims);
      if (mfa) return mfa;
      user = bearer.user;
      const bearerSub = pairwiseSubForUser(deps, user.id);
      if (body.sub && body.sub !== bearerSub) {
        return c.json(err("forbidden", "bearer token subject does not match sub"), 403);
      }
    } else {
      const hasRpCredential =
        body.client_id !== undefined ||
        body.client_secret !== undefined ||
        authorization?.startsWith("Basic ") === true;
      if (!hasRpCredential || !bodyClientCredentialsValid(deps, body, authorization)) {
        return c.json(err("invalid_client", "unknown client credentials"), 401);
      }
      if (!body.sub) {
        return c.json(err("bad_request", "sub is required with relying-party credentials"), 400);
      }
      user = await resolveUserBySub(deps, body.sub);
      if (!user || user.status !== "active") {
        return c.json(err("not_found", "user not found"), 404);
      }
      if (user.kind === "service") {
        return c.json(err("service_account", "service accounts cannot have a password"), 409);
      }
    }

    // Only now is it known whose password this is.
    if (deps.passwordPolicy!.check(body.password, [user.username, user.email])) {
      return c.json(err("password_too_common", PASSWORD_FAILURE_TEXT.password_too_common), 400);
    }

    const passwordHash = await hashPassword(body.password);
    const viaToken = bearer.status === "authenticated";
    const result = await transact(deps.db, async (tx) => {
      // Hashing took a while. Whoever was locked out meanwhile must not set a password.
      await lockActiveUser(tx, user.id, viaToken ? user.account_token_epoch : undefined);
      if (body.username) {
        const existing = await getUserByUsername(tx, body.username);
        if (existing && existing.id !== user.id) abortTx("username_taken");
        if (!(await updateUserUsername(tx, user.id, body.username))) abortTx("invalid_request");
      }
      await upsertPasswordCredential(tx, {
        id: uuidv7(),
        userId: user.id,
        passwordHash,
      });
      const epoch = await endSignInsForUser(tx, user.id);
      const sub = pairwiseSubForUser(deps, user.id);
      await revokeSelfServiceApiKeysForUser(
        deps,
        tx,
        user.id,
        sub,
        viaToken ? `user:${sub}` : `rp:${deps.env.CLIENT_ID}`,
        reqMeta(c, deps.env),
      );
      await audit(tx, "password.set", sub, `user:${sub}`, reqMeta(c, deps.env));
      await deps.eventOutbox!.enqueue(tx, {
        type: "password.set",
        sub,
        actor: viaToken ? `user:${sub}` : `rp:${deps.env.CLIENT_ID}`,
      });
      await queueSecurityNotice(deps, tx, "password_changed", user);
      return { sub, epoch };
    });

    if ("error" in result) {
      if (result.error === "unauthorized") {
        return viaToken
          ? c.json(err("unauthorized", "invalid account token"), 401)
          : c.json(err("not_found", "user not found"), 404);
      }
      if (result.error === "username_taken") {
        return c.json(err("username_taken", "username is already taken"), 409);
      }
      return c.json(err("invalid_request", "password could not be set"), 400);
    }
    kickOutboxes(deps);
    const fresh = await getUserById(deps.db, user.id);
    return c.json({
      ok: true,
      sub: result.sub,
      username: fresh?.username ?? null,
      password_set: true,
      ...(bearer.status === "authenticated"
        ? await renewAccountToken(deps, bearer.claims, result.epoch)
        : {}),
    });
  });

  app.post("/v1/inline/password/reset/start", async (c) => {
    const body = PasswordResetStartRequestSchema.parse(
      normalizePasswordBody(await c.req.json()),
    );
    const email = normalizeEmail(body.email);
    if (
      await rateLimitExceeded(deps, c, [
        { key: "password-reset-start", limit: 10, windowSeconds: 600 },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const powFailure = await requirePow(deps, c, body.pow, "password");
    if (powFailure) return powFailure;

    if (
      await rateLimitExceeded(deps, c, [
        {
          key: `password-reset-start:${hashIdentifier(email)}`,
          limit: 5,
          windowSeconds: 600,
          perIp: false,
        },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const startedAt = performance.now();
    const user = await getUserByEmail(deps.db, email);
    if (user?.status === "active" && user.email_verified_at !== null) {
      const challenge = newEmailChallenge("prt", deps.env.EMAIL_VERIFICATION_TTL_SECONDS);
      await withTx(deps.db, async (tx) => {
        await invalidateActiveEmailVerificationsForUserAndPurpose(
          tx,
          user.id,
          PASSWORD_RESET_PURPOSE,
        );
        await insertEmailVerification(tx, {
          id: challenge.id,
          userId: user.id,
          email,
          purpose: PASSWORD_RESET_PURPOSE,
          tokenHash: challenge.tokenHash,
          expiresAt: challenge.expiresAt,
        });
        await queueEmailChallenge(deps, tx, {
          kind: "password_reset",
          to: email,
          userId: user.id,
          challenge,
        });
      });
      deps.emailOutbox!.kick();
      const sub = pairwiseSubForUser(deps, user.id);
      await audit(deps.db, "password.reset_started", sub, `user:${sub}`, reqMeta(c, deps.env));
    } else {
      const dummy = newEmailChallenge("prt", deps.env.EMAIL_VERIFICATION_TTL_SECONDS);
      sealSecret(Buffer.from(dummy.token, "utf8"), deps.env.EMAIL_QUEUE_ENCRYPTION_KEY, {
        context: "email-outbox",
        aad: `${dummy.id}:password_reset`,
      });
    }
    await equalizeTiming(startedAt);
    return c.json({ ok: true }, 202);
  });

  app.post("/v1/inline/password/reset/confirm", async (c) => {
    const body = PasswordResetConfirmRequestSchema.parse(
      normalizePasswordBody(await c.req.json()),
    );
    const refused = deps.passwordPolicy!.check(body.password, [body.email]);
    if (refused) return c.json(err(refused, PASSWORD_FAILURE_TEXT[refused]), 400);
    const email = normalizeEmail(body.email);
    if (
      await rateLimitExceeded(deps, c, [
        // No limit per email: the code cannot be guessed, and anyone could use the
        // owner's attempts up.
        { key: "password-reset-confirm", limit: 10, windowSeconds: 600 },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const passwordHash = await hashPassword(body.password);
    const result = await transact(deps.db, async (tx) => {
      const user = await consumeEmailCode(tx, body.token, PASSWORD_RESET_PURPOSE);
      if (user?.email !== email) abortTx("invalid_code");
      // Aborting puts the code back, so the user can try another password.
      if (deps.passwordPolicy!.check(body.password, [user.username])) abortTx("password_too_common");
      await upsertPasswordCredential(tx, {
        id: uuidv7(),
        userId: user.id,
        passwordHash,
      });
      await revokePendingAuthStateForUser(tx, user.id);
      const sub = pairwiseSubForUser(deps, user.id);
      await revokeSelfServiceApiKeysForUser(
        deps,
        tx,
        user.id,
        sub,
        `user:${sub}`,
        reqMeta(c, deps.env),
      );
      await audit(tx, "password.reset", sub, `user:${sub}`, reqMeta(c, deps.env));
      await deps.eventOutbox!.enqueue(tx, {
        type: "password.reset",
        sub,
        actor: `user:${sub}`,
      });
      await queueSecurityNotice(deps, tx, "password_changed", user);
      return { sub, userId: user.id };
    });

    if ("error" in result && result.error === "password_too_common") {
      return c.json(err("password_too_common", PASSWORD_FAILURE_TEXT.password_too_common), 400);
    }
    if ("error" in result) {
      return c.json(err("invalid_code", "password reset code is invalid or expired"), 400);
    }
    kickOutboxes(deps);
    return c.json({
      ok: true,
      password_reset: true,
      device_token: issueDeviceToken(deps, { userId: result.userId, passwordHash }),
    });
  });

  return app;
}
