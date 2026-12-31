import { Hono, type Context } from "hono";
import { powProtectsGroup } from "@headless-auth/config";
import { AccountNameSchema, type InlineConfigResponse } from "@headless-auth/contracts";
import { z } from "zod";
import { isOriginAllowed, normalizeOrigin } from "@headless-auth/config";
import {
  consumeActiveRecoveryCodesForUser,
  consumeRecoveryCode,
  consumeRegistrationInvite,
  deleteCredentialsForUserExcept,
  deletePasswordCredentialByUserId,
  findActiveRecoveryCodeByHmac,
  findActiveRegistrationInviteByTokenHash,
  getAuthRequest,
  getCredentialByCredentialId,
  getUserById,
  insertAuthRequest,
  insertAuthorizationCode,
  insertCredential,
  insertRecoveryCodes,
  insertUser,
  listCredentialsForUser,
  parseTransports,
  revokePendingAuthStateForUser,
  setAuthRequestStatus,
  setAuthRequestUser,
  touchCredential,
  updateAuthRequest,
  updateCredentialCounter,
  type UserRow,
} from "@headless-auth/db";
import {
  derivePairwiseSub,
  hmacSha256,
  newRecoveryCode,
  randomBytesBase64url,
  safeEqual,
  sha256,
  sha256Base64url,
  userIdBytes,
  uuidv7,
} from "@headless-auth/crypto";
import { VERSION } from "../version.js";
import type { JWTPayload } from "jose";
import type { AppDeps } from "../app.js";
import {
  ACR_PASSKEY,
  authOptions,
  authVerify,
  regOptions,
  regVerify,
} from "../lib/webauthn.js";
import { audit, auditFailure, reqMeta } from "../lib/audit.js";
import { pairwiseSubForUser } from "../lib/user-resolution.js";
import { abortTx, lockActiveUser, lockUser, transact } from "../lib/tx.js";
import {
  authenticateAccountToken,
  mfaReauthFailure,
  requireSecondFactor,
  requireStrongSignIn,
  strongSignInFailure,
  strongSignInRequired,
} from "../lib/account-token.js";
import { queueSecurityNotice } from "../lib/security-notices.js";
import { revokeSelfServiceApiKeysForUser } from "../lib/api-key-lifecycle.js";
import { userRequiresTotp } from "../lib/totp.js";
import { rateLimitExceeded } from "../lib/route-rate-limit.js";
import { requirePow } from "../lib/pow.js";
import { kickOutboxes } from "../lib/kick-outboxes.js";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";

const err = (code: string, message: string) => ({ error: { code, message } });
const b64url = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");

export interface InlineCtx {
  redirectUri: string;
  state?: string | undefined;
  nonce?: string | undefined;
  codeChallenge: string;
  recoveryCodeId?: string | undefined;
  actionContext?: string | undefined;
  ctxHash?: string | undefined;
  authTime?: number | undefined;
  deviceName?: string | undefined;
  inviteId?: string | undefined;
  pendingUserId?: string | undefined;
  phase?: "assert" | "create" | undefined;
  /** With an account token: the sign-in it stands for, to check again at the end. */
  signIn?: JWTPayload | undefined;
}

function parseInlineContext(raw: string): InlineCtx {
  return JSON.parse(raw) as InlineCtx;
}

function encodeContext(ctx: InlineCtx): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(ctx).filter(([, value]) => value !== undefined),
  );
}

function bindingOk(bindToken: string, sessionBinding: string | null): boolean {
  if (!sessionBinding || !/^[0-9a-f]{64}$/i.test(sessionBinding)) return false;
  return safeEqual(sha256(bindToken), Buffer.from(sessionBinding, "hex"));
}

function newBindToken() {
  const token = randomBytesBase64url(24);
  return { token, digestHex: sha256(token).toString("hex") };
}

function constantTimeStringEqual(a: string, b: string): boolean {
  return safeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function rpIdForOrigin(deps: AppDeps, origin: string): string {
  if (deps.env.RP_ID_MODE === "configured") return deps.env.RP_ID;
  return new URL(origin).hostname;
}

export function validateRedirectUri(
  deps: AppDeps,
  input: { redirectUri: string; headerOrigin?: string | undefined },
):
  | { error: "invalid_redirect_uri" | "invalid_origin"; status: 400 | 403 }
  | { redirectOrigin: string; rpID: string } {
  let normalized;
  try {
    normalized = normalizeOrigin(input.redirectUri);
  } catch {
    return { error: "invalid_redirect_uri", status: 400 };
  }
  if (normalized.protocol !== "http:" && normalized.protocol !== "https:") {
    return { error: "invalid_redirect_uri", status: 400 };
  }
  if (!isOriginAllowed(deps.env, input.redirectUri)) {
    return { error: "invalid_redirect_uri", status: 400 };
  }

  if (deps.env.RP_ID_MODE === "configured") {
    const configuredRpId = deps.env.RP_ID.toLowerCase();
    if (
      normalized.host !== configuredRpId &&
      !normalized.host.endsWith(`.${configuredRpId}`)
    ) {
      return { error: "invalid_redirect_uri", status: 400 };
    }
  }

  if (input.headerOrigin) {
    let header;
    try {
      header = normalizeOrigin(input.headerOrigin);
    } catch {
      return { error: "invalid_origin", status: 403 };
    }
    if (header.origin !== normalized.origin) {
      return { error: "invalid_origin", status: 403 };
    }
  }

  return {
    redirectOrigin: normalized.origin,
    rpID: deps.env.RP_ID_MODE === "configured" ? deps.env.RP_ID : normalized.host,
  };
}

export function validateClientAndRedirect(
  deps: AppDeps,
  input: { clientId: string; redirectUri: string; headerOrigin?: string | undefined },
):
  | { error: "invalid_client" | "invalid_redirect_uri" | "invalid_origin"; status: 400 | 401 | 403 }
  | { redirectOrigin: string; rpID: string } {
  if (!constantTimeStringEqual(input.clientId, deps.env.CLIENT_ID)) {
    return { error: "invalid_client", status: 401 };
  }
  return validateRedirectUri(deps, input);
}

export function redirectWithCode(ctx: InlineCtx, code: string): string {
  const redirect = new URL(ctx.redirectUri);
  redirect.searchParams.set("code", code);
  if (ctx.state) redirect.searchParams.set("state", ctx.state);
  return redirect.toString();
}

export function mintAuthorizationCode(): { code: string; codeHash: Uint8Array } {
  const code = `pkc_${randomBytesBase64url(32)}`;
  return { code, codeHash: sha256(code) };
}

/**
 * What passkey managers show for the account. A name from the request goes into the
 * WebAuthn options only: never store, log or audit it.
 */
function passkeyAccountName(
  deps: AppDeps,
  user: Pick<UserRow, "id"> & Partial<UserRow>,
  requested: string | undefined,
): string {
  const verifiedEmail = user.email_verified_at ? user.email : null;
  // The end of a UUIDv7 is random; its start is a timestamp shared by accounts
  // created around the same time.
  return (
    requested ??
    user.username ??
    verifiedEmail ??
    `${deps.env.RP_NAME} · ${user.id.slice(-6)}`
  );
}

export function inlineRoutes(deps: AppDeps) {
  const app = new Hono();

  // Dynamic, allowlisted CORS for browser-native inline ceremonies. Unknown
  // origins receive no ACAO header, so browsers cannot read ceremony responses.
  app.use("/v1/inline/*", async (c, next) => {
    const requestOrigin = c.req.header("origin");
    if (requestOrigin && isOriginAllowed(deps.env, requestOrigin)) {
      c.header("access-control-allow-origin", normalizeOrigin(requestOrigin).origin);
      c.header("access-control-allow-methods", "GET, POST, OPTIONS");
      c.header("access-control-allow-headers", "content-type, authorization");
      c.header("access-control-max-age", "600");
      c.header("vary", "Origin");
    }
    if (c.req.method === "OPTIONS") return c.body(null, 204);
    await next();
  });

  const baseInitSchema = z.object({
    client_id: z.string().min(1).max(256),
    redirect_uri: z.url(),
    code_challenge: z
      .string()
      .regex(/^[A-Za-z0-9_-]{43,128}$/, "code_challenge must be base64url S256"),
    code_challenge_method: z.literal("S256").default("S256"),
    state: z.string().max(512).optional(),
    nonce: z.string().max(512).optional(),
    action_context: z.string().max(512).optional(),
    recovery_code: z.string().min(8).max(128).optional(),
    device_name: z.string().min(1).max(128).optional(),
    account_name: AccountNameSchema.optional(),
    invite_token: z.string().optional(),
    pow: z.string().max(256).optional(),
  });

  const initResponseError = (
    c: Context,
    validation: ReturnType<typeof validateClientAndRedirect>,
  ) => {
    if (!("error" in validation)) return null;
    const message =
      validation.error === "invalid_client"
        ? "unknown client"
        : validation.error === "invalid_origin"
          ? "Origin header must match redirect_uri origin"
          : "redirect_uri origin is not allowed";
    return c.json(err(validation.error, message), validation.status);
  };

  // ── What the login element should offer ──────────────────────────────────
  app.get("/v1/inline/config", (c) => {
    const origin = c.req.header("origin");
    if (origin && !isOriginAllowed(deps.env, origin)) {
      return c.json(err("invalid_origin", "origin is not allowed"), 403);
    }
    const config: InlineConfigResponse = {
      methods: [
        "passkey",
        ...(deps.env.PASSWORD_AUTH_ENABLED ? (["password"] as const) : []),
        ...(deps.env.EMAIL_AUTH_ENABLED ? (["email"] as const) : []),
      ],
      registration: deps.env.REGISTRATION_MODE,
      password_min_length: deps.env.PASSWORD_MIN_LENGTH,
      login_pow: powProtectsGroup(deps.env, "login"),
      version: VERSION,
    };
    return c.json(config);
  });

  // ── Inline login: options ────────────────────────────────────────────────
  app.post("/v1/inline/auth/options", async (c) => {
    const p = baseInitSchema.parse(await c.req.json());
    const validation = validateClientAndRedirect(deps, {
      clientId: p.client_id,
      redirectUri: p.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    const failure = initResponseError(c, validation);
    if (failure) return failure;
    if (!("redirectOrigin" in validation)) throw new Error("unreachable");

    const powFailure = await requirePow(deps, c, p.pow, "login");
    if (powFailure) return powFailure;

    const options = await authOptions(deps.env, { rpID: validation.rpID });
    const bind = newBindToken();
    const requestId = uuidv7();
    await insertAuthRequest(deps.db, {
      id: requestId,
      kind: "auth",
      challenge: Buffer.from(options.challenge, "base64url"),
      origin: validation.redirectOrigin,
      sessionBinding: bind.digestHex,
      context: encodeContext({
        redirectUri: p.redirect_uri,
        state: p.state,
        nonce: p.nonce,
        codeChallenge: p.code_challenge,
        actionContext: p.action_context,
        ctxHash: p.action_context ? sha256Base64url(p.action_context) : undefined,
      }),
      expiresAt: Date.now() + 5 * 60_000,
    });
    return c.json({ requestId, bindToken: bind.token, options });
  });

  // ── Inline login: verify ─────────────────────────────────────────────────
  app.post("/v1/inline/auth/verify", async (c) => {
    const body = z
      .object({
        requestId: z.uuid(),
        bindToken: z.string().min(16).max(128),
        response: z.unknown(),
      })
      .parse(await c.req.json());
    const response = body.response as AuthenticationResponseJSON;
    if (!response || typeof response.id !== "string" || response.id.length === 0) {
      return c.json(err("bad_request", "response.id is required"), 400);
    }

    const initial = await getAuthRequest(deps.db, body.requestId);
    if (!initial || initial.kind !== "auth" || initial.status !== "pending") {
      return c.json(err("invalid_request", "request unknown or not pending"), 400);
    }
    if (initial.expires_at <= Date.now()) {
      return c.json(err("expired", "request expired"), 410);
    }
    if (!bindingOk(body.bindToken, initial.session_binding)) {
      return c.json(err("forbidden", "invalid inline binding token"), 403);
    }

    const credential = await getCredentialByCredentialId(deps.db, response.id);
    if (!credential) {
      return c.json(err("unknown_credential", "passkey is not enrolled"), 400);
    }

    const rpID = rpIdForOrigin(deps, initial.origin);
    let verification: Awaited<ReturnType<typeof authVerify>>;
    try {
      verification = await authVerify(
        deps.env,
        response,
        b64url(initial.challenge),
        {
          id: credential.credential_id,
          publicKey: credential.public_key,
          counter: credential.counter,
        },
        { rpID, expectedOrigin: initial.origin },
      );
    } catch {
      return c.json(err("assertion_failed", "passkey assertion verification failed"), 400);
    }
    if (!verification.verified) {
      return c.json(err("assertion_failed", "passkey assertion verification failed"), 400);
    }

    const result = await transact(deps.db, async (tx) => {
      const req = await getAuthRequest(tx, body.requestId);
      if (!req || req.kind !== "auth" || req.status !== "pending" || req.expires_at <= Date.now()) {
        abortTx("invalid_request");
      }
      if (!bindingOk(body.bindToken, req.session_binding)) {
        abortTx("forbidden");
      }
      // Waits for a recovery or revocation in progress, which may remove the passkey.
      await lockUser(tx, credential.user_id);
      const freshCredential = await getCredentialByCredentialId(tx, response.id);
      if (!freshCredential) abortTx("unknown_credential");
      const user = await getUserById(tx, freshCredential.user_id);
      if (!user || user.status !== "active") abortTx("forbidden");

      const newCounter = Number(verification.authenticationInfo.newCounter ?? 0);
      if (newCounter !== 0 && newCounter <= freshCredential.counter) {
        abortTx("assertion_failed");
      }
      if (
        newCounter > freshCredential.counter &&
        !(await updateCredentialCounter(tx, freshCredential.credential_id, newCounter))
      ) {
        abortTx("assertion_failed");
      }
      await touchCredential(tx, freshCredential.credential_id, Date.now());

      const ctx = parseInlineContext(req.context);
      const authTime = Math.floor(Date.now() / 1000);
      const { code, codeHash } = mintAuthorizationCode();
      await insertAuthorizationCode(tx, {
        id: uuidv7(),
        authRequestId: req.id,
        codeHash,
        expiresAt: Date.now() + 5 * 60_000,
      });
      if (
        !(await updateAuthRequest(tx, req.id, {
          userId: user.id,
          context: encodeContext({ ...ctx, authTime }),
        }))
      ) {
        abortTx("invalid_request");
      }
      if (!(await setAuthRequestStatus(tx, req.id, "approved", "pending"))) {
        abortTx("invalid_request");
      }
      const pairwiseSub = derivePairwiseSub(
        deps.env.APP_SUB_PEPPER,
        deps.env.CLIENT_ID,
        userIdBytes(user.id),
      );
      await audit(tx, "auth.passkey_approved", pairwiseSub, `user:${pairwiseSub}`, reqMeta(c, deps.env));
      return {
        code,
        state: ctx.state,
        redirect: redirectWithCode(ctx, code),
      };
    });

    if ("error" in result) {
      const status = result.error === "forbidden" ? 403 : 400;
      return c.json(err(result.error, "inline authentication verification failed"), status);
    }
    return c.json({ ok: true, acr: ACR_PASSKEY, ...result });
  });

  // ── Inline registration: options ─────────────────────────────────────────
  app.post("/v1/inline/register/options", async (c) => {
    const p = baseInitSchema.parse(await c.req.json());
    const validation = validateClientAndRedirect(deps, {
      clientId: p.client_id,
      redirectUri: p.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    const failure = initResponseError(c, validation);
    if (failure) return failure;
    if (!("redirectOrigin" in validation)) throw new Error("unreachable");

    if (deps.env.REGISTRATION_MODE === "closed") {
      return c.json(err("registration_closed", "registration is closed"), 403);
    }
    if (
      await rateLimitExceeded(deps, c, [
        { key: "inline-register-options", limit: 15, windowSeconds: 600 },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }
    let inviteId: string | undefined;
    if (deps.env.REGISTRATION_MODE === "invite") {
      if (!p.invite_token) {
        return c.json(err("invite_required", "a valid invite token is required for registration"), 403);
      }
      const invite = await findActiveRegistrationInviteByTokenHash(
        deps.db,
        sha256(p.invite_token),
      );
      if (!invite) {
        return c.json(
          err("invalid_invite", "invite token is invalid, expired, revoked, or already used"),
          403,
        );
      }
      inviteId = invite.id;
    }

    const powFailure = await requirePow(deps, c, p.pow, "register");
    if (powFailure) return powFailure;

    const userId = uuidv7();
    const options = await regOptions(
      deps.env,
      userIdBytes(userId),
      passkeyAccountName(deps, { id: userId }, p.account_name),
      undefined,
      {
        rpID: validation.rpID,
        rpName: deps.env.RP_NAME,
        expectedOrigin: validation.redirectOrigin,
      },
    );
    const bind = newBindToken();
    const requestId = uuidv7();
    await insertAuthRequest(deps.db, {
      id: requestId,
      userId: null,
      kind: "register",
      challenge: Buffer.from(options.challenge, "base64url"),
      origin: validation.redirectOrigin,
      sessionBinding: bind.digestHex,
      context: encodeContext({
        redirectUri: p.redirect_uri,
        state: p.state,
        nonce: p.nonce,
        codeChallenge: p.code_challenge,
        actionContext: p.action_context,
        ctxHash: p.action_context ? sha256Base64url(p.action_context) : undefined,
        deviceName: p.device_name,
        inviteId,
        pendingUserId: userId,
      }),
      expiresAt: Date.now() + 5 * 60_000,
    });
    return c.json({ requestId, bindToken: bind.token, options }, 201);
  });

  // ── Inline recovery: options ─────────────────────────────────────────────
  app.post("/v1/inline/recover/options", async (c) => {
    const p = baseInitSchema.parse(await c.req.json());
    if (!p.recovery_code) {
      return c.json(err("bad_request", "recovery_code is required"), 400);
    }
    const validation = validateClientAndRedirect(deps, {
      clientId: p.client_id,
      redirectUri: p.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    const failure = initResponseError(c, validation);
    if (failure) return failure;
    if (!("redirectOrigin" in validation)) throw new Error("unreachable");

    if (
      await rateLimitExceeded(deps, c, [
        { key: "inline-recover-options", limit: 10, windowSeconds: 600 },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const recovery = await findActiveRecoveryCodeByHmac(
      deps.db,
      hmacSha256(deps.env.APP_SUB_PEPPER, p.recovery_code),
    );
    const refuse = async (sub: string | null) => {
      await auditFailure(deps, c, "recovery_code.verify_failed", sub);
      return c.json(err("invalid_code", "code invalid or already used"), 400);
    };
    if (!recovery) return refuse(null);
    const user = await getUserById(deps.db, recovery.user_id);
    if (!user) return refuse(null);
    if (user.status !== "active") return refuse(pairwiseSubForUser(deps, user.id));
    // A password account with TOTP and no passkey: its recovery codes are only
    // the second step, or one code would replace both password and TOTP.
    if (
      (await userRequiresTotp(deps.db, user.id)) &&
      (await listCredentialsForUser(deps.db, user.id)).length === 0
    ) {
      return refuse(pairwiseSubForUser(deps, user.id));
    }

    const powFailure = await requirePow(deps, c, p.pow, "recovery");
    if (powFailure) return powFailure;

    const existingCredentials = (await listCredentialsForUser(deps.db, user.id)).map((credential) => ({
      id: credential.credential_id,
      transports: parseTransports(credential),
    }));
    const options = await regOptions(
      deps.env,
      userIdBytes(user.id),
      passkeyAccountName(deps, user, p.account_name),
      existingCredentials,
      {
        rpID: validation.rpID,
        rpName: deps.env.RP_NAME,
        expectedOrigin: validation.redirectOrigin,
      },
    );
    const bind = newBindToken();
    const requestId = uuidv7();
    await insertAuthRequest(deps.db, {
      id: requestId,
      userId: user.id,
      kind: "recover",
      challenge: Buffer.from(options.challenge, "base64url"),
      origin: validation.redirectOrigin,
      sessionBinding: bind.digestHex,
      context: encodeContext({
        redirectUri: p.redirect_uri,
        state: p.state,
        nonce: p.nonce,
        codeChallenge: p.code_challenge,
        recoveryCodeId: recovery.id,
        actionContext: p.action_context,
        ctxHash: p.action_context ? sha256Base64url(p.action_context) : undefined,
        deviceName: p.device_name,
      }),
      expiresAt: Date.now() + 5 * 60_000,
    });
    return c.json({ requestId, bindToken: bind.token, options }, 201);
  });

  // ── Inline registration and recovery: verify ─────────────────────────────
  const handleRegistrationVerify = async (c: Context, registrationEndpoint = false) => {
    if (registrationEndpoint && deps.env.REGISTRATION_MODE === "closed") {
      return c.json(err("registration_closed", "registration is closed"), 403);
    }
    const body = z
      .object({
        requestId: z.uuid(),
        bindToken: z.string().min(16).max(128),
        response: z.unknown(),
      })
      .parse(await c.req.json());
    const response = body.response as RegistrationResponseJSON;
    if (!response || typeof response.id !== "string" || response.id.length === 0) {
      return c.json(err("bad_request", "response.id is required"), 400);
    }

    const initial = await getAuthRequest(deps.db, body.requestId);
    const initialCtx = initial ? parseInlineContext(initial.context) : undefined;
    if (
      !initial ||
      (initial.kind !== "register" && initial.kind !== "recover") ||
      initial.status !== "pending" ||
      (!initial.user_id && !(initial.kind === "register" && initialCtx?.pendingUserId))
    ) {
      return c.json(err("invalid_request", "request unknown or not pending"), 400);
    }
    if (initial.expires_at <= Date.now()) {
      return c.json(err("expired", "request expired"), 410);
    }
    if (!bindingOk(body.bindToken, initial.session_binding)) {
      return c.json(err("forbidden", "invalid inline binding token"), 403);
    }
    if (initial.kind === "register" && deps.env.REGISTRATION_MODE === "closed") {
      return c.json(err("registration_closed", "registration is closed"), 403);
    }

    const rpID = rpIdForOrigin(deps, initial.origin);
    let verification: Awaited<ReturnType<typeof regVerify>>;
    try {
      verification = await regVerify(
        deps.env,
        response,
        b64url(initial.challenge),
        { rpID, expectedOrigin: initial.origin },
      );
    } catch {
      return c.json(err("attestation_failed", "passkey registration verification failed"), 400);
    }
    if (!verification.verified || !verification.registrationInfo) {
      return c.json(err("attestation_failed", "passkey registration verification failed"), 400);
    }

    const result = await transact(deps.db, async (tx) => {
      const req = await getAuthRequest(tx, body.requestId);
      const ctx = req ? parseInlineContext(req.context) : undefined;
      if (
        !req ||
        !ctx ||
        (req.kind !== "register" && req.kind !== "recover") ||
        req.status !== "pending" ||
        req.expires_at <= Date.now() ||
        (!req.user_id && !(req.kind === "register" && ctx.pendingUserId))
      ) {
        abortTx("invalid_request");
      }
      if (!bindingOk(body.bindToken, req.session_binding)) {
        abortTx("forbidden");
      }

      const { credential, credentialBackedUp, credentialDeviceType, aaguid } =
        verification.registrationInfo;
      if (await getCredentialByCredentialId(tx, credential.id)) {
        abortTx("credential_exists");
      }

      if (req.kind === "register" && deps.env.REGISTRATION_MODE === "closed") {
        abortTx("registration_closed");
      }

      let user = req.user_id ? await getUserById(tx, req.user_id) : undefined;
      if (!user && req.kind === "register" && ctx.pendingUserId) {
        await insertUser(tx, {
          id: ctx.pendingUserId,
          pairwiseSub: derivePairwiseSub(
            deps.env.APP_SUB_PEPPER,
            deps.env.CLIENT_ID,
            userIdBytes(ctx.pendingUserId),
          ),
        });
        if (!(await setAuthRequestUser(tx, req.id, ctx.pendingUserId))) {
          abortTx("invalid_request");
        }
        user = await getUserById(tx, ctx.pendingUserId);
      }
      if (!user || user.status !== "active") abortTx("forbidden");
      // The check at recover/options can be minutes old: TOTP may have been
      // enabled, or the last passkey revoked, since then. The lock makes a
      // confirm or revocation in progress finish before we look.
      if (req.kind === "recover") {
        await lockUser(tx, user.id);
        if (
          (await userRequiresTotp(tx, user.id)) &&
          (await listCredentialsForUser(tx, user.id)).length === 0
        ) {
          abortTx("invalid_code");
        }
      }

      if (req.kind === "register" && deps.env.REGISTRATION_MODE === "invite") {
        if (!ctx.inviteId) abortTx("invite_required");
        if (!(await consumeRegistrationInvite(tx, ctx.inviteId, user.id))) {
          abortTx("invalid_invite");
        }
      }
      if (ctx.recoveryCodeId && !(await consumeRecoveryCode(tx, ctx.recoveryCodeId))) {
        abortTx("invalid_code");
      }

      await insertCredential(tx, {
        id: uuidv7(),
        userId: user.id,
        credentialId: credential.id,
        publicKey: credential.publicKey,
        counter: Number(credential.counter),
        transports: credential.transports ?? [],
        aaguid: typeof aaguid === "string" ? aaguid : null,
        backupEligible: credentialDeviceType === "multiDevice",
        backupState: credentialBackedUp ?? null,
        deviceName: ctx.deviceName ?? null,
      });

      // Recovery means the previous passkeys are gone or compromised: every prior
      // credential is revoked so a lost/stolen authenticator cannot sign in.
      // The password goes too: whoever took the account may know it.
      let purgedCredentials = 0;
      let passwordRemoved = false;
      if (req.kind === "recover") {
        purgedCredentials = await deleteCredentialsForUserExcept(
          tx,
          user.id,
          credential.id,
        );
        passwordRemoved = await deletePasswordCredentialByUserId(tx, user.id);
        // Nor may anything they started or were given outlive the recovery.
        await revokePendingAuthStateForUser(tx, user.id, { exceptRequestId: req.id });
      }

      // Recovery codes are single-use and rotate as a set after every enrollment
      // or recovery. Exactly ten fresh pkr-… codes are returned once.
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

      const { code, codeHash } = mintAuthorizationCode();
      await insertAuthorizationCode(tx, {
        id: uuidv7(),
        authRequestId: req.id,
        codeHash,
        expiresAt: Date.now() + 5 * 60_000,
      });
      const authTime = Math.floor(Date.now() / 1000);
      if (
        !(await updateAuthRequest(tx, req.id, {
          context: encodeContext({ ...ctx, authTime }),
        }))
      ) {
        abortTx("invalid_request");
      }
      if (!(await setAuthRequestStatus(tx, req.id, "approved", "pending"))) {
        abortTx("invalid_request");
      }
      const pairwiseSub = derivePairwiseSub(
        deps.env.APP_SUB_PEPPER,
        deps.env.CLIENT_ID,
        userIdBytes(user.id),
      );
      await audit(
        tx,
        req.kind === "recover" ? "account.recovered" : "credential.enrolled",
        pairwiseSub,
        `user:${pairwiseSub}`,
        reqMeta(c, deps.env),
      );
      const actor = `user:${pairwiseSub}`;
      if (req.kind === "recover") {
        await revokeSelfServiceApiKeysForUser(
          deps,
          tx,
          user.id,
          pairwiseSub,
          actor,
          reqMeta(c, deps.env),
        );
        await deps.eventOutbox!.enqueue(tx, {
          type: "account.recovered",
          sub: pairwiseSub,
          actor,
          data: { passwordRemoved },
        });
        await queueSecurityNotice(deps, tx, "account_recovered", user);
      } else {
        await deps.eventOutbox!.enqueue(tx, {
          type: "credential.enrolled",
          sub: pairwiseSub,
          actor,
          data: { credentialId: credential.id },
        });
      }
      if (purgedCredentials > 0) {
        await audit(
          tx,
          "credentials.purged_on_recovery",
          pairwiseSub,
          `count:${purgedCredentials}`,
          reqMeta(c, deps.env),
        );
        await deps.eventOutbox!.enqueue(tx, {
          type: "credentials.purged_on_recovery",
          sub: pairwiseSub,
          actor,
          data: { count: purgedCredentials },
        });
      }
      if (passwordRemoved) {
        await audit(
          tx,
          "password.removed_on_recovery",
          pairwiseSub,
          `user:${pairwiseSub}`,
          reqMeta(c, deps.env),
        );
      }

      return {
        code,
        state: ctx.state,
        redirect: redirectWithCode(ctx, code),
        recoveryCodes,
        // The email and TOTP stay: losing a device is far more common than losing an
        // account. Showing them lets the owner notice one that somebody else set.
        ...(req.kind === "recover"
          ? {
              passwordRemoved,
              email: user.email_verified_at === null ? null : user.email,
              totpEnabled: await userRequiresTotp(tx, user.id),
            }
          : {}),
        pairwiseSub,
      };
    });

    if ("error" in result) {
      const status = ["forbidden", "registration_closed", "invite_required", "invalid_invite"].includes(
        result.error,
      )
        ? 403
        : 400;
      return c.json(err(result.error, "inline registration verification failed"), status);
    }
    const { pairwiseSub: _sub, ...responseBody } = result;
    kickOutboxes(deps);
    return c.json(
      { ok: true, acr: ACR_PASSKEY, ...responseBody },
      initial.kind === "register" ? 201 : 200,
    );
  };

  app.post("/v1/inline/register/verify", (c) => handleRegistrationVerify(c, true));
  app.post("/v1/inline/recover/verify", (c) => handleRegistrationVerify(c));

  // ── Inline add-credential: options ───────────────────────────────────────
  // An already-enrolled user adds another passkey (e.g. phone + laptop) under
  // the same pairwise sub by proving an existing passkey first. One
  // auth_request row of kind "credential_add" carries the ceremony through two
  // phases: "assert" (existing-passkey proof) then "create" (new attestation).
  // No recovery code is involved and none are rotated.
  app.post("/v1/inline/credentials/add/options", async (c) => {
    const p = baseInitSchema.parse(await c.req.json());
    const validation = validateClientAndRedirect(deps, {
      clientId: p.client_id,
      redirectUri: p.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    const failure = initResponseError(c, validation);
    if (failure) return failure;
    if (!("redirectOrigin" in validation)) throw new Error("unreachable");

    const bearer = await authenticateAccountToken(deps, c.req.header("authorization"));
    if (bearer.status === "invalid") {
      return c.json(err("unauthorized", "invalid account token"), 401);
    }

    const powFailure = await requirePow(deps, c, p.pow, "login");
    if (powFailure) return powFailure;

    if (bearer.status === "authenticated") {
      const failure =
        (await mfaReauthFailure(deps, c, bearer.user.id, bearer.claims)) ??
        (await strongSignInFailure(deps, c, bearer.user, bearer.claims));
      if (failure) return failure;
      const user = bearer.user;
      const existingCredentials = (await listCredentialsForUser(deps.db, user.id)).map(
        (credential) => ({ id: credential.credential_id, transports: parseTransports(credential) }),
      );
      const options = await regOptions(
        deps.env,
        userIdBytes(user.id),
        passkeyAccountName(deps, user, p.account_name),
        existingCredentials,
        {
          rpID: validation.rpID,
          rpName: deps.env.RP_NAME,
          expectedOrigin: validation.redirectOrigin,
        },
      );
      const bind = newBindToken();
      const requestId = uuidv7();
      const begun = await transact(deps.db, async (tx) => {
        const current = await lockActiveUser(tx, user.id, user.account_token_epoch);
        await requireStrongSignIn(tx, deps.env, current, bearer.claims);
        await insertAuthRequest(tx, {
          id: requestId,
          userId: user.id,
          kind: "credential_add",
          challenge: Buffer.from(options.challenge, "base64url"),
          origin: validation.redirectOrigin,
          sessionBinding: bind.digestHex,
          context: encodeContext({
            redirectUri: p.redirect_uri,
            state: p.state,
            nonce: p.nonce,
            codeChallenge: p.code_challenge,
            actionContext: p.action_context,
            ctxHash: p.action_context ? sha256Base64url(p.action_context) : undefined,
            deviceName: p.device_name,
            phase: "create",
            signIn: { acr: bearer.claims.acr, amr: bearer.claims.amr },
          }),
          expiresAt: Date.now() + 5 * 60_000,
        });
        return { ok: true };
      });
      if ("error" in begun && begun.error === "reauth_required") return strongSignInRequired(c);
      if ("error" in begun) return c.json(err("unauthorized", "invalid account token"), 401);
      return c.json({ requestId, bindToken: bind.token, options, stage: "create" }, 201);
    }

    const options = await authOptions(deps.env, { rpID: validation.rpID });
    const bind = newBindToken();
    const requestId = uuidv7();
    await insertAuthRequest(deps.db, {
      id: requestId,
      kind: "credential_add",
      challenge: Buffer.from(options.challenge, "base64url"),
      origin: validation.redirectOrigin,
      sessionBinding: bind.digestHex,
      context: encodeContext({
        redirectUri: p.redirect_uri,
        state: p.state,
        nonce: p.nonce,
        codeChallenge: p.code_challenge,
        actionContext: p.action_context,
        ctxHash: p.action_context ? sha256Base64url(p.action_context) : undefined,
        deviceName: p.device_name,
        phase: "assert",
      }),
      expiresAt: Date.now() + 5 * 60_000,
    });
    return c.json({ requestId, bindToken: bind.token, options }, 201);
  });

  // ── Inline add-credential: verify (assert phase → create phase) ──────────
  app.post("/v1/inline/credentials/add/verify", async (c) => {
    const body = z
      .object({
        requestId: z.uuid(),
        bindToken: z.string().min(16).max(128),
        response: z.unknown(),
        // Read in the assert phase, whose reply holds the creation options. Taking it
        // here rather than in /options means it never has to be stored in between.
        account_name: AccountNameSchema.optional(),
      })
      .parse(await c.req.json());

    const initial = await getAuthRequest(deps.db, body.requestId);
    if (!initial || initial.kind !== "credential_add" || initial.status !== "pending") {
      return c.json(err("invalid_request", "request unknown or not pending"), 400);
    }
    if (initial.expires_at <= Date.now()) {
      return c.json(err("expired", "request expired"), 410);
    }
    if (!bindingOk(body.bindToken, initial.session_binding)) {
      return c.json(err("forbidden", "invalid inline binding token"), 403);
    }
    const phase = parseInlineContext(initial.context).phase ?? "assert";
    const rpID = rpIdForOrigin(deps, initial.origin);

    if (phase !== "create") {
      // Phase 1: prove possession of an existing credential on this account.
      const response = body.response as AuthenticationResponseJSON;
      if (!response || typeof response.id !== "string" || response.id.length === 0) {
        return c.json(err("bad_request", "response.id is required"), 400);
      }
      const credential = await getCredentialByCredentialId(deps.db, response.id);
      if (!credential) {
        return c.json(err("unknown_credential", "passkey is not enrolled"), 400);
      }

      let verification: Awaited<ReturnType<typeof authVerify>>;
      try {
        verification = await authVerify(
          deps.env,
          response,
          b64url(initial.challenge),
          {
            id: credential.credential_id,
            publicKey: credential.public_key,
            counter: credential.counter,
          },
          { rpID, expectedOrigin: initial.origin },
        );
      } catch {
        return c.json(err("assertion_failed", "passkey assertion verification failed"), 400);
      }
      if (!verification.verified) {
        return c.json(err("assertion_failed", "passkey assertion verification failed"), 400);
      }

      const step = await transact(deps.db, async (tx) => {
        const req = await getAuthRequest(tx, body.requestId);
        if (
          !req ||
          req.kind !== "credential_add" ||
          req.status !== "pending" ||
          req.expires_at <= Date.now()
        ) {
          abortTx("invalid_request");
        }
        if (!bindingOk(body.bindToken, req.session_binding)) abortTx("forbidden");
        const reqCtx = parseInlineContext(req.context);
        if (reqCtx.phase === "create") abortTx("invalid_request");
        await lockUser(tx, credential.user_id);
        const freshCredential = await getCredentialByCredentialId(tx, response.id);
        if (!freshCredential) abortTx("unknown_credential");
        const user = await getUserById(tx, freshCredential.user_id);
        if (!user || user.status !== "active") abortTx("forbidden");

        const newCounter = Number(verification.authenticationInfo.newCounter ?? 0);
        if (newCounter !== 0 && newCounter <= freshCredential.counter) {
          abortTx("assertion_failed");
        }
        if (
          newCounter > freshCredential.counter &&
          !(await updateCredentialCounter(tx, freshCredential.credential_id, newCounter))
        ) {
          abortTx("assertion_failed");
        }
        await touchCredential(tx, freshCredential.credential_id, Date.now());

        const existingCredentials = (await listCredentialsForUser(tx, user.id)).map(
          (row) => ({ id: row.credential_id, transports: parseTransports(row) }),
        );
        const createOptions = await regOptions(
          deps.env,
          userIdBytes(user.id),
          passkeyAccountName(deps, user, body.account_name),
          existingCredentials,
          {
            rpID,
            rpName: deps.env.RP_NAME,
            expectedOrigin: req.origin,
          },
        );
        const nextBind = newBindToken();
        const advanced = await updateAuthRequest(tx, req.id, {
          userId: user.id,
          challenge: Buffer.from(createOptions.challenge, "base64url"),
          sessionBinding: nextBind.digestHex,
          expectedSessionBinding: req.session_binding,
          context: encodeContext({ ...reqCtx, phase: "create" }),
        });
        if (!advanced) abortTx("invalid_request");
        const pairwiseSub = derivePairwiseSub(
          deps.env.APP_SUB_PEPPER,
          deps.env.CLIENT_ID,
          userIdBytes(user.id),
        );
        await audit(
          tx,
          "credential.add_authorized",
          pairwiseSub,
          `user:${pairwiseSub}`,
          reqMeta(c, deps.env),
        );
        return { bindToken: nextBind.token, options: createOptions };
      });

      if ("error" in step) {
        const status = step.error === "forbidden" ? 403 : 400;
        return c.json(err(step.error, "inline credential-add authorization failed"), status);
      }
      return c.json({
        ok: true,
        stage: "create",
        requestId: body.requestId,
        bindToken: step.bindToken,
        options: step.options,
      });
    }

    // Phase 2: verify the new attestation and enroll the credential.
    const response = body.response as RegistrationResponseJSON;
    if (!response || typeof response.id !== "string" || response.id.length === 0) {
      return c.json(err("bad_request", "response.id is required"), 400);
    }
    let verification: Awaited<ReturnType<typeof regVerify>>;
    try {
      verification = await regVerify(
        deps.env,
        response,
        b64url(initial.challenge),
        { rpID, expectedOrigin: initial.origin },
      );
    } catch {
      return c.json(err("attestation_failed", "passkey registration verification failed"), 400);
    }
    if (!verification.verified || !verification.registrationInfo) {
      return c.json(err("attestation_failed", "passkey registration verification failed"), 400);
    }

    const done = await transact(deps.db, async (tx) => {
      const req = await getAuthRequest(tx, body.requestId);
      if (
        !req ||
        req.kind !== "credential_add" ||
        req.status !== "pending" ||
        req.expires_at <= Date.now() ||
        !req.user_id
      ) {
        abortTx("invalid_request");
      }
      if (!bindingOk(body.bindToken, req.session_binding)) abortTx("forbidden");
      const reqCtx = parseInlineContext(req.context);
      if (reqCtx.phase !== "create") abortTx("invalid_request");
      // The request can be minutes old. The lock makes a change in progress finish first;
      // one that ended this request is noticed below, when it is no longer pending.
      await lockUser(tx, req.user_id);
      const user = await getUserById(tx, req.user_id);
      if (!user || user.status !== "active") abortTx("forbidden");
      if (reqCtx.signIn) {
        await requireSecondFactor(tx, user, reqCtx.signIn);
        await requireStrongSignIn(tx, deps.env, user, reqCtx.signIn);
      }

      const { credential, credentialBackedUp, credentialDeviceType, aaguid } =
        verification.registrationInfo;
      if (await getCredentialByCredentialId(tx, credential.id)) {
        abortTx("credential_exists");
      }
      await insertCredential(tx, {
        id: uuidv7(),
        userId: user.id,
        credentialId: credential.id,
        publicKey: credential.publicKey,
        counter: Number(credential.counter),
        transports: credential.transports ?? [],
        aaguid: typeof aaguid === "string" ? aaguid : null,
        backupEligible: credentialDeviceType === "multiDevice",
        backupState: credentialBackedUp ?? null,
        deviceName: reqCtx.deviceName ?? null,
      });

      const { code, codeHash } = mintAuthorizationCode();
      await insertAuthorizationCode(tx, {
        id: uuidv7(),
        authRequestId: req.id,
        codeHash,
        expiresAt: Date.now() + 5 * 60_000,
      });
      const authTime = Math.floor(Date.now() / 1000);
      if (
        !(await updateAuthRequest(tx, req.id, {
          context: encodeContext({ ...reqCtx, authTime }),
        }))
      ) {
        abortTx("invalid_request");
      }
      if (!(await setAuthRequestStatus(tx, req.id, "approved", "pending"))) {
        abortTx("invalid_request");
      }
      const pairwiseSub = derivePairwiseSub(
        deps.env.APP_SUB_PEPPER,
        deps.env.CLIENT_ID,
        userIdBytes(user.id),
      );
      await audit(tx, "credential.added", pairwiseSub, `user:${pairwiseSub}`, reqMeta(c, deps.env));
      await deps.eventOutbox!.enqueue(tx, {
        type: "credential.added",
        sub: pairwiseSub,
        actor: `user:${pairwiseSub}`,
        data: { credentialId: credential.id },
      });
      await queueSecurityNotice(deps, tx, "passkey_added", user);
      return {
        code,
        state: reqCtx.state,
        redirect: redirectWithCode(reqCtx, code),
      };
    });

    if ("error" in done && done.error === "reauth_required") return strongSignInRequired(c);
    if ("error" in done) {
      const status = done.error === "forbidden" ? 403 : 400;
      return c.json(err(done.error, "inline credential-add verification failed"), status);
    }
    kickOutboxes(deps);
    return c.json({ ok: true, stage: "complete", acr: ACR_PASSKEY, ...done });
  });

  return app;
}
