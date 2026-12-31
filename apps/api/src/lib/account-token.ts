import type { Context } from "hono";
import { createLocalJWKSet, jwtVerify, type JWTPayload } from "jose";
import type { Env } from "@headless-auth/config";
import { ACR_PASSKEY, ACR_PASSWORD, type SignInMethod } from "@headless-auth/contracts";
import {
  ACCOUNT_TOKEN_TYP,
  PASSKEY_AMR,
  signAccountToken,
  uuidv7,
  type SigningKey,
} from "@headless-auth/crypto";
import { listCredentialsForUser, type Db, type UserRow } from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { ensureSigningKey, loadPublicJwks, loadSigningKey } from "./jwks.js";
import { userRequiresTotp } from "./totp.js";
import { abortTx } from "./tx.js";
import { resolveUserBySub } from "./user-resolution.js";

/** Counted from the sign-in, so asking for the token later does not extend it. */
export const ACCOUNT_TOKEN_WINDOW_SECONDS = 900;

const audience = (env: Pick<Env, "API_ORIGIN">) => `${env.API_ORIGIN}/v1/inline/account`;

/** A token that lets the user who signed in at `authTime` manage their own account. */
export async function issueAccountToken(
  env: Pick<Env, "API_ORIGIN">,
  key: SigningKey,
  auth: {
    sub: string;
    acr: string;
    amr?: string[] | undefined;
    authTime: number;
    /** `account_token_epoch` of the user. */
    epoch: number;
  },
): Promise<{ token: string; expiresIn: number }> {
  const expiresAt = auth.authTime + ACCOUNT_TOKEN_WINDOW_SECONDS;
  const token = await signAccountToken(key, {
    iss: env.API_ORIGIN,
    aud: audience(env),
    sub: auth.sub,
    jti: uuidv7(),
    acr: auth.acr,
    amr: auth.amr ?? PASSKEY_AMR,
    authTime: auth.authTime,
    epoch: auth.epoch,
    expiresAt,
  });
  return { token, expiresIn: Math.max(0, expiresAt - Math.floor(Date.now() / 1000)) };
}

/**
 * The token to send back after a change that raised the user's epoch, so that the person
 * who made it can carry on. It stands for the same sign-in and ends when `claims` did.
 */
export async function renewAccountToken(
  deps: AppDeps,
  claims: JWTPayload,
  epoch: number,
): Promise<{ account_token: string; account_token_expires_in: number }> {
  const key =
    (await loadSigningKey(deps.db, deps.env.JWKS_ENCRYPTION_KEY)) ??
    (await ensureSigningKey(deps.db, deps.env.JWKS_ENCRYPTION_KEY));
  const { token, expiresIn } = await issueAccountToken(deps.env, key, {
    sub: claims.sub!,
    acr: claims.acr as string,
    amr: claims.amr as string[],
    authTime: claims.auth_time as number,
    epoch,
  });
  return { account_token: token, account_token_expires_in: expiresIn };
}

export type AccountTokenAuthentication =
  | { status: "none" }
  | { status: "invalid" }
  | { status: "authenticated"; user: UserRow; claims: JWTPayload };

export async function authenticateAccountToken(
  deps: AppDeps,
  authorization: string | undefined,
): Promise<AccountTokenAuthentication> {
  if (!authorization?.startsWith("Bearer ")) return { status: "none" };
  const token = authorization.slice("Bearer ".length).trim();
  if (!token) return { status: "invalid" };

  try {
    const jwks = createLocalJWKSet({ keys: await loadPublicJwks(deps.db) });
    const { payload } = await jwtVerify(token, jwks, {
      issuer: deps.env.API_ORIGIN,
      audience: audience(deps.env),
      typ: ACCOUNT_TOKEN_TYP,
      algorithms: ["ES256"],
      requiredClaims: ["exp", "sub"],
    });
    const user = await resolveUserBySub(deps, payload.sub!);
    if (!user || user.status !== "active" || user.kind !== "human") return { status: "invalid" };
    if (payload.epoch !== user.account_token_epoch) return { status: "invalid" };
    return { status: "authenticated", user, claims: payload };
  } catch {
    return { status: "invalid" };
  }
}

const usedSecondFactor = ({ amr }: JWTPayload) => Array.isArray(amr) && amr.includes("mfa");

async function secondFactorMissing(db: Db, userId: string, claims: JWTPayload) {
  if (claims.acr === ACR_PASSKEY || usedSecondFactor(claims)) return false;
  return userRequiresTotp(db, userId);
}

export async function mfaReauthFailure(
  deps: AppDeps,
  c: Context,
  userId: string,
  claims: JWTPayload,
): Promise<Response | null> {
  if (!(await secondFactorMissing(deps.db, userId, claims))) return null;
  return c.json(
    {
      error: {
        code: "reauth_required",
        message: "re-authenticate with your second factor to perform this action",
      },
    },
    403,
  );
}

/**
 * The sign-ins that would do when this one is too weak; empty when it is fine. Whoever
 * has only stolen the password could otherwise lock the owner out for good, by turning
 * on their own TOTP, taking over the email or deleting the account. Adding a passkey and making recovery codes
 * count too, because those lead to a stronger sign-in.
 */
async function strongerSignIns(
  db: Db,
  env: Pick<Env, "EMAIL_AUTH_ENABLED">,
  user: UserRow,
  claims: JWTPayload,
): Promise<SignInMethod[]> {
  if (claims.acr !== ACR_PASSWORD || usedSecondFactor(claims)) return [];
  const methods: SignInMethod[] = [];
  if ((await listCredentialsForUser(db, user.id)).length > 0) methods.push("passkey");
  if (env.EMAIL_AUTH_ENABLED && user.email !== null && user.email_verified_at !== null) {
    methods.push("email");
  }
  return methods;
}

export const strongSignInRequired = (c: Context, methods: SignInMethod[] = []) =>
  c.json(
    {
      error: {
        code: "reauth_required",
        message: methods.length
          ? "a password sign-in is not enough for this change; sign in again with a passkey or an emailed code"
          : "the account has a stronger way to sign in now; sign in again with it to make this change",
        ...(methods.length ? { methods } : {}),
      },
    },
    403,
  );

/** For changes that could lock the owner out: refuse a password sign-in if the account has better. */
export async function strongSignInFailure(
  deps: AppDeps,
  c: Context,
  user: UserRow,
  claims: JWTPayload,
): Promise<Response | null> {
  const methods = await strongerSignIns(deps.db, deps.env, user, claims);
  return methods.length ? strongSignInRequired(c, methods) : null;
}

/** The same check inside the change's transaction, on the user as they are now. */
export async function requireStrongSignIn(
  tx: Db,
  env: Pick<Env, "EMAIL_AUTH_ENABLED">,
  user: UserRow,
  claims: JWTPayload,
): Promise<void> {
  if ((await strongerSignIns(tx, env, user, claims)).length) abortTx("reauth_required");
}

/** {@link mfaReauthFailure} inside a transaction, for a change begun by an earlier request. */
export async function requireSecondFactor(
  tx: Db,
  user: UserRow,
  claims: JWTPayload,
): Promise<void> {
  if (await secondFactorMissing(tx, user.id, claims)) abortTx("reauth_required");
}
