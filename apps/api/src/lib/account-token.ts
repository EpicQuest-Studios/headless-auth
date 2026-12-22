import type { Context } from "hono";
import { createLocalJWKSet, jwtVerify, type JWTPayload } from "jose";
import type { Env } from "@headless-auth/config";
import { ACR_PASSKEY } from "@headless-auth/contracts";
import {
  ACCOUNT_TOKEN_TYP,
  PASSKEY_AMR,
  signAccountToken,
  uuidv7,
  type SigningKey,
} from "@headless-auth/crypto";
import type { UserRow } from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { loadPublicJwks } from "./jwks.js";
import { userRequiresTotp } from "./totp.js";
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
    if (!user || user.status !== "active") return { status: "invalid" };
    if (payload.epoch !== user.account_token_epoch) return { status: "invalid" };
    return { status: "authenticated", user, claims: payload };
  } catch {
    return { status: "invalid" };
  }
}

export async function mfaReauthFailure(
  deps: AppDeps,
  c: Context,
  userId: string,
  claims: JWTPayload,
): Promise<Response | null> {
  if (!(await userRequiresTotp(deps.db, userId))) return null;
  const passkey = claims.acr === ACR_PASSKEY;
  const mfaAmr = Array.isArray(claims.amr) && claims.amr.includes("mfa");
  if (passkey || mfaAmr) return null;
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
