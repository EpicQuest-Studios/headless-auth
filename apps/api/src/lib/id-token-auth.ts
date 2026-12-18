import type { Context } from "hono";
import { createLocalJWKSet, jwtVerify, type JWTPayload } from "jose";
import { ACR_PASSKEY } from "@headless-auth/contracts";
import type { UserRow } from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { loadPublicJwks } from "./jwks.js";
import { userRequiresTotp } from "./totp.js";
import { resolveUserBySub } from "./user-resolution.js";

export const FRESH_AUTH_WINDOW_SECONDS = 900;

export function staleAuthFailure(c: Context, claims: JWTPayload): Response | null {
  const authTime = claims.auth_time;
  const fresh =
    typeof authTime === "number" &&
    Number.isFinite(authTime) &&
    Math.floor(Date.now() / 1000) - authTime <= FRESH_AUTH_WINDOW_SECONDS;
  return fresh
    ? null
    : c.json(
        { error: { code: "reauth_required", message: "re-authenticate to perform this action" } },
        403,
      );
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

export type BearerIdTokenAuthentication =
  | { status: "none" }
  | { status: "invalid" }
  | { status: "authenticated"; user: UserRow; claims: JWTPayload };

export async function authenticateBearerIdToken(
  deps: AppDeps,
  authorization: string | undefined,
): Promise<BearerIdTokenAuthentication> {
  if (!authorization) return { status: "none" };
  if (!authorization.startsWith("Bearer ")) return { status: "none" };
  const token = authorization.slice("Bearer ".length).trim();
  if (!token) return { status: "invalid" };

  try {
    const keys = await loadPublicJwks(deps.db);
    const jwks = createLocalJWKSet({ keys });
    const { payload } = await jwtVerify(token, jwks, {
      issuer: deps.env.API_ORIGIN,
      audience: deps.env.CLIENT_ID,
      algorithms: ["ES256"],
    });
    if (!payload.sub) return { status: "invalid" };
    const user = await resolveUserBySub(deps, payload.sub);
    if (!user || user.status !== "active") return { status: "invalid" };
    return { status: "authenticated", user, claims: payload };
  } catch {
    return { status: "invalid" };
  }
}
