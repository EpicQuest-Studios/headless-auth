import { DEFAULT_TOTP_ENCRYPTION_KEY, type Env } from "@headless-auth/config";
import { randomBytesBase64url, sha256, sha256Base64url, uuidv7 } from "@headless-auth/crypto";
import {
  getTotpCredential,
  hasConfirmedTotpCredentials,
  insertAuthRequest,
  type Db,
} from "@headless-auth/db";

export const TOTP_CHALLENGE_TTL_SECONDS = 300;

/** True once a user has confirmed a TOTP authenticator. */
export async function userRequiresTotp(db: Db, userId: string): Promise<boolean> {
  const row = await getTotpCredential(db, userId);
  return row !== undefined && row.confirmed_at !== null;
}

/**
 * Fail at boot, not at each sign-in, when enrolled users exist and production
 * has no key of its own. Env validation only covers TOTP_ENABLED=true.
 */
export async function assertTotpKeyConfigured(db: Db, env: Env): Promise<void> {
  if (env.NODE_ENV !== "production") return;
  if (env.TOTP_ENCRYPTION_KEY !== DEFAULT_TOTP_ENCRYPTION_KEY) return;
  if (await hasConfirmedTotpCredentials(db)) {
    throw new Error("TOTP_ENCRYPTION_KEY must be set: users have TOTP enabled");
  }
}

/**
 * Park a sign-in that passed its first factor: a pending auth request that only
 * POST /v1/inline/totp/verify can approve. Returns `ttc_<requestId>.<secret>`;
 * only its hash is stored.
 */
export async function startTotpChallenge(
  tx: Db,
  input: {
    userId: string;
    kind: "password_login" | "email_login";
    origin: string;
    context: Record<string, unknown> & { codeChallenge: string };
  },
): Promise<string> {
  const requestId = uuidv7();
  const token = `ttc_${requestId}.${randomBytesBase64url(32)}`;
  await insertAuthRequest(tx, {
    id: requestId,
    userId: input.userId,
    kind: input.kind,
    challenge: sha256(input.context.codeChallenge),
    origin: input.origin,
    sessionBinding: sha256Base64url(token),
    context: input.context,
    status: "pending",
    expiresAt: Date.now() + TOTP_CHALLENGE_TTL_SECONDS * 1000,
  });
  return token;
}
