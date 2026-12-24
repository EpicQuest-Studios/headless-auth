import { normalizeEmail, randomBytesBase64url, sha256, uuidv7 } from "@headless-auth/crypto";
import {
  consumeEmailVerificationByTokenHash,
  findActiveEmailVerificationByTokenHash,
  getUserByEmail,
  getUserById,
  insertEmailVerification,
  type Db,
  type UserRow,
} from "@headless-auth/db";
import type { Context } from "hono";
import type { AppDeps } from "../app.js";
import type { CodeEmailKind } from "./email-copy.js";
import { rateLimitExceeded } from "./route-rate-limit.js";
import { queueSecurityNotice } from "./security-notices.js";
import { lockUser } from "./tx.js";

export interface EmailChallenge {
  id: string;
  token: string;
  tokenHash: Uint8Array;
  expiresAt: number;
}

export function newEmailChallenge(prefix: "evt" | "prt" | "eml", ttlSeconds: number): EmailChallenge {
  const token = `${prefix}_${randomBytesBase64url(24)}`;
  return {
    id: uuidv7(),
    token,
    tokenHash: sha256(token),
    expiresAt: Date.now() + ttlSeconds * 1000,
  };
}

/**
 * Queue the mail that carries a challenge's code. Call it inside the transaction that inserts the
 * challenge, so the mail exists exactly when the code does, then `kick()` after the commit.
 */
export async function queueEmailChallenge(
  deps: Pick<AppDeps, "emailComposer" | "emailOutbox">,
  tx: Db,
  input: {
    kind: CodeEmailKind;
    to: string;
    userId?: string | undefined;
    challenge: EmailChallenge;
  },
): Promise<void> {
  await deps.emailOutbox!.enqueue(
    tx,
    deps.emailComposer!.compose({
      kind: input.kind,
      to: input.to,
      userId: input.userId,
      code: input.challenge.token,
      expiresAt: input.challenge.expiresAt,
    }),
  );
}

/**
 * Whether the owner of a taken address may be mailed about it: once a day, however often strangers
 * try it. Counts for a free address too, so both cost the same.
 */
export async function mayNotifyAddressOwner(
  deps: AppDeps,
  c: Context,
  email: string,
): Promise<boolean> {
  const taken = (await getUserByEmail(deps.db, email)) !== undefined;
  const address = sha256(email).toString("base64url");
  return !(await rateLimitExceeded(deps, c, [
    {
      key: `address-in-use:${taken ? "taken" : "free"}:${address}`,
      limit: 1,
      windowSeconds: 86_400,
      perIp: false,
    },
  ]));
}

/**
 * Start verifying `email` for a user. The caller must not learn that the address belongs to someone
 * else, so a taken one leaves the same rows behind. Only the mail differs: its owner is told, and
 * the code reaches nobody.
 */
export async function queueEmailVerification(
  deps: AppDeps,
  tx: Db,
  input: { userId: string; email: string; challenge: EmailChallenge; notifyOwner: boolean },
): Promise<void> {
  const { userId, email, challenge } = input;
  await insertEmailVerification(tx, {
    id: challenge.id,
    userId,
    email,
    purpose: "verify_email",
    tokenHash: challenge.tokenHash,
    expiresAt: challenge.expiresAt,
  });
  const owner = await getUserByEmail(tx, email);
  if (!owner || owner.id === userId) {
    await queueEmailChallenge(deps, tx, { kind: "verify_email", to: email, userId, challenge });
  } else if (input.notifyOwner) {
    await queueSecurityNotice(deps, tx, "address_in_use", owner);
  }
}

/**
 * Use up a code that signs in or resets the password, and return its account. Undefined if the
 * code is not valid or was sent to an address the account no longer has.
 *
 * The user is locked before the code: a change to the account in progress, such as a new
 * email, finishes first and counts, and it takes the two in the same order.
 */
export async function consumeEmailCode(
  tx: Db,
  token: string,
  purpose: string,
): Promise<UserRow | undefined> {
  const tokenHash = sha256(token);
  const found = await findActiveEmailVerificationByTokenHash(tx, tokenHash, Date.now(), purpose);
  if (!found?.user_id) return undefined;
  await lockUser(tx, found.user_id);
  const code = await consumeEmailVerificationByTokenHash(tx, tokenHash, purpose);
  if (!code) return undefined;
  const user = await getUserById(tx, found.user_id);
  return user?.status === "active" &&
    user.email_verified_at !== null &&
    user.email === normalizeEmail(code.email)
    ? user
    : undefined;
}
