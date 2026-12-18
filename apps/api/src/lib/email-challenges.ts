import { randomBytesBase64url, sha256, uuidv7 } from "@headless-auth/crypto";
import type { Db } from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { composeAuthEmail, type AuthEmailKind } from "./email-copy.js";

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
  deps: Pick<AppDeps, "env" | "emailOutbox">,
  tx: Db,
  input: {
    kind: AuthEmailKind;
    to: string;
    userId?: string | undefined;
    challenge: EmailChallenge;
  },
): Promise<void> {
  await deps.emailOutbox!.enqueue(
    tx,
    composeAuthEmail({
      env: deps.env,
      kind: input.kind,
      to: input.to,
      userId: input.userId,
      code: input.challenge.token,
      expiresAt: input.challenge.expiresAt,
    }),
  );
}
