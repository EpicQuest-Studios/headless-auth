import type { Db, UserRow } from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import type { NoticeKind } from "./email-copy.js";

/**
 * Tell the owner about a change to their account. Call it inside the transaction that makes the
 * change, with the user as they were before it, then `kick()` the outbox after the commit. Only a
 * verified address gets one: an unverified one may belong to somebody else.
 */
export async function queueSecurityNotice(
  deps: Pick<AppDeps, "emailComposer" | "emailOutbox">,
  tx: Db,
  kind: NoticeKind,
  user: Pick<UserRow, "id" | "email" | "email_verified_at">,
): Promise<void> {
  if (!deps.emailOutbox!.enabled || !user.email || user.email_verified_at === null) return;
  await deps.emailOutbox!.enqueue(
    tx,
    deps.emailComposer!.notice({ kind, to: user.email, userId: user.id }),
  );
}
