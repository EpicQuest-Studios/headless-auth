import { withTx, type Db } from "@headless-auth/db";

class TxDomainError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = "TxDomainError";
  }
}

export function abortTx(code: string): never {
  throw new TxDomainError(code);
}

/** Row lock on PostgreSQL, so one user's credential changes run one at a time.
 *  SQLite already serializes whole transactions. */
export async function lockUser(tx: Db, userId: string): Promise<void> {
  if (tx.dialect !== "postgres") return;
  await tx.get("SELECT id FROM users WHERE id = ? FOR UPDATE", userId);
}

export async function transact<T>(
  db: Db,
  fn: (tx: Db) => Promise<T>,
): Promise<T | { error: string }> {
  try {
    return await withTx(db, fn);
  } catch (error) {
    if (error instanceof TxDomainError) return { error: error.code };
    const message = error instanceof Error ? error.message : String(error);
    if (/users(?:_username|\.username)|users_username/i.test(message)) {
      return { error: "username_taken" };
    }
    if (/users(?:_email|\.email)|users_email/i.test(message)) {
      return { error: "email_taken" };
    }
    throw error;
  }
}
