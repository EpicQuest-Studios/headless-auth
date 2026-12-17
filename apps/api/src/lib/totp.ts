import { getTotpCredential, type Db } from "@headless-auth/db";

/** True once a user has confirmed a TOTP authenticator. */
export async function userRequiresTotp(db: Db, userId: string): Promise<boolean> {
  const row = await getTotpCredential(db, userId);
  return row !== undefined && row.confirmed_at !== null;
}
