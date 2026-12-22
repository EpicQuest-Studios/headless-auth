import { readFileSync } from "node:fs";
import type { Env } from "@headless-auth/config";
import { isCommonPassword, validatePasswordStrength } from "@headless-auth/crypto";

export type PasswordFailure = "password_too_weak" | "password_too_common";

export const PASSWORD_FAILURE_TEXT: Record<PasswordFailure, string> = {
  password_too_weak: "password does not meet the configured length policy",
  password_too_common: "password is too easy to guess",
};

export interface PasswordPolicy {
  /** Why a new password is refused, or null. `details` are the account's username and email. */
  check(password: string, details?: readonly (string | null | undefined)[]): PasswordFailure | null;
}

function loadBlocklist(file: string | undefined): ReadonlySet<string> {
  if (!file) return new Set();
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    throw new Error(`PASSWORD_BLOCKLIST_FILE ${file} could not be read`);
  }
  return new Set(text.toLowerCase().split(/\r?\n/).filter(Boolean));
}

/** Applies to new passwords only: existing and imported ones keep working. */
export function createPasswordPolicy(
  env: Pick<Env, "PASSWORD_MIN_LENGTH" | "PASSWORD_BLOCKLIST_FILE" | "RP_NAME">,
): PasswordPolicy {
  const extra = loadBlocklist(env.PASSWORD_BLOCKLIST_FILE);
  return {
    check(password, details = []) {
      if (!validatePasswordStrength(password, env.PASSWORD_MIN_LENGTH)) return "password_too_weak";
      return isCommonPassword(password, { extra, context: [env.RP_NAME, ...details] })
        ? "password_too_common"
        : null;
    },
  };
}
