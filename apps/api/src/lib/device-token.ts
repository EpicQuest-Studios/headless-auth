import { hmacSha256, randomBytesBase64url, safeEqual } from "@headless-auth/crypto";
import type { AppDeps } from "../app.js";

const TTL_MS = 180 * 24 * 60 * 60 * 1000;
const TOKEN_RE = /^dvt_([A-Za-z0-9_-]{16})\.(\d{13})\.([A-Za-z0-9_-]{43})$/;

interface Account {
  userId: string;
  /** Part of the signature, so a new password makes every earlier device unknown. */
  passwordHash: string;
}

function sign(deps: Pick<AppDeps, "env">, device: string, expires: string, account: Account) {
  return hmacSha256(
    deps.env.APP_SUB_PEPPER,
    `device-token-v1\n${device}\n${expires}\n${account.userId}\n${account.passwordHash}`,
  ).toString("base64url");
}

/**
 * Shows that this device knew the account's password before. It signs nobody in:
 * it only moves the device's password attempts to a limit of their own, so other
 * people's wrong guesses cannot lock the owner out.
 */
export function issueDeviceToken(deps: Pick<AppDeps, "env">, account: Account): string {
  const device = randomBytesBase64url(12);
  const expires = String(Date.now() + TTL_MS);
  return `dvt_${device}.${expires}.${sign(deps, device, expires, account)}`;
}

/** The device id when `token` is valid for this account, else null. */
export function knownDevice(
  deps: Pick<AppDeps, "env">,
  token: string | undefined,
  account: Account | null,
): string | null {
  const match = TOKEN_RE.exec(token ?? "");
  if (!match || !account) return null;
  const [, device, expires, mac] = match as unknown as [string, string, string, string];
  if (Number(expires) <= Date.now()) return null;
  return safeEqual(Buffer.from(mac), Buffer.from(sign(deps, device, expires, account)))
    ? device
    : null;
}
