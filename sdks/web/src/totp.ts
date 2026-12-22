import {
  apiBase,
  completeSignIn,
  redirectUriFor,
  type CompletedResponse,
  type InlineAuthResult,
  type InlineBaseOptions,
  type PendingLogin,
  type PkceSession,
} from "./core.js";

/** The password or email code was right, but the account also needs a second factor. */
export interface TotpChallenge extends PendingLogin {
  totpRequired: true;
  totpToken: string;
  /** Seconds until the user has to start again. */
  expiresIn: number;
}

export type InlineSignInResult = InlineAuthResult | TotpChallenge;

export function completeOrChallenge(
  res: Response,
  json: CompletedResponse & { totp_required?: boolean; totp_token?: string; expires_in?: number },
  session: PkceSession,
  fallback: string,
): InlineSignInResult {
  if (res.ok && json.totp_required && json.totp_token) {
    const { codeVerifier, state, nonce } = session;
    return {
      totpRequired: true,
      totpToken: json.totp_token,
      expiresIn: json.expires_in ?? 0,
      codeVerifier,
      state,
      nonce,
    };
  }
  return completeSignIn(res, json, session, fallback);
}

/** Finish a password or email sign-in with an authenticator code or a recovery code. */
export async function verifyTotpInline(
  opts: InlineBaseOptions & { challenge: TotpChallenge } & (
      | { code: string }
      | { recoveryCode: string }
    ),
): Promise<InlineAuthResult> {
  const res = await fetch(`${apiBase(opts)}/v1/inline/totp/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_id: opts.clientId,
      redirect_uri: redirectUriFor(opts),
      totp_token: opts.challenge.totpToken,
      ...("code" in opts ? { code: opts.code.trim() } : { recovery_code: opts.recoveryCode.trim() }),
    }),
  });
  const json = (await res.json().catch(() => ({}))) as CompletedResponse;
  return completeSignIn(res, json, opts.challenge, "Failed to verify the code");
}
