import {
  apiBase,
  apiError,
  completeSignIn,
  initBody,
  loadDeviceToken,
  newPkceSession,
  postInlineWithPow,
  saveDeviceToken,
  type ApiErrorBody,
  type CompletedResponse,
  type InlineAuthResult,
  type InlineBaseOptions,
} from "./core.js";
import { completeOrChallenge, type InlineSignInResult } from "./totp.js";

/** Sign in with a username or verified email and a password. */
export async function signInWithPasswordInline(
  opts: InlineBaseOptions & { identifier: string; password: string },
): Promise<InlineSignInResult> {
  const session = await newPkceSession();
  const deviceToken = loadDeviceToken();
  const res = await postInlineWithPow(
    apiBase(opts),
    "/v1/inline/password/login",
    {
      ...initBody(opts, session),
      identifier: opts.identifier,
      password: opts.password,
      ...(deviceToken ? { device_token: deviceToken } : {}),
    },
    opts,
  );
  const json = (await res.json().catch(() => ({}))) as CompletedResponse;
  saveDeviceToken(json);
  return completeOrChallenge(res, json, session, "Password sign-in failed");
}

export interface PasswordRegisterOptions extends InlineBaseOptions {
  /** At least one of `username` and `email` is required. */
  username?: string | undefined;
  /** Works for sign-in only after your backend has confirmed the emailed code. */
  email?: string | undefined;
  password: string;
  inviteToken?: string | undefined;
}

export interface PasswordRegisterResult extends InlineAuthResult {
  /**
   * A code was emailed. Send it to your backend, which confirms it at
   * `POST /v1/inline/email/verify/confirm` with its client credentials.
   */
  emailVerificationRequired: boolean;
}

/** Create an account with a password and sign in. */
export async function registerWithPasswordInline(
  opts: PasswordRegisterOptions,
): Promise<PasswordRegisterResult> {
  const session = await newPkceSession();
  const res = await postInlineWithPow(
    apiBase(opts),
    "/v1/inline/password/register",
    {
      ...initBody(opts, session),
      password: opts.password,
      ...(opts.username ? { username: opts.username } : {}),
      ...(opts.email ? { email: opts.email } : {}),
      ...(opts.inviteToken ? { invite_token: opts.inviteToken } : {}),
    },
    opts,
  );
  const json = (await res.json().catch(() => ({}))) as CompletedResponse & {
    email_verification_required?: boolean;
  };
  saveDeviceToken(json);
  return {
    ...completeSignIn(res, json, session, "Failed to create the account"),
    emailVerificationRequired: json.email_verification_required === true,
  };
}

type ResetOptions = Pick<InlineBaseOptions, "apiUrl" | "onPowProgress"> & { email: string };

/**
 * Email a password reset code. Succeeds whether or not the address has an
 * account, so don't tell the user that it does.
 */
export async function startPasswordResetInline(opts: ResetOptions): Promise<void> {
  const res = await postInlineWithPow(
    apiBase(opts),
    "/v1/inline/password/reset/start",
    { email: opts.email },
    opts,
  );
  if (!res.ok) {
    throw apiError((await res.json().catch(() => ({}))) as ApiErrorBody, "Failed to send the code");
  }
}

/** Set a new password with the emailed code. The user still has to sign in. */
export async function confirmPasswordResetInline(
  opts: ResetOptions & { token: string; password: string },
): Promise<void> {
  const res = await fetch(`${apiBase(opts)}/v1/inline/password/reset/confirm`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: opts.email, token: opts.token.trim(), password: opts.password }),
  });
  const json = (await res.json().catch(() => ({}))) as CompletedResponse;
  if (!res.ok) throw apiError(json, "Failed to reset the password");
  saveDeviceToken(json);
}
