import {
  apiBase,
  apiError,
  initBody,
  newPkceSession,
  postInlineWithPow,
  type ApiErrorBody,
  type CompletedResponse,
  type InlineBaseOptions,
} from "./core.js";
import { completeOrChallenge, type InlineSignInResult } from "./totp.js";

/**
 * Email a sign-in code. Succeeds whether or not the address has an account, so
 * don't tell the user that it does.
 */
export async function startEmailSignInInline(
  opts: InlineBaseOptions & { email: string },
): Promise<void> {
  // The API wants the PKCE fields here too, but only the confirm step's are used.
  const res = await postInlineWithPow(
    apiBase(opts),
    "/v1/inline/email/login/start",
    { ...initBody(opts, await newPkceSession()), email: opts.email },
    opts,
  );
  if (!res.ok) {
    throw apiError((await res.json().catch(() => ({}))) as ApiErrorBody, "Failed to send the code");
  }
}

/** Sign in with the emailed code. */
export async function confirmEmailSignInInline(
  opts: InlineBaseOptions & { token: string },
): Promise<InlineSignInResult> {
  const session = await newPkceSession();
  const res = await fetch(`${apiBase(opts)}/v1/inline/email/login/confirm`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ...initBody(opts, session), token: opts.token.trim() }),
  });
  const json = (await res.json().catch(() => ({}))) as CompletedResponse;
  return completeOrChallenge(res, json, session, "Email sign-in failed");
}
