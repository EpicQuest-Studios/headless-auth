import {
  apiBase,
  newPkceSession,
  type InlineAuthResult,
  type InlineBaseOptions,
} from "./core.js";
import { authOptionsBody, readAuthOptions, verifyAssertion, type AuthRequest } from "./passkey.js";

/** The server drops a challenge after 5 minutes. */
const RENEW_AFTER_MS = 4 * 60_000;

/**
 * Offer the user's passkeys in the browser's autofill for a field with
 * `autocomplete="username webauthn"`, and sign in with the one they pick.
 *
 * Call it once when the page shows the field; it waits in the background and
 * renews its challenge while the page is visible. Abort `signal` before you
 * start any other passkey prompt: browsers allow one at a time.
 *
 * Resolves to `null` when aborted, when the browser has no passkey autofill, or
 * when options can't be loaded (including when they need proof-of-work, which
 * is not worth the visitor's CPU on page load). Rejects only when the server
 * refuses the passkey the user picked.
 */
export async function autofillSignInInline(
  opts: InlineBaseOptions & { signal: AbortSignal },
): Promise<InlineAuthResult | null> {
  const { signal } = opts;
  if (typeof PublicKeyCredential === "undefined") return null;
  if (!(await PublicKeyCredential.isConditionalMediationAvailable?.().catch(() => false))) return null;

  while (!signal.aborted) {
    const session = await newPkceSession();
    let request: AuthRequest;
    try {
      const res = await fetch(`${apiBase(opts)}/v1/inline/auth/options`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(authOptionsBody(opts, session)),
        signal,
      });
      request = await readAuthOptions(res);
    } catch {
      return null;
    }
    const picked = await waitForPick(request, signal);
    if (picked === "again") {
      await untilVisible(signal);
      continue;
    }
    if (!picked || signal.aborted) return null;
    return verifyAssertion(opts, request, picked, session);
  }
  return null;
}

async function waitForPick(
  request: AuthRequest,
  signal: AbortSignal,
): Promise<Credential | "again" | null> {
  if (signal.aborted) return null;
  const controller = new AbortController();
  const stop = () => controller.abort();
  signal.addEventListener("abort", stop, { once: true });
  const startedAt = Date.now();
  let expired = false;
  const timer = setTimeout(() => {
    expired = true;
    stop();
  }, RENEW_AFTER_MS);
  try {
    return await navigator.credentials.get({
      publicKey: request.publicKey,
      mediation: "conditional",
      signal: controller.signal,
    });
  } catch (error) {
    // Some browsers end the request when the user backs out of the passkey they
    // picked. An instant refusal is a policy, and asking again would only loop.
    const dismissed =
      error instanceof DOMException &&
      error.name === "NotAllowedError" &&
      Date.now() - startedAt > 1000;
    return (expired || dismissed) && !signal.aborted ? "again" : null;
  } finally {
    clearTimeout(timer);
    signal.removeEventListener("abort", stop);
  }
}

function untilVisible(signal: AbortSignal): Promise<void> {
  if (document.visibilityState === "visible" || signal.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const check = () => {
      if (document.visibilityState !== "visible" && !signal.aborted) return;
      document.removeEventListener("visibilitychange", check);
      signal.removeEventListener("abort", check);
      resolve();
    };
    document.addEventListener("visibilitychange", check);
    signal.addEventListener("abort", check);
  });
}
