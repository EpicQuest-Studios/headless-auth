import { solvePowChallenge, type PowSolveInfo } from "./pow.js";

const PENDING_KEY = "headless_auth.pending";

export function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64url(s: string): ArrayBuffer {
  const padded = s
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(s.length + ((4 - (s.length % 4)) % 4), "=");
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

async function pkce(): Promise<{ verifier: string; challenge: string }> {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier),
  );
  return { verifier, challenge: b64url(new Uint8Array(digest)) };
}


export interface PendingLogin {
  codeVerifier: string;
  state: string;
  nonce: string;
}

const DEVICE_KEY = "headless_auth.device";

/**
 * The token that keeps strangers' wrong passwords from locking this browser out.
 * It cannot sign anyone in.
 */
export function loadDeviceToken(): string | undefined {
  try {
    return localStorage.getItem(DEVICE_KEY) ?? undefined;
  } catch {
    return undefined; // Storage may be blocked; sign-in works without the token.
  }
}

export function saveDeviceToken(json: { device_token?: string }): void {
  if (!json.device_token) return;
  try {
    localStorage.setItem(DEVICE_KEY, json.device_token);
  } catch {
    // See above.
  }
}

function savePending(pending: PendingLogin): void {
  const payload = JSON.stringify(pending);
  try {
    sessionStorage.setItem(PENDING_KEY, payload);
    sessionStorage.setItem(`${PENDING_KEY}.${pending.state}`, payload);
  } catch {
    // sessionStorage may be restricted in sandboxed contexts; caller still receives codeVerifier in memory
  }
}

// Per-page in-memory memo so React 18+ StrictMode double-effect calls on /callback
// receive the same PendingLogin instead of null on the second read.
let lastConsumed: PendingLogin | null = null;

export function consumePending(expectedState?: string): PendingLogin | null {
  try {
    if (expectedState) {
      const stateKey = `${PENDING_KEY}.${expectedState}`;
      const byState = sessionStorage.getItem(stateKey);
      if (byState) {
        sessionStorage.removeItem(stateKey);
        if (sessionStorage.getItem(PENDING_KEY) === byState) {
          sessionStorage.removeItem(PENDING_KEY);
        }
        lastConsumed = JSON.parse(byState) as PendingLogin;
        return lastConsumed;
      }
    }
    const raw = sessionStorage.getItem(PENDING_KEY);
    if (raw) {
      sessionStorage.removeItem(PENDING_KEY);
      const parsed = JSON.parse(raw) as PendingLogin;
      if (parsed.state) {
        sessionStorage.removeItem(`${PENDING_KEY}.${parsed.state}`);
      }
      if (!expectedState || parsed.state === expectedState) {
        lastConsumed = parsed;
        return parsed;
      }
    }
    if (
      lastConsumed &&
      (!expectedState || lastConsumed.state === expectedState)
    ) {
      return lastConsumed;
    }
    return null;
  } catch {
    return lastConsumed;
  }
}

export class HeadlessAuthError extends Error {
  readonly code?: string | undefined;
  /** With `reauth_required`: the sign-ins that would do, for the element's `methods`. */
  readonly methods?: SignInMethod[] | undefined;

  constructor(message: string, code?: string | undefined, methods?: SignInMethod[] | undefined) {
    super(message);
    this.name = "HeadlessAuthError";
    this.code = code;
    this.methods = methods;
  }
}

export function apiError(
  json: ApiErrorBody,
  fallback: string,
): HeadlessAuthError {
  return new HeadlessAuthError(
    json.error?.message || fallback,
    json.error?.code,
    json.error?.methods,
  );
}

interface PowErrorEnvelope {
  error?: {
    code?: string | undefined;
    pow?:
      | { challengeId?: string | undefined; challenge?: string | undefined; difficulty?: number | undefined }
      | undefined;
  } | undefined;
}

/**
 * POST an inline initiation payload, transparently solving and retrying once
 * when the server demands proof-of-work (pow_required/pow_invalid with an
 * embedded fresh challenge). Any second failure surfaces to the caller.
 */
export async function postInlineWithPow(
  base: string,
  path: string,
  body: Record<string, unknown>,
  opts: Pick<InlineBaseOptions, "onPowProgress">,
  extraHeaders: Record<string, string> = {},
): Promise<Response> {
  const url = `${base}${path}`;
  const send = (pow?: string) =>
    fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", ...extraHeaders },
      body: JSON.stringify(pow === undefined ? body : { ...body, pow }),
    });
  const res = await send();
  if (res.status !== 403) return res;
  const peek = (await res.clone().json().catch(() => ({}))) as PowErrorEnvelope;
  const challenge = peek.error?.pow;
  if (
    (peek.error?.code !== "pow_required" && peek.error?.code !== "pow_invalid") ||
    !challenge?.challengeId ||
    !challenge.challenge ||
    typeof challenge.difficulty !== "number"
  ) {
    return res;
  }
  const nonce = await solvePowChallenge(challenge.challenge, challenge.difficulty, {
    onProgress: opts.onPowProgress,
  });
  return send(`${challenge.challengeId}.${nonce}`);
}

export interface InlineBaseOptions {
  apiUrl: string;
  clientId: string;
  redirectUri?: string | undefined;
  actionContext?: string | undefined;
  deviceName?: string | undefined;
  /** Progress callback while solving a server-required proof-of-work challenge. */
  onPowProgress?: ((info: PowSolveInfo) => void) | undefined;
}

export interface InlineAuthResult {
  code: string;
  codeVerifier: string;
  state: string;
  nonce: string;
  redirect: string;
  recoveryCodes?: string[] | undefined;
  /** After recovery: the old password was removed, so offer to set a new one. */
  passwordRemoved?: boolean | undefined;
  /** After recovery: the verified email still on the account, for the owner to check. */
  email?: string | null | undefined;
  /** After recovery: TOTP is still on. One of the new recovery codes turns it off. */
  totpEnabled?: boolean | undefined;
  /** Never set here; tells this apart from a {@link TotpChallenge}. */
  totpRequired?: undefined;
}

export interface PkceSession extends PendingLogin {
  codeChallenge: string;
}

export async function newPkceSession(): Promise<PkceSession> {
  const { verifier, challenge } = await pkce();
  return {
    codeVerifier: verifier,
    codeChallenge: challenge,
    state: b64url(crypto.getRandomValues(new Uint8Array(16))),
    nonce: b64url(crypto.getRandomValues(new Uint8Array(16))),
  };
}

export const apiBase = (opts: { apiUrl: string }): string => opts.apiUrl.replace(/\/$/, "");

export const redirectUriFor = (opts: { redirectUri?: string | undefined }): string =>
  opts.redirectUri || `${location.origin}/callback`;

/** The fields every request that starts a sign-in carries. */
export function initBody(opts: InlineBaseOptions, session: PkceSession): Record<string, unknown> {
  return {
    client_id: opts.clientId,
    redirect_uri: redirectUriFor(opts),
    code_challenge: session.codeChallenge,
    code_challenge_method: "S256",
    state: session.state,
    nonce: session.nonce,
  };
}

export interface ApiErrorBody {
  error?:
    | {
        message?: string | undefined;
        code?: string | undefined;
        methods?: SignInMethod[] | undefined;
      }
    | undefined;
}

export interface CompletedResponse extends ApiErrorBody {
  ok?: boolean;
  code?: string;
  redirect?: string;
  device_token?: string;
}

/** Remembers the PKCE state for the callback page once a sign-in has succeeded. */
export function completeSignIn(
  res: Response,
  json: CompletedResponse,
  session: PendingLogin,
  fallback: string,
): InlineAuthResult {
  if (!res.ok || !json.ok || !json.code || !json.redirect) throw apiError(json, fallback);
  const { codeVerifier, state, nonce } = session;
  savePending({ codeVerifier, state, nonce });
  return { code: json.code, codeVerifier, state, nonce, redirect: json.redirect };
}

// ── What the deployment offers ─────────────────────────────────────────────

export type SignInMethod = "passkey" | "password" | "email";

export interface InlineConfig {
  methods: SignInMethod[];
  registration: "open" | "invite" | "closed";
  passwordMinLength: number;
  /** Passkey sign-in needs a proof-of-work solution. */
  loginPow: boolean;
  /** The server's version; compare it with `SDK_VERSION`. */
  version: string | undefined;
}

/** The sign-in methods and registration mode this deployment has enabled. */
export async function getInlineConfig(opts: { apiUrl: string }): Promise<InlineConfig> {
  const res = await fetch(`${apiBase(opts)}/v1/inline/config`);
  const json = (await res.json().catch(() => ({}))) as ApiErrorBody & {
    methods?: SignInMethod[];
    registration?: InlineConfig["registration"];
    password_min_length?: number;
    login_pow?: boolean;
    version?: string;
  };
  if (!res.ok || !json.methods || !json.registration) {
    throw apiError(json, "Failed to load the sign-in options");
  }
  return {
    methods: json.methods,
    registration: json.registration,
    passwordMinLength: json.password_min_length ?? 1,
    loginPow: json.login_pow === true,
    version: json.version,
  };
}
