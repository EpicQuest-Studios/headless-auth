import {
  apiBase,
  apiError,
  b64url,
  completeSignIn,
  initBody,
  newPkceSession,
  postInlineWithPow,
  unb64url,
  type ApiErrorBody,
  type CompletedResponse,
  type InlineAuthResult,
  type InlineBaseOptions,
  type PkceSession,
} from "./core.js";

// ── WebAuthn JSON ↔ Browser Credential Helpers ─────────────────────────────

type PubKeyCredStatic = typeof PublicKeyCredential & {
  parseCreationOptionsFromJSON?: (o: unknown) => PublicKeyCredentialCreationOptions;
  parseRequestOptionsFromJSON?: (o: unknown) => PublicKeyCredentialRequestOptions;
};

function toCreationOptions(raw: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  const PK = typeof PublicKeyCredential !== "undefined" ? (PublicKeyCredential as PubKeyCredStatic) : undefined;
  if (PK && typeof PK.parseCreationOptionsFromJSON === "function") {
    try {
      return PK.parseCreationOptionsFromJSON(raw);
    } catch {
      // fall through to manual decode
    }
  }
  const user = raw.user as { id: string; name: string; displayName: string };
  const exclude = (raw.excludeCredentials as { id: string; type: "public-key"; transports?: AuthenticatorTransport[] }[] | undefined) ?? [];
  return {
    ...(raw as unknown as PublicKeyCredentialCreationOptions),
    challenge: unb64url(raw.challenge as string),
    user: {
      ...user,
      id: unb64url(user.id),
    },
    excludeCredentials: exclude.map((x) => ({
      ...x,
      id: unb64url(x.id),
    })),
  };
}

function toRequestOptions(raw: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  const PK = typeof PublicKeyCredential !== "undefined" ? (PublicKeyCredential as PubKeyCredStatic) : undefined;
  if (PK && typeof PK.parseRequestOptionsFromJSON === "function") {
    try {
      return PK.parseRequestOptionsFromJSON(raw);
    } catch {
      // fall through to manual decode
    }
  }
  const allow = (raw.allowCredentials as { id: string; type: "public-key"; transports?: AuthenticatorTransport[] }[] | undefined) ?? [];
  return {
    ...(raw as unknown as PublicKeyCredentialRequestOptions),
    challenge: unb64url(raw.challenge as string),
    allowCredentials: allow.map((x) => ({
      ...x,
      id: unb64url(x.id),
    })),
  };
}

function credentialToJSON(cred: Credential | null): Record<string, unknown> {
  if (!cred) throw new Error("No passkey credential was returned.");
  const pk = cred as PublicKeyCredential;
  if (typeof pk.toJSON === "function") {
    return pk.toJSON() as unknown as Record<string, unknown>;
  }
  const resp = pk.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
  const out: Record<string, unknown> = {
    id: pk.id,
    rawId: b64url(new Uint8Array(pk.rawId)),
    type: pk.type,
    authenticatorAttachment: pk.authenticatorAttachment ?? undefined,
    clientExtensionResults:
      typeof pk.getClientExtensionResults === "function"
        ? pk.getClientExtensionResults()
        : {},
  };
  if ("attestationObject" in resp && resp.attestationObject) {
    out.response = {
      clientDataJSON: b64url(new Uint8Array(resp.clientDataJSON)),
      attestationObject: b64url(new Uint8Array(resp.attestationObject)),
      ...(typeof resp.getTransports === "function"
        ? { transports: resp.getTransports() }
        : {}),
    };
  } else {
    out.response = {
      clientDataJSON: b64url(new Uint8Array(resp.clientDataJSON)),
      authenticatorData: b64url(new Uint8Array(resp.authenticatorData)),
      signature: b64url(new Uint8Array(resp.signature)),
      ...(resp.userHandle ? { userHandle: b64url(new Uint8Array(resp.userHandle)) } : {}),
    };
  }
  return out;
}

// ── Ceremonies ─────────────────────────────────────────────────────────────

export interface AccountNameOption {
  /**
   * Name shown next to the new passkey in the user's password manager, at most
   * 64 characters. The service does not store it. Defaults to the username or
   * verified email, or to the service name and a short code.
   */
  accountName?: string | undefined;
}

export interface InlineRegisterOptions extends InlineBaseOptions, AccountNameOption {
  inviteToken?: string | undefined;
}

export interface InlineAddCredentialOptions extends InlineBaseOptions, AccountNameOption {
  /** Account token; skips proving an existing passkey first. */
  accountToken?: string | undefined;
}

export interface InlineRecoverOptions extends InlineBaseOptions, AccountNameOption {
  recoveryCode: string;
  /** Revoke all other credentials on recovery (default true). */
  revokeExisting?: boolean | undefined;
}

export interface AuthRequest {
  requestId: string;
  bindToken: string;
  publicKey: PublicKeyCredentialRequestOptions;
}

export const authOptionsBody = (opts: InlineBaseOptions, session: PkceSession) => ({
  ...initBody(opts, session),
  ...(opts.actionContext ? { action_context: opts.actionContext } : {}),
});

export async function readAuthOptions(res: Response): Promise<AuthRequest> {
  const json = (await res.json().catch(() => ({}))) as ApiErrorBody & {
    requestId?: string;
    bindToken?: string;
    options?: Record<string, unknown>;
  };
  if (!res.ok || !json.requestId || !json.bindToken || !json.options) {
    throw apiError(json, "Failed to initialize inline passkey sign-in");
  }
  return {
    requestId: json.requestId,
    bindToken: json.bindToken,
    publicKey: toRequestOptions(json.options),
  };
}

export async function verifyAssertion(
  opts: InlineBaseOptions,
  request: AuthRequest,
  cred: Credential | null,
  session: PkceSession,
): Promise<InlineAuthResult> {
  const res = await fetch(`${apiBase(opts)}/v1/inline/auth/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      requestId: request.requestId,
      bindToken: request.bindToken,
      response: credentialToJSON(cred),
    }),
  });
  const json = (await res.json().catch(() => ({}))) as CompletedResponse;
  return completeSignIn(res, json, session, "Inline passkey verification failed");
}

/**
 * Perform a 100% inline passkey login on the client's website with zero redirects
 * to the authentication service. The passkey assertion runs directly against the client's own
 * domain (`rpId = location.hostname`).
 */
export async function signInInline(opts: InlineBaseOptions): Promise<InlineAuthResult> {
  const session = await newPkceSession();
  const res = await postInlineWithPow(
    apiBase(opts),
    "/v1/inline/auth/options",
    authOptionsBody(opts, session),
    opts,
  );
  const request = await readAuthOptions(res);
  const cred = await navigator.credentials.get({ publicKey: request.publicKey });
  return verifyAssertion(opts, request, cred, session);
}

/**
 * Perform a 100% inline passkey registration on the client's website with zero
 * redirects to the authentication service. Mints 10 single-use recovery codes and an immediate
 * authorization `code` in a single biometric step.
 */
export async function registerInline(opts: InlineRegisterOptions): Promise<InlineAuthResult> {
  const base = apiBase(opts);
  const session = await newPkceSession();

  const optRes = await postInlineWithPow(base, "/v1/inline/register/options", {
    ...initBody(opts, session),
    ...(opts.actionContext ? { action_context: opts.actionContext } : {}),
    ...(opts.deviceName ? { device_name: opts.deviceName } : {}),
    ...(opts.accountName ? { account_name: opts.accountName } : {}),
    ...(opts.inviteToken ? { invite_token: opts.inviteToken } : {}),
  }, opts);
  const optJson = (await optRes.json().catch(() => ({}))) as {
    requestId?: string;
    bindToken?: string;
    options?: Record<string, unknown>;
    error?: { message?: string; code?: string };
  };
  if (!optRes.ok || !optJson.requestId || !optJson.bindToken || !optJson.options) {
    throw apiError(optJson, "Failed to initialize inline passkey registration");
  }

  const cred = await navigator.credentials.create({
    publicKey: toCreationOptions(optJson.options),
  });

  const verRes = await fetch(`${base}/v1/inline/register/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      requestId: optJson.requestId,
      bindToken: optJson.bindToken,
      response: credentialToJSON(cred),
    }),
  });
  const verJson = (await verRes.json().catch(() => ({}))) as CompletedResponse & {
    recoveryCodes?: string[];
  };
  return {
    ...completeSignIn(verRes, verJson, session, "Inline passkey registration verification failed"),
    recoveryCodes: verJson.recoveryCodes,
  };
}

/**
 * Perform a 100% inline account recovery on the client's website using a `pkr-…`
 * recovery code. Enrolls a new passkey on the same identity (same pairwise `sub`),
 * rotates 10 fresh recovery codes, and returns an authorization `code`.
 */
export async function recoverInline(opts: InlineRecoverOptions): Promise<InlineAuthResult> {
  const base = apiBase(opts);
  const session = await newPkceSession();

  const optRes = await postInlineWithPow(base, "/v1/inline/recover/options", {
    ...initBody(opts, session),
    recovery_code: opts.recoveryCode.trim(),
    ...(opts.actionContext ? { action_context: opts.actionContext } : {}),
    ...(opts.deviceName ? { device_name: opts.deviceName } : {}),
    ...(opts.accountName ? { account_name: opts.accountName } : {}),
    ...(opts.revokeExisting === false ? { revoke_existing: false } : {}),
  }, opts);
  const optJson = (await optRes.json().catch(() => ({}))) as {
    requestId?: string;
    bindToken?: string;
    options?: Record<string, unknown>;
    error?: { message?: string; code?: string };
  };
  if (!optRes.ok || !optJson.requestId || !optJson.bindToken || !optJson.options) {
    throw apiError(optJson, "Invalid or already used recovery code");
  }

  const cred = await navigator.credentials.create({
    publicKey: toCreationOptions(optJson.options),
  });

  const verRes = await fetch(`${base}/v1/inline/recover/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      requestId: optJson.requestId,
      bindToken: optJson.bindToken,
      response: credentialToJSON(cred),
    }),
  });
  const verJson = (await verRes.json().catch(() => ({}))) as CompletedResponse & {
    recoveryCodes?: string[];
    passwordRemoved?: boolean;
    email?: string | null;
    totpEnabled?: boolean;
  };
  return {
    ...completeSignIn(verRes, verJson, session, "Inline passkey recovery verification failed"),
    recoveryCodes: verJson.recoveryCodes,
    passwordRemoved: verJson.passwordRemoved === true,
    email: verJson.email ?? null,
    totpEnabled: verJson.totpEnabled === true,
  };
}

/**
 * Enroll an additional passkey on an already-registered account (e.g. phone +
 * laptop) without touching recovery codes. Two WebAuthn prompts run inline:
 * the user first proves an existing passkey, then creates the new one on the
 * same identity (same pairwise `sub`). Completes with an authorization `code`.
 */
export async function addCredentialInline(
  opts: InlineAddCredentialOptions,
): Promise<InlineAuthResult> {
  const base = apiBase(opts);
  const session = await newPkceSession();

  const optRes = await postInlineWithPow(base, "/v1/inline/credentials/add/options", {
    ...initBody(opts, session),
    ...(opts.actionContext ? { action_context: opts.actionContext } : {}),
    ...(opts.deviceName ? { device_name: opts.deviceName } : {}),
    // Only the request that returns the creation options needs the name.
    ...(opts.accountToken && opts.accountName ? { account_name: opts.accountName } : {}),
  }, opts, opts.accountToken ? { authorization: `Bearer ${opts.accountToken}` } : {});
  const optJson = (await optRes.json().catch(() => ({}))) as {
    requestId?: string;
    bindToken?: string;
    stage?: string;
    options?: Record<string, unknown>;
    error?: { message?: string; code?: string };
  };
  if (!optRes.ok || !optJson.requestId || !optJson.bindToken || !optJson.options) {
    throw apiError(optJson, "Failed to initialize passkey add-credential");
  }

  let createBindToken = optJson.bindToken;
  let createOptions = optJson.options;

  if (optJson.stage !== "create") {
    // Phase 1 — prove possession of an existing passkey on this account.
    const assertion = await navigator.credentials.get({
      publicKey: toRequestOptions(optJson.options),
    });
    const stepRes = await fetch(`${base}/v1/inline/credentials/add/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        requestId: optJson.requestId,
        bindToken: optJson.bindToken,
        response: credentialToJSON(assertion),
        ...(opts.accountName ? { account_name: opts.accountName } : {}),
      }),
    });
    const stepJson = (await stepRes.json().catch(() => ({}))) as {
      ok?: boolean;
      stage?: string;
      bindToken?: string;
      options?: Record<string, unknown>;
      error?: { message?: string; code?: string };
    };
    if (!stepRes.ok || !stepJson.ok || stepJson.stage !== "create" || !stepJson.bindToken || !stepJson.options) {
      throw apiError(stepJson, "Existing passkey proof failed");
    }
    createBindToken = stepJson.bindToken;
    createOptions = stepJson.options;
  }

  // Phase 2 — create the new passkey for the same user.
  const attestation = await navigator.credentials.create({
    publicKey: toCreationOptions(createOptions),
  });
  const verRes = await fetch(`${base}/v1/inline/credentials/add/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      requestId: optJson.requestId,
      bindToken: createBindToken,
      response: credentialToJSON(attestation),
    }),
  });
  const verJson = (await verRes.json().catch(() => ({}))) as CompletedResponse & { stage?: string };
  if (verJson.stage !== "complete") throw apiError(verJson, "Inline passkey add-credential verification failed");
  return completeSignIn(verRes, verJson, session, "Inline passkey add-credential verification failed");
}
