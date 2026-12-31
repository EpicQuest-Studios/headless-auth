import { apiError } from "./core.js";

export interface AccountRequestOptions {
  apiUrl: string;
  /**
   * `account_token` your backend received from `POST /v1/token` with
   * `scope: "account"`. It expires 15 minutes after the sign-in (then `401
   * unauthorized`) and can delete the account: keep it in memory only.
   * A reply with an `account_token` ends this one: use that from then on.
   */
  accountToken: string;
}

/**
 * The change ended all of the user's account tokens, including the one it was made
 * with. This one replaces it, and expires at the same moment.
 */
export interface RenewedAccountToken {
  account_token: string;
  /** Seconds left. */
  account_token_expires_in: number;
}

export interface AccountCredentialDescriptor {
  credentialId: string;
  deviceName: string | null;
  transports: string[];
  aaguid: string | null;
  backupEligible: boolean | null;
  backupState: boolean | null;
  createdAt: number;
  lastUsedAt: number | null;
}

export interface AccountCredentialsResponse {
  sub: string;
  username: string | null;
  email: string | null;
  emailVerified: boolean;
  hasPassword: boolean;
  totpEnabled: boolean;
  credentials: AccountCredentialDescriptor[];
}

export interface RevokeCredentialResponse extends RenewedAccountToken {
  ok: true;
  remainingCredentials: number;
}

export interface RotateRecoveryCodesResponse {
  /** Exactly ten fresh single-use pkr-… codes — returned once, then never again. */
  recoveryCodes: string[];
}

export interface TotpEnrollResponse {
  /** Base32 secret for manual entry into an authenticator app. */
  secret: string;
  /** Render as a QR code. */
  otpauth_uri: string;
}

export interface TotpConfirmResponse {
  ok: true;
  /** Present only when the account had no unused recovery codes — shown once. */
  recoveryCodes?: string[] | undefined;
}

export interface TotpDisableResponse extends RenewedAccountToken {
  ok: true;
}

export interface EraseAccountResponse {
  ok: true;
  erased: true;
}

async function accountFetch(
  opts: AccountRequestOptions,
  method: "GET" | "POST" | "DELETE",
  path: string,
  body?: unknown,
): Promise<Response> {
  const base = opts.apiUrl.replace(/\/$/, "");
  const authorization = `Bearer ${opts.accountToken}`;
  return fetch(`${base}${path}`, {
    method,
    ...(body === undefined
      ? { headers: { authorization } }
      : {
          headers: { authorization, "content-type": "application/json" },
          body: JSON.stringify(body),
        }),
  });
}

/** List the signed-in account's passkeys plus username/email/password metadata. */
export async function getAccountCredentials(
  opts: AccountRequestOptions,
): Promise<AccountCredentialsResponse> {
  const res = await accountFetch(opts, "GET", "/v1/inline/account/credentials");
  const json = (await res.json().catch(() => ({}))) as AccountCredentialsResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || typeof json.sub !== "string" || !Array.isArray(json.credentials)) {
    throw apiError(json, "Failed to load account credentials");
  }
  return json;
}

/**
 * Revoke one of the signed-in account's own passkeys. Requires a fresh
 * `auth_time` (≤ 15 min). Fails with `last_credential` (409) when the target
 * is the account's final sign-in method — add another credential or delete
 * the account instead.
 */
export async function revokeAccountCredential(
  opts: AccountRequestOptions & { credentialId: string },
): Promise<RevokeCredentialResponse> {
  const res = await accountFetch(
    opts,
    "DELETE",
    `/v1/inline/account/credentials/${encodeURIComponent(opts.credentialId)}`,
  );
  const json = (await res.json().catch(() => ({}))) as RevokeCredentialResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || json.ok !== true) {
    throw apiError(json, "Failed to revoke passkey");
  }
  return json;
}

/**
 * Replace all of the account's recovery codes with ten fresh pkr-… codes.
 * The new codes are returned exactly
 * once — show them to the user immediately; they cannot be fetched again.
 */
export async function rotateRecoveryCodes(
  opts: AccountRequestOptions,
): Promise<RotateRecoveryCodesResponse> {
  const res = await accountFetch(opts, "POST", "/v1/inline/account/recovery-codes/rotate");
  const json = (await res.json().catch(() => ({}))) as RotateRecoveryCodesResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || !Array.isArray(json.recoveryCodes)) {
    throw apiError(json, "Failed to rotate recovery codes");
  }
  return json;
}

/**
 * Start TOTP set-up. Nothing is enforced until {@link confirmTotp} succeeds.
 */
export async function enrollTotp(opts: AccountRequestOptions): Promise<TotpEnrollResponse> {
  const res = await accountFetch(opts, "POST", "/v1/inline/account/totp/enroll");
  const json = (await res.json().catch(() => ({}))) as TotpEnrollResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || typeof json.secret !== "string") {
    throw apiError(json, "Failed to start TOTP set-up");
  }
  return json;
}

/** Turn TOTP on by proving one authenticator code. */
export async function confirmTotp(
  opts: AccountRequestOptions & { code: string },
): Promise<TotpConfirmResponse> {
  const res = await accountFetch(opts, "POST", "/v1/inline/account/totp/confirm", {
    code: opts.code,
  });
  const json = (await res.json().catch(() => ({}))) as TotpConfirmResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || json.ok !== true) {
    throw apiError(json, "Failed to enable TOTP");
  }
  return json;
}

/** Turn TOTP off. Requires a current TOTP or recovery code. */
export async function disableTotp(
  opts: AccountRequestOptions & ({ code: string } | { recoveryCode: string }),
): Promise<TotpDisableResponse> {
  const payload = "code" in opts ? { code: opts.code } : { recovery_code: opts.recoveryCode };
  const res = await accountFetch(opts, "DELETE", "/v1/inline/account/totp", payload);
  const json = (await res.json().catch(() => ({}))) as TotpDisableResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || json.ok !== true) {
    throw apiError(json, "Failed to disable TOTP");
  }
  return json;
}

/**
 * Permanently erase the signed-in account (GDPR Art. 17): the user row,
 * passkeys, password credential, recovery codes, email verification rows, and
 * RBAC assignments are deleted. Irreversible — clear the RP session afterwards.
 */
export async function deleteAccount(
  opts: AccountRequestOptions,
): Promise<EraseAccountResponse> {
  const res = await accountFetch(opts, "DELETE", "/v1/inline/account");
  const json = (await res.json().catch(() => ({}))) as EraseAccountResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || json.ok !== true || json.erased !== true) {
    throw apiError(json, "Failed to erase account");
  }
  return json;
}

export interface AccountApiKeyDescriptor {
  id: string;
  sub: string;
  audience: string;
  origin: "operator" | "self_service";
  signingKid: string;
  label: string | null;
  roles: string[];
  groups: string[];
  scopes: string[];
  ext: Record<string, unknown>;
  status: "active" | "expired" | "revoked";
  createdAt: number;
  expiresAt: number;
  revokedAt: number | null;
}

export interface AccountApiKeyListResponse {
  apiKeys: AccountApiKeyDescriptor[];
  nextCursor: string | null;
}

export interface CreateAccountApiKeyOptions extends AccountRequestOptions {
  label?: string | undefined;
  roles?: string[] | undefined;
  groups?: string[] | undefined;
  inheritRoles?: boolean | undefined;
  inheritGroups?: boolean | undefined;
  scopes?: string[] | undefined;
  expiresInSeconds?: number | undefined;
}

export interface AccountApiKeyCreatedResponse extends AccountApiKeyDescriptor {
  token: string;
  token_type: "Bearer";
}

export interface RevokeAccountApiKeyResponse {
  ok: true;
  id: string;
  revokedAt: number;
}

/** List the signed-in account's own stateless API keys (requires `API_KEY_SELF_SERVICE_ENABLED`). */
export async function listAccountApiKeys(
  opts: AccountRequestOptions & {
    limit?: number | undefined;
    cursor?: string | undefined;
    status?: "active" | "expired" | "revoked" | undefined;
  },
): Promise<AccountApiKeyListResponse> {
  const params = new URLSearchParams();
  if (opts.limit !== undefined) params.set("limit", String(opts.limit));
  if (opts.cursor !== undefined) params.set("cursor", opts.cursor);
  if (opts.status !== undefined) params.set("status", opts.status);
  const query = params.toString();
  const res = await accountFetch(
    opts,
    "GET",
    `/v1/inline/account/api-keys${query ? `?${query}` : ""}`,
  );
  const json = (await res.json().catch(() => ({}))) as AccountApiKeyListResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || !Array.isArray(json.apiKeys)) {
    throw apiError(json, "Failed to list API keys");
  }
  return json;
}

/** Mint a stateless API key for the signed-in account. The token is returned once. */
export async function createAccountApiKey(
  opts: CreateAccountApiKeyOptions,
): Promise<AccountApiKeyCreatedResponse> {
  const body = {
    ...(opts.label !== undefined ? { label: opts.label } : {}),
    ...(opts.roles !== undefined ? { roles: opts.roles } : {}),
    ...(opts.groups !== undefined ? { groups: opts.groups } : {}),
    ...(opts.inheritRoles !== undefined ? { inherit_roles: opts.inheritRoles } : {}),
    ...(opts.inheritGroups !== undefined ? { inherit_groups: opts.inheritGroups } : {}),
    ...(opts.scopes !== undefined ? { scopes: opts.scopes } : {}),
    ...(opts.expiresInSeconds !== undefined ? { expires_in_seconds: opts.expiresInSeconds } : {}),
  };
  const res = await accountFetch(opts, "POST", "/v1/inline/account/api-keys", body);
  const json = (await res.json().catch(() => ({}))) as AccountApiKeyCreatedResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || typeof json.token !== "string") {
    throw apiError(json, "Failed to create API key");
  }
  return json;
}

/** Revoke one of the signed-in account's own API keys. */
export async function revokeAccountApiKey(
  opts: AccountRequestOptions & { keyId: string },
): Promise<RevokeAccountApiKeyResponse> {
  const res = await accountFetch(
    opts,
    "DELETE",
    `/v1/inline/account/api-keys/${encodeURIComponent(opts.keyId)}`,
  );
  const json = (await res.json().catch(() => ({}))) as RevokeAccountApiKeyResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || json.ok !== true) {
    throw apiError(json, "Failed to revoke API key");
  }
  return json;
}
