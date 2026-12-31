import { z } from "zod";

export const API_VERSION = "v1";
export const ACR_PASSKEY = "urn:headless-auth:acr:passkey";
export const ACR_PASSWORD = "urn:headless-auth:acr:password";
export const ACR_EMAIL = "urn:headless-auth:acr:email";

export const HealthSchema = z.object({
  status: z.literal("ok"),
  service: z.string(),
  version: z.string(),
  now: z.iso.datetime(),
});
export type Health = z.infer<typeof HealthSchema>;

export const ReadySchema = HealthSchema.extend({
  status: z.enum(["ok", "degraded", "draining"]),
  db: z.enum(["up", "down", "draining"]),
});
export type Ready = z.infer<typeof ReadySchema>;

export const ErrorCodeSchema = z.enum([
  "bad_request",
  "invalid_client",
  "invalid_redirect_uri",
  "invalid_grant",
  "invalid_code",
  "invalid_origin",
  "invalid_request",
  "not_found",
  "expired",
  "forbidden",
  "unauthorized",
  "conflict",
  "attestation_failed",
  "assertion_failed",
  "unknown_credential",
  "credential_exists",
  "last_credential",
  "active_key",
  "key_in_use",
  "service_account",
  "user_suspended",
  "role_not_assigned",
  "group_not_assigned",
  "api_key_limit_reached",
  "invalid_audience",
  "invalid_scope",
  "registration_closed",
  "invite_required",
  "invalid_invite",
  "invalid_credentials",
  "email_not_verified",
  "username_taken",
  "totp_already_enabled",
  "invalid_totp_token",
  "email_taken",
  "password_too_weak",
  "password_too_common",
  "feature_disabled",
  "pow_required",
  "pow_invalid",
  "reauth_required",
  "rate_limited",
  "server_error",
  "internal",
]);
export type ErrorCode = z.infer<typeof ErrorCodeSchema>;

export const ErrorEnvelopeSchema = z.object({
  error: z.object({
    code: z.string(),
    message: z.string(),
    requestId: z.string().optional(),
    issues: z
      .array(
        z.object({
          path: z.string(),
          message: z.string(),
        }),
      )
      .optional(),
  }),
});
export type ErrorEnvelope = z.infer<typeof ErrorEnvelopeSchema>;

/** Safe public metadata for one enrolled passkey (never contains key material). */
export const CredentialDescriptorSchema = z.object({
  credentialId: z.string(),
  deviceName: z.string().nullable(),
  transports: z.array(z.string()),
  aaguid: z.string().nullable(),
  backupEligible: z.boolean().nullable(),
  backupState: z.boolean().nullable(),
  createdAt: z.number().int(),
  lastUsedAt: z.number().int().nullable(),
});
export type CredentialDescriptor = z.infer<typeof CredentialDescriptorSchema>;

export const CredentialListResponseSchema = z.object({
  sub: z.string(),
  credentials: z.array(CredentialDescriptorSchema),
});
export type CredentialListResponse = z.infer<typeof CredentialListResponseSchema>;

export const TokenResponseSchema = z.object({
  id_token: z.string(),
  token_type: z.literal("Bearer"),
  expires_in: z.number().int().positive(),
  /** Only when the request asked for `scope: "account"`. */
  account_token: z.string().optional(),
  account_token_expires_in: z.number().int().nonnegative().optional(),
});
export type TokenResponse = z.infer<typeof TokenResponseSchema>;

export const RegistrationModeSchema = z.enum(["open", "invite", "closed"]);
export type RegistrationMode = z.infer<typeof RegistrationModeSchema>;

export const RpIdModeSchema = z.enum(["origin", "configured"]);
export type RpIdMode = z.infer<typeof RpIdModeSchema>;

export const SortOrderSchema = z.enum(["asc", "desc"]);
export type SortOrder = z.infer<typeof SortOrderSchema>;

export const InviteCreateRequestSchema = z.object({
  expires_in_seconds: z.number().int().positive().max(31_536_000).optional(),
  label: z.string().min(1).max(128).optional(),
});
export type InviteCreateRequest = z.infer<typeof InviteCreateRequestSchema>;

export const InviteCreateResponseSchema = z.object({
  inviteId: z.string(),
  inviteToken: z.string(),
  expiresAt: z.number().int(),
});
export type InviteCreateResponse = z.infer<typeof InviteCreateResponseSchema>;

/** Safe public metadata for a registration invite; raw token material is never exposed. */
export const InviteDescriptorSchema = z.object({
  inviteId: z.string(),
  label: z.string().nullable(),
  status: z.enum(["active", "expired", "consumed"]),
  createdAt: z.number().int(),
  expiresAt: z.number().int(),
  consumedAt: z.number().int().nullable(),
});
export type InviteDescriptor = z.infer<typeof InviteDescriptorSchema>;

export const InviteListResponseSchema = z.object({
  invites: z.array(InviteDescriptorSchema),
  nextCursor: z.string().nullable().optional(),
});
export type InviteListResponse = z.infer<typeof InviteListResponseSchema>;

/** Public descriptor of a single-use proof-of-work challenge. */
export const PowChallengeSchema = z.object({
  challengeId: z.string(),
  challenge: z.string(),
  difficulty: z.number().int().min(8).max(28),
  expiresAt: z.number().int(),
});
export type PowChallenge = z.infer<typeof PowChallengeSchema>;

export const PowChallengeResponseSchema = PowChallengeSchema;
export type PowChallengeResponse = z.infer<typeof PowChallengeResponseSchema>;

export const RbacNameSchema = z
  .string()
  .regex(/^[a-z0-9][a-z0-9_.:-]{0,63}$/, "name must be a canonical lowercase RBAC slug");
export type RbacName = z.infer<typeof RbacNameSchema>;

export const RoleDescriptorSchema = z.object({
  name: RbacNameSchema,
  description: z.string().nullable(),
  createdAt: z.number().int(),
});
export type RoleDescriptor = z.infer<typeof RoleDescriptorSchema>;

export const RoleCreateRequestSchema = z.object({
  name: RbacNameSchema,
  description: z.string().min(1).max(512).optional(),
});
export type RoleCreateRequest = z.infer<typeof RoleCreateRequestSchema>;

export const RoleListResponseSchema = z.object({
  roles: z.array(RoleDescriptorSchema),
  nextCursor: z.string().nullable().optional(),
});
export type RoleListResponse = z.infer<typeof RoleListResponseSchema>;

export const UserRolesResponseSchema = z.object({
  sub: z.string(),
  roles: z.array(RbacNameSchema),
  directRoles: z.array(RbacNameSchema),
});
export type UserRolesResponse = z.infer<typeof UserRolesResponseSchema>;

export const GroupDescriptorSchema = z.object({
  name: RbacNameSchema,
  description: z.string().nullable(),
  createdAt: z.number().int(),
});
export type GroupDescriptor = z.infer<typeof GroupDescriptorSchema>;

export const GroupCreateRequestSchema = z.object({
  name: RbacNameSchema,
  description: z.string().min(1).max(512).optional(),
});
export type GroupCreateRequest = z.infer<typeof GroupCreateRequestSchema>;

export const GroupListResponseSchema = z.object({
  groups: z.array(GroupDescriptorSchema),
  nextCursor: z.string().nullable().optional(),
});
export type GroupListResponse = z.infer<typeof GroupListResponseSchema>;

export const GroupRolesResponseSchema = z.object({
  group: RbacNameSchema,
  roles: z.array(RbacNameSchema),
});
export type GroupRolesResponse = z.infer<typeof GroupRolesResponseSchema>;

export const UserGroupsResponseSchema = z.object({
  sub: z.string(),
  groups: z.array(RbacNameSchema),
});
export type UserGroupsResponse = z.infer<typeof UserGroupsResponseSchema>;

export const UserKindSchema = z.enum(["human", "service"]);
export type UserKind = z.infer<typeof UserKindSchema>;

export const UserResolveResponseSchema = z.object({
  sub: z.string(),
  kind: UserKindSchema,
  username: z.string().nullable(),
  email: z.string().nullable(),
  emailVerified: z.boolean(),
});
export type UserResolveResponse = z.infer<typeof UserResolveResponseSchema>;

/** Safe RP-facing user metadata; internal ids and password hashes are never exposed. */
export const UserDescriptorSchema = z.object({
  sub: z.string(),
  kind: UserKindSchema,
  username: z.string().nullable(),
  email: z.string().nullable(),
  emailVerified: z.boolean(),
  status: z.string(),
  createdAt: z.number().int(),
  hasPassword: z.boolean(),
  passkeyCount: z.number().int().nonnegative(),
  totpEnabled: z.boolean(),
  apiKeyCount: z.number().int().nonnegative(),
});
export type UserDescriptor = z.infer<typeof UserDescriptorSchema>;

export const UserListResponseSchema = z.object({
  users: z.array(UserDescriptorSchema),
  nextCursor: z.string().nullable(),
});
export type UserListResponse = z.infer<typeof UserListResponseSchema>;

/** Safe operational audit metadata for RP-authenticated inspection. */
export const AuditEventDescriptorSchema = z.object({
  id: z.string(),
  actor: z.string(),
  action: z.string(),
  target: z.string().nullable(),
  ip: z.string().nullable(),
  ua: z.string().nullable(),
  createdAt: z.number().int(),
  integrity: z.enum(["valid", "invalid", "other_key", "unauthenticated"]).optional(),
});
export type AuditEventDescriptor = z.infer<typeof AuditEventDescriptorSchema>;

export const AuditListResponseSchema = z.object({
  events: z.array(AuditEventDescriptorSchema),
  nextCursor: z.string().nullable(),
});
export type AuditListResponse = z.infer<typeof AuditListResponseSchema>;

/** A security event the webhook receiver did not accept in time. */
export const FailedWebhookEventSchema = z.object({
  id: z.string(),
  type: z.string(),
  occurredAt: z.string(),
  sub: z.string().nullable(),
  actor: z.string(),
  data: z.record(z.string(), z.unknown()).optional(),
  attempts: z.number().int().nonnegative(),
  failedAt: z.number().int(),
});
export type FailedWebhookEvent = z.infer<typeof FailedWebhookEventSchema>;

export const FailedWebhookListResponseSchema = z.object({
  events: z.array(FailedWebhookEventSchema),
  nextCursor: z.string().nullable(),
});
export type FailedWebhookListResponse = z.infer<typeof FailedWebhookListResponseSchema>;

export const WebhookResendResponseSchema = z.object({ resent: z.number().int().nonnegative() });
export type WebhookResendResponse = z.infer<typeof WebhookResendResponseSchema>;

export const TableCountsSchema = z.object({
  users: z.number().int().nonnegative(),
  credentials: z.number().int().nonnegative(),
  auth_requests_24h: z.number().int().nonnegative(),
  authorization_codes_active: z.number().int().nonnegative(),
  assertions_24h: z.number().int().nonnegative(),
  active_jwks_keys: z.number().int().nonnegative(),
  email_verifications_pending: z.number().int().nonnegative(),
  api_keys_active: z.number().int().nonnegative(),
  api_keys_expiring_7d: z.number().int().nonnegative(),
  audit_events: z.number().int().nonnegative(),
});
export type TableCountsSnapshot = z.infer<typeof TableCountsSchema>;

export const StatsResponseSchema = z.object({
  counts: TableCountsSchema,
});
export type StatsResponse = z.infer<typeof StatsResponseSchema>;

// ── email verification and password authentication (opt-in surface) ───────

export const UsernameSchema = z
  .string()
  .regex(/^[a-z0-9_.-]{3,32}$/, "username must be 3-32 lowercase letters, digits, dots, underscores, or hyphens");
export type Username = z.infer<typeof UsernameSchema>;

/**
 * Name shown next to a passkey in the user's password manager. No control or
 * text-direction characters, which could make it look like something else.
 */
export const AccountNameSchema = z
  .string()
  .trim()
  .min(1)
  .max(64)
  .regex(/^[^\p{Cc}\u202a-\u202e\u2066-\u2069]+$/u, "account_name contains unsupported characters");

export const SignInMethodSchema = z.enum(["passkey", "password", "email"]);
export type SignInMethod = z.infer<typeof SignInMethodSchema>;

/** What a login form for this deployment should offer. Public; holds no secrets. */
export const InlineConfigResponseSchema = z.object({
  methods: z.array(SignInMethodSchema),
  registration: z.enum(["open", "invite", "closed"]),
  password_min_length: z.number().int(),
  /** Passkey sign-in needs a proof-of-work solution. */
  login_pow: z.boolean(),
  /** The server's version, so an app can notice that its SDK has another one. */
  version: z.string(),
});
export type InlineConfigResponse = z.infer<typeof InlineConfigResponseSchema>;

export const PasswordSecretSchema = z.string().min(1).max(128);
export const EmailAddressSchema = z.email().max(320);
export const EmailVerificationTokenSchema = z.string().min(6).max(128);

/** Operator test send: one sample email through the configured provider. */
export const EmailTestRequestSchema = z.object({ to: z.email().max(254) });
export type EmailTestRequest = z.infer<typeof EmailTestRequestSchema>;

export const EmailTestResponseSchema = z.union([
  z.object({ ok: z.literal(true) }),
  z.object({ ok: z.literal(false), reason: z.string() }),
]);
export type EmailTestResponse = z.infer<typeof EmailTestResponseSchema>;

export const EmailVerificationStartRequestSchema = z.object({
  email: EmailAddressSchema,
  sub: z.string().min(1).max(256).optional(),
  client_id: z.string().min(1).max(256).optional(),
  client_secret: z.string().min(8).max(512).optional(),
});
export type EmailVerificationStartRequest = z.infer<typeof EmailVerificationStartRequestSchema>;

export const EmailVerificationStartResponseSchema = z.object({
  ok: z.literal(true),
});
export type EmailVerificationStartResponse = z.infer<typeof EmailVerificationStartResponseSchema>;

export const EmailVerificationConfirmRequestSchema = z.object({
  email: EmailAddressSchema,
  token: EmailVerificationTokenSchema,
  sub: z.string().min(1).max(256).optional(),
  client_id: z.string().min(1).max(256).optional(),
  client_secret: z.string().min(8).max(512).optional(),
});
export type EmailVerificationConfirmRequest = z.infer<typeof EmailVerificationConfirmRequestSchema>;

/**
 * Sent when a change ended all account tokens of the user, including the one it was made
 * with: use this one from now on. Absent for client credentials.
 */
const renewedAccountToken = {
  account_token: z.string().optional(),
  account_token_expires_in: z.number().int().optional(),
};

export const EmailVerificationConfirmResponseSchema = z.object({
  ok: z.literal(true),
  email: EmailAddressSchema,
  email_verified: z.literal(true),
  ...renewedAccountToken,
});
export type EmailVerificationConfirmResponse = z.infer<typeof EmailVerificationConfirmResponseSchema>;

const userCreateFields = {
  username: UsernameSchema.optional(),
  email: EmailAddressSchema.optional(),
  /** The operator vouches for the address; unverified emails are never stored. */
  email_verified: z.boolean().optional(),
  password_hash: z.string().min(1).max(512).optional(),
};

/** Operator user creation. */
export const UserCreateRequestSchema = z
  .strictObject({
    ...userCreateFields,
    kind: UserKindSchema.optional(),
    password: PasswordSecretSchema.optional(),
  })
  .refine((value) => value.password === undefined || value.password_hash === undefined, {
    message: "send password or password_hash, not both",
    path: ["password_hash"],
  });
export type UserCreateRequest = z.infer<typeof UserCreateRequestSchema>;

/** One row of an operator import. `ref` is the caller's own ID, echoed back only. */
export const UserImportRowSchema = z.strictObject({
  ...userCreateFields,
  ref: z.string().min(1).max(256).optional(),
});
export type UserImportRow = z.infer<typeof UserImportRowSchema>;

export const USER_IMPORT_MAX_ROWS = 500;
export const UserImportRequestSchema = z.object({
  users: z.array(z.unknown()).min(1).max(USER_IMPORT_MAX_ROWS),
});
export type UserImportRequest = z.infer<typeof UserImportRequestSchema>;

const inlinePasswordBase = {
  client_id: z.string().min(1).max(256).optional(),
  redirect_uri: z.url(),
  code_challenge: z
    .string()
    .regex(/^[A-Za-z0-9_-]{43,128}$/, "code_challenge must be base64url S256"),
  state: z.string().max(512).optional(),
  nonce: z.string().max(512).optional(),
  pow: z.string().max(256).optional(),
};

export const InlinePasswordRegisterRequestSchema = z.object({
  ...inlinePasswordBase,
  username: UsernameSchema.optional(),
  email: EmailAddressSchema.optional(),
  password: PasswordSecretSchema,
  invite_token: z.string().min(1).max(256).optional(),
}).refine(
  (value) => value.username !== undefined || value.email !== undefined,
  { message: "username or email is required", path: ["username"] },
);
export type InlinePasswordRegisterRequest = z.infer<typeof InlinePasswordRegisterRequestSchema>;

export const InlinePasswordRegisterResponseSchema = z.object({
  ok: z.literal(true),
  code: z.string(),
  state: z.string().optional(),
  redirect: z.string(),
  redirect_uri: z.string(),
  email_verification_required: z.boolean(),
  device_token: z.string(),
});
export type InlinePasswordRegisterResponse = z.infer<typeof InlinePasswordRegisterResponseSchema>;

export const InlinePasswordLoginRequestSchema = z.object({
  ...inlinePasswordBase,
  identifier: z.string().min(1).max(320),
  password: PasswordSecretSchema,
  /** From an earlier sign-in on this device; an invalid one is ignored. */
  device_token: z.string().max(256).optional(),
});
export type InlinePasswordLoginRequest = z.infer<typeof InlinePasswordLoginRequestSchema>;

export const InlinePasswordLoginResponseSchema = z.object({
  ok: z.literal(true),
  code: z.string(),
  state: z.string().optional(),
  redirect: z.string(),
  redirect_uri: z.string(),
  device_token: z.string(),
});
export type InlinePasswordLoginResponse = z.infer<typeof InlinePasswordLoginResponseSchema>;

export const InlinePasswordSetRequestSchema = z.object({
  sub: z.string().min(1).max(256).optional(),
  username: UsernameSchema.optional(),
  password: PasswordSecretSchema,
  client_id: z.string().min(1).max(256).optional(),
  client_secret: z.string().min(8).max(512).optional(),
});
export type InlinePasswordSetRequest = z.infer<typeof InlinePasswordSetRequestSchema>;

export const InlinePasswordSetResponseSchema = z.object({
  ok: z.literal(true),
  sub: z.string(),
  username: z.string().nullable(),
  password_set: z.literal(true),
  ...renewedAccountToken,
});
export type InlinePasswordSetResponse = z.infer<typeof InlinePasswordSetResponseSchema>;

export const PasswordResetStartRequestSchema = z.object({
  email: EmailAddressSchema,
  pow: z.string().max(256).optional(),
});
export type PasswordResetStartRequest = z.infer<typeof PasswordResetStartRequestSchema>;

export const PasswordResetStartResponseSchema = z.object({
  ok: z.literal(true),
});
export type PasswordResetStartResponse = z.infer<typeof PasswordResetStartResponseSchema>;

export const PasswordResetConfirmRequestSchema = z.object({
  email: EmailAddressSchema,
  token: EmailVerificationTokenSchema,
  password: PasswordSecretSchema,
});
export type PasswordResetConfirmRequest = z.infer<typeof PasswordResetConfirmRequestSchema>;

export const PasswordResetConfirmResponseSchema = z.object({
  ok: z.literal(true),
  password_reset: z.literal(true),
  device_token: z.string(),
});
export type PasswordResetConfirmResponse = z.infer<typeof PasswordResetConfirmResponseSchema>;

const inlineEmailLoginBase = {
  redirect_uri: z.url(),
  code_challenge: z
    .string()
    .regex(/^[A-Za-z0-9_-]{43,128}$/, "code_challenge must be base64url S256"),
  state: z.string().max(512).optional(),
  nonce: z.string().max(512).optional(),
  pow: z.string().max(256).optional(),
};

export const InlineEmailLoginStartRequestSchema = z.object({
  email: EmailAddressSchema,
  ...inlineEmailLoginBase,
});
export type InlineEmailLoginStartRequest = z.infer<typeof InlineEmailLoginStartRequestSchema>;

export const InlineEmailLoginStartResponseSchema = z.object({
  ok: z.literal(true),
});
export type InlineEmailLoginStartResponse = z.infer<typeof InlineEmailLoginStartResponseSchema>;

export const InlineEmailLoginConfirmRequestSchema = z.object({
  token: EmailVerificationTokenSchema,
  ...inlineEmailLoginBase,
});
export type InlineEmailLoginConfirmRequest = z.infer<typeof InlineEmailLoginConfirmRequestSchema>;

export const InlineEmailLoginConfirmResponseSchema = z.object({
  ok: z.literal(true),
  acr: z.literal(ACR_EMAIL),
  code: z.string(),
  state: z.string().optional(),
  redirect: z.string(),
  redirect_uri: z.string(),
});
export type InlineEmailLoginConfirmResponse = z.infer<typeof InlineEmailLoginConfirmResponseSchema>;

/** Claims minted into the service's short-lived ES256 id_token. */
export const IdTokenClaimsSchema = z.object({
  iss: z.string(),
  aud: z.string(),
  sub: z.string(),
  jti: z.string(),
  iat: z.number().int(),
  exp: z.number().int(),
  auth_time: z.number().int(),
  acr: z.string(),
  amr: z.array(z.string()).optional(),
  rid: z.string(),
  nonce: z.string().optional(),
  ctx_hash: z.string().optional(),
  preferred_username: z.string().optional(),
  email: z.string().optional(),
  email_verified: z.boolean().optional(),
  roles: z.array(z.string()).optional(),
  groups: z.array(z.string()).optional(),
});
export type IdTokenClaims = z.infer<typeof IdTokenClaimsSchema>;

export const DiscoveryDocumentSchema = z.object({
  issuer: z.string(),
  token_endpoint: z.string(),
  jwks_uri: z.string(),
  inline_authorization_endpoint: z.string(),
  inline_registration_endpoint: z.string(),
  inline_recovery_endpoint: z.string(),
  inline_credential_add_endpoint: z.string().optional(),
  inline_password_register_endpoint: z.string().optional(),
  inline_password_login_endpoint: z.string().optional(),
  inline_password_set_endpoint: z.string().optional(),
  inline_password_reset_endpoint: z.string().optional(),
  inline_email_verify_endpoint: z.string().optional(),
  inline_email_login_endpoint: z.string().optional(),
  registration_mode: RegistrationModeSchema,
  rp_id_mode: RpIdModeSchema.optional(),
  response_types_supported: z.array(z.string()),
  grant_types_supported: z.array(z.string()),
  subject_types_supported: z.array(z.string()),
  id_token_signing_alg_values_supported: z.array(z.string()),
  token_endpoint_auth_methods_supported: z.array(z.string()),
  code_challenge_methods_supported: z.array(z.string()),
  scopes_supported: z.array(z.string()),
  acr_values_supported: z.array(z.string()),
  claims_supported: z.array(z.string()),
  api_key_typ: z.string().optional(),
  api_key_audiences: z.array(z.string()).optional(),
  api_key_signing_alg_values_supported: z.array(z.string()).optional(),
  api_key_self_service_enabled: z.boolean().optional(),
  api_key_self_service_scopes: z.array(z.string()).optional(),
});
export type DiscoveryDocument = z.infer<typeof DiscoveryDocumentSchema>;

export const TotpEnrollResponseSchema = z.object({
  secret: z.string(),
  otpauth_uri: z.string(),
});
export type TotpEnrollResponse = z.infer<typeof TotpEnrollResponseSchema>;

export const TotpConfirmRequestSchema = z.object({
  code: z.string().min(6).max(16),
});
export type TotpConfirmRequest = z.infer<typeof TotpConfirmRequestSchema>;

export const TotpConfirmResponseSchema = z.object({
  ok: z.literal(true),
  recoveryCodes: z.array(z.string()).length(10).optional(),
});
export type TotpConfirmResponse = z.infer<typeof TotpConfirmResponseSchema>;

export const TotpChallengeResponseSchema = z.object({
  ok: z.literal(true),
  totp_required: z.literal(true),
  totp_token: z.string(),
  expires_in: z.number().int(),
  state: z.string().optional(),
  redirect_uri: z.string(),
});
export type TotpChallengeResponse = z.infer<typeof TotpChallengeResponseSchema>;

export const InlineTotpVerifyRequestSchema = z
  .object({
    client_id: z.string().min(1).max(256).optional(),
    totp_token: z.string().min(1).max(256),
    redirect_uri: z.url(),
    code: z.string().min(6).max(16).optional(),
    recovery_code: z.string().min(8).max(128).optional(),
  })
  .refine((v) => (v.code === undefined) !== (v.recovery_code === undefined), {
    message: "send exactly one of code or recovery_code",
    path: ["code"],
  });
export type InlineTotpVerifyRequest = z.infer<typeof InlineTotpVerifyRequestSchema>;

export const TotpDisableRequestSchema = z
  .object({
    code: z.string().min(6).max(16).optional(),
    recovery_code: z.string().min(8).max(128).optional(),
  })
  .refine((v) => (v.code === undefined) !== (v.recovery_code === undefined), {
    message: "send exactly one of code or recovery_code",
    path: ["code"],
  });
export type TotpDisableRequest = z.infer<typeof TotpDisableRequestSchema>;

export const JwksKeyDescriptorSchema = z.object({
  kid: z.string(),
  status: z.string(),
  alg: z.string().nullable(),
  createdAt: z.number().int(),
  activeApiKeyCount: z.number().int().nonnegative(),
});
export type JwksKeyDescriptor = z.infer<typeof JwksKeyDescriptorSchema>;

export const JwksKeyListResponseSchema = z.object({
  keys: z.array(JwksKeyDescriptorSchema),
});
export type JwksKeyListResponse = z.infer<typeof JwksKeyListResponseSchema>;

export const JwksRotateResponseSchema = z.object({
  activeKid: z.string(),
  previousKids: z.array(z.string()),
  verifyingKids: z.array(z.string()),
});
export type JwksRotateResponse = z.infer<typeof JwksRotateResponseSchema>;

// ── stateless API keys (opt-in surface) ────────────────────────────────────

export const ApiKeyStatusSchema = z.enum(["active", "expired", "revoked"]);
export type ApiKeyStatus = z.infer<typeof ApiKeyStatusSchema>;

export const ApiKeyOriginSchema = z.enum(["operator", "self_service"]);
export type ApiKeyOrigin = z.infer<typeof ApiKeyOriginSchema>;

export const ApiKeyScopeSchema = z
  .string()
  .regex(/^[a-z0-9][a-z0-9_.:-]{0,63}$/, "scope must be a canonical lowercase slug");
export type ApiKeyScope = z.infer<typeof ApiKeyScopeSchema>;

const EXT_KEY_RE = /^[a-zA-Z0-9_.-]{1,64}$/;
const EXT_MAX_TOP_LEVEL_KEYS = 16;
const EXT_MAX_BYTES = 2048;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isExtPrimitive(value: unknown): boolean {
  return (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  );
}

function isValidExtValue(value: unknown, depth: number): boolean {
  if (isExtPrimitive(value)) return true;
  if (depth >= 2) return false;
  if (Array.isArray(value)) {
    return value.every((item) => isValidExtValue(item, depth + 1));
  }
  if (isPlainObject(value)) {
    return Object.entries(value).every(
      ([key, item]) => EXT_KEY_RE.test(key) && isValidExtValue(item, depth + 1),
    );
  }
  return false;
}

/** Bounded non-secret app claims embedded under the JWT `ext` claim (max 16 keys, depth 2, 2048 bytes). */
export const ApiKeyExtSchema = z
  .record(z.string().regex(EXT_KEY_RE, "ext key contains unsupported characters"), z.unknown())
  .superRefine((value, ctx) => {
    const keys = Object.keys(value);
    if (keys.length > EXT_MAX_TOP_LEVEL_KEYS) {
      ctx.addIssue({
        code: "custom",
        message: `ext may contain at most ${EXT_MAX_TOP_LEVEL_KEYS} top-level keys`,
      });
      return;
    }
    for (const [key, item] of Object.entries(value)) {
      if (!isValidExtValue(item, 1)) {
        ctx.addIssue({
          code: "custom",
          path: [key],
          message: "ext values must be finite JSON primitives, or arrays/objects of primitives (max depth 2)",
        });
        return;
      }
    }
    let serialized: string;
    try {
      serialized = JSON.stringify(value);
    } catch {
      ctx.addIssue({ code: "custom", message: "ext must be JSON-serializable" });
      return;
    }
    if (new TextEncoder().encode(serialized).length > EXT_MAX_BYTES) {
      ctx.addIssue({
        code: "custom",
        message: `ext exceeds ${EXT_MAX_BYTES} UTF-8 bytes when serialized`,
      });
    }
  });
export type ApiKeyExt = z.infer<typeof ApiKeyExtSchema>;

export const ApiKeyCreateRequestSchema = z
  .strictObject({
    sub: z.string().min(1).max(256),
    audience: z.string().min(1).max(256).optional(),
    label: z.string().trim().min(1).max(128).optional(),
    roles: z.array(RbacNameSchema).max(64).optional(),
    groups: z.array(RbacNameSchema).max(64).optional(),
    inherit_roles: z.boolean().optional(),
    inherit_groups: z.boolean().optional(),
    scopes: z.array(ApiKeyScopeSchema).max(32).optional(),
    ext: ApiKeyExtSchema.optional(),
    expires_in_seconds: z.number().int().min(60).max(31_536_000).optional(),
  })
  .refine((v) => !(v.roles !== undefined && v.inherit_roles === true), {
    message: "send roles or inherit_roles: true, not both",
    path: ["inherit_roles"],
  })
  .refine((v) => !(v.groups !== undefined && v.inherit_groups === true), {
    message: "send groups or inherit_groups: true, not both",
    path: ["inherit_groups"],
  });
export type ApiKeyCreateRequest = z.infer<typeof ApiKeyCreateRequestSchema>;

export const AccountApiKeyCreateRequestSchema = z
  .strictObject({
    label: z.string().trim().min(1).max(128).optional(),
    roles: z.array(RbacNameSchema).max(64).optional(),
    groups: z.array(RbacNameSchema).max(64).optional(),
    inherit_roles: z.boolean().optional(),
    inherit_groups: z.boolean().optional(),
    scopes: z.array(ApiKeyScopeSchema).max(32).optional(),
    expires_in_seconds: z.number().int().min(60).max(31_536_000).optional(),
  })
  .refine((v) => !(v.roles !== undefined && v.inherit_roles === true), {
    message: "send roles or inherit_roles: true, not both",
    path: ["inherit_roles"],
  })
  .refine((v) => !(v.groups !== undefined && v.inherit_groups === true), {
    message: "send groups or inherit_groups: true, not both",
    path: ["inherit_groups"],
  });
export type AccountApiKeyCreateRequest = z.infer<typeof AccountApiKeyCreateRequestSchema>;

export const ApiKeyRotateRequestSchema = z.strictObject({
  revoke_old: z.boolean().optional(),
  expires_in_seconds: z.number().int().min(60).max(31_536_000).optional(),
  label: z.string().trim().min(1).max(128).optional(),
});
export type ApiKeyRotateRequest = z.infer<typeof ApiKeyRotateRequestSchema>;

export const ApiKeyDescriptorSchema = z.object({
  id: z.string(),
  sub: z.string(),
  audience: z.string(),
  origin: ApiKeyOriginSchema,
  signingKid: z.string(),
  label: z.string().nullable(),
  roles: z.array(z.string()),
  groups: z.array(z.string()),
  scopes: z.array(z.string()),
  ext: z.record(z.string(), z.unknown()),
  status: ApiKeyStatusSchema,
  createdAt: z.number().int(),
  expiresAt: z.number().int(),
  revokedAt: z.number().int().nullable(),
});
export type ApiKeyDescriptor = z.infer<typeof ApiKeyDescriptorSchema>;

export const ApiKeyCreateResponseSchema = ApiKeyDescriptorSchema.extend({
  token: z.string(),
  token_type: z.literal("Bearer"),
});
export type ApiKeyCreateResponse = z.infer<typeof ApiKeyCreateResponseSchema>;

export const ApiKeyRotateResponseSchema = z.object({
  key: ApiKeyCreateResponseSchema,
  previousKey: z.object({
    id: z.string(),
    status: ApiKeyStatusSchema,
    expiresAt: z.number().int(),
    revokedAt: z.number().int().nullable(),
  }),
});
export type ApiKeyRotateResponse = z.infer<typeof ApiKeyRotateResponseSchema>;

export const ApiKeyListResponseSchema = z.object({
  apiKeys: z.array(ApiKeyDescriptorSchema),
  nextCursor: z.string().nullable(),
});
export type ApiKeyListResponse = z.infer<typeof ApiKeyListResponseSchema>;

export const RevokedApiKeyEntrySchema = z.object({
  jti: z.string(),
  audience: z.string(),
  expiresAt: z.number().int(),
  revokedAt: z.number().int(),
});
export type RevokedApiKeyEntry = z.infer<typeof RevokedApiKeyEntrySchema>;

export const RevokedApiKeyListResponseSchema = z.object({
  revoked: z.array(RevokedApiKeyEntrySchema),
  nextCursor: z.string().nullable(),
});
export type RevokedApiKeyListResponse = z.infer<typeof RevokedApiKeyListResponseSchema>;

export const AuditChainBreakSchema = z.object({
  seq: z.number().int().nullable(),
  eventId: z.string().nullable(),
  reason: z.enum([
    "invalid_mac",
    "missing_mac",
    "seq_gap",
    "prev_mac_mismatch",
    "head_mismatch",
    "tail_mismatch",
    "state_mac_invalid",
    "unexpected_key_id",
    "unexpected_unchained",
    "anchor_mismatch",
  ]),
});
export type AuditChainBreak = z.infer<typeof AuditChainBreakSchema>;

export const AuditVerifyResponseSchema = z.object({
  status: z.enum(["valid", "other_key", "partial", "broken", "empty"]),
  checked: z.number().int().nonnegative(),
  unchained: z.number().int().nonnegative(),
  otherKey: z.number().int().nonnegative(),
  headSeq: z.number().int().nullable(),
  tailSeq: z.number().int().nullable(),
  tailMac: z.string().nullable(),
  prunedThroughSeq: z.number().int().nonnegative(),
  currentKeyStartSeq: z.number().int().nullable(),
  otherKeyFromSeq: z.number().int().nullable(),
  otherKeyToSeq: z.number().int().nullable(),
  anchorStatus: z.enum(["matched", "pruned", "mismatch"]).nullable(),
  breaksTruncated: z.boolean(),
  breaks: z.array(AuditChainBreakSchema),
});
export type AuditVerifyResponse = z.infer<typeof AuditVerifyResponseSchema>;

