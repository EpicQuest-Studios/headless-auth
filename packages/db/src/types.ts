export interface UserRow {
  id: string;
  username: string | null;
  pairwise_sub: string | null;
  email: string | null;
  email_verified_at: number | null;
  status: string;
  kind: string;
  /** Account tokens carry it; raising it ends every token issued before. */
  account_token_epoch: number;
  created_at: number;
}

export interface RoleRow {
  id: string;
  name: string;
  description: string | null;
  created_at: number;
}

export interface GroupRow {
  id: string;
  name: string;
  description: string | null;
  created_at: number;
}

export interface PasswordCredentialRow {
  id: string;
  user_id: string;
  password_hash: string;
  algorithm: string;
  updated_at: number;
  created_at: number;
}

export interface WebauthnCredentialRow {
  id: string;
  user_id: string;
  credential_id: string;
  public_key: Uint8Array;
  counter: number;
  transports: string;
  aaguid: string | null;
  backup_eligible: number | null;
  backup_state: number | null;
  device_name: string | null;
  last_used_at: number | null;
  created_at: number;
}

export interface TotpCredentialRow {
  user_id: string;
  secret: string;
  confirmed_at: number | null;
  last_used_step: number | null;
  created_at: number;
}

/** A claimed row of `email_outbox` or `webhook_outbox`. */
export interface OutboxRow {
  id: string;
  kind: string;
  /** Mail is sealed by the caller; the database never sees the address, subject or code in the clear. */
  payload: string;
  attempts: number;
  next_attempt_at: number;
  claimed_until: number | null;
  claim_token: string | null;
  expires_at: number;
  created_at: number;
}

export interface RecoveryCodeRow {
  id: string;
  user_id: string;
  code_hmac: Uint8Array;
  consumed_at: number | null;
  created_at: number;
}

export interface RegistrationInviteRow {
  id: string;
  token_hash: Uint8Array;
  label: string | null;
  created_at: number;
  expires_at: number;
  consumed_at: number | null;
  consumed_by_user_id: string | null;
}

export interface AuthRequestRow {
  id: string;
  user_id: string | null;
  kind: string;
  challenge: Uint8Array;
  origin: string;
  session_binding: string | null;
  context: string;
  status: string;
  expires_at: number;
  created_at: number;
}

export interface AuthorizationCodeRow {
  id: string;
  auth_request_id: string;
  code_hash: Uint8Array;
  expires_at: number;
  consumed_at: number | null;
  created_at: number;
}

export interface AssertionRow {
  id: string;
  auth_request_id: string;
  jti: string;
  issued_at: number;
}

export interface JwksKeyRow {
  id: string;
  kid: string;
  private_jwk: string;
  public_jwk: string;
  status: string;
  created_at: number;
}

export interface EmailVerificationRow {
  id: string;
  user_id: string | null;
  email: string;
  purpose: string;
  token_hash: Uint8Array;
  expires_at: number;
  consumed_at: number | null;
  created_at: number;
}

export interface PowChallengeRow {
  id: string;
  challenge: string;
  difficulty: number;
  expires_at: number;
  consumed_at: number | null;
  created_at: number;
}

export interface AuditEventRow {
  id: string;
  actor: string;
  action: string;
  target: string | null;
  ip: string | null;
  ua: string | null;
  created_at: number;
  integrity_mac: string | null;
  /** Which key signed it. Null for entries from before this was recorded. */
  integrity_key_id: string | null;
  /** Monotonic chain sequence number for chained (v2) entries. */
  chain_seq: number | null;
  /** Prior entry's MAC (or "genesis") for chained entries. */
  prev_mac: string | null;
}

export interface AuditChainStateRow {
  id: number;
  last_seq: number;
  last_mac: string | null;
  pruned_through_seq: number;
  pruned_through_mac: string | null;
  current_key_id: string | null;
  current_key_start_seq: number;
  legacy_other_key_unchained: number;
  state_mac: string | null;
}

export interface AuditChainStateSignInput {
  lastSeq: number;
  lastMac: string | null;
  prunedThroughSeq: number;
  prunedThroughMac: string | null;
  currentKeyId: string | null;
  currentKeyStartSeq: number;
  legacyOtherKeyUnchained: number;
}

export interface ApiKeyRow {
  id: string;
  user_id: string | null;
  signing_kid: string;
  audience: string;
  origin: "operator" | "self_service";
  label: string | null;
  roles: string;
  groups: string;
  scopes: string;
  ext: string;
  created_at: number;
  expires_at: number;
  revoked_at: number | null;
}

export interface TableCounts {
  users: number;
  credentials: number;
  auth_requests_24h: number;
  authorization_codes_active: number;
  assertions_24h: number;
  active_jwks_keys: number;
  email_verifications_pending: number;
  api_keys_active: number;
  api_keys_expiring_7d: number;
  audit_events: number;
}
