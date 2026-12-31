import { withTx, type Db, type SqlValue } from "./client.js";
import {
  decodeCursor,
  encodeCursor,
  InvalidCursorError,
  type KeysetSortOrder,
} from "./cursor.js";
import type {
  ApiKeyRow,
  AuditChainStateRow,
  AuditChainStateSignInput,
  AuditEventRow,
  AuthRequestRow,
  AuthorizationCodeRow,
  OutboxRow,
  EmailVerificationRow,
  PowChallengeRow,
  GroupRow,
  JwksKeyRow,
  PasswordCredentialRow,
  RecoveryCodeRow,
  RegistrationInviteRow,
  RoleRow,
  TotpCredentialRow,
  TableCounts,
  UserRow,
  WebauthnCredentialRow,
} from "./types.js";

const now = () => Date.now();

// ── users ───────────────────────────────────────────────────────────────────

export async function insertUser(
  db: Db,
  input: {
    id: string;
    username?: string | null;
    pairwiseSub?: string | null;
    email?: string | null;
    emailVerifiedAt?: number | null;
    status?: string;
    kind?: string;
    createdAt?: number;
  },
): Promise<void> {
  await db.run(
    `INSERT INTO users (id, username, pairwise_sub, email, email_verified_at, status, kind, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    input.id,
    input.username ?? null,
    input.pairwiseSub ?? null,
    input.email ?? null,
    input.emailVerifiedAt ?? null,
    input.status ?? "active",
    input.kind ?? "human",
    input.createdAt ?? now(),
  );
}

export async function getUserById(db: Db, id: string): Promise<UserRow | undefined> {
  return db.get<UserRow>(
    `SELECT id, username, pairwise_sub, email, email_verified_at, status, kind, account_token_epoch, created_at FROM users WHERE id = ?`,
    id,
  );
}

export async function getUserByEmail(db: Db, email: string): Promise<UserRow | undefined> {
  return db.get<UserRow>(
    `SELECT id, username, pairwise_sub, email, email_verified_at, status, kind, account_token_epoch, created_at FROM users WHERE email = ?`,
    email,
  );
}

export async function getUserByUsername(db: Db, username: string): Promise<UserRow | undefined> {
  return db.get<UserRow>(
    `SELECT id, username, pairwise_sub, email, email_verified_at, status, kind, account_token_epoch, created_at FROM users WHERE username = ?`,
    username,
  );
}

export async function getUserByPairwiseSub(db: Db, pairwiseSub: string): Promise<UserRow | undefined> {
  return db.get<UserRow>(
    `SELECT id, username, pairwise_sub, email, email_verified_at, status, kind, account_token_epoch, created_at FROM users WHERE pairwise_sub = ?`,
    pairwiseSub,
  );
}

export async function listUsers(db: Db): Promise<UserRow[]> {
  return db.all<UserRow>(
    `SELECT id, username, pairwise_sub, email, email_verified_at, status, kind, account_token_epoch, created_at FROM users ORDER BY created_at`,
  );
}

export async function updateUserEmail(
  db: Db,
  userId: string,
  email: string | null,
  emailVerifiedAt: number | null,
): Promise<boolean> {
  const result = await db.run(
    `UPDATE users SET email = ?, email_verified_at = ? WHERE id = ?`,
    email,
    emailVerifiedAt,
    userId,
  );
  return result.changes === 1;
}

export async function updateUserUsername(
  db: Db,
  userId: string,
  username: string | null,
): Promise<boolean> {
  const result = await db.run(
    `UPDATE users SET username = ? WHERE id = ?`,
    username,
    userId,
  );
  return result.changes === 1;
}

export async function updateUserPairwiseSub(
  db: Db,
  userId: string,
  pairwiseSub: string | null,
): Promise<boolean> {
  const result = await db.run(
    `UPDATE users SET pairwise_sub = ? WHERE id = ?`,
    pairwiseSub,
    userId,
  );
  return result.changes === 1;
}

/** False when the user is missing or already has this status. */
export async function updateUserStatus(
  db: Db,
  userId: string,
  status: "active" | "suspended",
): Promise<boolean> {
  const result = await db.run(
    `UPDATE users SET status = ? WHERE id = ? AND status <> ?`,
    status,
    userId,
    status,
  );
  return result.changes === 1;
}

export async function deleteUser(db: Db, userId: string, at = now()): Promise<boolean> {
  // Scrub and revoke unexpired API keys before deleting the user so their jti tombstones
  // survive via ON DELETE SET NULL for /v1/api-keys/revoked with zero residual metadata.
  await db.run(
    `UPDATE api_keys
     SET revoked_at = COALESCE(revoked_at, ?), origin = 'operator', label = NULL, roles = '[]', groups = '[]', scopes = '[]', ext = '{}'
     WHERE user_id = ? AND expires_at > ?`,
    at,
    userId,
    at,
  );
  await db.run(`DELETE FROM api_keys WHERE user_id = ? AND expires_at <= ?`, userId, at);
  return (await db.run(`DELETE FROM users WHERE id = ?`, userId)).changes === 1;
}

const RBAC_NAME_RE = /^[a-z0-9][a-z0-9_.:-]{0,63}$/;

function assertCanonicalRbacName(name: string, kind: "role" | "group"): void {
  if (!RBAC_NAME_RE.test(name)) {
    throw new Error(`${kind} name must match ${RBAC_NAME_RE.source}`);
  }
}

export async function insertRole(
  db: Db,
  input: {
    id: string;
    name: string;
    description?: string | null;
    createdAt?: number;
  },
): Promise<void> {
  assertCanonicalRbacName(input.name, "role");
  await db.run(
    `INSERT INTO roles (id, name, description, created_at)
     VALUES (?, ?, ?, ?)`,
    input.id,
    input.name,
    input.description ?? null,
    input.createdAt ?? now(),
  );
}

export async function getRoleByName(db: Db, name: string): Promise<RoleRow | undefined> {
  return db.get<RoleRow>(
    `SELECT id, name, description, created_at FROM roles WHERE name = ?`,
    name,
  );
}

export async function listRoles(db: Db): Promise<RoleRow[]> {
  const rows = await db.all<RoleRow>(
    `SELECT id, name, description, created_at FROM roles ORDER BY name`,
  );
  return rows.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

export async function deleteRoleByName(db: Db, name: string): Promise<boolean> {
  const result = await db.run(`DELETE FROM roles WHERE name = ?`, name);
  return result.changes === 1;
}

export async function insertGroup(
  db: Db,
  input: {
    id: string;
    name: string;
    description?: string | null;
    createdAt?: number;
  },
): Promise<void> {
  assertCanonicalRbacName(input.name, "group");
  await db.run(
    `INSERT INTO groups (id, name, description, created_at)
     VALUES (?, ?, ?, ?)`,
    input.id,
    input.name,
    input.description ?? null,
    input.createdAt ?? now(),
  );
}

export async function getGroupByName(db: Db, name: string): Promise<GroupRow | undefined> {
  return db.get<GroupRow>(
    `SELECT id, name, description, created_at FROM groups WHERE name = ?`,
    name,
  );
}

export async function listGroups(db: Db): Promise<GroupRow[]> {
  const rows = await db.all<GroupRow>(
    `SELECT id, name, description, created_at FROM groups ORDER BY name`,
  );
  return rows.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

export async function deleteGroupByName(db: Db, name: string): Promise<boolean> {
  const result = await db.run(`DELETE FROM groups WHERE name = ?`, name);
  return result.changes === 1;
}

export async function assignRoleToUser(
  db: Db,
  userId: string,
  roleId: string,
  assignedAt = now(),
): Promise<boolean> {
  const result = await db.run(
    `INSERT INTO user_roles (user_id, role_id, assigned_at)
     VALUES (?, ?, ?)
     ON CONFLICT DO NOTHING`,
    userId,
    roleId,
    assignedAt,
  );
  return result.changes === 1;
}

export async function revokeRoleFromUser(
  db: Db,
  userId: string,
  roleId: string,
): Promise<boolean> {
  const result = await db.run(
    `DELETE FROM user_roles WHERE user_id = ? AND role_id = ?`,
    userId,
    roleId,
  );
  return result.changes === 1;
}

export async function listDirectRolesForUser(db: Db, userId: string): Promise<string[]> {
  const rows = await db.all<{ name: string }>(
    `SELECT r.name
     FROM user_roles ur
     JOIN roles r ON r.id = ur.role_id
     WHERE ur.user_id = ?
     ORDER BY r.name`,
    userId,
  );
  return rows.map((row) => row.name).sort();
}

export async function listEffectiveRolesForUser(db: Db, userId: string): Promise<string[]> {
  const rows = await db.all<{ name: string }>(
    `SELECT name FROM (
       SELECT r.name AS name
       FROM user_roles ur
       JOIN roles r ON r.id = ur.role_id
       WHERE ur.user_id = ?
       UNION
       SELECT r.name AS name
       FROM user_groups ug
       JOIN group_roles gr ON gr.group_id = ug.group_id
       JOIN roles r ON r.id = gr.role_id
       WHERE ug.user_id = ?
     ) AS effective_roles
     ORDER BY name`,
    userId,
    userId,
  );
  return rows.map((row) => row.name).sort();
}

export async function assignGroupToUser(
  db: Db,
  userId: string,
  groupId: string,
  assignedAt = now(),
): Promise<boolean> {
  const result = await db.run(
    `INSERT INTO user_groups (user_id, group_id, assigned_at)
     VALUES (?, ?, ?)
     ON CONFLICT DO NOTHING`,
    userId,
    groupId,
    assignedAt,
  );
  return result.changes === 1;
}

export async function revokeGroupFromUser(
  db: Db,
  userId: string,
  groupId: string,
): Promise<boolean> {
  const result = await db.run(
    `DELETE FROM user_groups WHERE user_id = ? AND group_id = ?`,
    userId,
    groupId,
  );
  return result.changes === 1;
}

export async function listGroupsForUser(db: Db, userId: string): Promise<string[]> {
  const rows = await db.all<{ name: string }>(
    `SELECT g.name
     FROM user_groups ug
     JOIN groups g ON g.id = ug.group_id
     WHERE ug.user_id = ?
     ORDER BY g.name`,
    userId,
  );
  return rows.map((row) => row.name).sort();
}

export async function listUserIdsInGroup(db: Db, groupId: string): Promise<string[]> {
  const rows = await db.all<{ user_id: string }>(
    `SELECT user_id FROM user_groups WHERE group_id = ?`,
    groupId,
  );
  return rows.map((row) => row.user_id);
}

export async function assignRoleToGroup(
  db: Db,
  groupId: string,
  roleId: string,
  assignedAt = now(),
): Promise<boolean> {
  const result = await db.run(
    `INSERT INTO group_roles (group_id, role_id, assigned_at)
     VALUES (?, ?, ?)
     ON CONFLICT DO NOTHING`,
    groupId,
    roleId,
    assignedAt,
  );
  return result.changes === 1;
}

export async function revokeRoleFromGroup(
  db: Db,
  groupId: string,
  roleId: string,
): Promise<boolean> {
  const result = await db.run(
    `DELETE FROM group_roles WHERE group_id = ? AND role_id = ?`,
    groupId,
    roleId,
  );
  return result.changes === 1;
}

export async function listRolesForGroup(db: Db, groupId: string): Promise<string[]> {
  const rows = await db.all<{ name: string }>(
    `SELECT r.name
     FROM group_roles gr
     JOIN roles r ON r.id = gr.role_id
     WHERE gr.group_id = ?
     ORDER BY r.name`,
    groupId,
  );
  return rows.map((row) => row.name).sort();
}

// ── password credentials ────────────────────────────────────────────────────

export async function upsertPasswordCredential(
  db: Db,
  input: {
    id: string;
    userId: string;
    passwordHash: string;
    algorithm?: "argon2id" | "bcrypt";
    updatedAt?: number;
    createdAt?: number;
  },
): Promise<void> {
  const at = now();
  const updatedAt = input.updatedAt ?? at;
  const createdAt = input.createdAt ?? at;
  await db.run(
    `INSERT INTO password_credentials (
       id, user_id, password_hash, algorithm, updated_at, created_at
     ) VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT (user_id) DO UPDATE SET
       id = excluded.id,
       password_hash = excluded.password_hash,
       algorithm = excluded.algorithm,
       updated_at = excluded.updated_at`,
    input.id,
    input.userId,
    input.passwordHash,
    input.algorithm ?? "argon2id",
    updatedAt,
    createdAt,
  );
}

/**
 * Store the argon2id form of the same password. Conditional on the hash that was
 * verified, so it can never undo a password change made in the meantime.
 */
export async function replacePasswordHash(
  db: Db,
  userId: string,
  verifiedHash: string,
  argon2idHash: string,
): Promise<boolean> {
  const result = await db.run(
    `UPDATE password_credentials SET password_hash = ?, algorithm = 'argon2id'
     WHERE user_id = ? AND password_hash = ?`,
    argon2idHash,
    userId,
    verifiedHash,
  );
  return result.changes === 1;
}

export async function getPasswordCredentialByUserId(
  db: Db,
  userId: string,
): Promise<PasswordCredentialRow | undefined> {
  return db.get<PasswordCredentialRow>(
    `SELECT id, user_id, password_hash, algorithm, updated_at, created_at
     FROM password_credentials WHERE user_id = ?`,
    userId,
  );
}

export async function deletePasswordCredentialByUserId(db: Db, userId: string): Promise<boolean> {
  const result = await db.run(
    `DELETE FROM password_credentials WHERE user_id = ?`,
    userId,
  );
  return result.changes === 1;
}

// ── WebAuthn credentials ────────────────────────────────────────────────────

export async function insertCredential(
  db: Db,
  input: {
    id: string;
    userId: string;
    credentialId: string;
    publicKey: Uint8Array;
    counter: number;
    transports?: string[];
    aaguid?: string | null;
    backupEligible?: boolean | null;
    backupState?: boolean | null;
    deviceName?: string | null;
    createdAt?: number;
  },
): Promise<void> {
  await db.run(
    `INSERT INTO webauthn_credentials (
       id, user_id, credential_id, public_key, counter, transports, aaguid,
       backup_eligible, backup_state, device_name, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    input.id,
    input.userId,
    input.credentialId,
    input.publicKey,
    input.counter,
    JSON.stringify(input.transports ?? []),
    input.aaguid ?? null,
    input.backupEligible == null ? null : input.backupEligible ? 1 : 0,
    input.backupState == null ? null : input.backupState ? 1 : 0,
    input.deviceName ?? null,
    input.createdAt ?? now(),
  );
}

export async function getCredentialByCredentialId(
  db: Db,
  credentialId: string,
): Promise<WebauthnCredentialRow | undefined> {
  return db.get<WebauthnCredentialRow>(
    `SELECT id, user_id, credential_id, public_key, counter, transports, aaguid,
            backup_eligible, backup_state, device_name, last_used_at, created_at
     FROM webauthn_credentials WHERE credential_id = ?`,
    credentialId,
  );
}

export async function listCredentialsForUser(
  db: Db,
  userId: string,
): Promise<WebauthnCredentialRow[]> {
  return db.all<WebauthnCredentialRow>(
    `SELECT id, user_id, credential_id, public_key, counter, transports, aaguid,
            backup_eligible, backup_state, device_name, last_used_at, created_at
     FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at`,
    userId,
  );
}

export async function updateCredentialCounter(
  db: Db,
  credentialId: string,
  counter: number,
): Promise<boolean> {
  const result = await db.run(
    `UPDATE webauthn_credentials SET counter = ?
     WHERE credential_id = ? AND counter < ?`,
    counter,
    credentialId,
    counter,
  );
  return result.changes === 1;
}

export async function touchCredential(
  db: Db,
  credentialId: string,
  at = now(),
): Promise<boolean> {
  const result = await db.run(
    `UPDATE webauthn_credentials SET last_used_at = ? WHERE credential_id = ?`,
    at,
    credentialId,
  );
  return result.changes === 1;
}

export async function deleteCredentialForUser(
  db: Db,
  userId: string,
  credentialId: string,
): Promise<boolean> {
  const result = await db.run(
    `DELETE FROM webauthn_credentials WHERE user_id = ? AND credential_id = ?`,
    userId,
    credentialId,
  );
  return result.changes === 1;
}

export async function deleteCredentialsForUserExcept(
  db: Db,
  userId: string,
  keepCredentialId: string,
): Promise<number> {
  const result = await db.run(
    `DELETE FROM webauthn_credentials WHERE user_id = ? AND credential_id != ?`,
    userId,
    keepCredentialId,
  );
  return result.changes;
}

export function parseTransports(row: Pick<WebauthnCredentialRow, "transports">): string[] {
  try {
    const parsed = JSON.parse(row.transports) as unknown;
    return Array.isArray(parsed)
      ? parsed.filter((v): v is string => typeof v === "string")
      : [];
  } catch {
    return [];
  }
}

// ── TOTP credentials ────────────────────────────────────────────────────────

export async function getTotpCredential(
  db: Db,
  userId: string,
): Promise<TotpCredentialRow | undefined> {
  return db.get<TotpCredentialRow>(
    `SELECT user_id, secret, confirmed_at, last_used_step, created_at
     FROM totp_credentials WHERE user_id = ?`,
    userId,
  );
}

/** Store an unconfirmed secret; false when a confirmed one must not be replaced. */
export async function upsertPendingTotpCredential(
  db: Db,
  input: { userId: string; secret: string; createdAt?: number },
): Promise<boolean> {
  const result = await db.run(
    `INSERT INTO totp_credentials (user_id, secret, created_at) VALUES (?, ?, ?)
     ON CONFLICT (user_id) DO UPDATE
       SET secret = excluded.secret, created_at = excluded.created_at
       WHERE totp_credentials.confirmed_at IS NULL`,
    input.userId,
    input.secret,
    input.createdAt ?? now(),
  );
  return result.changes === 1;
}

/** Confirm exactly the secret the code was checked against, not a newer one. */
export async function confirmTotpCredential(
  db: Db,
  userId: string,
  secret: string,
  step: number,
  at = now(),
): Promise<boolean> {
  const result = await db.run(
    `UPDATE totp_credentials SET confirmed_at = ?, last_used_step = ?
     WHERE user_id = ? AND secret = ? AND confirmed_at IS NULL`,
    at,
    step,
    userId,
    secret,
  );
  return result.changes === 1;
}

/**
 * Claim a time step; false when it (or a later one) was already used, or the
 * confirmed secret is no longer the one the code was checked against.
 */
export async function advanceTotpStep(
  db: Db,
  userId: string,
  secret: string,
  step: number,
): Promise<boolean> {
  const result = await db.run(
    `UPDATE totp_credentials SET last_used_step = ?
     WHERE user_id = ? AND secret = ? AND confirmed_at IS NOT NULL
       AND (last_used_step IS NULL OR last_used_step < ?)`,
    step,
    userId,
    secret,
    step,
  );
  return result.changes === 1;
}

export async function hasConfirmedTotpCredentials(db: Db): Promise<boolean> {
  const row = await db.get(
    `SELECT user_id FROM totp_credentials WHERE confirmed_at IS NOT NULL LIMIT 1`,
  );
  return row !== undefined;
}

/** Turn TOTP off; false when it was not on. A set-up in progress is left alone. */
export async function deleteTotpCredential(db: Db, userId: string): Promise<boolean> {
  const result = await db.run(
    `DELETE FROM totp_credentials WHERE user_id = ? AND confirmed_at IS NOT NULL`,
    userId,
  );
  return result.changes === 1;
}

// ── recovery codes ──────────────────────────────────────────────────────────

export async function insertRecoveryCodes(
  db: Db,
  userId: string,
  codes: { id: string; codeHmac: Uint8Array; createdAt?: number }[],
): Promise<void> {
  for (const code of codes) {
    await db.run(
      `INSERT INTO recovery_codes (id, user_id, code_hmac, created_at)
       VALUES (?, ?, ?, ?)`,
      code.id,
      userId,
      code.codeHmac,
      code.createdAt ?? now(),
    );
  }
}

export async function findActiveRecoveryCodeByHmac(
  db: Db,
  codeHmac: Uint8Array,
): Promise<RecoveryCodeRow | undefined> {
  return db.get<RecoveryCodeRow>(
    `SELECT id, user_id, code_hmac, consumed_at, created_at
     FROM recovery_codes WHERE code_hmac = ? AND consumed_at IS NULL LIMIT 1`,
    codeHmac,
  );
}

export async function consumeRecoveryCode(db: Db, id: string, at = now()): Promise<boolean> {
  const result = await db.run(
    `UPDATE recovery_codes SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL`,
    at,
    id,
  );
  return result.changes === 1;
}

export async function consumeActiveRecoveryCodesForUser(
  db: Db,
  userId: string,
  at = now(),
): Promise<number> {
  const result = await db.run(
    `UPDATE recovery_codes SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL`,
    at,
    userId,
  );
  return result.changes;
}

export async function countActiveRecoveryCodesForUser(db: Db, userId: string): Promise<number> {
  return (await db.get<{ count: number }>(
    `SELECT CAST(count(*) AS integer) AS count
     FROM recovery_codes WHERE user_id = ? AND consumed_at IS NULL`,
    userId,
  ))?.count ?? 0;
}

// ── registration invites ────────────────────────────────────────────────────

export async function insertRegistrationInvite(
  db: Db,
  input: {
    id: string;
    tokenHash: Uint8Array;
    label?: string | null;
    createdAt?: number;
    expiresAt: number;
  },
): Promise<void> {
  await db.run(
    `INSERT INTO registration_invites (
       id, token_hash, label, created_at, expires_at
     ) VALUES (?, ?, ?, ?, ?)`,
    input.id,
    input.tokenHash,
    input.label ?? null,
    input.createdAt ?? now(),
    input.expiresAt,
  );
}

export async function getRegistrationInviteById(
  db: Db,
  id: string,
): Promise<RegistrationInviteRow | undefined> {
  return db.get<RegistrationInviteRow>(
    `SELECT id, token_hash, label, created_at, expires_at, consumed_at, consumed_by_user_id
     FROM registration_invites WHERE id = ?`,
    id,
  );
}

export async function findActiveRegistrationInviteByTokenHash(
  db: Db,
  tokenHash: Uint8Array,
  at = now(),
): Promise<RegistrationInviteRow | undefined> {
  return db.get<RegistrationInviteRow>(
    `SELECT id, token_hash, label, created_at, expires_at, consumed_at, consumed_by_user_id
     FROM registration_invites
     WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?`,
    tokenHash,
    at,
  );
}

export async function listRegistrationInvites(
  db: Db,
  at = now(),
  limit = 100,
): Promise<RegistrationInviteRow[]> {
  const recentAfter = at - 7 * 24 * 60 * 60 * 1000;
  return db.all<RegistrationInviteRow>(
    `SELECT id, token_hash, label, created_at, expires_at, consumed_at, consumed_by_user_id
     FROM registration_invites
     WHERE (consumed_at IS NULL AND expires_at > ?) OR created_at > ?
     ORDER BY created_at DESC
     LIMIT ?`,
    at,
    recentAfter,
    Math.max(1, Math.min(500, Math.floor(limit))),
  );
}

export async function consumeRegistrationInvite(
  db: Db,
  id: string,
  userId: string,
  at = now(),
): Promise<boolean> {
  const result = await db.run(
    `UPDATE registration_invites
     SET consumed_at = ?, consumed_by_user_id = ?
     WHERE id = ? AND consumed_at IS NULL AND expires_at > ?`,
    at,
    userId,
    id,
    at,
  );
  return result.changes === 1;
}

export async function deleteRegistrationInvite(db: Db, id: string): Promise<boolean> {
  const result = await db.run(
    `DELETE FROM registration_invites WHERE id = ? AND consumed_at IS NULL`,
    id,
  );
  return result.changes === 1;
}

// ── auth requests and authorization codes ───────────────────────────────────

export async function insertAuthRequest(
  db: Db,
  input: {
    id: string;
    userId?: string | null;
    kind: string;
    challenge: Uint8Array;
    origin: string;
    sessionBinding?: string | null;
    context?: Record<string, unknown>;
    status?: string;
    expiresAt: number;
    createdAt?: number;
  },
): Promise<void> {
  await db.run(
    `INSERT INTO auth_requests (
       id, user_id, kind, challenge, origin, session_binding, context, status, expires_at, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    input.id,
    input.userId ?? null,
    input.kind,
    input.challenge,
    input.origin,
    input.sessionBinding ?? null,
    JSON.stringify(input.context ?? {}),
    input.status ?? "pending",
    input.expiresAt,
    input.createdAt ?? now(),
  );
}

export async function getAuthRequest(db: Db, id: string): Promise<AuthRequestRow | undefined> {
  return db.get<AuthRequestRow>(
    `SELECT id, user_id, kind, challenge, origin, session_binding, context, status, expires_at, created_at
     FROM auth_requests WHERE id = ?`,
    id,
  );
}

export async function setAuthRequestStatus(
  db: Db,
  id: string,
  status: string,
  expectedStatus: string,
): Promise<boolean> {
  const result = await db.run(
    `UPDATE auth_requests SET status = ? WHERE id = ? AND status = ?`,
    status,
    id,
    expectedStatus,
  );
  return result.changes === 1;
}

export async function setAuthRequestUser(db: Db, id: string, userId: string): Promise<boolean> {
  const result = await db.run(`UPDATE auth_requests SET user_id = ? WHERE id = ?`, userId, id);
  return result.changes === 1;
}

export async function updateAuthRequest(
  db: Db,
  id: string,
  input: {
    userId?: string | null;
    challenge?: Uint8Array;
    sessionBinding?: string | null;
    expectedSessionBinding?: string | null;
    context?: Record<string, unknown>;
  },
): Promise<boolean> {
  const sets: string[] = [];
  const params: (string | Uint8Array | null)[] = [];
  if (input.userId !== undefined) {
    sets.push("user_id = ?");
    params.push(input.userId);
  }
  if (input.challenge !== undefined) {
    sets.push("challenge = ?");
    params.push(input.challenge);
  }
  if (input.sessionBinding !== undefined) {
    sets.push("session_binding = ?");
    params.push(input.sessionBinding);
  }
  if (input.context !== undefined) {
    sets.push("context = ?");
    params.push(JSON.stringify(input.context));
  }
  if (sets.length === 0) return true;
  let where = "id = ? AND status = 'pending'";
  params.push(id);
  if (input.expectedSessionBinding !== undefined) {
    if (input.expectedSessionBinding === null) {
      where += " AND session_binding IS NULL";
    } else {
      where += " AND session_binding = ?";
      params.push(input.expectedSessionBinding);
    }
  }
  const result = await db.run(
    `UPDATE auth_requests SET ${sets.join(", ")} WHERE ${where}`,
    ...params,
  );
  return result.changes === 1;
}

export async function insertAuthorizationCode(
  db: Db,
  input: {
    id: string;
    authRequestId: string;
    codeHash: Uint8Array;
    expiresAt: number;
    createdAt?: number;
  },
): Promise<void> {
  await db.run(
    `INSERT INTO authorization_codes (id, auth_request_id, code_hash, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?)`,
    input.id,
    input.authRequestId,
    input.codeHash,
    input.expiresAt,
    input.createdAt ?? now(),
  );
}

export async function getAuthorizationCodeByHash(
  db: Db,
  codeHash: Uint8Array,
): Promise<AuthorizationCodeRow | undefined> {
  return db.get<AuthorizationCodeRow>(
    `SELECT id, auth_request_id, code_hash, expires_at, consumed_at, created_at
     FROM authorization_codes WHERE code_hash = ?`,
    codeHash,
  );
}

export async function consumeAuthorizationCode(db: Db, id: string, at = now()): Promise<boolean> {
  const result = await db.run(
    `UPDATE authorization_codes SET consumed_at = ?
     WHERE id = ? AND consumed_at IS NULL AND expires_at > ?`,
    at,
    id,
    at,
  );
  return result.changes === 1;
}

/**
 * End what earlier sign-ins gave out or began: account tokens, unused codes,
 * half-finished sign-ins and passkey additions. For when a way to sign in is
 * replaced or removed. Returns the new account token epoch. `exceptRequestId` is
 * the request that is doing this.
 */
export async function endSignInsForUser(
  db: Db,
  userId: string,
  options: { exceptRequestId?: string; at?: number } = {},
): Promise<number> {
  const at = options.at ?? now();
  const user = await db.get<{ account_token_epoch: number }>(
    `UPDATE users SET account_token_epoch = account_token_epoch + 1 WHERE id = ?
     RETURNING account_token_epoch`,
    userId,
  );
  if (!user) throw new Error("user not found");
  await db.run(
    `UPDATE authorization_codes SET consumed_at = ?
     WHERE consumed_at IS NULL
       AND auth_request_id IN (SELECT id FROM auth_requests WHERE user_id = ?)`,
    at,
    userId,
  );
  const except = options.exceptRequestId;
  await db.run(
    `UPDATE auth_requests SET status = 'expired'
     WHERE user_id = ? AND status IN ('pending', 'approved')${except ? " AND id <> ?" : ""}`,
    userId,
    ...(except ? [except] : []),
  );
  return user.account_token_epoch;
}

/**
 * {@link endSignInsForUser}, plus emailed codes and unconfirmed TOTP: nothing anyone
 * started for this account may still work.
 */
export async function revokePendingAuthStateForUser(
  db: Db,
  userId: string,
  options: { exceptRequestId?: string; at?: number } = {},
): Promise<void> {
  const at = options.at ?? now();
  await endSignInsForUser(db, userId, { ...options, at });
  await db.run(
    `UPDATE email_verifications SET consumed_at = ?
     WHERE user_id = ? AND consumed_at IS NULL`,
    at,
    userId,
  );
  await db.run(
    `DELETE FROM totp_credentials WHERE user_id = ? AND confirmed_at IS NULL`,
    userId,
  );
}

export async function insertAssertion(
  db: Db,
  input: { id: string; authRequestId: string; jti: string; issuedAt?: number },
): Promise<void> {
  await db.run(
    `INSERT INTO assertions (id, auth_request_id, jti, issued_at) VALUES (?, ?, ?, ?)`,
    input.id,
    input.authRequestId,
    input.jti,
    input.issuedAt ?? now(),
  );
}

// ── JWKS keys ───────────────────────────────────────────────────────────────

export async function insertJwksKey(
  db: Db,
  input: {
    id: string;
    kid: string;
    privateJwk: string;
    publicJwk: string;
    status?: string;
    createdAt?: number;
  },
): Promise<void> {
  await db.run(
    `INSERT INTO jwks_keys (id, kid, private_jwk, public_jwk, status, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
    input.id,
    input.kid,
    input.privateJwk,
    input.publicJwk,
    input.status ?? "active",
    input.createdAt ?? now(),
  );
}

export async function getActiveJwksKey(db: Db): Promise<JwksKeyRow | undefined> {
  return db.get<JwksKeyRow>(
    `SELECT id, kid, private_jwk, public_jwk, status, created_at
     FROM jwks_keys WHERE status = 'active' ORDER BY created_at DESC LIMIT 1`,
  );
}

export async function listPublicJwksKeyRows(db: Db): Promise<JwksKeyRow[]> {
  return db.all<JwksKeyRow>(
    `SELECT id, kid, private_jwk, public_jwk, status, created_at
     FROM jwks_keys WHERE status IN ('active', 'verifying') ORDER BY created_at DESC`,
  );
}

export async function listAllJwksKeyRows(db: Db): Promise<JwksKeyRow[]> {
  return db.all<JwksKeyRow>(
    `SELECT id, kid, private_jwk, public_jwk, status, created_at
     FROM jwks_keys ORDER BY created_at DESC`,
  );
}

export async function getJwksKeyByKid(db: Db, kid: string): Promise<JwksKeyRow | undefined> {
  return db.get<JwksKeyRow>(
    `SELECT id, kid, private_jwk, public_jwk, status, created_at
     FROM jwks_keys WHERE kid = ?`,
    kid,
  );
}

export async function demoteActiveJwksKeysToVerifying(db: Db): Promise<string[]> {
  const rows = await db.all<{ kid: string }>(
    `SELECT kid FROM jwks_keys WHERE status = 'active' ORDER BY created_at DESC`,
  );
  if (rows.length === 0) return [];
  await db.run(`UPDATE jwks_keys SET status = 'verifying' WHERE status = 'active'`);
  return rows.map((row) => row.kid);
}

export async function deleteNonActiveJwksKey(db: Db, kid: string): Promise<boolean> {
  const result = await db.run(
    `DELETE FROM jwks_keys WHERE kid = ? AND status != 'active'`,
    kid,
  );
  return result.changes === 1;
}

// ── email verification, reset, and passwordless-login challenges ───────────

export async function insertEmailVerification(
  db: Db,
  input: {
    id: string;
    userId?: string | null;
    email: string;
    purpose: string;
    tokenHash: Uint8Array;
    expiresAt: number;
    createdAt?: number;
  },
): Promise<void> {
  await db.run(
    `INSERT INTO email_verifications (
       id, user_id, email, purpose, token_hash, expires_at, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    input.id,
    input.userId ?? null,
    input.email,
    input.purpose,
    input.tokenHash,
    input.expiresAt,
    input.createdAt ?? now(),
  );
}

export async function findActiveEmailVerificationByTokenHash(
  db: Db,
  tokenHash: Uint8Array,
  at = now(),
  purpose?: string,
): Promise<EmailVerificationRow | undefined> {
  if (purpose !== undefined) {
    return db.get<EmailVerificationRow>(
      `SELECT id, user_id, email, purpose, token_hash, expires_at, consumed_at, created_at
       FROM email_verifications
       WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ? AND purpose = ?`,
      tokenHash,
      at,
      purpose,
    );
  }
  return db.get<EmailVerificationRow>(
    `SELECT id, user_id, email, purpose, token_hash, expires_at, consumed_at, created_at
     FROM email_verifications
     WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?`,
    tokenHash,
    at,
  );
}

export async function consumeEmailVerification(db: Db, id: string, at = now()): Promise<boolean> {
  const result = await db.run(
    `UPDATE email_verifications SET consumed_at = ?
     WHERE id = ? AND consumed_at IS NULL AND expires_at > ?`,
    at,
    id,
    at,
  );
  return result.changes === 1;
}

export async function consumeEmailVerificationForPurpose(
  db: Db,
  id: string,
  purpose: string,
  at = now(),
): Promise<boolean> {
  const result = await db.run(
    `UPDATE email_verifications SET consumed_at = ?
     WHERE id = ? AND purpose = ? AND consumed_at IS NULL AND expires_at > ?`,
    at,
    id,
    purpose,
    at,
  );
  return result.changes === 1;
}

export async function consumeEmailVerificationByTokenHash(
  db: Db,
  tokenHash: Uint8Array,
  purpose: string,
  at = now(),
): Promise<EmailVerificationRow | undefined> {
  const row = await findActiveEmailVerificationByTokenHash(db, tokenHash, at, purpose);
  if (!row) return undefined;
  if (!(await consumeEmailVerificationForPurpose(db, row.id, purpose, at))) return undefined;
  return row;
}

export async function invalidateActiveEmailVerificationsForUserAndPurpose(
  db: Db,
  userId: string,
  purpose: string,
  at = now(),
): Promise<number> {
  const result = await db.run(
    `UPDATE email_verifications SET consumed_at = ?
     WHERE user_id = ? AND purpose = ? AND consumed_at IS NULL`,
    at,
    userId,
    purpose,
  );
  return Number(result.changes);
}

export async function insertPowChallenge(
  db: Db,
  input: {
    id: string;
    challenge: string;
    difficulty: number;
    expiresAt: number;
    createdAt?: number;
  },
): Promise<void> {
  await db.run(
    `INSERT INTO pow_challenges (id, challenge, difficulty, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?)`,
    input.id,
    input.challenge,
    input.difficulty,
    input.expiresAt,
    input.createdAt ?? now(),
  );
}

export async function getPowChallenge(db: Db, id: string): Promise<PowChallengeRow | undefined> {
  return db.get<PowChallengeRow>(
    `SELECT id, challenge, difficulty, expires_at, consumed_at, created_at
     FROM pow_challenges WHERE id = ?`,
    id,
  );
}

/** Atomically mark a PoW challenge consumed exactly once; races lose. */
export async function consumePowChallenge(db: Db, id: string, at = now()): Promise<boolean> {
  const result = await db.run(
    `UPDATE pow_challenges SET consumed_at = ?
     WHERE id = ? AND consumed_at IS NULL`,
    at,
    id,
  );
  return result.changes === 1;
}

// ── keyset-paginated management queries ─────────────────────────────────────

/** Typed error thrown when a management query uses a non-allowlisted or malformed parameter. */
export class InvalidQueryError extends Error {
  readonly code = "invalid_query";

  constructor(message: string) {
    super(message);
    this.name = "InvalidQueryError";
  }
}

export interface KeysetPage<Row> {
  rows: Row[];
  nextCursor: string | null;
}

export type UserQuerySort = "created_at" | "username" | "email";
export type RbacQuerySort = "name" | "created_at";
export type RegistrationInviteQuerySort = "created_at" | "expires_at";
export type RegistrationInviteStatusFilter = "active" | "expired" | "consumed";
export type ApiKeyQuerySort = "created_at" | "expires_at";
export type ApiKeyStatusFilter = "active" | "expired" | "revoked";

export interface UserQueryOptions {
  limit?: number | undefined;
  cursor?: string | undefined;
  sort?: UserQuerySort | undefined;
  order?: KeysetSortOrder | undefined;
  status?: string | undefined;
  kind?: string | undefined;
  q?: string | undefined;
}

export interface ApiKeyQueryOptions {
  limit?: number | undefined;
  cursor?: string | undefined;
  sort?: ApiKeyQuerySort | undefined;
  order?: KeysetSortOrder | undefined;
  userId?: string | undefined;
  status?: ApiKeyStatusFilter | undefined;
  audience?: string | undefined;
  origin?: "operator" | "self_service" | undefined;
  signingKid?: string | undefined;
  expiringWithinSeconds?: number | undefined;
}

export interface RevokedUserApiKeyRow {
  id: string;
  audience: string;
  expires_at: number;
}

export interface RevokedApiKeyQueryOptions {
  limit?: number | undefined;
  cursor?: string | undefined;
  order?: KeysetSortOrder | undefined;
  since?: number | undefined;
  audience?: string | undefined;
}

export interface RevokedApiKeyRow {
  id: string;
  audience: string;
  expires_at: number;
  revoked_at: number;
}

export interface RbacQueryOptions {
  limit?: number | undefined;
  cursor?: string | undefined;
  sort?: RbacQuerySort | undefined;
  order?: KeysetSortOrder | undefined;
  q?: string | undefined;
}

export interface RegistrationInviteQueryOptions {
  limit?: number | undefined;
  cursor?: string | undefined;
  sort?: RegistrationInviteQuerySort | undefined;
  order?: KeysetSortOrder | undefined;
  status?: RegistrationInviteStatusFilter | undefined;
}

export interface AuditQueryOptions {
  limit?: number | undefined;
  cursor?: string | undefined;
  order?: KeysetSortOrder | undefined;
  action?: string | undefined;
  actor?: string | undefined;
  target?: string | undefined;
  from?: number | undefined;
  to?: number | undefined;
}

export interface FailedWebhookQueryOptions {
  limit?: number | undefined;
  cursor?: string | undefined;
  order?: KeysetSortOrder | undefined;
}

export type FailedWebhookRow = Pick<
  OutboxRow,
  "id" | "kind" | "payload" | "attempts" | "expires_at"
>;

export interface UserQueryRow extends Omit<UserRow, "account_token_epoch"> {
  passkeyCount: number;
  hasPassword: boolean;
  totpEnabled: boolean;
  apiKeyCount: number;
}

export type RegistrationInviteQueryRow = Pick<
  RegistrationInviteRow,
  "id" | "label" | "created_at" | "expires_at" | "consumed_at" | "consumed_by_user_id"
>;

interface SortSpec {
  expression: string;
  type: "text" | "number";
  nullableText?: boolean;
}

interface KeysetOptions<Sort extends string> {
  limit?: number | undefined;
  cursor?: string | undefined;
  sort?: Sort | undefined;
  order?: KeysetSortOrder | undefined;
}

interface PreparedKeyset<Sort extends string> {
  limit: number;
  sort: Sort;
  order: KeysetSortOrder;
  selectSql: string;
  conditionSql: string | null;
  params: SqlValue[];
  orderBySql: string;
}

const DEFAULT_PAGE_LIMIT = 100;
const MAX_PAGE_LIMIT = 500;

function normalizeLimit(limit: number | undefined): number {
  if (limit === undefined) return DEFAULT_PAGE_LIMIT;
  if (
    typeof limit !== "number" ||
    !Number.isSafeInteger(limit) ||
    limit < 1 ||
    limit > MAX_PAGE_LIMIT
  ) {
    throw new InvalidQueryError(`limit must be an integer between 1 and ${MAX_PAGE_LIMIT}`);
  }
  return limit;
}

function normalizeOrder(
  order: KeysetSortOrder | undefined,
  fallback: KeysetSortOrder,
): KeysetSortOrder {
  const candidate = order ?? fallback;
  if (candidate !== "asc" && candidate !== "desc") {
    throw new InvalidQueryError("order must be asc or desc");
  }
  return candidate;
}

function normalizeSort<Sort extends string>(
  sort: Sort | undefined,
  specs: Record<Sort, SortSpec>,
  fallback: Sort,
): Sort {
  const candidate = sort ?? fallback;
  if (typeof candidate !== "string" || !Object.hasOwn(specs, candidate)) {
    throw new InvalidQueryError("sort is not allowlisted for this resource");
  }
  return candidate;
}

function normalizeOptionalString(
  value: string | undefined,
  name: string,
  maxLength: number,
): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || value.length === 0 || value.length > maxLength) {
    throw new InvalidQueryError(`${name} must be a non-empty string of at most ${maxLength} characters`);
  }
  return value;
}

function normalizeOptionalTimestamp(value: number | undefined, name: string): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new InvalidQueryError(`${name} must be a non-negative epoch-millisecond integer`);
  }
  return value;
}

function sortKeyExpression(spec: SortSpec): string {
  return spec.nullableText ? `COALESCE(${spec.expression}, '')` : spec.expression;
}

function prepareKeyset<Sort extends string>(
  options: KeysetOptions<Sort>,
  specs: Record<Sort, SortSpec>,
  defaults: { sort: Sort; order: KeysetSortOrder },
  idExpression: string,
): PreparedKeyset<Sort> {
  const limit = normalizeLimit(options.limit);
  const sort = normalizeSort(options.sort, specs, defaults.sort);
  const order = normalizeOrder(options.order, defaults.order);
  const spec = specs[sort];
  const keyExpression = sortKeyExpression(spec);
  const direction = order === "asc" ? "ASC" : "DESC";
  const comparison = order === "asc" ? ">" : "<";
  const params: SqlValue[] = [];
  let conditionSql: string | null = null;

  if (options.cursor !== undefined) {
    if (typeof options.cursor !== "string") throw new InvalidCursorError();
    const cursor = decodeCursor(options.cursor, { sort, order });
    const validValue = spec.type === "number"
      ? typeof cursor.value === "number" && Number.isFinite(cursor.value)
      : typeof cursor.value === "string";
    if (!validValue) {
      throw new InvalidCursorError("keyset cursor value does not match the requested sort");
    }
    conditionSql = `(${keyExpression} ${comparison} ? OR (${keyExpression} = ? AND ${idExpression} ${comparison} ?))`;
    params.push(cursor.value, cursor.value, cursor.id);
  }

  return {
    limit,
    sort,
    order,
    selectSql: `, ${keyExpression} AS "__sortKey"`,
    conditionSql,
    params,
    orderBySql: `${keyExpression} ${direction}, ${idExpression} ${direction}`,
  };
}

function normalizeSortKey(value: unknown): string | number {
  if (typeof value === "string") return value;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "bigint") {
    const asNumber = Number(value);
    if (Number.isSafeInteger(asNumber)) return asNumber;
  }
  throw new InvalidQueryError("database returned an invalid keyset sort value");
}

type SortKeyedRow = { id: string; __sortKey: unknown };
type WithoutSortKey<Row> = Omit<Row, "__sortKey">;

function finalizeKeysetPage<Row extends SortKeyedRow>(
  rows: Row[],
  limit: number,
  sort: string,
  order: KeysetSortOrder,
): KeysetPage<WithoutSortKey<Row>> {
  const pageRows = rows.slice(0, limit);
  let nextCursor: string | null = null;
  if (rows.length > limit && pageRows.length > 0) {
    const last = pageRows[pageRows.length - 1]!;
    nextCursor = encodeCursor({
      sort,
      order,
      value: normalizeSortKey(last.__sortKey),
      id: last.id,
    });
  }
  const cleanRows = pageRows.map((row) => {
    const copy = { ...row } as Record<string, unknown>;
    delete copy.__sortKey;
    return copy as WithoutSortKey<Row>;
  });
  return { rows: cleanRows, nextCursor };
}

function whereClause(conditions: string[]): string {
  return conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
}

function containsPattern(value: string): string {
  return `%${value.toLowerCase().replace(/[!%_]/g, (char) => `!${char}`)}%`;
}

function addContainsFilter(
  conditions: string[],
  params: SqlValue[],
  expressions: string[],
  q: string,
): void {
  const pattern = containsPattern(q);
  conditions.push(
    `(${expressions.map((expression) => `LOWER(COALESCE(${expression}, '')) LIKE ? ESCAPE '!'`).join(" OR ")})`,
  );
  expressions.forEach(() => params.push(pattern));
}

const USER_SORT_SPECS: Record<UserQuerySort, SortSpec> = {
  created_at: { expression: "u.created_at", type: "number" },
  username: { expression: "u.username", type: "text", nullableText: true },
  email: { expression: "u.email", type: "text", nullableText: true },
};

interface UserQuerySqlRow extends Omit<UserRow, "account_token_epoch"> {
  passkey_count: number | bigint;
  has_password: number | boolean;
  totp_enabled: number | boolean;
  api_key_count: number | bigint;
  __sortKey: unknown;
}

/**
 * Safe user inventory page. Password hashes are never selected; hasPassword is
 * derived from the existence of the at-most-one password credential row.
 */
export async function queryUsers(
  db: Db,
  options: UserQueryOptions = {},
): Promise<KeysetPage<UserQueryRow>> {
  const keyset = prepareKeyset<UserQuerySort>(
    options,
    USER_SORT_SPECS,
    { sort: "created_at", order: "asc" },
    "CAST(u.id AS text)",
  );
  const conditions: string[] = [];
  const params: SqlValue[] = [];
  const status = normalizeOptionalString(options.status, "status", 64);
  if (status !== undefined) {
    conditions.push("u.status = ?");
    params.push(status);
  }
  const kind = normalizeOptionalString(options.kind, "kind", 32);
  if (kind !== undefined) {
    if (kind !== "human" && kind !== "service") {
      throw new InvalidQueryError("kind must be human or service");
    }
    conditions.push("u.kind = ?");
    params.push(kind);
  }
  const q = normalizeOptionalString(options.q, "q", 256);
  if (q !== undefined) addContainsFilter(conditions, params, ["u.username", "u.email"], q);
  if (keyset.conditionSql) conditions.push(keyset.conditionSql);

  const at = now();
  const rows = await db.all<UserQuerySqlRow>(
    `SELECT u.id, u.username, u.pairwise_sub, u.email, u.email_verified_at, u.status, u.kind, u.created_at,
            (SELECT CAST(count(*) AS integer) FROM webauthn_credentials wc WHERE wc.user_id = u.id) AS passkey_count,
            CASE WHEN EXISTS (SELECT 1 FROM password_credentials pc WHERE pc.user_id = u.id) THEN 1 ELSE 0 END AS has_password,
            CASE WHEN EXISTS (SELECT 1 FROM totp_credentials tc WHERE tc.user_id = u.id AND tc.confirmed_at IS NOT NULL) THEN 1 ELSE 0 END AS totp_enabled,
            (SELECT CAST(count(*) AS integer) FROM api_keys ak WHERE ak.user_id = u.id AND ak.revoked_at IS NULL AND ak.expires_at > ?) AS api_key_count${keyset.selectSql}
     FROM users u
     ${whereClause([...conditions])}
     ORDER BY ${keyset.orderBySql}
     LIMIT ?`,
    at,
    ...params,
    ...keyset.params,
    keyset.limit + 1,
  );
  const page = finalizeKeysetPage(rows, keyset.limit, keyset.sort, keyset.order);
  return {
    rows: page.rows.map((row) => ({
      id: row.id,
      username: row.username,
      pairwise_sub: row.pairwise_sub,
      email: row.email,
      email_verified_at: row.email_verified_at,
      status: row.status,
      kind: row.kind,
      created_at: row.created_at,
      passkeyCount: Number(row.passkey_count),
      hasPassword: row.has_password === true || Number(row.has_password) === 1,
      totpEnabled: row.totp_enabled === true || Number(row.totp_enabled) === 1,
      apiKeyCount: Number(row.api_key_count),
    })),
    nextCursor: page.nextCursor,
  };
}

const RBAC_SORT_SPECS = (alias: string): Record<RbacQuerySort, SortSpec> => ({
  name: { expression: `${alias}.name`, type: "text" },
  created_at: { expression: `${alias}.created_at`, type: "number" },
});

interface RoleQuerySqlRow extends RoleRow {
  __sortKey: unknown;
}

export async function queryRoles(
  db: Db,
  options: RbacQueryOptions = {},
): Promise<KeysetPage<RoleRow>> {
  const keyset = prepareKeyset<RbacQuerySort>(
    options,
    RBAC_SORT_SPECS("r"),
    { sort: "name", order: "asc" },
    "CAST(r.id AS text)",
  );
  const conditions: string[] = [];
  const params: SqlValue[] = [];
  const q = normalizeOptionalString(options.q, "q", 256);
  if (q !== undefined) addContainsFilter(conditions, params, ["r.name", "r.description"], q);
  if (keyset.conditionSql) conditions.push(keyset.conditionSql);

  const rows = await db.all<RoleQuerySqlRow>(
    `SELECT r.id, r.name, r.description, r.created_at${keyset.selectSql}
     FROM roles r
     ${whereClause(conditions)}
     ORDER BY ${keyset.orderBySql}
     LIMIT ?`,
    ...params,
    ...keyset.params,
    keyset.limit + 1,
  );
  const page = finalizeKeysetPage(rows, keyset.limit, keyset.sort, keyset.order);
  return {
    rows: page.rows.map((row) => ({
      id: row.id,
      name: row.name,
      description: row.description,
      created_at: row.created_at,
    })),
    nextCursor: page.nextCursor,
  };
}

interface GroupQuerySqlRow extends GroupRow {
  __sortKey: unknown;
}

export async function queryGroups(
  db: Db,
  options: RbacQueryOptions = {},
): Promise<KeysetPage<GroupRow>> {
  const keyset = prepareKeyset<RbacQuerySort>(
    options,
    RBAC_SORT_SPECS("g"),
    { sort: "name", order: "asc" },
    "CAST(g.id AS text)",
  );
  const conditions: string[] = [];
  const params: SqlValue[] = [];
  const q = normalizeOptionalString(options.q, "q", 256);
  if (q !== undefined) addContainsFilter(conditions, params, ["g.name", "g.description"], q);
  if (keyset.conditionSql) conditions.push(keyset.conditionSql);

  const rows = await db.all<GroupQuerySqlRow>(
    `SELECT g.id, g.name, g.description, g.created_at${keyset.selectSql}
     FROM groups g
     ${whereClause(conditions)}
     ORDER BY ${keyset.orderBySql}
     LIMIT ?`,
    ...params,
    ...keyset.params,
    keyset.limit + 1,
  );
  const page = finalizeKeysetPage(rows, keyset.limit, keyset.sort, keyset.order);
  return {
    rows: page.rows.map((row) => ({
      id: row.id,
      name: row.name,
      description: row.description,
      created_at: row.created_at,
    })),
    nextCursor: page.nextCursor,
  };
}

const INVITE_SORT_SPECS: Record<RegistrationInviteQuerySort, SortSpec> = {
  created_at: { expression: "ri.created_at", type: "number" },
  expires_at: { expression: "ri.expires_at", type: "number" },
};

interface RegistrationInviteQuerySqlRow extends RegistrationInviteQueryRow {
  __sortKey: unknown;
}

/** Registration invite inventory page without raw tokens or token hashes. */
export async function queryRegistrationInvites(
  db: Db,
  options: RegistrationInviteQueryOptions = {},
): Promise<KeysetPage<RegistrationInviteQueryRow>> {
  const keyset = prepareKeyset<RegistrationInviteQuerySort>(
    options,
    INVITE_SORT_SPECS,
    { sort: "created_at", order: "desc" },
    "CAST(ri.id AS text)",
  );
  const conditions: string[] = [];
  const params: SqlValue[] = [];
  if (options.status !== undefined) {
    if (
      options.status !== "active" &&
      options.status !== "expired" &&
      options.status !== "consumed"
    ) {
      throw new InvalidQueryError("status must be active, expired, or consumed");
    }
    const at = now();
    if (options.status === "active") {
      conditions.push("ri.consumed_at IS NULL AND ri.expires_at > ?");
      params.push(at);
    } else if (options.status === "expired") {
      conditions.push("ri.consumed_at IS NULL AND ri.expires_at <= ?");
      params.push(at);
    } else {
      conditions.push("ri.consumed_at IS NOT NULL");
    }
  }
  if (keyset.conditionSql) conditions.push(keyset.conditionSql);

  const rows = await db.all<RegistrationInviteQuerySqlRow>(
    `SELECT ri.id, ri.label, ri.created_at, ri.expires_at, ri.consumed_at, ri.consumed_by_user_id${keyset.selectSql}
     FROM registration_invites ri
     ${whereClause(conditions)}
     ORDER BY ${keyset.orderBySql}
     LIMIT ?`,
    ...params,
    ...keyset.params,
    keyset.limit + 1,
  );
  const page = finalizeKeysetPage(rows, keyset.limit, keyset.sort, keyset.order);
  return {
    rows: page.rows.map((row) => ({
      id: row.id,
      label: row.label,
      created_at: row.created_at,
      expires_at: row.expires_at,
      consumed_at: row.consumed_at,
      consumed_by_user_id: row.consumed_by_user_id,
    })),
    nextCursor: page.nextCursor,
  };
}

interface AuditQuerySqlRow extends AuditEventRow {
  __sortKey: unknown;
}

/** Audit inventory page ordered by the deterministic (created_at, id) keyset. */
export async function queryAuditEvents(
  db: Db,
  options: AuditQueryOptions = {},
): Promise<KeysetPage<AuditEventRow>> {
  const keyset = prepareKeyset<"created_at">(
    { ...options, sort: "created_at" },
    { created_at: { expression: "ae.created_at", type: "number" } },
    { sort: "created_at", order: "desc" },
    "CAST(ae.id AS text)",
  );
  const conditions: string[] = [];
  const params: SqlValue[] = [];
  const action = normalizeOptionalString(options.action, "action", 128);
  if (action !== undefined) {
    conditions.push("ae.action = ?");
    params.push(action);
  }
  const actor = normalizeOptionalString(options.actor, "actor", 256);
  if (actor !== undefined) {
    conditions.push("ae.actor = ?");
    params.push(actor);
  }
  const target = normalizeOptionalString(options.target, "target", 512);
  if (target !== undefined) {
    conditions.push("ae.target = ?");
    params.push(target);
  }
  const from = normalizeOptionalTimestamp(options.from, "from");
  if (from !== undefined) {
    conditions.push("ae.created_at >= ?");
    params.push(from);
  }
  const to = normalizeOptionalTimestamp(options.to, "to");
  if (to !== undefined) {
    conditions.push("ae.created_at <= ?");
    params.push(to);
  }
  if (from !== undefined && to !== undefined && from > to) {
    throw new InvalidQueryError("from must be less than or equal to to");
  }
  if (keyset.conditionSql) conditions.push(keyset.conditionSql);

  const rows = await db.all<AuditQuerySqlRow>(
    `SELECT ae.id, ae.actor, ae.action, ae.target, ae.ip, ae.ua, ae.created_at, ae.integrity_mac, ae.integrity_key_id, ae.chain_seq, ae.prev_mac${keyset.selectSql}
     FROM audit_events ae
     ${whereClause(conditions)}
     ORDER BY ${keyset.orderBySql}
     LIMIT ?`,
    ...params,
    ...keyset.params,
    keyset.limit + 1,
  );
  const page = finalizeKeysetPage(rows, keyset.limit, keyset.sort, keyset.order);
  return {
    rows: page.rows.map((row) => ({
      id: row.id,
      actor: row.actor,
      action: row.action,
      target: row.target,
      ip: row.ip,
      ua: row.ua,
      created_at: row.created_at,
      integrity_mac: row.integrity_mac,
      integrity_key_id: row.integrity_key_id,
      chain_seq: row.chain_seq === null ? null : Number(row.chain_seq),
      prev_mac: row.prev_mac,
    })),
    nextCursor: page.nextCursor,
  };
}

// ── audit and metrics ───────────────────────────────────────────────────────

export async function insertAuditEvent(
  db: Db,
  input: {
    id: string;
    actor: string;
    action: string;
    target?: string | null;
    ip?: string | null;
    ua?: string | null;
    createdAt?: number;
    integrityMac?: string | null;
    integrityKeyId?: string | null;
    chainSeq?: number | null;
    prevMac?: string | null;
  },
): Promise<void> {
  await db.run(
    `INSERT INTO audit_events (id, actor, action, target, ip, ua, created_at, integrity_mac, integrity_key_id, chain_seq, prev_mac)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    input.id,
    input.actor,
    input.action,
    input.target ?? null,
    input.ip ?? null,
    input.ua ?? null,
    input.createdAt ?? now(),
    input.integrityMac ?? null,
    input.integrityKeyId ?? null,
    input.chainSeq ?? null,
    input.prevMac ?? null,
  );
}

function normalizeAuditChainState(row: AuditChainStateRow): AuditChainStateRow {
  return {
    id: Number(row.id),
    last_seq: Number(row.last_seq),
    last_mac: row.last_mac,
    pruned_through_seq: Number(row.pruned_through_seq),
    pruned_through_mac: row.pruned_through_mac,
    current_key_id: row.current_key_id ?? null,
    current_key_start_seq: Number(row.current_key_start_seq ?? 1),
    legacy_other_key_unchained: Number(row.legacy_other_key_unchained ?? 0),
    state_mac: row.state_mac ?? null,
  };
}

function normalizeAuditEventRow(row: AuditEventRow): AuditEventRow {
  return {
    ...row,
    created_at: Number(row.created_at),
    chain_seq: row.chain_seq === null ? null : Number(row.chain_seq),
  };
}

async function lockAuditChainStateRow(tx: Db): Promise<AuditChainStateRow | undefined> {
  const row =
    tx.dialect === "postgres"
      ? await tx.get<AuditChainStateRow>(
          `SELECT id, last_seq, last_mac, pruned_through_seq, pruned_through_mac,
                  current_key_id, current_key_start_seq, legacy_other_key_unchained, state_mac
           FROM audit_chain_state WHERE id = 1 FOR UPDATE`,
        )
      : await tx.get<AuditChainStateRow>(
          `SELECT id, last_seq, last_mac, pruned_through_seq, pruned_through_mac,
                  current_key_id, current_key_start_seq, legacy_other_key_unchained, state_mac
           FROM audit_chain_state WHERE id = 1`,
        );
  return row ? normalizeAuditChainState(row) : undefined;
}

export interface ChainedAuditEntryInput {
  id: string;
  actor: string;
  action: string;
  target?: string | null;
  ip?: string | null;
  ua?: string | null;
  createdAt: number;
}

export async function countLegacyOtherKeyUnchained(
  db: Db,
  currentKeyId: string,
): Promise<number> {
  const row = await db.get<{ count: number }>(
    `SELECT CAST(count(*) AS integer) AS count
     FROM audit_events
     WHERE chain_seq IS NULL AND integrity_key_id IS NOT NULL AND integrity_key_id <> ?`,
    currentKeyId,
  );
  return Number(row?.count ?? 0);
}

/**
 * Append a batch of hash-chained audit entries atomically under one leaf lock
 * on `audit_chain_state`, sealing the updated `state_mac` in the same step.
 */
export async function appendChainedAuditEventsBatch(
  db: Db,
  entries: ChainedAuditEntryInput[],
  callbacks: {
    keyId: string;
    signEntry: (entry: ChainedAuditEntryInput, chainSeq: number, prevMac: string) => string;
    signState: (state: AuditChainStateSignInput) => string;
  },
): Promise<void> {
  if (entries.length === 0) return;
  await withTx(db, async (tx) => {
    let state = await lockAuditChainStateRow(tx);
    if (!state) {
      const legacyOtherKey = await countLegacyOtherKeyUnchained(tx, callbacks.keyId);
      await tx.run(
        `INSERT INTO audit_chain_state (
           id, last_seq, last_mac, pruned_through_seq, pruned_through_mac,
           current_key_id, current_key_start_seq, legacy_other_key_unchained, state_mac
         ) VALUES (1, 0, NULL, 0, NULL, ?, 1, ?, NULL)
         ON CONFLICT (id) DO NOTHING`,
        callbacks.keyId,
        legacyOtherKey,
      );
      state = (await lockAuditChainStateRow(tx))!;
    }

    let lastSeq = state.last_seq;
    let prevMac = state.last_mac ?? "genesis";
    let currentKeyId = state.current_key_id;
    let currentKeyStartSeq = state.current_key_start_seq;
    if (lastSeq === 0) {
      currentKeyId = callbacks.keyId;
      currentKeyStartSeq = 1;
    } else if (currentKeyId !== callbacks.keyId) {
      currentKeyId = callbacks.keyId;
      currentKeyStartSeq = lastSeq + 1;
    }

    for (const entry of entries) {
      lastSeq += 1;
      const mac = callbacks.signEntry(entry, lastSeq, prevMac);
      await insertAuditEvent(tx, {
        ...entry,
        integrityMac: mac,
        integrityKeyId: callbacks.keyId,
        chainSeq: lastSeq,
        prevMac,
      });
      prevMac = mac;
    }

    const stateMac = callbacks.signState({
      lastSeq,
      lastMac: prevMac,
      prunedThroughSeq: state.pruned_through_seq,
      prunedThroughMac: state.pruned_through_mac,
      currentKeyId,
      currentKeyStartSeq,
      legacyOtherKeyUnchained: state.legacy_other_key_unchained,
    });
    await tx.run(
      `UPDATE audit_chain_state
       SET last_seq = ?, last_mac = ?, current_key_id = ?, current_key_start_seq = ?, state_mac = ?
       WHERE id = 1`,
      lastSeq,
      prevMac,
      currentKeyId,
      currentKeyStartSeq,
      stateMac,
    );
  });
}

/**
 * Initialize or seal rotation boundaries in `audit_chain_state` on boot.
 * Never auto-heals a non-null `state_mac` mismatch for the same key.
 */
export async function initializeOrRotateAuditChainState(
  db: Db,
  callbacks: {
    keyId: string;
    checkpointId: () => string;
    verifyEntry: (row: AuditEventRow) => boolean;
    signEntry: (entry: ChainedAuditEntryInput, chainSeq: number, prevMac: string) => string;
    signState: (state: AuditChainStateSignInput) => string;
  },
): Promise<void> {
  await withTx(db, async (tx) => {
    const state = await lockAuditChainStateRow(tx);
    if (!state) {
      const hasRows = await tx.get<{ one: number }>(`SELECT 1 AS one FROM audit_events LIMIT 1`);
      if (!hasRows) return;
      const legacyOtherKey = await countLegacyOtherKeyUnchained(tx, callbacks.keyId);
      const stateMac = callbacks.signState({
        lastSeq: 0,
        lastMac: null,
        prunedThroughSeq: 0,
        prunedThroughMac: null,
        currentKeyId: callbacks.keyId,
        currentKeyStartSeq: 1,
        legacyOtherKeyUnchained: legacyOtherKey,
      });
      await tx.run(
        `INSERT INTO audit_chain_state (
           id, last_seq, last_mac, pruned_through_seq, pruned_through_mac,
           current_key_id, current_key_start_seq, legacy_other_key_unchained, state_mac
         ) VALUES (1, 0, NULL, 0, NULL, ?, 1, ?, ?)
         ON CONFLICT (id) DO NOTHING`,
        callbacks.keyId,
        legacyOtherKey,
        stateMac,
      );
      return;
    }

    if (state.current_key_id === callbacks.keyId && state.state_mac !== null) {
      return;
    }

    const legacyOtherKey =
      state.state_mac === null
        ? await countLegacyOtherKeyUnchained(tx, callbacks.keyId)
        : state.legacy_other_key_unchained;

    if (state.state_mac === null) {
      let afterSeq = 0;
      let firstCurrentSeq: number | null = null;
      let suffixClean = true;
      for (;;) {
        const batch = await listChainedAuditEventsBatch(tx, afterSeq, Number.MAX_SAFE_INTEGER, 1000);
        if (batch.length === 0) break;
        for (const row of batch) {
          afterSeq = row.chain_seq ?? afterSeq;
          const isCurrentKey =
            row.integrity_key_id === null || row.integrity_key_id === callbacks.keyId;
          if (isCurrentKey && callbacks.verifyEntry(row)) {
            if (firstCurrentSeq === null) firstCurrentSeq = row.chain_seq;
          } else if (firstCurrentSeq !== null) {
            suffixClean = false;
          }
        }
      }

      if (state.last_seq === 0) {
        const stateMac = callbacks.signState({
          lastSeq: 0,
          lastMac: null,
          prunedThroughSeq: state.pruned_through_seq,
          prunedThroughMac: state.pruned_through_mac,
          currentKeyId: callbacks.keyId,
          currentKeyStartSeq: 1,
          legacyOtherKeyUnchained: legacyOtherKey,
        });
        await tx.run(
          `UPDATE audit_chain_state
           SET current_key_id = ?, current_key_start_seq = 1, legacy_other_key_unchained = ?, state_mac = ?
           WHERE id = 1`,
          callbacks.keyId,
          legacyOtherKey,
          stateMac,
        );
        return;
      }

      if (firstCurrentSeq !== null && suffixClean) {
        const stateMac = callbacks.signState({
          lastSeq: state.last_seq,
          lastMac: state.last_mac,
          prunedThroughSeq: state.pruned_through_seq,
          prunedThroughMac: state.pruned_through_mac,
          currentKeyId: callbacks.keyId,
          currentKeyStartSeq: firstCurrentSeq,
          legacyOtherKeyUnchained: legacyOtherKey,
        });
        await tx.run(
          `UPDATE audit_chain_state
           SET current_key_id = ?, current_key_start_seq = ?, legacy_other_key_unchained = ?, state_mac = ?
           WHERE id = 1`,
          callbacks.keyId,
          firstCurrentSeq,
          legacyOtherKey,
          stateMac,
        );
        return;
      }
    }

    // Key rotated (or unsigned chain had only other-key rows): append a signed checkpoint entry.
    const checkpointSeq = state.last_seq + 1;
    const prevMac = state.last_mac ?? "genesis";
    const entry: ChainedAuditEntryInput = {
      id: callbacks.checkpointId(),
      actor: "system",
      action: "audit.chain_key_rotated",
      target: `key:${callbacks.keyId}`,
      ip: null,
      ua: null,
      createdAt: now(),
    };
    const mac = callbacks.signEntry(entry, checkpointSeq, prevMac);
    await insertAuditEvent(tx, {
      ...entry,
      integrityMac: mac,
      integrityKeyId: callbacks.keyId,
      chainSeq: checkpointSeq,
      prevMac,
    });
    const stateMac = callbacks.signState({
      lastSeq: checkpointSeq,
      lastMac: mac,
      prunedThroughSeq: state.pruned_through_seq,
      prunedThroughMac: state.pruned_through_mac,
      currentKeyId: callbacks.keyId,
      currentKeyStartSeq: checkpointSeq,
      legacyOtherKeyUnchained: legacyOtherKey,
    });
    await tx.run(
      `UPDATE audit_chain_state
       SET last_seq = ?, last_mac = ?, current_key_id = ?, current_key_start_seq = ?,
           legacy_other_key_unchained = ?, state_mac = ?
       WHERE id = 1`,
      checkpointSeq,
      mac,
      callbacks.keyId,
      checkpointSeq,
      legacyOtherKey,
      stateMac,
    );
  });
}

export async function getAuditChainState(db: Db): Promise<AuditChainStateRow | undefined> {
  const row = await db.get<AuditChainStateRow>(
    `SELECT id, last_seq, last_mac, pruned_through_seq, pruned_through_mac,
            current_key_id, current_key_start_seq, legacy_other_key_unchained, state_mac
     FROM audit_chain_state WHERE id = 1`,
  );
  return row ? normalizeAuditChainState(row) : undefined;
}

export async function listChainedAuditEvents(db: Db): Promise<AuditEventRow[]> {
  const rows = await db.all<AuditEventRow>(
    `SELECT id, actor, action, target, ip, ua, created_at, integrity_mac, integrity_key_id, chain_seq, prev_mac
     FROM audit_events
     WHERE chain_seq IS NOT NULL
     ORDER BY chain_seq ASC`,
  );
  return rows.map(normalizeAuditEventRow);
}

export async function listChainedAuditEventsBatch(
  db: Db,
  afterSeq: number,
  maxSeq: number,
  limit: number,
): Promise<AuditEventRow[]> {
  const rows = await db.all<AuditEventRow>(
    `SELECT id, actor, action, target, ip, ua, created_at, integrity_mac, integrity_key_id, chain_seq, prev_mac
     FROM audit_events
     WHERE chain_seq IS NOT NULL AND chain_seq > ? AND chain_seq <= ?
     ORDER BY chain_seq ASC
     LIMIT ?`,
    afterSeq,
    maxSeq,
    limit,
  );
  return rows.map(normalizeAuditEventRow);
}

export async function listUnchainedAuditEventsBatch(
  db: Db,
  afterId: string | null,
  limit: number,
): Promise<AuditEventRow[]> {
  const rows =
    afterId === null
      ? await db.all<AuditEventRow>(
          `SELECT id, actor, action, target, ip, ua, created_at, integrity_mac, integrity_key_id, chain_seq, prev_mac
           FROM audit_events
           WHERE chain_seq IS NULL
           ORDER BY id ASC
           LIMIT ?`,
          limit,
        )
      : await db.all<AuditEventRow>(
          `SELECT id, actor, action, target, ip, ua, created_at, integrity_mac, integrity_key_id, chain_seq, prev_mac
           FROM audit_events
           WHERE chain_seq IS NULL AND id > ?
           ORDER BY id ASC
           LIMIT ?`,
          afterId,
          limit,
        );
  return rows.map(normalizeAuditEventRow);
}

export async function countUnchainedAuditEvents(db: Db): Promise<number> {
  const row = await db.get<{ count: number }>(
    `SELECT CAST(count(*) AS integer) AS count FROM audit_events WHERE chain_seq IS NULL`,
  );
  return Number(row?.count ?? 0);
}

export async function tableCounts(db: Db, at = now()): Promise<TableCounts> {
  const dayAgo = at - 24 * 60 * 60 * 1000;
  const one = async (sql: string, ...params: (number | string)[]) =>
    (await db.get<{ count: number }>(sql, ...params))?.count ?? 0;
  return {
    users: await one(`SELECT CAST(count(*) AS integer) AS count FROM users`),
    credentials: await one(`SELECT CAST(count(*) AS integer) AS count FROM webauthn_credentials`),
    auth_requests_24h: await one(
      `SELECT CAST(count(*) AS integer) AS count FROM auth_requests WHERE created_at > ?`,
      dayAgo,
    ),
    authorization_codes_active: await one(
      `SELECT CAST(count(*) AS integer) AS count FROM authorization_codes
       WHERE consumed_at IS NULL AND expires_at > ?`,
      at,
    ),
    assertions_24h: await one(
      `SELECT CAST(count(*) AS integer) AS count FROM assertions WHERE issued_at > ?`,
      dayAgo,
    ),
    active_jwks_keys: await one(
      `SELECT CAST(count(*) AS integer) AS count FROM jwks_keys WHERE status = 'active'`,
    ),
    email_verifications_pending: await one(
      `SELECT CAST(count(*) AS integer) AS count FROM email_verifications
       WHERE consumed_at IS NULL AND expires_at > ?`,
      at,
    ),
    api_keys_active: await one(
      `SELECT CAST(count(*) AS integer) AS count FROM api_keys
       WHERE revoked_at IS NULL AND expires_at > ? AND user_id IS NOT NULL`,
      at,
    ),
    api_keys_expiring_7d: await one(
      `SELECT CAST(count(*) AS integer) AS count FROM api_keys
       WHERE revoked_at IS NULL AND expires_at > ? AND expires_at <= ? AND user_id IS NOT NULL`,
      at,
      at + 7 * 24 * 60 * 60 * 1000,
    ),
    audit_events: await one(`SELECT CAST(count(*) AS integer) AS count FROM audit_events`),
  };
}

// ── stateless API keys (metadata only — never stores raw tokens) ────────────

export async function insertApiKey(
  db: Db,
  input: {
    id: string;
    userId: string;
    signingKid: string;
    audience: string;
    origin?: "operator" | "self_service";
    label?: string | null;
    roles?: string;
    groups?: string;
    scopes?: string;
    ext?: string;
    createdAt?: number;
    expiresAt: number;
  },
): Promise<void> {
  await db.run(
    `INSERT INTO api_keys (id, user_id, signing_kid, audience, origin, label, roles, groups, scopes, ext, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    input.id,
    input.userId,
    input.signingKid,
    input.audience,
    input.origin ?? "operator",
    input.label ?? null,
    input.roles ?? "[]",
    input.groups ?? "[]",
    input.scopes ?? "[]",
    input.ext ?? "{}",
    input.createdAt ?? now(),
    input.expiresAt,
  );
}

export async function getApiKeyById(db: Db, id: string): Promise<ApiKeyRow | undefined> {
  return db.get<ApiKeyRow>(
    `SELECT id, user_id, signing_kid, audience, origin, label, roles, groups, scopes, ext, created_at, expires_at, revoked_at
     FROM api_keys WHERE id = ?`,
    id,
  );
}

export async function listActiveApiKeysForUser(
  db: Db,
  userId: string,
  at = now(),
): Promise<ApiKeyRow[]> {
  return db.all<ApiKeyRow>(
    `SELECT id, user_id, signing_kid, audience, origin, label, roles, groups, scopes, ext, created_at, expires_at, revoked_at
     FROM api_keys
     WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?`,
    userId,
    at,
  );
}

export async function listAllActiveApiKeys(db: Db, at = now()): Promise<ApiKeyRow[]> {
  return db.all<ApiKeyRow>(
    `SELECT id, user_id, signing_kid, audience, origin, label, roles, groups, scopes, ext, created_at, expires_at, revoked_at
     FROM api_keys
     WHERE user_id IS NOT NULL AND revoked_at IS NULL AND expires_at > ?`,
    at,
  );
}

export async function revokeApiKey(db: Db, id: string, at = now()): Promise<boolean> {
  const result = await db.run(
    `UPDATE api_keys SET revoked_at = ?
     WHERE id = ? AND revoked_at IS NULL AND user_id IS NOT NULL`,
    at,
    id,
  );
  return result.changes === 1;
}

export async function revokeActiveApiKeysForUser(
  db: Db,
  userId: string,
  at = now(),
  options: { origin?: "operator" | "self_service" } = {},
): Promise<RevokedUserApiKeyRow[]> {
  const originSql = options.origin !== undefined ? " AND origin = ?" : "";
  const originParams: SqlValue[] = options.origin !== undefined ? [options.origin] : [];
  const rows = await db.all<RevokedUserApiKeyRow>(
    `SELECT id, audience, expires_at FROM api_keys
     WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?${originSql}`,
    userId,
    at,
    ...originParams,
  );
  if (rows.length > 0) {
    await db.run(
      `UPDATE api_keys SET revoked_at = ?
       WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?${originSql}`,
      at,
      userId,
      at,
      ...originParams,
    );
  }
  return rows;
}

export async function countActiveApiKeysForUser(
  db: Db,
  userId: string,
  at = now(),
): Promise<number> {
  const row = await db.get<{ count: number }>(
    `SELECT CAST(count(*) AS integer) AS count FROM api_keys
     WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?`,
    userId,
    at,
  );
  return Number(row?.count ?? 0);
}

export async function countActiveApiKeysForKid(
  db: Db,
  kid: string,
  at = now(),
): Promise<number> {
  const row = await db.get<{ count: number }>(
    `SELECT CAST(count(*) AS integer) AS count FROM api_keys
     WHERE signing_kid = ? AND revoked_at IS NULL AND expires_at > ? AND user_id IS NOT NULL`,
    kid,
    at,
  );
  return Number(row?.count ?? 0);
}

export async function countActiveApiKeysByKid(
  db: Db,
  at = now(),
): Promise<Map<string, number>> {
  const rows = await db.all<{ signing_kid: string; count: number }>(
    `SELECT signing_kid, CAST(count(*) AS integer) AS count FROM api_keys
     WHERE revoked_at IS NULL AND expires_at > ? AND user_id IS NOT NULL
     GROUP BY signing_kid`,
    at,
  );
  const map = new Map<string, number>();
  for (const row of rows) map.set(row.signing_kid, Number(row.count));
  return map;
}

const API_KEY_SORT_SPECS: Record<ApiKeyQuerySort, SortSpec> = {
  created_at: { expression: "ak.created_at", type: "number" },
  expires_at: { expression: "ak.expires_at", type: "number" },
};

interface ApiKeyQuerySqlRow extends ApiKeyRow {
  __sortKey: unknown;
}

/** Keyset-paginated API key inventory (excludes erased-user tombstones). */
export async function queryApiKeys(
  db: Db,
  options: ApiKeyQueryOptions = {},
): Promise<KeysetPage<ApiKeyRow>> {
  const keyset = prepareKeyset<ApiKeyQuerySort>(
    options,
    API_KEY_SORT_SPECS,
    { sort: "created_at", order: "desc" },
    "CAST(ak.id AS text)",
  );
  const conditions: string[] = ["ak.user_id IS NOT NULL"];
  const params: SqlValue[] = [];
  if (options.userId !== undefined) {
    conditions.push("ak.user_id = ?");
    params.push(options.userId);
  }
  const audience = normalizeOptionalString(options.audience, "audience", 256);
  if (audience !== undefined) {
    conditions.push("ak.audience = ?");
    params.push(audience);
  }
  if (options.origin !== undefined) {
    if (options.origin !== "operator" && options.origin !== "self_service") {
      throw new InvalidQueryError("origin must be operator or self_service");
    }
    conditions.push("ak.origin = ?");
    params.push(options.origin);
  }
  const signingKid = normalizeOptionalString(options.signingKid, "signing_kid", 256);
  if (signingKid !== undefined) {
    conditions.push("ak.signing_kid = ?");
    params.push(signingKid);
  }
  if (options.status !== undefined) {
    if (
      options.status !== "active" &&
      options.status !== "expired" &&
      options.status !== "revoked"
    ) {
      throw new InvalidQueryError("status must be active, expired, or revoked");
    }
    const at = now();
    if (options.status === "active") {
      conditions.push("ak.revoked_at IS NULL AND ak.expires_at > ?");
      params.push(at);
    } else if (options.status === "expired") {
      conditions.push("ak.revoked_at IS NULL AND ak.expires_at <= ?");
      params.push(at);
    } else {
      conditions.push("ak.revoked_at IS NOT NULL");
    }
  }
  if (options.expiringWithinSeconds !== undefined) {
    const at = now();
    conditions.push("ak.revoked_at IS NULL AND ak.expires_at > ? AND ak.expires_at <= ?");
    params.push(at, at + options.expiringWithinSeconds * 1000);
  }
  if (keyset.conditionSql) conditions.push(keyset.conditionSql);

  const rows = await db.all<ApiKeyQuerySqlRow>(
    `SELECT ak.id, ak.user_id, ak.signing_kid, ak.audience, ak.origin, ak.label, ak.roles, ak.groups, ak.scopes, ak.ext,
            ak.created_at, ak.expires_at, ak.revoked_at${keyset.selectSql}
     FROM api_keys ak
     ${whereClause(conditions)}
     ORDER BY ${keyset.orderBySql}
     LIMIT ?`,
    ...params,
    ...keyset.params,
    keyset.limit + 1,
  );
  return finalizeKeysetPage(rows, keyset.limit, keyset.sort, keyset.order);
}

const REVOKED_API_KEY_SORT_SPECS: Record<"revoked_at", SortSpec> = {
  revoked_at: { expression: "ak.revoked_at", type: "number" },
};

interface RevokedApiKeyQuerySqlRow extends RevokedApiKeyRow {
  __sortKey: unknown;
}

/** Keyset-paginated feed of unexpired revoked API keys (incl. suspended and erased-user tombstones). */
export async function queryRevokedActiveApiKeys(
  db: Db,
  options: RevokedApiKeyQueryOptions = {},
): Promise<KeysetPage<RevokedApiKeyRow>> {
  const keyset = prepareKeyset<"revoked_at">(
    { limit: options.limit, cursor: options.cursor, sort: "revoked_at", order: options.order },
    REVOKED_API_KEY_SORT_SPECS,
    { sort: "revoked_at", order: "desc" },
    "CAST(ak.id AS text)",
  );
  const at = now();
  const conditions: string[] = ["ak.revoked_at IS NOT NULL", "ak.expires_at > ?"];
  const params: SqlValue[] = [at];
  if (options.since !== undefined) {
    conditions.push("ak.revoked_at >= ?");
    params.push(options.since);
  }
  const audience = normalizeOptionalString(options.audience, "audience", 256);
  if (audience !== undefined) {
    conditions.push("ak.audience = ?");
    params.push(audience);
  }
  if (keyset.conditionSql) conditions.push(keyset.conditionSql);

  const rows = await db.all<RevokedApiKeyQuerySqlRow>(
    `SELECT ak.id, ak.audience, ak.expires_at, ak.revoked_at${keyset.selectSql}
     FROM api_keys ak
     ${whereClause(conditions)}
     ORDER BY ${keyset.orderBySql}
     LIMIT ?`,
    ...params,
    ...keyset.params,
    keyset.limit + 1,
  );
  return finalizeKeysetPage(rows, keyset.limit, keyset.sort, keyset.order);
}

export type { AuditEventRow };


// ── outboxes ────────────────────────────────────────────────────────────────
// Queues written in the same transaction as the change they report: sealed mail in
// `email_outbox`, security events in `webhook_outbox`.
// Workers claim rows with a lease and a per-claim token; every write that follows
// is conditional on that token, so a worker that stalled past its lease can never
// undo the work of the one that took over.

export async function enqueueEmailOutbox(
  db: Db,
  input: {
    id: string;
    userId: string | null;
    kind: string;
    payload: string;
    expiresAt: number;
    at?: number;
  },
): Promise<void> {
  const at = input.at ?? now();
  await db.run(
    `INSERT INTO email_outbox (id, user_id, kind, payload, next_attempt_at, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    input.id,
    input.userId,
    input.kind,
    input.payload,
    at,
    input.expiresAt,
    at,
  );
}

export async function enqueueWebhookOutbox(
  db: Db,
  input: { id: string; kind: string; payload: string; expiresAt: number; at?: number },
): Promise<void> {
  const at = input.at ?? now();
  await db.run(
    `INSERT INTO webhook_outbox (id, kind, payload, next_attempt_at, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
    input.id,
    input.kind,
    input.payload,
    at,
    input.expiresAt,
    at,
  );
}

/** A fixed name, never input: it goes into the SQL text. */
export type OutboxTable = "email_outbox" | "webhook_outbox";

const OUTBOX_CLAIM_COLUMNS =
  "id, kind, payload, attempts, next_attempt_at, claimed_until, claim_token, expires_at, created_at";

/**
 * Atomically pick up to `limit` due, unleased, unexpired rows and lease them to `token`.
 * One statement, so concurrent workers never take the same row; on PostgreSQL the rows are
 * picked with FOR UPDATE SKIP LOCKED so workers do not wait on each other either.
 */
export async function claimDueOutbox(
  db: Db,
  table: OutboxTable,
  input: { at: number; limit: number; leaseMs: number; token: string },
): Promise<OutboxRow[]> {
  const leaseEnd = input.at + input.leaseMs;
  if (db.dialect === "postgres") {
    return db.all<OutboxRow>(
      `WITH due AS MATERIALIZED (
         SELECT id FROM ${table}
         WHERE next_attempt_at <= ?
           AND (claimed_until IS NULL OR claimed_until <= ?)
           AND expires_at > ?
         ORDER BY next_attempt_at, id
         LIMIT ?
         FOR UPDATE SKIP LOCKED
       )
       UPDATE ${table} o
       SET claimed_until = ?, claim_token = ?, attempts = o.attempts + 1
       FROM due
       WHERE o.id = due.id
       RETURNING ${OUTBOX_CLAIM_COLUMNS.split(", ").map((c) => `o.${c}`).join(", ")}`,
      input.at,
      input.at,
      input.at,
      input.limit,
      leaseEnd,
      input.token,
    );
  }
  const rows = await db.all<OutboxRow>(
    `UPDATE ${table}
     SET claimed_until = ?, claim_token = ?, attempts = attempts + 1
     WHERE id IN (
       SELECT id FROM ${table}
       WHERE next_attempt_at <= ?
         AND (claimed_until IS NULL OR claimed_until <= ?)
         AND expires_at > ?
       ORDER BY next_attempt_at, id
       LIMIT ?
     )
     RETURNING ${OUTBOX_CLAIM_COLUMNS}`,
    leaseEnd,
    input.token,
    input.at,
    input.at,
    input.at,
    input.limit,
  );
  return rows.sort((a, b) => a.next_attempt_at - b.next_attempt_at || (a.id < b.id ? -1 : 1));
}

/** Delete a row this claim still owns. False means another worker took it over. */
export async function deleteOutbox(db: Db, table: OutboxTable, id: string, token: string): Promise<boolean> {
  return (
    (await db.run(`DELETE FROM ${table} WHERE id = ? AND claim_token = ?`, id, token))
      .changes === 1
  );
}

/**
 * Give up on a row this claim still owns but keep it: a row past its `expires_at` is never
 * claimed again. False means another worker took it over.
 */
export async function expireOutbox(
  db: Db,
  table: OutboxTable,
  id: string,
  token: string,
  at: number,
): Promise<boolean> {
  return (
    (
      await db.run(
        `UPDATE ${table}
         SET expires_at = ?, claimed_until = NULL, claim_token = NULL
         WHERE id = ? AND claim_token = ?`,
        at,
        id,
        token,
      )
    ).changes === 1
  );
}

/** Try again at `nextAttemptAt`. False means this claim was lost. */
export async function rescheduleOutbox(
  db: Db,
  table: OutboxTable,
  id: string,
  token: string,
  nextAttemptAt: number,
): Promise<boolean> {
  return (
    (
      await db.run(
        `UPDATE ${table}
         SET next_attempt_at = ?, claimed_until = NULL, claim_token = NULL
         WHERE id = ? AND claim_token = ?`,
        nextAttemptAt,
        id,
        token,
      )
    ).changes === 1
  );
}

/** Hand claimed-but-unstarted rows back at once, without counting the attempt. */
export async function releaseOutbox(db: Db, table: OutboxTable, ids: string[], token: string): Promise<number> {
  if (ids.length === 0) return 0;
  const marks = ids.map(() => "?").join(", ");
  return (
    await db.run(
      `UPDATE ${table}
       SET claimed_until = NULL, claim_token = NULL,
           attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END
       WHERE claim_token = ? AND id IN (${marks})`,
      token,
      ...ids,
    )
  ).changes;
}

/** Out of time, and no worker is still sending it. Takes the current time twice. */
const FAILED_WEBHOOK = "expires_at <= ? AND (claimed_until IS NULL OR claimed_until <= ?)";

/** Security events that could not be delivered in time, by when they failed (`expires_at`). */
export async function queryFailedWebhooks(
  db: Db,
  options: FailedWebhookQueryOptions = {},
  at = now(),
): Promise<KeysetPage<FailedWebhookRow>> {
  const keyset = prepareKeyset<"failed_at">(
    { ...options, sort: "failed_at" },
    { failed_at: { expression: "expires_at", type: "number" } },
    { sort: "failed_at", order: "desc" },
    "CAST(id AS text)",
  );
  const conditions = [FAILED_WEBHOOK];
  if (keyset.conditionSql) conditions.push(keyset.conditionSql);
  const rows = await db.all<FailedWebhookRow & { __sortKey: unknown }>(
    `SELECT id, kind, payload, attempts, expires_at${keyset.selectSql}
     FROM webhook_outbox
     ${whereClause(conditions)}
     ORDER BY ${keyset.orderBySql}
     LIMIT ?`,
    at,
    at,
    ...keyset.params,
    keyset.limit + 1,
  );
  return finalizeKeysetPage(rows, keyset.limit, keyset.sort, keyset.order);
}

export async function failedWebhookCount(db: Db, at = now()): Promise<number> {
  const row = await db.get<{ n: number | bigint }>(
    `SELECT count(*) AS n FROM webhook_outbox WHERE ${FAILED_WEBHOOK}`,
    at,
    at,
  );
  return Number(row?.n ?? 0);
}

/** Queue one failed event again, or all of them without an `id`. Returns how many. */
export async function requeueFailedWebhooks(
  db: Db,
  input: { at: number; expiresAt: number; id?: string | undefined },
): Promise<number> {
  return (
    await db.run(
      `UPDATE webhook_outbox
       SET attempts = 0, next_attempt_at = ?, expires_at = ?, claimed_until = NULL, claim_token = NULL
       WHERE ${FAILED_WEBHOOK}${input.id === undefined ? "" : " AND CAST(id AS text) = ?"}`,
      input.at,
      input.expiresAt,
      input.at,
      input.at,
      ...(input.id === undefined ? [] : [input.id]),
    )
  ).changes;
}

/** Whole-database view for metrics: rows still deliverable and the age of the oldest. */
export async function pendingOutboxStats(
  db: Db,
  table: OutboxTable,
  at = now(),
): Promise<{ pending: number; oldestAgeSeconds: number }> {
  const row = await db.get<{ pending: number | bigint; oldest: number | bigint | null }>(
    `SELECT CAST(count(*) AS integer) AS pending, min(created_at) AS oldest
     FROM ${table} WHERE expires_at > ?`,
    at,
  );
  const pending = Number(row?.pending ?? 0);
  const oldest = row?.oldest === null || row?.oldest === undefined ? null : Number(row.oldest);
  return {
    pending,
    oldestAgeSeconds: oldest === null ? 0 : Math.max(0, Math.floor((at - oldest) / 1000)),
  };
}
