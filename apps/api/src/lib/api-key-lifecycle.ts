import { signApiKeyToken, uuidv7 } from "@headless-auth/crypto";
import {
  countActiveApiKeysForUser,
  insertApiKey,
  listActiveApiKeysForUser,
  listAllActiveApiKeys,
  listEffectiveRolesForUser,
  listGroupsForUser,
  revokeActiveApiKeysForUser,
  revokeApiKey,
  type ApiKeyRow,
  type Db,
  type UserRow,
} from "@headless-auth/db";
import type { AppDeps } from "../app.js";
import { audit, type AuditMeta } from "./audit.js";
import { loadActiveSigningKeyInTx } from "./jwks.js";
import { abortTx } from "./tx.js";
import { pairwiseSubForUser } from "./user-resolution.js";

export const API_KEY_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function parseJsonStringArray(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed)
      ? parsed.filter((item): item is string => typeof item === "string")
      : [];
  } catch {
    return [];
  }
}

export function parseJsonObject(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

export function apiKeyDescriptor(deps: AppDeps, row: ApiKeyRow, at = Date.now()) {
  const status =
    row.revoked_at !== null
      ? ("revoked" as const)
      : row.expires_at <= at
        ? ("expired" as const)
        : ("active" as const);
  return {
    id: row.id,
    sub: pairwiseSubForUser(deps, row.user_id!),
    audience: row.audience,
    origin: row.origin,
    signingKid: row.signing_kid,
    label: row.label,
    roles: parseJsonStringArray(row.roles),
    groups: parseJsonStringArray(row.groups),
    scopes: parseJsonStringArray(row.scopes),
    ext: parseJsonObject(row.ext),
    status,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
  };
}

export interface MintApiKeyInTxInput {
  user: UserRow;
  audience: string;
  origin?: "operator" | "self_service" | undefined;
  label?: string | null | undefined;
  roles?: string[] | undefined;
  groups?: string[] | undefined;
  inheritRoles?: boolean | undefined;
  inheritGroups?: boolean | undefined;
  scopes?: string[] | undefined;
  ext?: Record<string, unknown> | undefined;
  ttlSeconds: number;
  actor: string;
  meta: AuditMeta;
  /** Skip cap check when an existing active key for the user was revoked in the same tx. */
  skipCapCheck?: boolean | undefined;
}

/**
 * Shared transactional API key minting used by operator mint, rotation, and
 * human self-service mint. Defaults to least privilege (no roles, no groups)
 * unless explicit subsets or `inheritRoles`/`inheritGroups` are supplied.
 */
export async function mintApiKeyInTx(deps: AppDeps, tx: Db, input: MintApiKeyInTxInput) {
  const createdAt = Date.now();
  if (
    !input.skipCapCheck &&
    (await countActiveApiKeysForUser(tx, input.user.id, createdAt)) >= deps.env.API_KEY_MAX_PER_USER
  ) {
    abortTx("api_key_limit_reached");
  }

  const effectiveRoles = await listEffectiveRolesForUser(tx, input.user.id);
  const userGroups = await listGroupsForUser(tx, input.user.id);

  let mintedRoles: string[] = [];
  if (input.roles !== undefined) {
    const requested = [...new Set(input.roles)].sort();
    const effectiveSet = new Set(effectiveRoles);
    if (requested.some((role) => !effectiveSet.has(role))) {
      abortTx("role_not_assigned");
    }
    mintedRoles = requested;
  } else if (input.inheritRoles === true) {
    mintedRoles = effectiveRoles;
  }

  let mintedGroups: string[] = [];
  if (input.groups !== undefined) {
    const requested = [...new Set(input.groups)].sort();
    const groupSet = new Set(userGroups);
    if (requested.some((group) => !groupSet.has(group))) {
      abortTx("group_not_assigned");
    }
    mintedGroups = requested;
  } else if (input.inheritGroups === true) {
    mintedGroups = userGroups;
  }

  const scopes = [...new Set(input.scopes ?? [])].sort();
  const signingKey = await loadActiveSigningKeyInTx(tx, deps.env.JWKS_ENCRYPTION_KEY);
  if (!signingKey) abortTx("no_signing_key");

  const expiresAtSec = Math.floor(createdAt / 1000) + input.ttlSeconds;
  const expiresAt = expiresAtSec * 1000;
  const id = uuidv7();
  const sub = pairwiseSubForUser(deps, input.user.id);

  const token = await signApiKeyToken(signingKey, {
    iss: deps.env.API_ORIGIN,
    aud: input.audience,
    sub,
    jti: id,
    preferredUsername: input.user.username ?? undefined,
    roles: mintedRoles,
    groups: mintedGroups,
    scope: scopes.length > 0 ? scopes.join(" ") : undefined,
    ext: input.ext,
    expiresAt: expiresAtSec,
  });

  const origin = input.origin ?? "operator";
  await insertApiKey(tx, {
    id,
    userId: input.user.id,
    signingKid: signingKey.kid,
    audience: input.audience,
    origin,
    label: input.label ?? null,
    roles: JSON.stringify(mintedRoles),
    groups: JSON.stringify(mintedGroups),
    scopes: JSON.stringify(scopes),
    ext: JSON.stringify(input.ext ?? {}),
    createdAt,
    expiresAt,
  });
  await audit(tx, "api_key.created", `user:${sub} key:${id}`, input.actor, input.meta);
  await deps.eventOutbox!.enqueue(tx, {
    type: "api_key.created",
    sub,
    actor: input.actor,
    data: { keyId: id, audience: input.audience, expiresAt },
  });

  return {
    descriptor: {
      id,
      sub,
      audience: input.audience,
      origin,
      signingKid: signingKey.kid,
      label: input.label ?? null,
      roles: mintedRoles,
      groups: mintedGroups,
      scopes,
      ext: input.ext ?? {},
      status: "active" as const,
      createdAt,
      expiresAt,
      revokedAt: null,
    },
    token,
  };
}

/**
 * Surgically revoke active API keys owned by `userId` whose snapshotted `roles`
 * or `groups` contain anything the user no longer holds. Unaffected keys stay active.
 */
export async function revokeApiKeysViolatingUserRbac(
  deps: AppDeps,
  tx: Db,
  userId: string,
  sub: string,
  actor: string,
  meta: AuditMeta,
): Promise<number> {
  const at = Date.now();
  const keys = await listActiveApiKeysForUser(tx, userId, at);
  if (keys.length === 0) return 0;

  const effectiveRoles = new Set(await listEffectiveRolesForUser(tx, userId));
  const userGroups = new Set(await listGroupsForUser(tx, userId));
  let revoked = 0;

  for (const key of keys) {
    const keyRoles = parseJsonStringArray(key.roles);
    const keyGroups = parseJsonStringArray(key.groups);
    const violates =
      keyRoles.some((role) => !effectiveRoles.has(role)) ||
      keyGroups.some((group) => !userGroups.has(group));
    if (!violates) continue;
    if (!(await revokeApiKey(tx, key.id, at))) continue;
    revoked += 1;
    await audit(tx, "api_key.revoked", `user:${sub} key:${key.id}`, actor, meta);
    await deps.eventOutbox!.enqueue(tx, {
      type: "api_key.revoked",
      sub,
      actor,
      data: {
        keyId: key.id,
        audience: key.audience,
        expiresAt: key.expires_at,
        reason: "rbac_changed",
      },
    });
  }
  return revoked;
}

/** Revoke every active API key whose snapshotted `roles` included the deleted role. */
export async function revokeApiKeysForDeletedRole(
  deps: AppDeps,
  tx: Db,
  roleName: string,
  actor: string,
  meta: AuditMeta,
): Promise<number> {
  const at = Date.now();
  const keys = await listAllActiveApiKeys(tx, at);
  let revoked = 0;
  for (const key of keys) {
    if (!key.user_id) continue;
    if (!parseJsonStringArray(key.roles).includes(roleName)) continue;
    if (!(await revokeApiKey(tx, key.id, at))) continue;
    revoked += 1;
    const sub = pairwiseSubForUser(deps, key.user_id);
    await audit(tx, "api_key.revoked", `user:${sub} key:${key.id}`, actor, meta);
    await deps.eventOutbox!.enqueue(tx, {
      type: "api_key.revoked",
      sub,
      actor,
      data: {
        keyId: key.id,
        audience: key.audience,
        expiresAt: key.expires_at,
        reason: "rbac_changed",
      },
    });
  }
  return revoked;
}

/**
 * Revoke active API keys affected by a deleted group — either carrying `groupName`
 * or carrying an inherited role the user lost when the group was deleted.
 */
export async function revokeApiKeysForDeletedGroup(
  deps: AppDeps,
  tx: Db,
  groupName: string,
  memberUserIds: string[],
  actor: string,
  meta: AuditMeta,
): Promise<number> {
  const at = Date.now();
  const affected = new Set(memberUserIds);
  const allActive = await listAllActiveApiKeys(tx, at);
  for (const key of allActive) {
    if (key.user_id && parseJsonStringArray(key.groups).includes(groupName)) {
      affected.add(key.user_id);
    }
  }
  let revoked = 0;
  for (const userId of affected) {
    const sub = pairwiseSubForUser(deps, userId);
    revoked += await revokeApiKeysViolatingUserRbac(deps, tx, userId, sub, actor, meta);
  }
  return revoked;
}

/**
 * Revoke every active `origin = 'self_service'` API key owned by `userId` on
 * credential recovery / attacker-purging events. Operator-minted keys stay active.
 */
export async function revokeSelfServiceApiKeysForUser(
  deps: AppDeps,
  tx: Db,
  userId: string,
  sub: string,
  actor: string,
  meta: AuditMeta,
): Promise<number> {
  const revokedAt = Date.now();
  const rows = await revokeActiveApiKeysForUser(tx, userId, revokedAt, {
    origin: "self_service",
  });
  for (const row of rows) {
    await audit(tx, "api_key.revoked", `user:${sub} key:${row.id}`, actor, meta);
    await deps.eventOutbox!.enqueue(tx, {
      type: "api_key.revoked",
      sub,
      actor,
      data: {
        keyId: row.id,
        audience: row.audience,
        expiresAt: row.expires_at,
        reason: "credential_recovery",
      },
    });
  }
  return rows.length;
}
