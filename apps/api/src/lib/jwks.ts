import {
  decryptPrivateJwk,
  encryptPrivateJwk,
  generateEs256Key,
  randomBytesBase64url,
  uuidv7,
  type JWK,
  type SigningKey,
} from "@headless-auth/crypto";
import {
  countActiveApiKeysByKid,
  countActiveApiKeysForKid,
  deleteNonActiveJwksKey,
  demoteActiveJwksKeysToVerifying,
  getActiveJwksKey,
  getJwksKeyByKid,
  insertJwksKey,
  listAllJwksKeyRows,
  listPublicJwksKeyRows,
  pgAdvisoryXactLock,
  POSTGRES_ADVISORY_LOCKS,
  withTx,
  type Db,
  type JwksKeyRow,
} from "@headless-auth/db";

const PUBLIC_CACHE_TTL_MS = 15_000;
const SIGNING_CACHE_TTL_MS = 15_000;

const publicCache = new WeakMap<Db, { keys: JWK[]; at: number }>();
const signingCache = new WeakMap<Db, { key: SigningKey; at: number }>();

export function invalidateJwksCache(db?: Db): void {
  if (db) {
    publicCache.delete(db);
    signingCache.delete(db);
  }
}

function parseKeyRow(row: JwksKeyRow, kekSecret: string): SigningKey {
  return {
    kid: row.kid,
    privateJwk: decryptPrivateJwk(JSON.parse(row.private_jwk), kekSecret, row.kid),
    publicJwk: JSON.parse(row.public_jwk) as JWK,
  };
}

/** Ensure the deployment has exactly one converged active ES256 signing key.
 *  On PostgreSQL the select/generate/insert critical section is serialized by
 *  a transaction-scoped advisory lock, so simultaneous pod boots cannot insert
 *  competing active keys. Private keys are envelope-encrypted at rest under a
 *  key derived from kekSecret. */
export async function ensureSigningKey(
  db: Db,
  kekSecret: string,
): Promise<SigningKey> {
  const outcome = await withTx(db, async (tx) => {
    await pgAdvisoryXactLock(tx, POSTGRES_ADVISORY_LOCKS.jwksBootstrap);
    const existing = await getActiveJwksKey(tx);
    if (existing) {
      return { key: parseKeyRow(existing, kekSecret), inserted: false };
    }

    const kid = `headless-auth-${randomBytesBase64url(8)}`;
    const generated = await generateEs256Key(kid);
    await insertJwksKey(tx, {
      id: uuidv7(),
      kid,
      privateJwk: JSON.stringify(encryptPrivateJwk(generated.privateJwk, kekSecret)),
      publicJwk: JSON.stringify(generated.publicJwk),
      status: "active",
    });
    return { key: generated, inserted: true };
  });

  if (outcome.inserted) invalidateJwksCache(db);
  signingCache.set(db, { key: outcome.key, at: Date.now() });
  return outcome.key;
}

export async function loadSigningKey(
  db: Db,
  kekSecret: string,
): Promise<SigningKey | null> {
  const cached = signingCache.get(db);
  if (cached && Date.now() - cached.at < SIGNING_CACHE_TTL_MS) return cached.key;
  const row = await getActiveJwksKey(db);
  if (!row) return null;
  const key = parseKeyRow(row, kekSecret);
  signingCache.set(db, { key, at: Date.now() });
  return key;
}

/**
 * Load the active signing key directly from the database inside a transaction,
 * serialized by the JWKS bootstrap advisory lock on PostgreSQL. Bypasses the
 * 15-second process cache so long-lived API key issuance cannot race with key
 * rotation or retirement across pods.
 */
export async function loadActiveSigningKeyInTx(
  tx: Db,
  kekSecret: string,
): Promise<SigningKey | null> {
  await pgAdvisoryXactLock(tx, POSTGRES_ADVISORY_LOCKS.jwksBootstrap);
  const row = await getActiveJwksKey(tx);
  if (!row) return null;
  return parseKeyRow(row, kekSecret);
}

export async function loadPublicJwks(db: Db, forceRefresh = false): Promise<JWK[]> {
  const cached = publicCache.get(db);
  if (!forceRefresh && cached && Date.now() - cached.at < PUBLIC_CACHE_TTL_MS) {
    return cached.keys;
  }
  const rows = await listPublicJwksKeyRows(db);
  const keys = rows.map((row) => JSON.parse(row.public_jwk) as JWK);
  publicCache.set(db, { keys, at: Date.now() });
  return keys;
}

export interface RotateSigningKeyResult {
  activeKey: SigningKey;
  previousKids: string[];
  verifyingKids: string[];
}

/**
 * Generate a fresh active ES256 signing key and demote previous active keys
 * to `verifying`, keeping them in /.well-known/jwks.json until retired.
 */
export async function rotateSigningKey(
  db: Db,
  kekSecret: string,
): Promise<RotateSigningKeyResult> {
  const kid = `headless-auth-${randomBytesBase64url(8)}`;
  const generated = await generateEs256Key(kid);
  const encrypted = JSON.stringify(encryptPrivateJwk(generated.privateJwk, kekSecret));
  const outcome = await withTx(db, async (tx) => {
    await pgAdvisoryXactLock(tx, POSTGRES_ADVISORY_LOCKS.jwksBootstrap);
    const previousKids = await demoteActiveJwksKeysToVerifying(tx);
    await insertJwksKey(tx, {
      id: uuidv7(),
      kid,
      privateJwk: encrypted,
      publicJwk: JSON.stringify(generated.publicJwk),
      status: "active",
    });
    const verifyingRows = await listPublicJwksKeyRows(tx);
    const verifyingKids = verifyingRows
      .filter((row) => row.status === "verifying")
      .map((row) => row.kid);
    return { previousKids, verifyingKids };
  });
  invalidateJwksCache(db);
  signingCache.set(db, { key: generated, at: Date.now() });
  return { activeKey: generated, ...outcome };
}

export async function listJwksKeyDescriptors(
  db: Db,
): Promise<{
  kid: string;
  status: string;
  alg: string | null;
  createdAt: number;
  activeApiKeyCount: number;
}[]> {
  const [rows, counts] = await Promise.all([
    listAllJwksKeyRows(db),
    countActiveApiKeysByKid(db, Date.now()),
  ]);
  return rows.map((row) => {
    const pub = JSON.parse(row.public_jwk) as JWK;
    return {
      kid: row.kid,
      status: row.status,
      alg: typeof pub.alg === "string" ? pub.alg : null,
      createdAt: row.created_at,
      activeApiKeyCount: counts.get(row.kid) ?? 0,
    };
  });
}

export async function retireJwksKey(
  db: Db,
  kid: string,
  opts: { force?: boolean } = {},
): Promise<"retired" | "active_key" | "key_in_use" | "not_found"> {
  const outcome = await withTx(db, async (tx) => {
    await pgAdvisoryXactLock(tx, POSTGRES_ADVISORY_LOCKS.jwksBootstrap);
    const existing = await getJwksKeyByKid(tx, kid);
    if (!existing) return "not_found" as const;
    if (existing.status === "active") return "active_key" as const;
    if (!opts.force && (await countActiveApiKeysForKid(tx, kid, Date.now())) > 0) {
      return "key_in_use" as const;
    }
    const deleted = await deleteNonActiveJwksKey(tx, kid);
    return deleted ? ("retired" as const) : ("not_found" as const);
  });
  if (outcome === "retired") invalidateJwksCache(db);
  return outcome;
}
