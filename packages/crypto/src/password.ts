import {
  argon2 as argon2Callback,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import bcrypt from "bcryptjs";

const ARGON2_MEMORY = 19_456;
const ARGON2_PASSES = 2;
const ARGON2_PARALLELISM = 1;
const ARGON2_TAG_LENGTH = 32;
const ARGON2_VERSION = 19;
// Anyone can trigger a check by typing a password, so its cost is capped: KiB of
// memory, and memory times passes. Enough for libsodium's "moderate" preset.
const ARGON2_MAX_MEMORY = 262_144;
const ARGON2_MAX_COST = 786_432;
const ARGON2_MAX_PARALLELISM = 8;
// The weakest settings OWASP recommends are m=7168,t=5.
const ARGON2_WEAK_MEMORY = 7_168;
const ARGON2_WEAK_COST = 35_840;
const ARGON2_MIN_TAG_LENGTH = 16;
const SALT_BYTES = 16;
const MAX_PASSWORD_LENGTH = 128;
const DUMMY_SALT_B64URL = "AAAAAAAAAAAAAAAAAAAAAA";
const DUMMY_HASH_B64URL = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const DUMMY_HASH = `$argon2id$v=${ARGON2_VERSION}$m=${ARGON2_MEMORY},t=${ARGON2_PASSES},p=${ARGON2_PARALLELISM}$${DUMMY_SALT_B64URL}$${DUMMY_HASH_B64URL}`;

// Verifying a bcrypt hash costs 2^cost rounds on every sign-in attempt; 14 is
// already around a second, so anything higher would be a way to stall the server.
const BCRYPT_RE = /^\$2[aby]\$(0[4-9]|1[0-4])\$[./A-Za-z0-9]{53}$/;

export type PasswordAlgorithm = "argon2id" | "bcrypt";

interface Argon2Params {
  memory: number;
  passes: number;
  parallelism: number;
}

function deriveArgon2id(
  password: string,
  salt: Buffer,
  tagLength: number,
  params: Argon2Params,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    argon2Callback(
      "argon2id",
      {
        message: password,
        nonce: salt,
        parallelism: params.parallelism,
        tagLength,
        memory: params.memory,
        passes: params.passes,
      },
      (error, derivedKey) => {
        if (error) reject(error);
        else resolve(derivedKey);
      },
    );
  });
}

function parsePhcArgon2id(storedHash: string): {
  params: Argon2Params;
  salt: Buffer;
  hash: Buffer;
} | null {
  const parts = storedHash.split("$");
  if (parts.length !== 6 || parts[0] !== "" || parts[1] !== "argon2id") return null;
  if (parts[2] !== `v=${ARGON2_VERSION}`) return null;
  const params = new Map<string, string>();
  for (const item of parts[3]!.split(",")) {
    const [key, value] = item.split("=", 2);
    if (!key || value === undefined) return null;
    params.set(key, value);
  }
  if (params.size !== 3) return null;
  const memory = Number(params.get("m"));
  const passes = Number(params.get("t"));
  const parallelism = Number(params.get("p"));
  if (
    !Number.isSafeInteger(memory) ||
    !Number.isSafeInteger(passes) ||
    !Number.isSafeInteger(parallelism)
  ) {
    return null;
  }
  if (parallelism < 1 || parallelism > ARGON2_MAX_PARALLELISM) return null;
  if (memory < 8 * parallelism || memory > ARGON2_MAX_MEMORY) return null;
  if (passes < 1 || memory * passes > ARGON2_MAX_COST) return null;

  const salt = Buffer.from(parts[4] ?? "", "base64url");
  const hash = Buffer.from(parts[5] ?? "", "base64url");
  if (salt.length < 8 || hash.length < ARGON2_MIN_TAG_LENGTH) return null;
  if (salt.toString("base64url") !== parts[4] || hash.toString("base64url") !== parts[5]) {
    return null;
  }
  return { params: { memory, passes, parallelism }, salt, hash };
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_BYTES);
  const derived = await deriveArgon2id(password, salt, ARGON2_TAG_LENGTH, {
    memory: ARGON2_MEMORY,
    passes: ARGON2_PASSES,
    parallelism: ARGON2_PARALLELISM,
  });
  return `$argon2id$v=${ARGON2_VERSION}$m=${ARGON2_MEMORY},t=${ARGON2_PASSES},p=${ARGON2_PARALLELISM}$${salt.toString("base64url")}$${derived.toString("base64url")}`;
}

/**
 * Validate a password hash exported from another system. Returns the form to
 * store, or null when {@link verifyPassword} could never check it.
 */
export function parseImportedPasswordHash(
  raw: string,
): { hash: string; algorithm: PasswordAlgorithm } | null {
  if (BCRYPT_RE.test(raw)) return { hash: raw, algorithm: "bcrypt" };
  // PHC strings use standard base64; ours use the URL-safe alphabet.
  const parts = raw.split("$");
  const encoded = parts
    .splice(4)
    .map((part) => part.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""));
  const hash = [...parts, ...encoded].join("$");
  return parsePhcArgon2id(hash) ? { hash, algorithm: "argon2id" } : null;
}

/**
 * Whether a password that just matched `storedHash` should be hashed again with
 * our settings: bcrypt, or argon2id weaker than OWASP's minimum. Never for a
 * password bcrypt cut short: it ignores bytes past 72, so the match does not
 * prove the rest was typed correctly.
 */
export function passwordHashNeedsUpgrade(password: string, storedHash: string): boolean {
  if (BCRYPT_RE.test(storedHash)) return Buffer.byteLength(password, "utf8") <= 72;
  const params = parsePhcArgon2id(storedHash)?.params;
  return (
    params !== undefined &&
    (params.memory < ARGON2_WEAK_MEMORY || params.memory * params.passes < ARGON2_WEAK_COST)
  );
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  try {
    if (BCRYPT_RE.test(storedHash)) return await bcrypt.compare(password, storedHash);
    const parsed = parsePhcArgon2id(storedHash);
    if (!parsed) return false;
    const derived = await deriveArgon2id(
      password,
      parsed.salt,
      parsed.hash.length,
      parsed.params,
    );
    return derived.length === parsed.hash.length && timingSafeEqual(derived, parsed.hash);
  } catch {
    return false;
  }
}

export async function verifyDummyPassword(password: string): Promise<void> {
  await verifyPassword(password, DUMMY_HASH);
}

export function validatePasswordStrength(password: string, minLength: number): boolean {
  return password.length >= minLength && password.length <= MAX_PASSWORD_LENGTH;
}

export function normalizeUsername(raw: string): string {
  return raw.trim().toLowerCase();
}

export function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase();
}
