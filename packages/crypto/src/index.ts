import {
  createHmac,
  createHash,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";

export function randomBytesBase64url(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

/** Generate an RFC 9562 UUIDv7 (48-bit Unix ms timestamp + 74 random bits). */
export function uuidv7(): string {
  const bytes = randomBytes(16);
  const ts = BigInt(Date.now());
  bytes[0] = Number((ts >> 40n) & 0xffn);
  bytes[1] = Number((ts >> 32n) & 0xffn);
  bytes[2] = Number((ts >> 24n) & 0xffn);
  bytes[3] = Number((ts >> 16n) & 0xffn);
  bytes[4] = Number((ts >> 8n) & 0xffn);
  bytes[5] = Number(ts & 0xffn);
  bytes[6] = (bytes[6]! & 0x0f) | 0x70;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Decode a user ID (UUIDv7 or legacy base64url handle) into raw bytes. */
export function userIdBytes(userId: string): Buffer {
  return UUID_RE.test(userId)
    ? Buffer.from(userId.replace(/-/g, ""), "hex")
    : Buffer.from(userId, "base64url");
}

export function sha256(input: string | Buffer): Buffer {
  return createHash("sha256").update(input).digest();
}

export function hmacSha256(
  key: string | Buffer,
  ...parts: (string | Buffer)[]
): Buffer {
  const h = createHmac("sha256", key);
  for (const p of parts) h.update(p);
  return h.digest();
}

/** Pairwise subject: deterministic per (client_id, user), unlinkable across apps. */
export function derivePairwiseSub(
  pepper: string | Buffer,
  clientId: string,
  userId: Buffer,
): string {
  return hmacSha256(pepper, "v1", clientId, userId).toString("base64url");
}

export function safeEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Mint a 96-bit single-use recovery code (`pkr-XXXXXXXX-XXXXXXXX`). */
export function newRecoveryCode(): string {
  return `pkr-${randomBytesBase64url(6)}-${randomBytesBase64url(6)}`;
}

export function sha256Base64url(input: string | Buffer): string {
  return sha256(input).toString("base64url");
}

/** PKCE S256 check: base64url(sha256(verifier)) === challenge. */
export function pkceVerify(verifier: string, challenge: string): boolean {
  return safeEqual(
    Buffer.from(sha256Base64url(verifier)),
    Buffer.from(challenge),
  );
}

export interface AuditEventMacInput {
  id: string;
  actor: string;
  action: string;
  target: string | null;
  ip: string | null;
  ua: string | null;
  createdAt: number;
  /** Present on chained (v2) entries. Omitted on legacy pre-chaining rows. */
  chainSeq?: number | null | undefined;
  /** Previous entry's MAC or "genesis" when chainSeq is set. */
  prevMac?: string | null | undefined;
}

function deriveAuditMacKey(secret: string): Buffer {
  return Buffer.from(
    hkdfSync(
      "sha256",
      Buffer.from(secret, "utf8"),
      Buffer.alloc(0),
      Buffer.from("headless-auth-audit-mac-v1", "utf8"),
      32,
    ),
  );
}

/** Compute an HMAC-SHA256 integrity tag over an audit event row (chained when chainSeq is present). */
export function computeAuditEventMac(secret: string, event: AuditEventMacInput): string {
  const key = deriveAuditMacKey(secret);
  const fields =
    event.chainSeq !== undefined && event.chainSeq !== null
      ? [
          event.id,
          event.actor,
          event.action,
          event.target,
          event.ip,
          event.ua,
          event.createdAt,
          event.chainSeq,
          event.prevMac ?? "genesis",
        ]
      : [
          event.id,
          event.actor,
          event.action,
          event.target,
          event.ip,
          event.ua,
          event.createdAt,
        ];
  return createHmac("sha256", key).update(JSON.stringify(fields)).digest("hex");
}

/** A short name for the key behind an audit MAC. It says nothing about the key itself. */
export function auditMacKeyId(secret: string): string {
  return hmacSha256(deriveAuditMacKey(secret), "key-id").toString("hex").slice(0, 16);
}

/** Constant-time verification of an audit event row's integrity MAC. */
export function verifyAuditEventMac(
  secret: string,
  event: AuditEventMacInput,
  mac: string,
): boolean {
  if (!/^[0-9a-f]{64}$/i.test(mac)) return false;
  const expected = Buffer.from(computeAuditEventMac(secret, event), "hex");
  const actual = Buffer.from(mac, "hex");
  return safeEqual(expected, actual);
}

export interface AuditChainStateMacInput {
  lastSeq: number;
  lastMac: string | null;
  prunedThroughSeq: number;
  prunedThroughMac: string | null;
  currentKeyId: string | null;
  currentKeyStartSeq: number;
  legacyOtherKeyUnchained: number;
}

function deriveAuditStateMacKey(secret: string): Buffer {
  return Buffer.from(
    hkdfSync(
      "sha256",
      Buffer.from(secret, "utf8"),
      Buffer.alloc(0),
      Buffer.from("headless-auth-audit-state-mac-v1", "utf8"),
      32,
    ),
  );
}

/**
 * Compute an HMAC-SHA256 integrity tag over `audit_chain_state` using a
 * separate HKDF domain from entry MACs so tags cannot be substituted across tables.
 */
export function computeAuditChainStateMac(
  secret: string,
  state: AuditChainStateMacInput,
): string {
  const key = deriveAuditStateMacKey(secret);
  const fields = [
    "v1",
    state.lastSeq,
    state.lastMac,
    state.prunedThroughSeq,
    state.prunedThroughMac,
    state.currentKeyId,
    state.currentKeyStartSeq,
    state.legacyOtherKeyUnchained,
  ];
  return createHmac("sha256", key).update(JSON.stringify(fields)).digest("hex");
}

/** Constant-time verification of `audit_chain_state.state_mac`. */
export function verifyAuditChainStateMac(
  secret: string,
  state: AuditChainStateMacInput,
  mac: string,
): boolean {
  if (!/^[0-9a-f]{64}$/i.test(mac)) return false;
  const expected = Buffer.from(computeAuditChainStateMac(secret, state), "hex");
  const actual = Buffer.from(mac, "hex");
  return safeEqual(expected, actual);
}

export {
  hashPassword,
  verifyPassword,
  verifyDummyPassword,
  validatePasswordStrength,
  parseImportedPasswordHash,
  passwordHashNeedsUpgrade,
  normalizeUsername,
  normalizeEmail,
  type PasswordAlgorithm,
} from "./password.js";
export {
  generateEs256Key,
  signAssertion,
  signAccountToken,
  signApiKeyToken,
  ACCOUNT_TOKEN_TYP,
  API_KEY_TOKEN_TYP,
  PASSKEY_AMR,
  encryptPrivateJwk,
  decryptPrivateJwk,
} from "./jwt.js";
export type {
  SigningKey,
  AssertionClaims,
  ApiKeyTokenClaims,
  JWK,
  EncryptedJwkEnvelope,
} from "./jwt.js";
export {
  newTotpSecret,
  base32Encode,
  totpStep,
  totpCode,
  matchTotpStep,
  otpauthUri,
  sealSecret,
  openSecret,
} from "./totp.js";
export type { SealOptions } from "./totp.js";

export { isCommonPassword, type CommonPasswordOptions } from "./common-passwords.js";
