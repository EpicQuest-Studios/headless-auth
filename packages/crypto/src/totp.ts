import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";

// RFC 6238 with the parameters every authenticator app supports.
const PERIOD_SECONDS = 30;
const DIGITS = 6;
const SECRET_BYTES = 20;
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function newTotpSecret(): Uint8Array {
  return randomBytes(SECRET_BYTES);
}

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

export function totpStep(nowMs: number): number {
  return Math.floor(nowMs / 1000 / PERIOD_SECONDS);
}

export function totpCode(secret: Uint8Array, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", secret).update(counter).digest();
  const offset = mac[mac.length - 1]! & 0x0f;
  const binary = mac.readUInt32BE(offset) & 0x7fffffff;
  return String(binary % 10 ** DIGITS).padStart(DIGITS, "0");
}

/**
 * The time step `code` belongs to, within one step either side of now and after
 * `lastUsedStep`, or null. The lower bound is what stops a code being replayed.
 */
export function matchTotpStep(
  secret: Uint8Array,
  code: string,
  nowMs: number,
  lastUsedStep: number | null,
): number | null {
  const given = Buffer.from(code, "utf8");
  if (given.length !== DIGITS) return null;
  const current = totpStep(nowMs);
  for (let step = current - 1; step <= current + 1; step++) {
    if (lastUsedStep !== null && step <= lastUsedStep) continue;
    if (timingSafeEqual(given, Buffer.from(totpCode(secret, step), "utf8"))) return step;
  }
  return null;
}

export function otpauthUri(input: {
  secret: Uint8Array;
  issuer: string;
  account: string;
}): string {
  const label = `${encodeURIComponent(input.issuer)}:${encodeURIComponent(input.account)}`;
  // encodeURIComponent, not URLSearchParams: some apps show "+" literally.
  return (
    `otpauth://totp/${label}?secret=${base32Encode(input.secret)}` +
    `&issuer=${encodeURIComponent(input.issuer)}&algorithm=SHA1&digits=${DIGITS}&period=${PERIOD_SECONDS}`
  );
}

export interface SealOptions {
  context?: string | undefined;
  aad?: string | Buffer | undefined;
}

function deriveSealKey(key: string): Buffer {
  return createHash("sha256").update("headless-auth-totp-secret-v1:").update(key).digest();
}

function deriveSealKeyV2(key: string, context: string): Buffer {
  return Buffer.from(
    hkdfSync(
      "sha256",
      Buffer.from(key, "utf8"),
      Buffer.alloc(0),
      Buffer.from(`headless-auth-seal-v2:${context}`, "utf8"),
      32,
    ),
  );
}

/** AES-256-GCM seal for a secret at rest: `v2.` + base64url(iv | tag | ciphertext). */
export function sealSecret(plain: Uint8Array, key: string, opts: SealOptions = {}): string {
  const iv = randomBytes(12);
  const derived = deriveSealKeyV2(key, opts.context ?? "totp-secret");
  const cipher = createCipheriv("aes-256-gcm", derived, iv);
  if (opts.aad !== undefined) {
    cipher.setAAD(Buffer.isBuffer(opts.aad) ? opts.aad : Buffer.from(opts.aad, "utf8"));
  }
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  return `v2.${Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString("base64url")}`;
}

export function openSecret(sealed: string, key: string, opts: SealOptions = {}): Uint8Array {
  if (sealed.startsWith("v2.")) {
    const raw = Buffer.from(sealed.slice(3), "base64url");
    const derived = deriveSealKeyV2(key, opts.context ?? "totp-secret");
    const decipher = createDecipheriv("aes-256-gcm", derived, raw.subarray(0, 12), {
      authTagLength: 16,
    });
    if (opts.aad !== undefined) {
      decipher.setAAD(Buffer.isBuffer(opts.aad) ? opts.aad : Buffer.from(opts.aad, "utf8"));
    }
    decipher.setAuthTag(raw.subarray(12, 28));
    return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]);
  }
  const raw = Buffer.from(sealed, "base64url");
  const decipher = createDecipheriv("aes-256-gcm", deriveSealKey(key), raw.subarray(0, 12), {
    authTagLength: 16,
  });
  decipher.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]);
}
