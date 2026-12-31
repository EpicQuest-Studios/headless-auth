import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
} from "node:crypto";
import {
  generateKeyPair,
  exportJWK,
  SignJWT,
  importJWK,
  type JWK,
  type JSONWebKeySet,
} from "jose";

export type { JWK, JSONWebKeySet };

export interface SigningKey {
  kid: string;
  privateJwk: JWK;
  publicJwk: JWK;
}

export interface EncryptedJwkEnvelope {
  _enc: "aes-256-gcm";
  _v?: 2 | undefined;
  iv: string;
  tag: string;
  ct: string;
}

function deriveKek(secret: string): Buffer {
  return createHash("sha256")
    .update("headless-auth-jwks-kek-v1:")
    .update(secret)
    .digest();
}

function deriveKekV2(secret: string): Buffer {
  return Buffer.from(
    hkdfSync(
      "sha256",
      Buffer.from(secret, "utf8"),
      Buffer.alloc(0),
      Buffer.from("headless-auth-jwks-kek-v2", "utf8"),
      32,
    ),
  );
}

/** Envelope-encrypt a private JWK with AES-256-GCM under the given KEK. */
export function encryptPrivateJwk(
  jwk: JWK,
  kekSecret: string,
): EncryptedJwkEnvelope {
  const key = deriveKekV2(kekSecret);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(jwk.kid ?? "", "utf8"));
  const plaintext = Buffer.from(JSON.stringify(jwk), "utf8");
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    _enc: "aes-256-gcm",
    _v: 2,
    iv: iv.toString("base64url"),
    tag: tag.toString("base64url"),
    ct: ct.toString("base64url"),
  };
}

/**
 * Decrypt a private JWK stored in `jwks_keys.private_jwk`; the stored value
 * must be an AES-256-GCM envelope written by encryptPrivateJwk.
 */
export function decryptPrivateJwk(
  stored: unknown,
  kekSecret: string,
  expectedKid?: string,
): JWK {
  if (
    !stored ||
    typeof stored !== "object" ||
    !("_enc" in stored) ||
    (stored as { _enc?: unknown })._enc !== "aes-256-gcm"
  ) {
    throw new Error("stored JWKS private key is not an AES-256-GCM envelope");
  }
  const env = stored as EncryptedJwkEnvelope;
  const isV2 = env._v === 2;
  const key = isV2 ? deriveKekV2(kekSecret) : deriveKek(kekSecret);
  const decipher = createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(env.iv, "base64url"),
    { authTagLength: 16 },
  );
  if (isV2) {
    decipher.setAAD(Buffer.from(expectedKid ?? "", "utf8"));
  }
  decipher.setAuthTag(Buffer.from(env.tag, "base64url"));
  const pt = Buffer.concat([
    decipher.update(Buffer.from(env.ct, "base64url")),
    decipher.final(),
  ]);
  return JSON.parse(pt.toString("utf8")) as JWK;
}

export async function generateEs256Key(kid: string): Promise<SigningKey> {
  const { privateKey, publicKey } = await generateKeyPair("ES256", {
    extractable: true,
  });
  const privateJwk = await exportJWK(privateKey);
  const publicJwk = await exportJWK(publicKey);
  privateJwk.kid = kid;
  privateJwk.alg = "ES256";
  publicJwk.kid = kid;
  publicJwk.alg = "ES256";
  publicJwk.use = "sig";
  return { kid, privateJwk, publicJwk };
}

/** How a passkey sign-in is described: proof of possession plus user verification. */
export const PASSKEY_AMR = ["pop", "uv"];

export interface AssertionClaims {
  iss: string;
  aud: string;
  sub: string;
  jti: string;
  nonce?: string | undefined;
  acr: string;
  amr?: string[] | undefined;
  authTime?: number | undefined;
  ctxHash?: string | undefined;
  preferredUsername?: string | undefined;
  email?: string | undefined;
  emailVerified?: boolean | undefined;
  roles?: string[] | undefined;
  groups?: string[] | undefined;
  authRequestId: string;
  expiresInSeconds?: number;
}

export async function signAssertion(
  key: SigningKey,
  claims: AssertionClaims,
): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const jwt = new SignJWT({
    acr: claims.acr,
    amr: claims.amr ?? PASSKEY_AMR,
    auth_time: claims.authTime ?? nowSec,
    rid: claims.authRequestId,
    ...(claims.nonce ? { nonce: claims.nonce } : {}),
    ...(claims.ctxHash ? { ctx_hash: claims.ctxHash } : {}),
    ...(claims.preferredUsername ? { preferred_username: claims.preferredUsername } : {}),
    ...(claims.email ? { email: claims.email } : {}),
    ...(claims.email && claims.emailVerified !== undefined
      ? { email_verified: claims.emailVerified }
      : {}),
    ...(claims.roles?.length ? { roles: claims.roles } : {}),
    ...(claims.groups?.length ? { groups: claims.groups } : {}),
  })
    .setProtectedHeader({ alg: "ES256", kid: key.kid, typ: "JWT" })
    .setIssuer(claims.iss)
    .setAudience(claims.aud)
    .setSubject(claims.sub)
    .setJti(claims.jti)
    .setIssuedAt(nowSec)
    .setExpirationTime(`${claims.expiresInSeconds ?? 120}s`);
  const privateKey = await importJWK(key.privateJwk, "ES256");
  return jwt.sign(privateKey);
}

export const ACCOUNT_TOKEN_TYP = "account+jwt";

export interface AccountTokenClaims {
  iss: string;
  aud: string;
  sub: string;
  jti: string;
  acr: string;
  amr: string[];
  /** Epoch seconds of the sign-in. */
  authTime: number;
  /** The user's token epoch. The token is dead once the user's has moved on. */
  epoch: number;
  /** Epoch seconds. */
  expiresAt: number;
}

/** A token for managing one's own account. Its `typ` and audience keep it apart from an id_token. */
export async function signAccountToken(
  key: SigningKey,
  claims: AccountTokenClaims,
): Promise<string> {
  const privateKey = await importJWK(key.privateJwk, "ES256");
  return new SignJWT({
    acr: claims.acr,
    amr: claims.amr,
    auth_time: claims.authTime,
    epoch: claims.epoch,
  })
    .setProtectedHeader({ alg: "ES256", kid: key.kid, typ: ACCOUNT_TOKEN_TYP })
    .setIssuer(claims.iss)
    .setAudience(claims.aud)
    .setSubject(claims.sub)
    .setJti(claims.jti)
    .setIssuedAt()
    .setExpirationTime(claims.expiresAt)
    .sign(privateKey);
}

export const API_KEY_TOKEN_TYP = "api_key+jwt";

export interface ApiKeyTokenClaims {
  iss: string;
  aud: string;
  sub: string;
  jti: string;
  preferredUsername?: string | undefined;
  roles?: string[] | undefined;
  groups?: string[] | undefined;
  scope?: string | undefined;
  ext?: Record<string, unknown> | undefined;
  /** Epoch seconds. */
  expiresAt: number;
}

/** A stateless ES256 API key token. Distinct `typ` and `aud` keep it apart from id_token and account_token. */
export async function signApiKeyToken(
  key: SigningKey,
  claims: ApiKeyTokenClaims,
): Promise<string> {
  const privateKey = await importJWK(key.privateJwk, "ES256");
  const nowSec = Math.floor(Date.now() / 1000);
  return new SignJWT({
    ...(claims.preferredUsername ? { preferred_username: claims.preferredUsername } : {}),
    ...(claims.roles?.length ? { roles: claims.roles } : {}),
    ...(claims.groups?.length ? { groups: claims.groups } : {}),
    ...(claims.scope ? { scope: claims.scope } : {}),
    ...(claims.ext && Object.keys(claims.ext).length > 0 ? { ext: claims.ext } : {}),
  })
    .setProtectedHeader({ alg: "ES256", kid: key.kid, typ: API_KEY_TOKEN_TYP })
    .setIssuer(claims.iss)
    .setAudience(claims.aud)
    .setSubject(claims.sub)
    .setJti(claims.jti)
    .setIssuedAt(nowSec)
    .setNotBefore(nowSec)
    .setExpirationTime(claims.expiresAt)
    .sign(privateKey);
}
