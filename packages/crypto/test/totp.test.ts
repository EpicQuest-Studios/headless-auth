import { createCipheriv, createHash, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  base32Encode,
  auditMacKeyId,
  computeAuditEventMac,
  decryptPrivateJwk,
  encryptPrivateJwk,
  generateEs256Key,
  matchTotpStep,
  newTotpSecret,
  openSecret,
  otpauthUri,
  sealSecret,
  signAssertion,
  totpCode,
  totpStep,
  verifyAuditEventMac,
} from "../src/index.js";

// RFC 6238 Appendix B (SHA-1), truncated from 8 to 6 digits.
const SECRET = Buffer.from("12345678901234567890", "ascii");

describe("totp", () => {
  it("matches the RFC 6238 SHA-1 vectors", () => {
    expect(totpCode(SECRET, totpStep(59_000))).toBe("287082");
    expect(totpCode(SECRET, totpStep(1_111_111_109_000))).toBe("081804");
    expect(totpCode(SECRET, totpStep(1_234_567_890_000))).toBe("005924");
  });

  it("encodes secrets as unpadded RFC 4648 base32", () => {
    expect(base32Encode(SECRET)).toBe("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    expect(base32Encode(Buffer.from("f"))).toBe("MY");
    expect(base32Encode(Buffer.from("foobar"))).toBe("MZXW6YTBOI");
  });

  it("generates 20 random bytes", () => {
    expect(newTotpSecret()).toHaveLength(20);
    expect(Buffer.from(newTotpSecret()).equals(Buffer.from(newTotpSecret()))).toBe(false);
  });

  it("accepts one step either side of now and nothing further", () => {
    const now = 1_700_000_000_000;
    const step = totpStep(now);
    for (const offset of [-1, 0, 1]) {
      expect(matchTotpStep(SECRET, totpCode(SECRET, step + offset), now, null)).toBe(step + offset);
    }
    for (const offset of [-2, 2]) {
      expect(matchTotpStep(SECRET, totpCode(SECRET, step + offset), now, null)).toBeNull();
    }
  });

  it("never matches a step at or before the last used one", () => {
    const now = 1_700_000_000_000;
    const step = totpStep(now);
    expect(matchTotpStep(SECRET, totpCode(SECRET, step), now, step)).toBeNull();
    expect(matchTotpStep(SECRET, totpCode(SECRET, step - 1), now, step)).toBeNull();
    expect(matchTotpStep(SECRET, totpCode(SECRET, step + 1), now, step)).toBe(step + 1);
  });

  it("rejects codes that are not six digits", () => {
    const now = 1_700_000_000_000;
    for (const bad of ["", "12345", "1234567", "abcdef"]) {
      expect(matchTotpStep(SECRET, bad, now, null)).toBeNull();
    }
  });

  it("builds an otpauth URI that authenticator apps accept", () => {
    const uri = new URL(otpauthUri({ secret: SECRET, issuer: "Acme Co", account: "ann@example.com" }));
    expect(uri.protocol).toBe("otpauth:");
    expect(uri.host).toBe("totp");
    expect(decodeURIComponent(uri.pathname)).toBe("/Acme Co:ann@example.com");
    expect(uri.search).toContain("issuer=Acme%20Co");
    expect(uri.searchParams.get("secret")).toBe("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    expect(uri.searchParams.get("algorithm")).toBe("SHA1");
    expect(uri.searchParams.get("digits")).toBe("6");
    expect(uri.searchParams.get("period")).toBe("30");
  });

  it("round-trips a sealed secret and rejects the wrong key", () => {
    const sealed = sealSecret(SECRET, "key-one-0123456789");
    expect(sealed).not.toContain(base32Encode(SECRET));
    expect(sealed.startsWith("v2.")).toBe(true);
    expect(Buffer.from(openSecret(sealed, "key-one-0123456789")).equals(SECRET)).toBe(true);
    expect(() => openSecret(sealed, "key-two-0123456789")).toThrow();
  });

  it("enforces domain separation and AAD on sealed secrets and stays compatible with v1", () => {
    const key = "shared-secret-key-0123456789";
    const sealed = sealSecret(SECRET, key, { context: "totp-secret", aad: "user-1" });
    expect(Buffer.from(openSecret(sealed, key, { context: "totp-secret", aad: "user-1" })).equals(SECRET)).toBe(true);
    expect(() => openSecret(sealed, key, { context: "email-outbox", aad: "user-1" })).toThrow();
    expect(() => openSecret(sealed, key, { context: "totp-secret", aad: "user-2" })).toThrow();
    expect(() => openSecret(sealed, key, { context: "totp-secret" })).toThrow();

    // Legacy v1 blob (SHA-256 KDF, no v2. prefix, no AAD) still decrypts cleanly.
    const legacyKey = createHash("sha256").update("headless-auth-totp-secret-v1:").update(key).digest();
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", legacyKey, iv);
    const ct = Buffer.concat([cipher.update(SECRET), cipher.final()]);
    const legacyBlob = Buffer.concat([iv, cipher.getAuthTag(), ct]).toString("base64url");
    expect(Buffer.from(openSecret(legacyBlob, key, { context: "totp-secret", aad: "user-1" })).equals(SECRET)).toBe(true);
  });

  it("binds JWKS private key encryption to kid via AAD and decrypts legacy v1 envelopes", async () => {
    const kek = "jwks-kek-secret-0123456789";
    const key = await generateEs256Key("kid-1");
    const env = encryptPrivateJwk(key.privateJwk, kek);
    expect(env._v).toBe(2);
    expect(decryptPrivateJwk(env, kek, "kid-1")).toEqual(key.privateJwk);
    expect(() => decryptPrivateJwk(env, kek, "kid-2")).toThrow();
    expect(() => decryptPrivateJwk(env, kek)).toThrow();

    const legacyKey = createHash("sha256").update("headless-auth-jwks-kek-v1:").update(kek).digest();
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", legacyKey, iv);
    const ct = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(key.privateJwk), "utf8")), cipher.final()]);
    const legacyEnv = {
      _enc: "aes-256-gcm",
      iv: iv.toString("base64url"),
      tag: cipher.getAuthTag().toString("base64url"),
      ct: ct.toString("base64url"),
    };
    expect(decryptPrivateJwk(legacyEnv, kek, "kid-1")).toEqual(key.privateJwk);
  });

  it("omits act claim in signAssertion and verifies audit event MACs with tamper detection", async () => {
    const key = await generateEs256Key("kid-jwt");
    const jwt = await signAssertion(key, {
      iss: "https://auth.example.com",
      aud: "default",
      sub: "sub-1",
      jti: "jti-1",
      acr: "urn:headless-auth:acr:passkey",
      authRequestId: "req-1",
    });
    const payload = JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString("utf8")) as Record<string, unknown>;
    expect(payload.act).toBeUndefined();

    const event = {
      id: "evt-1",
      actor: "operator",
      action: "role.created",
      target: "role:admin",
      ip: "203.0.113.1",
      ua: "cli/1.0",
      createdAt: 1_700_000_000_000,
    };
    const mac = computeAuditEventMac("audit-mac-secret", event);
    expect(verifyAuditEventMac("audit-mac-secret", event, mac)).toBe(true);
    expect(verifyAuditEventMac("audit-mac-secret", { ...event, action: "role.deleted" }, mac)).toBe(false);
    expect(verifyAuditEventMac("wrong-secret", event, mac)).toBe(false);
    expect(verifyAuditEventMac("audit-mac-secret", event, "not-hex")).toBe(false);
  });

  it("names the audit key without giving away the key or a signature", () => {
    const id = auditMacKeyId("audit-mac-secret");
    expect(id).toMatch(/^[0-9a-f]{16}$/);
    expect(auditMacKeyId("audit-mac-secret")).toBe(id);
    expect(auditMacKeyId("another-secret")).not.toBe(id);
    expect(createHash("sha256").update("audit-mac-secret").digest("hex")).not.toContain(id);
  });
});
