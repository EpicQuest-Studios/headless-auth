import { describe, expect, it } from "vitest";
import {
  base32Encode,
  matchTotpStep,
  newTotpSecret,
  openSecret,
  otpauthUri,
  sealSecret,
  totpCode,
  totpStep,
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
    expect(Buffer.from(openSecret(sealed, "key-one-0123456789")).equals(SECRET)).toBe(true);
    expect(() => openSecret(sealed, "key-two-0123456789")).toThrow();
  });
});
