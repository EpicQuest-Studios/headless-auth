import { describe, expect, it } from "vitest";
import { argon2Sync, randomBytes } from "node:crypto";
import {
  hashPassword,
  normalizeEmail,
  normalizeUsername,
  parseImportedPasswordHash,
  passwordHashNeedsUpgrade,
  validatePasswordStrength,
  verifyDummyPassword,
  verifyPassword,
} from "../src/index.js";

function argon2idPhc(password: string, params: { m: number; t: number; p: number }): string {
  const salt = randomBytes(16);
  const derived = argon2Sync("argon2id", {
    message: password,
    nonce: salt,
    parallelism: params.p,
    tagLength: 32,
    memory: params.m,
    passes: params.t,
  });
  return `$argon2id$v=19$m=${params.m},t=${params.t},p=${params.p}$${salt.toString("base64url")}$${derived.toString("base64url")}`;
}

describe("password hashing primitives", () => {
  it("hashes and verifies argon2id PHC strings", async () => {
    const password = "correct horse battery staple";
    const hash = await hashPassword(password);
    expect(hash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{43}$/);
    expect(hash).not.toContain(password);
    expect(await verifyPassword(password, hash)).toBe(true);
    expect(await verifyPassword("wrong password", hash)).toBe(false);
    expect(await hashPassword(password)).not.toBe(hash);
  });

  it("verifies argon2id hashes with non-default stored parameters", async () => {
    const password = "correct horse battery staple";
    const hash = argon2idPhc(password, { m: 1024, t: 1, p: 1 });
    expect(await verifyPassword(password, hash)).toBe(true);
    expect(await verifyPassword("wrong password", hash)).toBe(false);
  });

  it("rejects malformed and wrong-parameter hashes without throwing", async () => {
    expect(await verifyPassword("password", "not-a-phc")).toBe(false);
    expect(await verifyPassword("password", "$scrypt$n=1023,r=8,p=1$AAAA$AAAA")).toBe(false);
    expect(await verifyPassword("password", "$pbkdf2$n=16384,r=8,p=1$AAAA$AAAA")).toBe(false);
    expect(await verifyPassword("password", "$argon2id$v=16$m=19456,t=2,p=1$AAAA$AAAA")).toBe(false);
    expect(await verifyPassword("password", "$argon2id$v=19$m=7,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAA")).toBe(false);
    expect(await verifyPassword("password", "$argon2i$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAA")).toBe(false);
  });

  // Published vector: OpenBSD bcrypt "U*U". $2b$ and $2y$ are the same algorithm for it.
  const BCRYPT_TAIL = "05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";

  it.each(["$2a$", "$2b$", "$2y$"])("verifies imported %s bcrypt hashes", async (prefix) => {
    const imported = parseImportedPasswordHash(prefix + BCRYPT_TAIL);
    expect(imported).toEqual({ hash: prefix + BCRYPT_TAIL, algorithm: "bcrypt" });
    expect(await verifyPassword("U*U", imported!.hash)).toBe(true);
    expect(await verifyPassword("U*V", imported!.hash)).toBe(false);
    expect(passwordHashNeedsUpgrade("U*U", imported!.hash)).toBe(true);
  });

  it("does not upgrade a bcrypt hash from a password bcrypt would have cut short", () => {
    const hash = `$2b$${BCRYPT_TAIL}`;
    expect(passwordHashNeedsUpgrade("x".repeat(72), hash)).toBe(true);
    expect(passwordHashNeedsUpgrade("x".repeat(73), hash)).toBe(false);
    expect(passwordHashNeedsUpgrade("é".repeat(37), hash)).toBe(false);
  });

  it("imports argon2id hashes written with standard base64", async () => {
    // Salt and output both contain characters that differ between the two alphabets.
    const salt = Buffer.from("fbefbefbefbefbefbefbefbefbefbeff", "hex");
    const derived = argon2Sync("argon2id", {
      message: "imported password",
      nonce: salt,
      parallelism: 1,
      tagLength: 32,
      memory: 1024,
      passes: 1,
    });
    const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64").replace(/=+$/, "");
    const phc = `$argon2id$v=19$m=1024,t=1,p=1$${b64(salt)}$${b64(derived)}`;
    expect(phc).toMatch(/[+/]/);
    const imported = parseImportedPasswordHash(phc);
    expect(imported?.algorithm).toBe("argon2id");
    expect(await verifyPassword("imported password", imported!.hash)).toBe(true);
    expect(await verifyPassword("other", imported!.hash)).toBe(false);
  });

  const SALT = "A".repeat(22);
  const TAG = "A".repeat(43);

  it("limits what one check of an imported argon2id hash may cost", async () => {
    const imported = (settings: string, tag = TAG) =>
      parseImportedPasswordHash(`$argon2id$v=19$${settings}$${SALT}$${tag}`);
    // Common presets, up to libsodium's "moderate".
    for (const settings of ["m=65536,t=3,p=4", "m=65536,t=12,p=1", "m=262144,t=3,p=1", "m=47104,t=1,p=8"]) {
      expect(imported(settings), settings).not.toBeNull();
    }
    for (const settings of ["m=262145,t=1,p=1", "m=262144,t=4,p=1", "m=65536,t=13,p=1", "m=65536,t=3,p=9"]) {
      expect(imported(settings), settings).toBeNull();
    }
    expect(imported("m=19456,t=2,p=1", "A".repeat(22))).not.toBeNull();
    expect(imported("m=19456,t=2,p=1", "A".repeat(20))).toBeNull();

    // Also at sign-in, for a hash that got into the database another way.
    const tooBig = argon2idPhc("right password", { m: 262_152, t: 1, p: 1 });
    expect(await verifyPassword("right password", tooBig)).toBe(false);
  });

  it("upgrades argon2id hashes weaker than the recommended minimum, and no others", async () => {
    const upgrade = (settings: string) =>
      passwordHashNeedsUpgrade("any password", `$argon2id$v=19$${settings}$${SALT}$${TAG}`);
    for (const settings of ["m=1024,t=1,p=1", "m=19456,t=1,p=1", "m=4096,t=100,p=1"]) {
      expect(upgrade(settings), settings).toBe(true);
    }
    for (const settings of ["m=47104,t=1,p=1", "m=19456,t=2,p=1", "m=7168,t=5,p=1", "m=65536,t=3,p=4"]) {
      expect(upgrade(settings), settings).toBe(false);
    }
    expect(passwordHashNeedsUpgrade("any password", await hashPassword("any password"))).toBe(false);
  });

  it("refuses hashes it could not verify later", () => {
    for (const hash of [
      "",
      "plaintext",
      "$2x$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW",
      "$2b$15$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW",
      "$2b$03$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW",
      "$2b$05$tooshort",
      "$argon2i$v=19$m=1024,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAA",
      "5f4dcc3b5aa765d61d8327deb882cf99",
    ]) {
      expect(parseImportedPasswordHash(hash), hash).toBeNull();
    }
  });

  it("runs dummy verification for enumeration-resistant login failures", async () => {
    await expect(verifyDummyPassword("any password")).resolves.toBeUndefined();
  });

  it("validates length policy and normalizes identifiers", () => {
    expect(validatePasswordStrength("12345678", 8)).toBe(true);
    expect(validatePasswordStrength("1234567", 8)).toBe(false);
    expect(validatePasswordStrength("x".repeat(128), 8)).toBe(true);
    expect(validatePasswordStrength("x".repeat(129), 8)).toBe(false);
    expect(normalizeUsername("  Alice_01 ")).toBe("alice_01");
    expect(normalizeEmail("  PERSON@EXAMPLE.COM ")).toBe("person@example.com");
  });
});
