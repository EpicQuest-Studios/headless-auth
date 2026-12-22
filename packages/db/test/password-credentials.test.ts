import { describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import {
  createDb,
  deletePasswordCredentialByUserId,
  getPasswordCredentialByUserId,
  getUserByUsername,
  insertUser,
  listUsers,
  pruneExpired,
  replacePasswordHash,
  updateUserUsername,
  upsertPasswordCredential,
} from "../src/index.js";

describe("username and password credential storage", () => {
  it("stores unique usernames and password credentials with upsert semantics", async () => {
    const db = await createDb(":memory:");
    try {
      await insertUser(db, { id: "user-a", username: "alice" });
      await insertUser(db, { id: "user-b", username: "bob" });
      expect((await getUserByUsername(db, "alice"))?.id).toBe("user-a");
      await expect(insertUser(db, { id: "user-c", username: "alice" })).rejects.toThrow();
      expect(await updateUserUsername(db, "user-b", "robert")).toBe(true);
      expect((await getUserByUsername(db, "robert"))?.id).toBe("user-b");

      await upsertPasswordCredential(db, {
        id: randomUUID(),
        userId: "user-a",
        passwordHash: "hash-1",
        createdAt: 1000,
        updatedAt: 1000,
      });
      await upsertPasswordCredential(db, {
        id: randomUUID(),
        userId: "user-a",
        passwordHash: "hash-2",
        updatedAt: 2000,
      });
      const row = await getPasswordCredentialByUserId(db, "user-a");
      expect(row?.password_hash).toBe("hash-2");
      expect(row?.algorithm).toBe("argon2id");
      expect(row?.created_at).toBe(1000);
      expect(row?.updated_at).toBe(2000);
      expect(await deletePasswordCredentialByUserId(db, "user-a")).toBe(true);
      expect(await getPasswordCredentialByUserId(db, "user-a")).toBeUndefined();
    } finally {
      await db.close();
    }
  });

  it("does not prune password-only users as orphan users", async () => {
    const db = await createDb(":memory:");
    try {
      const old = Date.now() - 2 * 24 * 60 * 60 * 1000;
      await insertUser(db, { id: "password-only", createdAt: old });
      await upsertPasswordCredential(db, {
        id: randomUUID(),
        userId: "password-only",
        passwordHash: "hash",
      });
      const report = await pruneExpired(db, Date.now());
      expect(report.orphanUsers).toBe(0);
      expect((await listUsers(db)).map((user) => user.id)).toContain("password-only");
    } finally {
      await db.close();
    }
  });

  it("does not prune users whose only sign-in method is a verified email", async () => {
    const db = await createDb(":memory:");
    try {
      const old = Date.now() - 2 * 24 * 60 * 60 * 1000;
      await insertUser(db, {
        id: "email-only",
        email: "email-only@example.com",
        emailVerifiedAt: old,
        createdAt: old,
      });
      const report = await pruneExpired(db, Date.now());
      expect(report.orphanUsers).toBe(0);
      expect((await listUsers(db)).map((user) => user.id)).toContain("email-only");
    } finally {
      await db.close();
    }
  });

  it("still prunes credential-less users whose email was never verified", async () => {
    const db = await createDb(":memory:");
    try {
      const old = Date.now() - 2 * 24 * 60 * 60 * 1000;
      await insertUser(db, { id: "unverified", email: "unverified@example.com", createdAt: old });
      const report = await pruneExpired(db, Date.now());
      expect(report.orphanUsers).toBe(1);
      expect(await listUsers(db)).toHaveLength(0);
    } finally {
      await db.close();
    }
  });

  it("replaces a password hash only while it is still the one that was verified", async () => {
    const db = await createDb(":memory:");
    try {
      await insertUser(db, { id: "imported" });
      await upsertPasswordCredential(db, {
        id: randomUUID(),
        userId: "imported",
        passwordHash: "bcrypt-hash",
        algorithm: "bcrypt",
      });
      expect((await getPasswordCredentialByUserId(db, "imported"))?.algorithm).toBe("bcrypt");

      expect(await replacePasswordHash(db, "imported", "bcrypt-hash", "argon-hash")).toBe(true);
      expect(await getPasswordCredentialByUserId(db, "imported")).toMatchObject({
        password_hash: "argon-hash",
        algorithm: "argon2id",
      });
      // The password changed in between: the late upgrade must not win.
      expect(await replacePasswordHash(db, "imported", "bcrypt-hash", "late-hash")).toBe(false);
      expect((await getPasswordCredentialByUserId(db, "imported"))?.password_hash).toBe("argon-hash");
    } finally {
      await db.close();
    }
  });
});
