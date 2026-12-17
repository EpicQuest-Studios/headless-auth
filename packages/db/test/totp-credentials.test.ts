import { describe, expect, it } from "vitest";
import {
  advanceTotpStep,
  confirmTotpCredential,
  createDb,
  deleteTotpCredential,
  deleteUser,
  getTotpCredential,
  insertUser,
  pruneExpired,
  upsertPendingTotpCredential,
} from "../src/index.js";

describe("TOTP credential storage", () => {
  it("replaces an unconfirmed secret but never a confirmed one", async () => {
    const db = await createDb(":memory:");
    try {
      await insertUser(db, { id: "u" });
      expect(await upsertPendingTotpCredential(db, { userId: "u", secret: "one" })).toBe(true);
      expect(await upsertPendingTotpCredential(db, { userId: "u", secret: "two" })).toBe(true);
      expect((await getTotpCredential(db, "u"))?.secret).toBe("two");
      expect((await getTotpCredential(db, "u"))?.confirmed_at).toBeNull();

      expect(await confirmTotpCredential(db, "u", "two", 100, 5000)).toBe(true);
      expect(await confirmTotpCredential(db, "u", "two", 101, 6000)).toBe(false);
      expect(await upsertPendingTotpCredential(db, { userId: "u", secret: "three" })).toBe(false);
      const row = await getTotpCredential(db, "u");
      expect(row?.secret).toBe("two");
      expect(row?.confirmed_at).toBe(5000);
      expect(row?.last_used_step).toBe(100);
    } finally {
      await db.close();
    }
  });

  it("only ever moves the used step forward", async () => {
    const db = await createDb(":memory:");
    try {
      await insertUser(db, { id: "u" });
      await upsertPendingTotpCredential(db, { userId: "u", secret: "s" });
      await confirmTotpCredential(db, "u", "s", 100);
      expect(await advanceTotpStep(db, "u", "s", 100)).toBe(false);
      expect(await advanceTotpStep(db, "u", "s", 99)).toBe(false);
      expect(await advanceTotpStep(db, "u", "s", 101)).toBe(true);
      expect(await advanceTotpStep(db, "u", "s", 101)).toBe(false);
      expect(await advanceTotpStep(db, "nobody", "s", 500)).toBe(false);
    } finally {
      await db.close();
    }
  });

  it("neither confirms nor spends a step on a replaced or unconfirmed secret", async () => {
    const db = await createDb(":memory:");
    try {
      await insertUser(db, { id: "u" });
      await upsertPendingTotpCredential(db, { userId: "u", secret: "one" });
      await upsertPendingTotpCredential(db, { userId: "u", secret: "two" });
      expect(await confirmTotpCredential(db, "u", "one", 100)).toBe(false);
      expect(await advanceTotpStep(db, "u", "two", 100)).toBe(false);
      expect(await confirmTotpCredential(db, "u", "two", 100)).toBe(true);
      expect(await advanceTotpStep(db, "u", "one", 101)).toBe(false);
      expect((await getTotpCredential(db, "u"))?.last_used_step).toBe(100);
    } finally {
      await db.close();
    }
  });

  it("prunes a set-up left unfinished for an hour, and nothing else", async () => {
    const db = await createDb(":memory:");
    try {
      const at = Date.now();
      const old = at - 61 * 60_000;
      for (const id of ["stale", "fresh", "enabled"]) await insertUser(db, { id });
      await upsertPendingTotpCredential(db, { userId: "stale", secret: "s", createdAt: old });
      await upsertPendingTotpCredential(db, { userId: "fresh", secret: "s", createdAt: at - 60_000 });
      await upsertPendingTotpCredential(db, { userId: "enabled", secret: "s", createdAt: old });
      await confirmTotpCredential(db, "enabled", "s", 100);

      expect((await pruneExpired(db, at)).pendingTotpCredentials).toBe(1);
      expect(await getTotpCredential(db, "stale")).toBeUndefined();
      expect(await getTotpCredential(db, "fresh")).toBeDefined();
      expect(await getTotpCredential(db, "enabled")).toBeDefined();
    } finally {
      await db.close();
    }
  });

  it("is removed on delete and with its user", async () => {
    const db = await createDb(":memory:");
    try {
      await insertUser(db, { id: "u" });
      await upsertPendingTotpCredential(db, { userId: "u", secret: "s" });
      // Disable and reset remove TOTP that is on, never a set-up still in progress.
      expect(await deleteTotpCredential(db, "u")).toBe(false);
      await confirmTotpCredential(db, "u", "s", 100);
      expect(await deleteTotpCredential(db, "u")).toBe(true);
      expect(await deleteTotpCredential(db, "u")).toBe(false);

      await upsertPendingTotpCredential(db, { userId: "u", secret: "s" });
      await deleteUser(db, "u");
      expect(await getTotpCredential(db, "u")).toBeUndefined();
    } finally {
      await db.close();
    }
  });
});
