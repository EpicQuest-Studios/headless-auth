import { describe, expect, it } from "vitest";
import {
  claimDueOutbox,
  createDb,
  deleteOutbox,
  deleteUser,
  enqueueEmailOutbox,
  insertUser,
  pendingOutboxStats,
  pruneExpired,
  releaseOutbox,
  rescheduleOutbox,
  type Db,
} from "../src/index.js";

const T0 = 1_800_000_000_000;
const LEASE = 60_000;

async function withDb(fn: (db: Db) => Promise<void>): Promise<void> {
  const db = await createDb(":memory:");
  try {
    await fn(db);
  } finally {
    await db.close();
  }
}

const row = (id: string, overrides: Partial<Parameters<typeof enqueueEmailOutbox>[1]> = {}) => ({
  id,
  userId: null,
  kind: "password_reset",
  payload: `sealed-${id}`,
  expiresAt: T0 + 15 * 60_000,
  at: T0,
  ...overrides,
});

describe("email_outbox queries", () => {
  it("enqueues a due row and claims it with a lease and a token", async () => {
    await withDb(async (db) => {
      await enqueueEmailOutbox(db, row("a"));
      const claimed = await claimDueOutbox(db, "email_outbox", { at: T0, limit: 10, leaseMs: LEASE, token: "tok-1" });
      expect(claimed).toHaveLength(1);
      expect(claimed[0]).toMatchObject({
        id: "a",
        kind: "password_reset",
        payload: "sealed-a",
        attempts: 1,
        expires_at: T0 + 15 * 60_000,
        claimed_until: T0 + LEASE,
      });
    });
  });

  it("does not hand a leased row to a second claimer until the lease ends", async () => {
    await withDb(async (db) => {
      await enqueueEmailOutbox(db, row("a"));
      await claimDueOutbox(db, "email_outbox", { at: T0, limit: 10, leaseMs: LEASE, token: "one" });
      expect(await claimDueOutbox(db, "email_outbox", { at: T0 + 1, limit: 10, leaseMs: LEASE, token: "two" })).toHaveLength(0);
      expect(await claimDueOutbox(db, "email_outbox", { at: T0 + LEASE - 1, limit: 10, leaseMs: LEASE, token: "two" })).toHaveLength(0);
      const again = await claimDueOutbox(db, "email_outbox", { at: T0 + LEASE, limit: 10, leaseMs: LEASE, token: "two" });
      expect(again).toHaveLength(1);
      expect(again[0]?.attempts).toBe(2);
    });
  });

  it("respects the limit, and only claims due rows, oldest first", async () => {
    await withDb(async (db) => {
      await enqueueEmailOutbox(db, row("late", { at: T0 + 5_000 }));
      await enqueueEmailOutbox(db, row("first", { at: T0 }));
      await enqueueEmailOutbox(db, row("second", { at: T0 + 1 }));
      const claimed = await claimDueOutbox(db, "email_outbox", { at: T0 + 100, limit: 1, leaseMs: LEASE, token: "t" });
      expect(claimed.map((r) => r.id)).toEqual(["first"]);
      const rest = await claimDueOutbox(db, "email_outbox", { at: T0 + 100, limit: 10, leaseMs: LEASE, token: "t2" });
      expect(rest.map((r) => r.id)).toEqual(["second"]);
    });
  });

  it("never claims a row whose code has expired", async () => {
    await withDb(async (db) => {
      await enqueueEmailOutbox(db, row("dead", { expiresAt: T0 + 1_000 }));
      expect(await claimDueOutbox(db, "email_outbox", { at: T0 + 1_000, limit: 10, leaseMs: LEASE, token: "t" })).toHaveLength(0);
    });
  });

  it("deletes only for the current claim token", async () => {
    await withDb(async (db) => {
      await enqueueEmailOutbox(db, row("a"));
      await claimDueOutbox(db, "email_outbox", { at: T0, limit: 10, leaseMs: LEASE, token: "old" });
      await claimDueOutbox(db, "email_outbox", { at: T0 + LEASE, limit: 10, leaseMs: LEASE, token: "new" });

      expect(await deleteOutbox(db, "email_outbox", "a", "old")).toBe(false);
      expect(await pendingOutboxStats(db, "email_outbox", T0 + LEASE)).toMatchObject({ pending: 1 });
      expect(await deleteOutbox(db, "email_outbox", "a", "new")).toBe(true);
      expect(await pendingOutboxStats(db, "email_outbox", T0 + LEASE)).toMatchObject({ pending: 0 });
    });
  });

  it("reschedules only for the current claim token, and clears the lease", async () => {
    await withDb(async (db) => {
      await enqueueEmailOutbox(db, row("a"));
      await claimDueOutbox(db, "email_outbox", { at: T0, limit: 10, leaseMs: LEASE, token: "old" });
      await claimDueOutbox(db, "email_outbox", { at: T0 + LEASE, limit: 10, leaseMs: LEASE, token: "new" });

      expect(await rescheduleOutbox(db, "email_outbox", "a", "old", T0 + 999_999)).toBe(false);
      expect(await rescheduleOutbox(db, "email_outbox", "a", "new", T0 + LEASE + 5_000)).toBe(true);

      expect(await claimDueOutbox(db, "email_outbox", { at: T0 + LEASE + 4_999, limit: 10, leaseMs: LEASE, token: "x" })).toHaveLength(0);
      const due = await claimDueOutbox(db, "email_outbox", { at: T0 + LEASE + 5_000, limit: 10, leaseMs: LEASE, token: "y" });
      expect(due.map((r) => r.id)).toEqual(["a"]);
      expect(due[0]?.attempts).toBe(3);
    });
  });

  it("releases claimed rows right away and gives the attempt back", async () => {
    await withDb(async (db) => {
      await enqueueEmailOutbox(db, row("a"));
      await enqueueEmailOutbox(db, row("b"));
      await claimDueOutbox(db, "email_outbox", { at: T0, limit: 10, leaseMs: LEASE, token: "mine" });

      expect(await releaseOutbox(db, "email_outbox", ["a", "b"], "someone-else")).toBe(0);
      expect(await releaseOutbox(db, "email_outbox", ["a", "b"], "mine")).toBe(2);
      const again = await claimDueOutbox(db, "email_outbox", { at: T0 + 1, limit: 10, leaseMs: LEASE, token: "next" });
      expect(again.map((r) => r.id).sort()).toEqual(["a", "b"]);
      expect(again.every((r) => r.attempts === 1)).toBe(true);
      expect(await releaseOutbox(db, "email_outbox", [], "mine")).toBe(0);
    });
  });

  it("reports pending count and oldest age, ignoring expired rows", async () => {
    await withDb(async (db) => {
      expect(await pendingOutboxStats(db, "email_outbox", T0)).toEqual({ pending: 0, oldestAgeSeconds: 0 });
      await enqueueEmailOutbox(db, row("old", { at: T0 }));
      await enqueueEmailOutbox(db, row("new", { at: T0 + 30_000 }));
      await enqueueEmailOutbox(db, row("dead", { at: T0, expiresAt: T0 + 10_000 }));
      expect(await pendingOutboxStats(db, "email_outbox", T0 + 60_000)).toEqual({ pending: 2, oldestAgeSeconds: 60 });
    });
  });

  it("removes a user's queued mail when the user is erased", async () => {
    await withDb(async (db) => {
      await insertUser(db, { id: "u1" });
      await enqueueEmailOutbox(db, row("a", { userId: "u1" }));
      await enqueueEmailOutbox(db, row("b"));
      await deleteUser(db, "u1");
      expect((await pendingOutboxStats(db, "email_outbox", T0)).pending).toBe(1);
    });
  });

  it("is swept by the janitor an hour after the code expired, and not before", async () => {
    await withDb(async (db) => {
      await enqueueEmailOutbox(db, row("a", { expiresAt: T0 + 1_000 }));
      await enqueueEmailOutbox(db, row("live", { expiresAt: T0 + 3 * 60 * 60_000 }));
      expect((await pruneExpired(db, T0 + 1_000 + 60 * 60_000 - 1)).emailOutbox).toBe(0);
      expect((await pruneExpired(db, T0 + 1_000 + 60 * 60_000 + 1)).emailOutbox).toBe(1);
      expect((await pendingOutboxStats(db, "email_outbox", T0)).pending).toBe(1);
    });
  });

  it("never stores the payload anywhere but the payload column", async () => {
    await withDb(async (db) => {
      await enqueueEmailOutbox(db, row("a", { payload: "opaque-sealed-blob" }));
      const raw = await db.get<Record<string, unknown>>("SELECT * FROM email_outbox WHERE id = ?", "a");
      const otherColumns = Object.entries(raw ?? {}).filter(([name]) => name !== "payload");
      expect(JSON.stringify(otherColumns)).not.toContain("opaque-sealed-blob");
    });
  });
});
