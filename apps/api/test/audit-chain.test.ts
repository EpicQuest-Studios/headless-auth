import { afterEach, describe, expect, it, vi } from "vitest";
import { AuditVerifyResponseSchema } from "@headless-auth/contracts";
import { uuidv7 } from "@headless-auth/crypto";
import { insertAuditEvent, pruneExpired } from "@headless-auth/db";
import { audit } from "../src/lib/audit.js";
import { createTestHarness, operatorAuth, type TestHarness } from "./helpers.js";

afterEach(() => {
  vi.useRealTimers();
});

function opHeaders(h: TestHarness): Record<string, string> {
  return { authorization: operatorAuth(h) };
}

async function verify(h: TestHarness) {
  const res = await h.app.request("http://test.local/v1/audit/verify", {
    headers: opHeaders(h),
  });
  expect(res.status).toBe(200);
  return AuditVerifyResponseSchema.parse(await res.json());
}

describe("audit log chaining and GET /v1/audit/verify", () => {
  it("requires operator auth and reports empty on a fresh database", async () => {
    const h = await createTestHarness();
    try {
      const unauth = await h.app.request("http://test.local/v1/audit/verify");
      expect(unauth.status).toBe(401);

      const res = await verify(h);
      expect(res).toEqual({
        status: "empty",
        checked: 0,
        unchained: 0,
        otherKey: 0,
        headSeq: null,
        tailSeq: null,
        prunedThroughSeq: 0,
        breaks: [],
      });
    } finally {
      await h.db.close();
    }
  });

  it("verifies a contiguous chain and counts legacy unchained rows separately", async () => {
    const h = await createTestHarness();
    try {
      await insertAuditEvent(h.db, {
        id: uuidv7(),
        actor: "system",
        action: "legacy.event",
        target: null,
        ip: null,
        ua: null,
        createdAt: Date.now() - 10_000,
        integrityMac: null,
        integrityKeyId: null,
      });

      const meta = { _macKey: h.env.JWKS_ENCRYPTION_KEY };
      await audit(h.db, "evt.one", "t1", "operator", meta);
      await audit(h.db, "evt.two", "t2", "operator", meta);
      await audit(h.db, "evt.three", "t3", "operator", meta);

      const res = await verify(h);
      expect(res).toEqual({
        status: "valid",
        checked: 3,
        unchained: 1,
        otherKey: 0,
        headSeq: 1,
        tailSeq: 3,
        prunedThroughSeq: 0,
        breaks: [],
      });
    } finally {
      await h.db.close();
    }
  });

  it("detects row mutation (invalid_mac) and missing MAC (missing_mac)", async () => {
    const h = await createTestHarness();
    try {
      const meta = { _macKey: h.env.JWKS_ENCRYPTION_KEY };
      await audit(h.db, "evt.one", "t1", "operator", meta);
      await audit(h.db, "evt.two", "t2", "operator", meta);
      await audit(h.db, "evt.three", "t3", "operator", meta);

      await h.db.run("UPDATE audit_events SET action = 'evt.tampered' WHERE chain_seq = 2");
      const mutated = await verify(h);
      expect(mutated.status).toBe("broken");
      expect(mutated.breaks.some((b) => b.seq === 2 && b.reason === "invalid_mac")).toBe(true);

      await h.db.run("UPDATE audit_events SET integrity_mac = NULL WHERE chain_seq = 2");
      const stripped = await verify(h);
      expect(stripped.status).toBe("broken");
      expect(stripped.breaks.some((b) => b.seq === 2 && b.reason === "missing_mac")).toBe(true);
    } finally {
      await h.db.close();
    }
  });

  it("detects mid-log deletion (seq_gap and prev_mac_mismatch), head deletion, and tail deletion", async () => {
    // Mid-log deletion
    const hMid = await createTestHarness();
    try {
      const meta = { _macKey: hMid.env.JWKS_ENCRYPTION_KEY };
      await audit(hMid.db, "e1", "t1", "operator", meta);
      await audit(hMid.db, "e2", "t2", "operator", meta);
      await audit(hMid.db, "e3", "t3", "operator", meta);

      await hMid.db.run("DELETE FROM audit_events WHERE chain_seq = 2");
      const mid = await verify(hMid);
      expect(mid.status).toBe("broken");
      expect(mid.breaks.some((b) => b.seq === 3 && b.reason === "seq_gap")).toBe(true);
      expect(mid.breaks.some((b) => b.seq === 3 && b.reason === "prev_mac_mismatch")).toBe(true);
    } finally {
      await hMid.db.close();
    }

    // Head deletion
    const hHead = await createTestHarness();
    try {
      const meta = { _macKey: hHead.env.JWKS_ENCRYPTION_KEY };
      await audit(hHead.db, "e1", "t1", "operator", meta);
      await audit(hHead.db, "e2", "t2", "operator", meta);

      await hHead.db.run("DELETE FROM audit_events WHERE chain_seq = 1");
      const head = await verify(hHead);
      expect(head.status).toBe("broken");
      expect(head.breaks.some((b) => b.seq === 2 && b.reason === "head_mismatch")).toBe(true);
    } finally {
      await hHead.db.close();
    }

    // Tail deletion
    const hTail = await createTestHarness();
    try {
      const meta = { _macKey: hTail.env.JWKS_ENCRYPTION_KEY };
      await audit(hTail.db, "e1", "t1", "operator", meta);
      await audit(hTail.db, "e2", "t2", "operator", meta);

      await hTail.db.run("DELETE FROM audit_events WHERE chain_seq = 2");
      const tail = await verify(hTail);
      expect(tail.status).toBe("broken");
      expect(tail.breaks.some((b) => b.seq === 1 && b.reason === "tail_mismatch")).toBe(true);
    } finally {
      await hTail.db.close();
    }

    // Deleting every row while chain state still expects rows
    const hAll = await createTestHarness();
    try {
      const meta = { _macKey: hAll.env.JWKS_ENCRYPTION_KEY };
      await audit(hAll.db, "e1", "t1", "operator", meta);
      await hAll.db.run("DELETE FROM audit_events WHERE chain_seq = 1");
      const all = await verify(hAll);
      expect(all.status).toBe("broken");
      expect(all.breaks.some((b) => b.seq === 1 && b.reason === "tail_mismatch")).toBe(true);
    } finally {
      await hAll.db.close();
    }
  });

  it("stays valid after janitor 90-day retention pruning advances prunedThroughSeq", async () => {
    vi.useFakeTimers();
    const base = new Date("2026-01-01T00:00:00Z").getTime();
    vi.setSystemTime(base);
    const h = await createTestHarness();
    try {
      const meta = { _macKey: h.env.JWKS_ENCRYPTION_KEY };
      await audit(h.db, "old.one", "t1", "operator", meta);
      await audit(h.db, "old.two", "t2", "operator", meta);

      vi.setSystemTime(base + 95 * 24 * 60 * 60 * 1000);
      await audit(h.db, "new.three", "t3", "operator", meta);

      const report = await pruneExpired(h.db, Date.now());
      expect(report.auditEvents).toBe(2);

      const res = await verify(h);
      expect(res).toEqual({
        status: "valid",
        checked: 1,
        unchained: 0,
        otherKey: 0,
        headSeq: 3,
        tailSeq: 3,
        prunedThroughSeq: 2,
        breaks: [],
      });

      // Deleting the surviving head after pruning still fails head_mismatch.
      await h.db.run("DELETE FROM audit_events WHERE chain_seq = 3");
      const afterHeadDelete = await verify(h);
      expect(afterHeadDelete.status).toBe("broken");
      expect(afterHeadDelete.breaks.some((b) => b.reason === "tail_mismatch")).toBe(true);
    } finally {
      await h.db.close();
    }
  });

  it("reports other_key after JWKS_ENCRYPTION_KEY rotation without false positives", async () => {
    const h = await createTestHarness();
    try {
      await audit(h.db, "old.key.event", "t1", "operator", {
        _macKey: "previous-jwks-key-at-least-32-bytes!!",
      });
      await audit(h.db, "new.key.event", "t2", "operator", {
        _macKey: h.env.JWKS_ENCRYPTION_KEY,
      });

      const res = await verify(h);
      expect(res.status).toBe("other_key");
      expect(res.checked).toBe(2);
      expect(res.otherKey).toBe(1);
      expect(res.breaks).toEqual([]);
    } finally {
      await h.db.close();
    }
  });
});
