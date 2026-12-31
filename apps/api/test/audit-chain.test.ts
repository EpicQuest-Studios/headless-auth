import { afterEach, describe, expect, it, vi } from "vitest";
import { AuditVerifyResponseSchema } from "@headless-auth/contracts";
import { auditMacKeyId, computeAuditEventMac, uuidv7 } from "@headless-auth/crypto";
import { getAuditChainState, insertAuditEvent, pruneExpired, withTx } from "@headless-auth/db";
import { audit, auditPruneOptions, ensureAuditChainState } from "../src/lib/audit.js";
import { createTestHarness, operatorAuth, type TestHarness } from "./helpers.js";

afterEach(() => {
  vi.useRealTimers();
});

function opHeaders(h: TestHarness): Record<string, string> {
  return { authorization: operatorAuth(h) };
}

async function verify(h: TestHarness, query = "") {
  const res = await h.app.request(`http://test.local/v1/audit/verify${query}`, {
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
        tailMac: null,
        prunedThroughSeq: 0,
        currentKeyStartSeq: null,
        otherKeyFromSeq: null,
        otherKeyToSeq: null,
        anchorStatus: null,
        breaksTruncated: false,
        breaks: [],
      });
    } finally {
      await h.db.close();
    }
  });

  it("reports partial for valid legacy unchained rows and rejects forged unchained insertions", async () => {
    const h = await createTestHarness();
    try {
      const id = uuidv7();
      const createdAt = Date.now() - 10_000;
      const mac = computeAuditEventMac(h.env.JWKS_ENCRYPTION_KEY, {
        id,
        actor: "system",
        action: "legacy.event",
        target: null,
        ip: null,
        ua: null,
        createdAt,
        chainSeq: null,
        prevMac: null,
      });
      await insertAuditEvent(h.db, {
        id,
        actor: "system",
        action: "legacy.event",
        target: null,
        ip: null,
        ua: null,
        createdAt,
        integrityMac: mac,
        integrityKeyId: auditMacKeyId(h.env.JWKS_ENCRYPTION_KEY),
      });

      const meta = { _macKey: h.env.JWKS_ENCRYPTION_KEY };
      await audit(h.db, "evt.one", "t1", "operator", meta);
      await audit(h.db, "evt.two", "t2", "operator", meta);

      const partial = await verify(h);
      expect(partial.status).toBe("partial");
      expect(partial.checked).toBe(2);
      expect(partial.unchained).toBe(1);
      expect(partial.breaks).toEqual([]);

      // Forged unchained row with random integrity_key_id is caught as unexpected_unchained.
      await insertAuditEvent(h.db, {
        id: uuidv7(),
        actor: "attacker",
        action: "fake.legacy",
        target: null,
        ip: null,
        ua: null,
        createdAt,
        integrityMac: "a".repeat(64),
        integrityKeyId: "deadbeefdeadbeef",
      });
      const forgedKey = await verify(h);
      expect(forgedKey.status).toBe("broken");
      expect(forgedKey.breaks.some((b) => b.reason === "unexpected_unchained")).toBe(true);

      // Unsigned unchained row is caught as missing_mac.
      await h.db.run(
        "DELETE FROM audit_events WHERE integrity_key_id = 'deadbeefdeadbeef'",
      );
      await insertAuditEvent(h.db, {
        id: uuidv7(),
        actor: "attacker",
        action: "unsigned.legacy",
        target: null,
        ip: null,
        ua: null,
        createdAt,
        integrityMac: null,
        integrityKeyId: null,
      });
      const missingMac = await verify(h);
      expect(missingMac.status).toBe("broken");
      expect(missingMac.breaks.some((b) => b.reason === "missing_mac")).toBe(true);

      // Invalid current-key unchained MAC is caught as invalid_mac.
      await h.db.run("UPDATE audit_events SET action = 'legacy.tampered' WHERE id = ?", id);
      const invalidUnchained = await verify(h);
      expect(invalidUnchained.status).toBe("broken");
      expect(invalidUnchained.breaks.some((b) => b.eventId === id && b.reason === "invalid_mac")).toBe(
        true,
      );
    } finally {
      await h.db.close();
    }
  });

  it("blocks integrity_key_id downgrade on current-key entries and supports key-rotation checkpoints", async () => {
    const h = await createTestHarness();
    try {
      const meta = { _macKey: h.env.JWKS_ENCRYPTION_KEY };
      await audit(h.db, "evt.one", "t1", "operator", meta);
      await audit(h.db, "evt.two", "t2", "operator", meta);

      // Downgrade bypass attempt: mutate row and randomize integrity_key_id.
      await h.db.run(
        "UPDATE audit_events SET action = 'evt.evil', integrity_key_id = '0000111122223333' WHERE chain_seq = 2",
      );
      const downgraded = await verify(h);
      expect(downgraded.status).toBe("broken");
      expect(downgraded.breaks.some((b) => b.seq === 2 && b.reason === "unexpected_key_id")).toBe(
        true,
      );

      // GET /v1/audit also marks the downgraded entry invalid (never other_key).
      const list = (await (
        await h.app.request("http://test.local/v1/audit", { headers: opHeaders(h) })
      ).json()) as { events: { action: string; integrity: string }[] };
      expect(list.events.find((e) => e.action === "evt.evil")?.integrity).toBe("invalid");
    } finally {
      await h.db.close();
    }

    // Legitimate JWKS_ENCRYPTION_KEY rotation via boot checkpoint.
    const oldKey = "old-jwks-key-at-least-32-bytes-long!!";
    const newKey = "new-jwks-key-at-least-32-bytes-long!!";
    const hRot = await createTestHarness({ JWKS_ENCRYPTION_KEY: oldKey });
    try {
      await audit(hRot.db, "pre.one", "t1", "operator", { _macKey: oldKey });
      await audit(hRot.db, "pre.two", "t2", "operator", { _macKey: oldKey });

      await ensureAuditChainState(hRot.db, newKey);
      const hNew = await createTestHarness({ JWKS_ENCRYPTION_KEY: newKey });
      try {
        // Point verification directly using a swapped env object on hRot is cleaner; mutate env key:
        (hRot.env as { JWKS_ENCRYPTION_KEY: string }).JWKS_ENCRYPTION_KEY = newKey;
        const rotated = await verify(hRot);
        expect(rotated.status).toBe("other_key");
        expect(rotated.currentKeyStartSeq).toBe(3);
        expect(rotated.otherKey).toBe(2);
        expect(rotated.otherKeyFromSeq).toBe(1);
        expect(rotated.otherKeyToSeq).toBe(2);
        expect(rotated.breaks).toEqual([]);

        // Post-rotation downgrade on checkpoint seq 3 still fails.
        await hRot.db.run(
          "UPDATE audit_events SET integrity_key_id = '9999aaaabbbbcccc' WHERE chain_seq = 3",
        );
        const postTamper = await verify(hRot);
        expect(postTamper.status).toBe("broken");
        expect(postTamper.breaks.some((b) => b.seq === 3 && b.reason === "unexpected_key_id")).toBe(
          true,
        );
      } finally {
        await hNew.db.close();
      }
    } finally {
      await hRot.db.close();
    }
  });

  it("signs audit_chain_state and supports external anchor verification", async () => {
    const h = await createTestHarness();
    try {
      const meta = { _macKey: h.env.JWKS_ENCRYPTION_KEY };
      await audit(h.db, "a1", "t1", "operator", meta);
      await audit(h.db, "a2", "t2", "operator", meta);
      const stateAt2 = (await getAuditChainState(h.db))!;
      await audit(h.db, "a3", "t3", "operator", meta);
      const stateAt3 = (await getAuditChainState(h.db))!;

      const baseline = await verify(h);
      expect(baseline.status).toBe("valid");
      expect(baseline.tailSeq).toBe(3);
      expect(baseline.tailMac).toMatch(/^[0-9a-f]{64}$/);

      // Matching anchor succeeds.
      const matched = await verify(
        h,
        `?anchor_seq=${baseline.tailSeq}&anchor_mac=${baseline.tailMac}`,
      );
      expect(matched.status).toBe("valid");
      expect(matched.anchorStatus).toBe("matched");

      // Mismatched anchor fails.
      const badAnchor = await verify(h, `?anchor_seq=3&anchor_mac=${"0".repeat(64)}`);
      expect(badAnchor.status).toBe("broken");
      expect(badAnchor.anchorStatus).toBe("mismatch");
      expect(badAnchor.breaks.some((b) => b.reason === "anchor_mismatch")).toBe(true);

      // Pair validation requires both params.
      const halfAnchor = await h.app.request("http://test.local/v1/audit/verify?anchor_seq=3", {
        headers: opHeaders(h),
      });
      expect(halfAnchor.status).toBe(400);

      // Mutating audit_chain_state directly without re-signing fails state_mac_invalid.
      await h.db.run("UPDATE audit_chain_state SET last_seq = 2 WHERE id = 1");
      const tamperedState = await verify(h);
      expect(tamperedState.status).toBe("broken");
      expect(tamperedState.breaks.some((b) => b.reason === "state_mac_invalid")).toBe(true);

      // Rolling back audit_chain_state to an older validly-signed row while seq 3 survives
      // is still caught as tail_mismatch even without an external anchor.
      await h.db.run(
        `UPDATE audit_chain_state
         SET last_seq = ?, last_mac = ?, pruned_through_seq = ?, pruned_through_mac = ?,
             current_key_id = ?, current_key_start_seq = ?, legacy_other_key_unchained = ?, state_mac = ?
         WHERE id = 1`,
        stateAt2.last_seq,
        stateAt2.last_mac,
        stateAt2.pruned_through_seq,
        stateAt2.pruned_through_mac,
        stateAt2.current_key_id,
        stateAt2.current_key_start_seq,
        stateAt2.legacy_other_key_unchained,
        stateAt2.state_mac,
      );
      const rolledState = await verify(h);
      expect(rolledState.status).toBe("broken");
      expect(rolledState.breaks.some((b) => b.seq === 3 && b.reason === "tail_mismatch")).toBe(true);
      await h.db.run(
        `UPDATE audit_chain_state
         SET last_seq = ?, last_mac = ?, pruned_through_seq = ?, pruned_through_mac = ?,
             current_key_id = ?, current_key_start_seq = ?, legacy_other_key_unchained = ?, state_mac = ?
         WHERE id = 1`,
        stateAt3.last_seq,
        stateAt3.last_mac,
        stateAt3.pruned_through_seq,
        stateAt3.pruned_through_mac,
        stateAt3.current_key_id,
        stateAt3.current_key_start_seq,
        stateAt3.legacy_other_key_unchained,
        stateAt3.state_mac,
      );

      // Simulated whole-DB wipe-to-empty is still caught by the external anchor.
      await h.db.run("DELETE FROM audit_events");
      await h.db.run("DELETE FROM audit_chain_state");
      const wiped = await verify(
        h,
        `?anchor_seq=${baseline.tailSeq}&anchor_mac=${baseline.tailMac}`,
      );
      expect(wiped.status).toBe("broken");
      expect(wiped.anchorStatus).toBe("mismatch");
    } finally {
      await h.db.close();
    }
  });

  it("detects row mutation, mid-log deletion, head deletion, and tail deletion", async () => {
    const h = await createTestHarness();
    try {
      const meta = { _macKey: h.env.JWKS_ENCRYPTION_KEY };
      await audit(h.db, "e1", "t1", "operator", meta);
      await audit(h.db, "e2", "t2", "operator", meta);
      await audit(h.db, "e3", "t3", "operator", meta);

      await h.db.run("DELETE FROM audit_events WHERE chain_seq = 2");
      const mid = await verify(h);
      expect(mid.status).toBe("broken");
      expect(mid.breaks.some((b) => b.seq === 3 && b.reason === "seq_gap")).toBe(true);
      expect(mid.breaks.some((b) => b.seq === 3 && b.reason === "prev_mac_mismatch")).toBe(true);
    } finally {
      await h.db.close();
    }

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
  });

  it("prunes only the contiguous expired prefix on non-monotonic timestamps and handles pruned anchors", async () => {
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
      await audit(h.db, "new.four", "t4", "operator", meta);

      // Clock-skewed pod writes an older timestamp at seq 5 after newer seq 3..4.
      vi.setSystemTime(base + 1 * 24 * 60 * 60 * 1000);
      await audit(h.db, "skewed.five", "t5", "operator", meta);

      const pre = await verify(h);
      const seq1Row = await h.db.get<{ integrity_mac: string }>(
        "SELECT integrity_mac FROM audit_events WHERE chain_seq = 1",
      );

      vi.setSystemTime(base + 95 * 24 * 60 * 60 * 1000);
      const report = await pruneExpired(
        h.db,
        Date.now(),
        auditPruneOptions(h.env.JWKS_ENCRYPTION_KEY),
      );
      // Only seq 1..2 are pruned; seq 5 is preserved because seq 3..4 are unexpired!
      expect(report.auditEvents).toBe(2);

      const post = await verify(h, `?anchor_seq=1&anchor_mac=${seq1Row!.integrity_mac}`);
      expect(post.status).toBe("valid");
      expect(post.checked).toBe(3);
      expect(post.headSeq).toBe(3);
      expect(post.tailSeq).toBe(5);
      expect(post.tailMac).toBe(pre.tailMac);
      expect(post.prunedThroughSeq).toBe(2);
      expect(post.anchorStatus).toBe("pruned");
    } finally {
      await h.db.close();
    }
  });

  it("buffers audit entries per tx, discards rolled-back entries, and streams >1,000 rows", async () => {
    const h = await createTestHarness();
    try {
      const meta = { _macKey: h.env.JWKS_ENCRYPTION_KEY };

      // Rolled-back savepoint discards buffered audit entries cleanly.
      await withTx(h.db, async (tx) => {
        await audit(tx, "outer.kept", "t1", "operator", meta);
        await expect(
          withTx(tx, async (sp) => {
            await audit(sp, "inner.dropped", "t2", "operator", meta);
            throw new Error("rollback savepoint");
          }),
        ).rejects.toThrow("rollback savepoint");
      });

      // 20 concurrent transactions flush cleanly under the final leaf lock.
      await Promise.all(
        Array.from({ length: 20 }, (_, i) =>
          withTx(h.db, async (tx) => {
            await audit(tx, `conc.${i}`, `t${i}`, "operator", meta);
          }),
        ),
      );

      // Add >1,000 more entries in one batched tx to exercise multi-batch streaming verify.
      await withTx(h.db, async (tx) => {
        for (let i = 0; i < 1100; i += 1) {
          await audit(tx, `bulk.${i}`, undefined, "system", meta);
        }
      });

      const dropped = await h.db.get("SELECT id FROM audit_events WHERE action = 'inner.dropped'");
      expect(dropped).toBeUndefined();

      const res = await verify(h);
      expect(res.status).toBe("valid");
      expect(res.checked).toBe(1121);
      expect(res.headSeq).toBe(1);
      expect(res.tailSeq).toBe(1121);
      expect(res.breaks).toEqual([]);
    } finally {
      await h.db.close();
    }
  });
});
