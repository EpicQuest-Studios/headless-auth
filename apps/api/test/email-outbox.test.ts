import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createDb, deleteUser, enqueueEmailOutbox, insertUser, pendingEmailOutboxStats, withTx, type Db } from "@headless-auth/db";
import { EmailSendError, type EmailMessage, type EmailProvider } from "@headless-auth/email";
import { createEmailOutbox, type EmailOutbox } from "../src/lib/email-outbox.js";

const KEY = "email-queue-key-for-tests-0123456789";
const OTHER_KEY = "a-different-queue-key-0123456789ab";
const ADDRESS = "alice.secret@example.com";
const CODE = "prt_SECRETCODEABCDEFGHIJKLMNOP0123";
const T0 = 1_800_000_000_000;

let db: Db;
let clock = T0;
const now = () => clock;

beforeEach(async () => {
  db = await createDb(":memory:");
  clock = T0;
});
afterEach(async () => {
  await db.close();
});

function message(id: string, overrides: Partial<EmailMessage> = {}): EmailMessage {
  return {
    id,
    kind: "password_reset",
    to: ADDRESS,
    subject: "Reset your password",
    text: `Your code is ${CODE}`,
    html: `<p>Your code is ${CODE}</p>`,
    code: CODE,
    expiresAt: T0 + 15 * 60_000,
    ...overrides,
  };
}

class StubProvider implements EmailProvider {
  readonly name = "webhook";
  readonly sent: EmailMessage[] = [];
  calls = 0;
  behaviour: (message: EmailMessage, call: number) => Promise<void> | void = () => {};
  async send(m: EmailMessage): Promise<void> {
    this.calls += 1;
    await this.behaviour(m, this.calls);
    this.sent.push(m);
  }
}

function makeOutbox(provider: EmailProvider, overrides: Partial<Parameters<typeof createEmailOutbox>[0]> = {}) {
  const logs: Record<string, unknown>[] = [];
  const outbox = createEmailOutbox({
    db,
    provider,
    key: KEY,
    now,
    random: () => 0.5,
    log: (entry) => logs.push(entry),
    ...overrides,
  });
  return { outbox, logs };
}

async function put(outbox: EmailOutbox, m: EmailMessage, tx: Db = db) {
  await outbox.enqueue(tx, m);
}

const count = async () =>
  (await db.get<{ n: number }>("SELECT CAST(count(*) AS integer) AS n FROM email_outbox"))!.n;

describe("email outbox worker", () => {
  it("sends a queued mail once, with the code inside it, and removes the row", async () => {
    const provider = new StubProvider();
    const { outbox } = makeOutbox(provider);
    await put(outbox, message("m1"));
    expect(await count()).toBe(1);

    await outbox.runOnce();
    expect(provider.sent).toHaveLength(1);
    expect(provider.sent[0]).toMatchObject({ id: "m1", to: ADDRESS, code: CODE });
    expect(provider.sent[0]!.text).toContain(CODE);
    expect(await count()).toBe(0);

    await outbox.runOnce();
    expect(provider.calls).toBe(1);
  });

  it("leaves no queued mail when the surrounding transaction rolls back", async () => {
    const provider = new StubProvider();
    const { outbox } = makeOutbox(provider);
    await expect(
      withTx(db, async (tx) => {
        await put(outbox, message("m1"), tx);
        throw new Error("boom");
      }),
    ).rejects.toThrow("boom");
    expect(await count()).toBe(0);
    await outbox.runOnce();
    expect(provider.calls).toBe(0);
  });

  it("queues nothing when the provider is disabled", async () => {
    const provider = new StubProvider();
    (provider as { name: string }).name = "disabled";
    const { outbox } = makeOutbox(provider);
    expect(outbox.enabled).toBe(false);
    await put(outbox, message("m1"));
    expect(await count()).toBe(0);
  });

  it("stores no address, subject or code in the clear", async () => {
    const { outbox } = makeOutbox(new StubProvider());
    await put(outbox, message("m1"));
    const raw = await db.all<Record<string, unknown>>("SELECT * FROM email_outbox");
    const dump = JSON.stringify(raw);
    expect(dump).not.toContain(ADDRESS);
    expect(dump).not.toContain("alice");
    expect(dump).not.toContain(CODE);
    expect(dump).not.toContain("Reset your password");
    expect(raw[0]).toMatchObject({ id: "m1", kind: "password_reset" });
  });

  it("removes queued mail when the user is erased", async () => {
    const { outbox } = makeOutbox(new StubProvider());
    await insertUser(db, { id: "u1" });
    await put(outbox, message("m1", { userId: "u1" }));
    await deleteUser(db, "u1");
    expect(await count()).toBe(0);
  });

  describe("failures", () => {
    it("reschedules a retryable failure on the 5s, 15s, 45s, 2min, 5min schedule", async () => {
      const provider = new StubProvider();
      provider.behaviour = () => {
        throw new EmailSendError("http_503", { retryable: true });
      };
      const { outbox } = makeOutbox(provider);
      await put(outbox, message("m1", { expiresAt: T0 + 60 * 60_000 }));

      const waits: number[] = [];
      for (let i = 0; i < 6; i++) {
        await outbox.runOnce();
        const row = await db.get<{ next_attempt_at: number; attempts: number }>(
          "SELECT next_attempt_at, attempts FROM email_outbox",
        );
        waits.push(row!.next_attempt_at - clock);
        clock = row!.next_attempt_at;
      }
      expect(waits).toEqual([5_000, 15_000, 45_000, 120_000, 300_000, 300_000]);
      expect(provider.calls).toBe(6);
    });

    it("spreads retries by up to 20 percent", async () => {
      const provider = new StubProvider();
      provider.behaviour = () => {
        throw new EmailSendError("network", { retryable: true });
      };
      const low = makeOutbox(provider, { random: () => 0 });
      await put(low.outbox, message("m1"));
      await low.outbox.runOnce();
      const lowRow = await db.get<{ next_attempt_at: number }>("SELECT next_attempt_at FROM email_outbox");
      expect(lowRow!.next_attempt_at - T0).toBe(4_000);

      await db.run("DELETE FROM email_outbox");
      const high = makeOutbox(provider, { random: () => 1 });
      await put(high.outbox, message("m2"));
      await high.outbox.runOnce();
      const highRow = await db.get<{ next_attempt_at: number }>("SELECT next_attempt_at FROM email_outbox");
      expect(highRow!.next_attempt_at - T0).toBe(6_000);
    });

    it("honours a longer Retry-After", async () => {
      const provider = new StubProvider();
      provider.behaviour = () => {
        throw new EmailSendError("http_429", { retryable: true, retryAfterMs: 90_000 });
      };
      const { outbox } = makeOutbox(provider);
      await put(outbox, message("m1"));
      await outbox.runOnce();
      const row = await db.get<{ next_attempt_at: number }>("SELECT next_attempt_at FROM email_outbox");
      expect(row!.next_attempt_at - T0).toBe(90_000);
    });

    it("deletes the row after a permanent failure and does not retry", async () => {
      const provider = new StubProvider();
      provider.behaviour = () => {
        throw new EmailSendError("http_400", { retryable: false });
      };
      const { outbox } = makeOutbox(provider);
      await put(outbox, message("m1"));
      await outbox.runOnce();
      expect(await count()).toBe(0);
      clock += 10 * 60_000;
      await outbox.runOnce();
      expect(provider.calls).toBe(1);
    });

    it("treats an unexpected error as retryable", async () => {
      const provider = new StubProvider();
      provider.behaviour = () => {
        throw new Error("unexpected");
      };
      const { outbox, logs } = makeOutbox(provider);
      await put(outbox, message("m1"));
      await outbox.runOnce();
      expect(await count()).toBe(1);
      expect(logs.some((l) => l.result === "retry" && l.code === "unexpected")).toBe(true);
    });

    it("gives up when the next attempt would fall after the code expires", async () => {
      const provider = new StubProvider();
      provider.behaviour = () => {
        throw new EmailSendError("http_503", { retryable: true });
      };
      const { outbox } = makeOutbox(provider);
      await put(outbox, message("m1", { expiresAt: T0 + 3_000 }));
      await outbox.runOnce();
      expect(await count()).toBe(0);
    });

    it("never sends after the code expired", async () => {
      const provider = new StubProvider();
      const { outbox } = makeOutbox(provider);
      await put(outbox, message("m1", { expiresAt: T0 + 1_000 }));
      clock = T0 + 1_000;
      await outbox.runOnce();
      expect(provider.calls).toBe(0);
    });

    it("sends once the provider recovers, within the code's life", async () => {
      const provider = new StubProvider();
      let down = true;
      provider.behaviour = () => {
        if (down) throw new EmailSendError("network", { retryable: true });
      };
      const { outbox } = makeOutbox(provider);
      await put(outbox, message("m1"));
      await outbox.runOnce();
      expect(provider.sent).toHaveLength(0);
      down = false;
      clock += 5_000;
      await outbox.runOnce();
      expect(provider.sent.map((m) => m.id)).toEqual(["m1"]);
      expect(await count()).toBe(0);
    });
  });

  describe("a wrong or rotated queue key", () => {
    it("never deletes a mail it cannot open, counts it, and lets a pod with the right key send it", async () => {
      const wrongProvider = new StubProvider();
      const wrong = makeOutbox(wrongProvider, { key: OTHER_KEY });
      const right = makeOutbox(new StubProvider());
      await put(right.outbox, message("m1"));

      await wrong.outbox.runOnce();
      expect(wrongProvider.calls).toBe(0);
      expect(await count()).toBe(1);
      expect(wrong.outbox.counters()).toContainEqual({
        kind: "password_reset",
        provider: "webhook",
        result: "undecryptable",
        count: 1,
      });
      const row = await db.get<{ next_attempt_at: number }>("SELECT next_attempt_at FROM email_outbox");
      expect(row!.next_attempt_at - T0).toBe(5 * 60_000);

      clock += 5 * 60_000;
      const rightProvider = new StubProvider();
      const retry = makeOutbox(rightProvider);
      await retry.outbox.runOnce();
      expect(rightProvider.sent.map((m) => m.id)).toEqual(["m1"]);
      expect(await count()).toBe(0);
    });

    it("leaves an unopenable mail for the janitor once its code expires", async () => {
      const wrong = makeOutbox(new StubProvider(), { key: OTHER_KEY });
      const right = makeOutbox(new StubProvider());
      await put(right.outbox, message("m1", { expiresAt: T0 + 60_000 }));
      clock = T0 + 60_000;
      await wrong.outbox.runOnce();
      expect(await count()).toBe(1);
    });
  });

  describe("leases between workers", () => {
    it("lets only one worker send a row while it is leased, and another take over after 60 seconds", async () => {
      const slow = new StubProvider();
      let release!: () => void;
      slow.behaviour = () => new Promise<void>((resolve) => (release = resolve));
      const a = makeOutbox(slow);
      const bProvider = new StubProvider();
      const b = makeOutbox(bProvider);
      await put(a.outbox, message("m1"));

      const aPass = a.outbox.runOnce();
      await vi.waitFor(() => expect(slow.calls).toBe(1));

      clock += 59_000;
      await b.outbox.runOnce();
      expect(bProvider.calls).toBe(0);

      clock += 1_000;
      await b.outbox.runOnce();
      expect(bProvider.sent.map((m) => m.id)).toEqual(["m1"]);
      expect(await count()).toBe(0);

      release();
      await aPass;
    });

    it("lets a stalled worker finish late without touching the new owner's row", async () => {
      const stalled = new StubProvider();
      let release!: () => void;
      stalled.behaviour = () => new Promise<void>((resolve) => (release = resolve));
      const a = makeOutbox(stalled);
      const failing = new StubProvider();
      failing.behaviour = () => {
        throw new EmailSendError("http_503", { retryable: true });
      };
      const b = makeOutbox(failing);
      await put(a.outbox, message("m1"));

      const aPass = a.outbox.runOnce();
      await vi.waitFor(() => expect(stalled.calls).toBe(1));
      clock += 60_000;
      await b.outbox.runOnce();
      const before = await db.get<{ claim_token: string | null; next_attempt_at: number; attempts: number }>(
        "SELECT claim_token, next_attempt_at, attempts FROM email_outbox",
      );
      expect(before!.attempts).toBe(2);

      release();
      await aPass;
      const after = await db.get<{ claim_token: string | null; next_attempt_at: number; attempts: number }>(
        "SELECT claim_token, next_attempt_at, attempts FROM email_outbox",
      );
      expect(after).toEqual(before);
    });

    it("does not start a send when too little of the lease is left", async () => {
      const provider = new StubProvider();
      const { outbox } = makeOutbox(provider, { concurrency: 1 });
      await put(outbox, message("m1"));
      await put(outbox, message("m2"));
      const original = provider.send.bind(provider);
      provider.send = async (m) => {
        clock += 50_000;
        await original(m);
      };
      await outbox.runOnce();
      expect(provider.sent.map((m) => m.id)).toEqual(["m1"]);
      const rest = await db.all<{ id: string; attempts: number; claim_token: string | null }>(
        "SELECT id, attempts, claim_token FROM email_outbox",
      );
      expect(rest).toEqual([{ id: "m2", attempts: 0, claim_token: null }]);
    });

    it("runs one pass at a time per process, and a kick during a pass is picked up after it", async () => {
      const provider = new StubProvider();
      let release!: () => void;
      provider.behaviour = (_m, call) =>
        call === 1 ? new Promise<void>((resolve) => (release = resolve)) : undefined;
      const { outbox } = makeOutbox(provider);
      await put(outbox, message("m1"));

      const first = outbox.runOnce();
      const second = outbox.runOnce();
      await vi.waitFor(() => expect(provider.calls).toBe(1));
      await put(outbox, message("m2"));
      const third = outbox.runOnce();
      release();
      await Promise.all([first, second, third]);
      expect(provider.sent.map((m) => m.id).sort()).toEqual(["m1", "m2"]);
      expect(provider.calls).toBe(2);
    });
  });

  describe("shutdown", () => {
    it("hands back rows it claimed but did not start, and waits for the one in flight", async () => {
      const provider = new StubProvider();
      let release!: () => void;
      provider.behaviour = (_m, call) =>
        call === 1 ? new Promise<void>((resolve) => (release = resolve)) : undefined;
      const { outbox } = makeOutbox(provider, { concurrency: 1 });
      for (const id of ["m1", "m2", "m3"]) await put(outbox, message(id));

      const pass = outbox.runOnce();
      await vi.waitFor(() => expect(provider.calls).toBe(1));
      const stopping = outbox.stop(5_000);
      release();
      await stopping;
      await pass;

      expect(provider.sent.map((m) => m.id)).toEqual(["m1"]);
      const rest = await db.all<{ id: string; attempts: number; claimed_until: number | null }>(
        "SELECT id, attempts, claimed_until FROM email_outbox ORDER BY id",
      );
      expect(rest).toEqual([
        { id: "m2", attempts: 0, claimed_until: null },
        { id: "m3", attempts: 0, claimed_until: null },
      ]);
    });

    it("stops waiting after the timeout if a send hangs", async () => {
      const provider = new StubProvider();
      provider.behaviour = () => new Promise<void>(() => {});
      const { outbox } = makeOutbox(provider);
      await put(outbox, message("m1"));
      void outbox.runOnce();
      await vi.waitFor(() => expect(provider.calls).toBe(1));
      const started = Date.now();
      await outbox.stop(50);
      expect(Date.now() - started).toBeLessThan(1_000);
    });

    it("sends nothing after stop", async () => {
      const provider = new StubProvider();
      const { outbox } = makeOutbox(provider);
      await outbox.stop(10);
      await put(outbox, message("m1"));
      outbox.kick();
      await outbox.runOnce();
      expect(provider.calls).toBe(0);
    });
  });

  describe("timer and kick", () => {
    it("kick() sends right away without waiting for a tick", async () => {
      const provider = new StubProvider();
      const { outbox } = makeOutbox(provider);
      await put(outbox, message("m1"));
      outbox.kick();
      await outbox.idle();
      expect(provider.sent.map((m) => m.id)).toEqual(["m1"]);
    });

    it("start() picks up rows written by another process", async () => {
      const provider = new StubProvider();
      const { outbox } = makeOutbox(provider, { tickMs: 20, tickJitterMs: 5, now: () => Date.now() });
      outbox.start();
      try {
        const writer = makeOutbox(new StubProvider(), { now: () => Date.now() });
        await writer.outbox.enqueue(db, message("m1", { expiresAt: Date.now() + 60_000 }));
        await vi.waitFor(() => expect(provider.sent.map((m) => m.id)).toEqual(["m1"]), { timeout: 2_000 });
      } finally {
        await outbox.stop(100);
      }
    });
  });

  describe("observability", () => {
    it("counts every outcome by kind, provider and result", async () => {
      const provider = new StubProvider();
      provider.behaviour = (m) => {
        if (m.id === "retry") throw new EmailSendError("network", { retryable: true });
        if (m.id === "fail") throw new EmailSendError("http_400", { retryable: false });
      };
      const { outbox } = makeOutbox(provider);
      for (const id of ["ok", "retry", "fail"]) await put(outbox, message(id));
      await outbox.runOnce();
      const counters = outbox.counters();
      const get = (result: string) =>
        counters.find((c) => c.result === result && c.kind === "password_reset" && c.provider === "webhook")?.count;
      expect(get("accepted")).toBe(1);
      expect(get("retry")).toBe(1);
      expect(get("failed")).toBe(1);
    });

    it("logs outcomes with codes only: no address, code, subject, link or body", async () => {
      const provider = new StubProvider();
      provider.behaviour = (m) => {
        if (m.id === "bad") throw new EmailSendError("smtp_550", { retryable: false });
      };
      const { outbox, logs } = makeOutbox(provider);
      await put(outbox, message("good", { link: `https://app.example.com/x#code=${CODE}` }));
      await put(outbox, message("bad"));
      await outbox.runOnce();
      expect(logs.length).toBeGreaterThanOrEqual(2);
      const dump = JSON.stringify(logs);
      for (const secret of [ADDRESS, "alice", CODE, "Reset your password", "app.example.com", "Your code is"]) {
        expect(dump).not.toContain(secret);
      }
      expect(logs.find((l) => l.id === "bad")).toMatchObject({ result: "failed", code: "smtp_550" });
      expect(logs.find((l) => l.id === "good")).toMatchObject({ result: "accepted" });
    });

    it("reports pending count and age for the whole database", async () => {
      const { outbox } = makeOutbox(new StubProvider());
      await put(outbox, message("m1"));
      clock += 90_000;
      expect(await pendingEmailOutboxStats(db, clock)).toEqual({ pending: 1, oldestAgeSeconds: 90 });
    });
  });

  it("only a stored row is claimed: enqueueing the same id twice is an error, not a duplicate send", async () => {
    const { outbox } = makeOutbox(new StubProvider());
    await put(outbox, message("m1"));
    await expect(put(outbox, message("m1"))).rejects.toThrow();
    expect(await count()).toBe(1);
  });
});

describe("email outbox helpers", () => {
  it("accepts rows enqueued directly through the db layer", async () => {
    await enqueueEmailOutbox(db, {
      id: "x",
      userId: null,
      kind: "email_login",
      payload: "not-sealed",
      expiresAt: T0 + 60_000,
      at: T0,
    });
    const provider = new StubProvider();
    const { outbox } = makeOutbox(provider);
    await outbox.runOnce();
    expect(provider.calls).toBe(0);
    expect(await count()).toBe(1);
  });
});
