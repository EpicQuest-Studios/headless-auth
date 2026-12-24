import { afterAll, describe, expect, it, vi } from "vitest";
import { uuidv7 } from "@headless-auth/crypto";
import { createDb, enqueueWebhookOutbox, pruneExpired, type Db } from "@headless-auth/db";
import { EmailSendError, type EmailMessage, type EmailProvider } from "@headless-auth/email";
import { createEmailOutbox, type EmailOutbox } from "../src/lib/email-outbox.js";
import { createEventOutbox } from "../src/lib/event-outbox.js";

const TEST_POSTGRES_URL = process.env.TEST_POSTGRES_URL;
const KEY = "pg-queue-key-for-the-race-tests-0123";
const OTHER_KEY = "pg-another-queue-key-0123456789abcd";
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

// Every worker below is a separate connection pool on one database, which is what separate
// replicas are. SQLite cannot show these interleavings.
(TEST_POSTGRES_URL ? describe : describe.skip)("email outbox across replicas on PostgreSQL", () => {
  const dbs: Db[] = [];
  afterAll(async () => {
    await Promise.all(dbs.map((db) => db.close()));
  });

  async function connect(): Promise<Db> {
    const db = await createDb(TEST_POSTGRES_URL!, { postgresPoolMax: 4 });
    dbs.push(db);
    return db;
  }

  const message = (id: string, tag: string, overrides: Partial<EmailMessage> = {}): EmailMessage => ({
    id,
    kind: tag,
    to: `${id}@example.com`,
    subject: "Reset your password",
    text: `code for ${id}`,
    html: `<p>code for ${id}</p>`,
    code: `prt_${id}`,
    expiresAt: Date.now() + 15 * 60_000,
    ...overrides,
  });

  const worker = (
    db: Db,
    provider: EmailProvider,
    overrides: Partial<Parameters<typeof createEmailOutbox>[0]> = {},
  ): EmailOutbox =>
    createEmailOutbox({ db, provider, key: KEY, log: () => {}, random: () => 0.5, ...overrides });

  const remaining = async (db: Db, tag: string) =>
    (
      await db.get<{ n: number }>(
        "SELECT CAST(count(*) AS integer) AS n FROM email_outbox WHERE kind = ?",
        tag,
      )
    )!.n;

  it("sends each of 50 rows exactly once when four replicas claim at the same time", async () => {
    const tag = `race-${uuidv7().slice(-12)}`;
    const sends = new Map<string, number>();
    const provider: EmailProvider = {
      name: "webhook",
      async send(m) {
        if (m.kind !== tag) return;
        await sleep(5);
        sends.set(m.id, (sends.get(m.id) ?? 0) + 1);
      },
    };
    const connections = await Promise.all([connect(), connect(), connect(), connect()]);
    const workers = connections.map((db) => worker(db, provider));
    const ids = Array.from({ length: 50 }, () => uuidv7());
    for (const id of ids) await workers[0]!.enqueue(connections[0]!, message(id, tag));

    for (let round = 0; round < 40 && (await remaining(connections[0]!, tag)) > 0; round++) {
      await Promise.all(workers.map((w) => w.runOnce()));
    }

    expect(await remaining(connections[0]!, tag)).toBe(0);
    expect([...sends.keys()].sort()).toEqual([...ids].sort());
    expect([...sends.values()].every((n) => n === 1)).toBe(true);
  }, 60_000);

  it("lets a stalled replica finish late without undoing the replica that took over", async () => {
    const tag = `stall-${uuidv7().slice(-12)}`;
    const id = uuidv7();
    const [dbA, dbB] = await Promise.all([connect(), connect()]);

    let release!: () => void;
    const stalled: EmailProvider = {
      name: "webhook",
      async send(m) {
        if (m.kind === tag) await new Promise<void>((resolve) => (release = resolve));
      },
    };
    const failing: EmailProvider = {
      name: "webhook",
      async send(m) {
        if (m.kind === tag) throw new EmailSendError("http_503", { retryable: true });
      },
    };
    const a = worker(dbA, stalled, { leaseMs: 400 });
    const b = worker(dbB, failing, { leaseMs: 400 });
    await a.enqueue(dbA, message(id, tag));

    const aPass = a.runOnce();
    await sleep(100);
    await sleep(450);
    await b.runOnce();

    const before = await dbB.get<{ attempts: number; next_attempt_at: number; claim_token: string | null }>(
      "SELECT attempts, next_attempt_at, claim_token FROM email_outbox WHERE id = ?",
      id,
    );
    expect(before?.attempts).toBe(2);
    expect(before?.claim_token).toBeNull();

    release();
    await aPass;
    const after = await dbB.get<{ attempts: number; next_attempt_at: number; claim_token: string | null }>(
      "SELECT attempts, next_attempt_at, claim_token FROM email_outbox WHERE id = ?",
      id,
    );
    expect(after).toEqual(before);
    await dbB.run("DELETE FROM email_outbox WHERE id = ?", id);
  }, 30_000);

  it("never loses a row to a replica that has the wrong key", async () => {
    const tag = `key-${uuidv7().slice(-12)}`;
    const [dbRight, dbWrong] = await Promise.all([connect(), connect()]);
    const received: string[] = [];
    const provider: EmailProvider = {
      name: "webhook",
      async send(m) {
        if (m.kind === tag) received.push(m.id);
      },
    };
    const right = worker(dbRight, provider);
    const wrong = worker(dbWrong, provider, { key: OTHER_KEY });
    const ids = Array.from({ length: 10 }, () => uuidv7());
    for (const id of ids) await right.enqueue(dbRight, message(id, tag));

    await wrong.runOnce();
    expect(received).toEqual([]);
    expect(await remaining(dbRight, tag)).toBe(10);
    expect(
      wrong.counters().find((c) => c.kind === tag && c.result === "undecryptable")?.count,
    ).toBe(10);

    // The wrong replica pushed the rows five minutes out. A replica with the right key
    // sends them once they are due again.
    await dbRight.run("UPDATE email_outbox SET next_attempt_at = ? WHERE kind = ?", Date.now() - 1, tag);
    await right.runOnce();
    expect(received.sort()).toEqual([...ids].sort());
    expect(await remaining(dbRight, tag)).toBe(0);
  }, 30_000);

  it("posts each security event exactly once when replicas claim at the same time", async () => {
    const type = `evt-${uuidv7().slice(-12)}`;
    const posts = new Map<string, number>();
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => {
      const event = JSON.parse(String(init!.body)) as { id: string; type: string };
      await sleep(5);
      if (event.type === type) posts.set(event.id, (posts.get(event.id) ?? 0) + 1);
      return new Response("{}");
    });
    try {
      const connections = await Promise.all([connect(), connect(), connect()]);
      const workers = connections.map((db) =>
        createEventOutbox({
          db,
          env: { EVENT_WEBHOOK_URL: "https://ops.example.com/hook", EVENT_WEBHOOK_SECRET: KEY },
          log: () => {},
        }),
      );
      for (let i = 0; i < 40; i++) {
        await workers[0]!.enqueue(connections[0]!, { type, sub: "sub-1", actor: "operator" });
      }
      const left = async () =>
        (await connections[0]!.get<{ n: number }>(
          "SELECT CAST(count(*) AS integer) AS n FROM webhook_outbox WHERE kind = ?",
          type,
        ))!.n;
      for (let round = 0; round < 40 && (await left()) > 0; round++) {
        await Promise.all(workers.map((w) => w.runOnce()));
      }
      expect(await left()).toBe(0);
      expect([posts.size, Math.max(...posts.values())]).toEqual([40, 1]);
    } finally {
      fetchSpy.mockRestore();
    }
  }, 30_000);

  it("resends a failed event once when several replicas are asked at the same time", async () => {
    const type = `test.${uuidv7()}`;
    const connections = await Promise.all([connect(), connect(), connect()]);
    const workers = connections.map((db) =>
      createEventOutbox({
        db,
        env: { EVENT_WEBHOOK_URL: "https://ops.example.com/hook", EVENT_WEBHOOK_SECRET: KEY },
        now: () => Date.now(),
        log: () => {},
      }),
    );
    const id = uuidv7();
    await enqueueWebhookOutbox(connections[0]!, {
      id,
      kind: type,
      payload: JSON.stringify({ id, type }),
      at: Date.now() - 73 * 3_600_000,
      expiresAt: Date.now() - 3_600_000,
    });
    const counts = await Promise.all(workers.map((w, i) => w.resend(connections[i]!, id)));
    expect(counts.sort()).toEqual([0, 0, 1]);
    expect(await workers[0]!.resend(connections[0]!, "not-a-uuid")).toBe(0);
    await connections[0]!.run("DELETE FROM webhook_outbox WHERE kind = ?", type);
  }, 30_000);

  it("sweeps expired rows once, even when several replicas run the janitor together", async () => {
    const tag = `jan-${uuidv7().slice(-12)}`;
    const [dbs3a, dbs3b, dbs3c] = await Promise.all([connect(), connect(), connect()]);
    const writer = worker(dbs3a, { name: "webhook", async send() {} });
    const longAgo = Date.now() - 3 * 60 * 60_000;
    for (let i = 0; i < 12; i++) {
      await writer.enqueue(dbs3a, message(uuidv7(), tag, { expiresAt: longAgo }));
    }
    const reports = await Promise.all([pruneExpired(dbs3a), pruneExpired(dbs3b), pruneExpired(dbs3c)]);
    expect(reports.reduce((sum, r) => sum + r.emailOutbox, 0)).toBeGreaterThanOrEqual(12);
    expect(await remaining(dbs3a, tag)).toBe(0);
  }, 30_000);
});
