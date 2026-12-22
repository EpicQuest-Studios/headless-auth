import { createHmac } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createDb, pruneExpired, withTx, type Db } from "@headless-auth/db";
import { createEventOutbox } from "../src/lib/event-outbox.js";
import { createTestHarness, operatorAuth } from "./helpers.js";

const SECRET = "test-webhook-secret-at-least-24c";
const URL_ = "https://ops.example.com/hooks/headless-auth?key=hidden";
const T0 = 1_800_000_000_000;
const EVENT = { type: "credential.revoked", sub: "sub-1", actor: "operator", data: { credentialId: "credential-1" } };

let db: Db;
let clock = T0;
beforeEach(async () => {
  db = await createDb(":memory:");
  clock = T0;
});
afterEach(async () => {
  vi.restoreAllMocks();
  await db.close();
});

function make(env: { EVENT_WEBHOOK_URL?: string; EVENT_WEBHOOK_SECRET?: string } = {
  EVENT_WEBHOOK_URL: URL_,
  EVENT_WEBHOOK_SECRET: SECRET,
}) {
  const logs: Record<string, unknown>[] = [];
  const outbox = createEventOutbox({
    db,
    env,
    now: () => clock,
    random: () => 0.5,
    log: (entry) => logs.push(entry),
  });
  return { outbox, logs };
}

const mockFetch = (reply: () => Promise<Response>) =>
  vi.spyOn(globalThis, "fetch").mockImplementation(reply);
const ok = () => Promise.resolve(new Response("{}", { status: 200 }));
const fail = (status: number) => () => Promise.resolve(new Response("boom", { status }));
const queued = () =>
  db.all<{ next_attempt_at: number; attempts: number }>(
    "SELECT next_attempt_at, attempts FROM webhook_outbox",
  );

describe("event webhook outbox", () => {
  it("queues nothing unless both the URL and the secret are set", async () => {
    for (const env of [{}, { EVENT_WEBHOOK_URL: URL_ }, { EVENT_WEBHOOK_SECRET: SECRET }]) {
      await make(env).outbox.enqueue(db, EVENT);
    }
    expect(await queued()).toEqual([]);
  });

  it("sends nothing when the change it reports was rolled back", async () => {
    const fetchSpy = mockFetch(ok);
    const { outbox } = make();
    await withTx(db, async (tx) => {
      await outbox.enqueue(tx, EVENT);
      throw new Error("rolled back");
    }).catch(() => {});
    await outbox.runOnce();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("posts a signed event once and forgets it", async () => {
    const fetchSpy = mockFetch(ok);
    const { outbox } = make();
    await outbox.enqueue(db, EVENT);
    await outbox.runOnce();
    await outbox.runOnce();
    expect(fetchSpy).toHaveBeenCalledOnce();
    const [url, init] = fetchSpy.mock.calls[0]!;
    expect(String(url)).toBe(URL_);
    expect(init).toMatchObject({ method: "POST", redirect: "error" });
    const body = JSON.parse(String(init!.body));
    expect(body).toMatchObject(EVENT);
    expect(body.id).toMatch(/^[0-9a-f-]{36}$/);
    expect(Date.parse(body.occurredAt)).toBe(T0);
    expect(await queued()).toEqual([]);
  });

  it.each([500, 429, 404, 401])("retries after HTTP %s with the same body and a new signature", async (status) => {
    const fetchSpy = mockFetch(fail(status));
    const { outbox } = make();
    await outbox.enqueue(db, EVENT);
    await outbox.runOnce();
    const [row] = await queued();
    expect(row!.next_attempt_at).toBeGreaterThan(T0);

    fetchSpy.mockImplementation(ok);
    await outbox.runOnce();
    expect(fetchSpy).toHaveBeenCalledOnce();
    clock = row!.next_attempt_at;
    await outbox.runOnce();
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    const [first, second] = fetchSpy.mock.calls.map(([, init]) => ({
      body: String(init!.body),
      signature: new Headers(init!.headers).get("x-headless-auth-signature")!,
    }));
    expect(second!.body).toBe(first!.body);
    const t = Math.floor(clock / 1000);
    expect(second!.signature).toBe(
      `t=${t},v1=${createHmac("sha256", SECRET).update(`${t}.${second!.body}`).digest("hex")}`,
    );
    expect(await queued()).toEqual([]);
  });

  it("retries a network failure with growing pauses and gives up after three days", async () => {
    mockFetch(() => Promise.reject(new TypeError("fetch failed")));
    const { outbox, logs } = make();
    await outbox.enqueue(db, EVENT);
    const waits: number[] = [];
    for (let row = (await queued())[0]; row; row = (await queued())[0]) {
      clock = row.next_attempt_at;
      await outbox.runOnce();
      const next = (await queued())[0];
      if (next) waits.push(next.next_attempt_at - clock);
    }
    expect(waits.slice(0, 6)).toEqual([5_000, 30_000, 120_000, 600_000, 1_800_000, 1_800_000]);
    expect(clock - T0).toBeGreaterThan(71 * 3_600_000);
    expect(clock - T0).toBeLessThanOrEqual(72 * 3_600_000);
    expect(logs.at(-1)).toMatchObject({ level: "warn", result: "failed", kind: EVENT.type });
    const dump = JSON.stringify(logs);
    for (const hidden of [SECRET, "key=hidden", "sub-1", "credential-1"]) expect(dump).not.toContain(hidden);
  });

  it("works through a backlog larger than one batch in one go", async () => {
    const fetchSpy = mockFetch(ok);
    const { outbox } = make();
    for (let i = 0; i < 25; i += 1) await outbox.enqueue(db, EVENT);
    await outbox.runOnce();
    expect(fetchSpy).toHaveBeenCalledTimes(25);
  });

  it("shows waiting and delivered events in the metrics", async () => {
    mockFetch(fail(503));
    const h = await createTestHarness({ EVENT_WEBHOOK_URL: URL_, EVENT_WEBHOOK_SECRET: SECRET });
    const operator = (method: string, path: string, body?: unknown) =>
      h.app.request(`http://test.local${path}`, {
        method,
        headers: { authorization: operatorAuth(h), "content-type": "application/json" },
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
    await operator("POST", "/v1/roles", { name: "admin" });
    await operator("POST", "/v1/groups", { name: "staff" });
    await operator("PUT", "/v1/groups/staff/roles/admin");
    await vi.waitFor(async () => {
      const text = await (await operator("GET", "/metrics")).text();
      expect(text).toContain(
        'headless_auth_event_webhook_submissions_total{type="group.role.assigned",result="retry"} 1',
      );
      expect(text).toContain("headless_auth_webhook_outbox_pending 1");
    });
    await h.db.close();
  });

  it("is swept by the janitor once expired", async () => {
    await make().outbox.enqueue(db, EVENT);
    expect((await pruneExpired(db, T0 + 72 * 3_600_000)).webhookOutbox).toBe(0);
    expect((await pruneExpired(db, T0 + 74 * 3_600_000)).webhookOutbox).toBe(1);
  });
});
