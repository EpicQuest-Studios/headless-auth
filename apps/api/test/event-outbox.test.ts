import { createHmac } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { uuidv7 } from "@headless-auth/crypto";
import {
  claimDueOutbox,
  createDb,
  enqueueWebhookOutbox,
  failedWebhookCount,
  pruneExpired,
  queryFailedWebhooks,
  withTx,
  type Db,
} from "@headless-auth/db";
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
    "SELECT next_attempt_at, attempts FROM webhook_outbox WHERE expires_at > ?",
    clock,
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

  it("keeps an event it gave up on, and sends it again on request with the same body", async () => {
    const fetchSpy = mockFetch(fail(503));
    const { outbox } = make();
    await outbox.enqueue(db, EVENT);
    for (let row = (await queued())[0]; row; row = (await queued())[0]) {
      clock = row.next_attempt_at;
      await outbox.runOnce();
    }
    const [failed, ...others] = (await queryFailedWebhooks(db, {}, clock)).rows;
    expect(others).toEqual([]);
    expect(failed).toMatchObject({ kind: EVENT.type, expires_at: clock });
    expect(failed!.attempts).toBeGreaterThan(100);

    fetchSpy.mockClear();
    clock += 3_600_000;
    await outbox.runOnce();
    expect(fetchSpy).not.toHaveBeenCalled();

    expect(await outbox.resend(db, failed!.id)).toBe(1);
    expect(await outbox.resend(db, failed!.id)).toBe(0);
    expect((await queryFailedWebhooks(db, {}, clock)).rows).toEqual([]);
    // It gets the full pauses and the full 72 hours again.
    await outbox.runOnce();
    expect((await queued())[0]).toEqual({ attempts: 1, next_attempt_at: clock + 5_000 });
    clock += 71 * 3_600_000;
    fetchSpy.mockImplementation(ok);
    await outbox.runOnce();
    expect(String(fetchSpy.mock.lastCall![1]!.body)).toBe(failed!.payload);
    expect(await db.all("SELECT id FROM webhook_outbox")).toEqual([]);
  });

  it("resends all failed events at once and leaves waiting ones alone", async () => {
    const { outbox } = make();
    await outbox.enqueue(db, EVENT);
    await outbox.enqueue(db, EVENT);
    clock += 73 * 3_600_000; // the service was down all that time
    await outbox.enqueue(db, { ...EVENT, type: "user.erased" });
    expect((await queryFailedWebhooks(db, {}, clock)).rows).toHaveLength(2);
    expect(await outbox.resend(db)).toBe(2);
    expect(await queued()).toHaveLength(3);
  });

  it("does not call an event failed while it is still being sent", async () => {
    await make().outbox.enqueue(db, EVENT);
    const at = T0 + 72 * 3_600_000 - 1_000;
    await claimDueOutbox(db, "webhook_outbox", { at, limit: 1, leaseMs: 60_000, token: "t" });
    expect((await queryFailedWebhooks(db, {}, at + 5_000)).rows).toEqual([]);
    expect(await failedWebhookCount(db, at + 5_000)).toBe(0);
    expect(await failedWebhookCount(db, at + 60_000)).toBe(1);
  });

  it("is swept by the janitor 30 days after it failed", async () => {
    await make().outbox.enqueue(db, EVENT);
    const failedAt = T0 + 72 * 3_600_000;
    expect((await pruneExpired(db, failedAt + 30 * 86_400_000)).webhookOutbox).toBe(0);
    expect((await pruneExpired(db, failedAt + 30 * 86_400_000 + 1)).webhookOutbox).toBe(1);
  });
});

describe("failed webhook events over the API", () => {
  const configured = { EVENT_WEBHOOK_URL: URL_, EVENT_WEBHOOK_SECRET: SECRET };
  async function setup(env: Record<string, string> = configured) {
    const h = await createTestHarness(env);
    const call = async (method: string, path: string, auth = operatorAuth(h)) => {
      const res = await h.app.request(`http://test.local${path}`, {
        method,
        headers: { authorization: auth },
      });
      return { status: res.status, body: (await res.json()) as any };
    };
    const seed = async (count: number, failedAt = Date.now() - 60_000) => {
      const ids: string[] = [];
      for (let i = 0; i < count; i += 1) {
        const id = uuidv7();
        await enqueueWebhookOutbox(h.db, {
          id,
          kind: EVENT.type,
          payload: JSON.stringify({ id, occurredAt: new Date(T0).toISOString(), ...EVENT }),
          at: failedAt - 72 * 3_600_000,
          expiresAt: failedAt + i,
        });
        ids.push(id);
      }
      return ids;
    };
    return { h, call, seed };
  }

  it("needs the operator token", async () => {
    const { h, call, seed } = await setup();
    const [id] = await seed(1);
    for (const [method, path] of [
      ["GET", "/v1/webhooks/failed"],
      ["POST", "/v1/webhooks/failed/resend"],
      ["POST", `/v1/webhooks/failed/${id}/resend`],
    ] as const) {
      expect((await call(method, path, "Bearer wrong")).status, path).toBe(401);
    }
    expect(await failedWebhookCount(h.db)).toBe(1);
    await h.db.close();
  });

  it("lists failed events, newest first, page by page", async () => {
    const { h, call, seed } = await setup();
    const failedAt = Date.now() - 60_000;
    const ids = await seed(3, failedAt);
    const first = await call("GET", "/v1/webhooks/failed?limit=2");
    expect(first.status).toBe(200);
    expect(first.body.events[0]).toEqual({
      id: ids[2],
      occurredAt: new Date(T0).toISOString(),
      ...EVENT,
      attempts: 0,
      failedAt: failedAt + 2,
    });
    const second = await call("GET", `/v1/webhooks/failed?limit=2&cursor=${first.body.nextCursor}`);
    expect(second.body.nextCursor).toBeNull();
    expect([...first.body.events, ...second.body.events].map((e: { id: string }) => e.id)).toEqual(
      [...ids].reverse(),
    );
    expect((await call("GET", "/v1/webhooks/failed?cursor=nonsense")).status).toBe(400);
    await h.db.close();
  });

  it("sends one, then all, and records who asked", async () => {
    const { h, call, seed } = await setup();
    const fetchSpy = mockFetch(ok);
    const ids = await seed(3);
    const sent = () => fetchSpy.mock.calls.map(([, init]) => JSON.parse(String(init!.body)).id).sort();

    expect(await call("POST", `/v1/webhooks/failed/${ids[1]}/resend`)).toEqual({
      status: 200,
      body: { resent: 1 },
    });
    await vi.waitFor(() => expect(sent()).toEqual([ids[1]]));
    for (const gone of [ids[1]!, uuidv7(), "not-a-uuid"]) {
      const res = await call("POST", `/v1/webhooks/failed/${gone}/resend`);
      expect([res.status, res.body.error.code], gone).toEqual([404, "not_found"]);
    }

    expect((await call("POST", "/v1/webhooks/failed/resend")).body).toEqual({ resent: 2 });
    await vi.waitFor(() => expect(sent()).toEqual([...ids].sort()));
    expect((await call("POST", "/v1/webhooks/failed/resend")).body).toEqual({ resent: 0 });

    const audit = await call("GET", "/v1/audit?action=webhook.resent&order=asc");
    expect(audit.body.events.map((e: any) => [e.actor, e.target])).toEqual([
      ["operator", `event:${ids[1]}`],
      ["operator", "events:2"],
    ]);
    await h.db.close();
  });

  it("does not resend when no webhook is configured", async () => {
    const { h, call, seed } = await setup({});
    const [id] = await seed(1);
    for (const path of ["/v1/webhooks/failed/resend", `/v1/webhooks/failed/${id}/resend`]) {
      const res = await call("POST", path);
      expect([res.status, res.body.error.code]).toEqual([404, "feature_disabled"]);
    }
    expect((await call("GET", "/v1/webhooks/failed")).body.events).toHaveLength(1);
    await h.db.close();
  });

  it("shows how many failed in the metrics", async () => {
    const { h, seed } = await setup();
    await seed(2);
    const res = await h.app.request("http://test.local/metrics", {
      headers: { authorization: operatorAuth(h) },
    });
    const text = await res.text();
    expect(text).toContain("headless_auth_webhook_outbox_failed 2");
    expect(text).toContain("headless_auth_webhook_outbox_pending 0");
    await h.db.close();
  });
});
