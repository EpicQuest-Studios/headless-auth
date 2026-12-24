import { createHmac, timingSafeEqual } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { derivePairwiseSub, userIdBytes, uuidv7 } from "@headless-auth/crypto";
import { insertUser } from "@headless-auth/db";
import { signWebhookPayload } from "@headless-auth/email";
import { createTestHarness, mintAccountToken, operatorAuth, type TestHarness } from "./helpers.js";

const SECRET = "test-webhook-secret-at-least-24c";
const HOOK_URL = "https://ops.example.com/hooks/headless-auth";

function verifySignature(header: string, secret: string, rawBody: string): void {
  const match = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(header);
  expect(match, `malformed signature header: ${header}`).not.toBeNull();
  const [, t, v1] = match!;
  const expected = createHmac("sha256", secret).update(`${t}.${rawBody}`).digest("hex");
  expect(timingSafeEqual(Buffer.from(v1!, "hex"), Buffer.from(expected, "hex"))).toBe(true);
}

function fetchArgs(fetchSpy: { mock: { calls: unknown[][] } }) {
  expect(fetchSpy).toHaveBeenCalledOnce();
  const [input, init] = fetchSpy.mock.calls[0] as [unknown, RequestInit];
  return { url: String(input), init };
}

describe("signWebhookPayload", () => {
  it("produces t=<unix_seconds>,v1=<hmac-sha256-hex> over '<t>.<rawBody>'", () => {
    const rawBody = '{"hello":"world"}';
    const header = signWebhookPayload(SECRET, 1_700_000_000, rawBody);
    expect(header.startsWith("t=1700000000,v1=")).toBe(true);
    verifySignature(header, SECRET, rawBody);
    // A different secret must not verify.
    const v1 = header.split("v1=")[1]!;
    const wrong = createHmac("sha256", "other-secret-other-secret")
      .update(`1700000000.${rawBody}`)
      .digest("hex");
    expect(v1).not.toBe(wrong);
  });
});

async function seedUser(h: TestHarness): Promise<{ userId: string; sub: string }> {
  const userId = uuidv7();
  const sub = derivePairwiseSub(h.env.APP_SUB_PEPPER, h.env.CLIENT_ID, userIdBytes(userId));
  await insertUser(h.db, { id: userId, pairwiseSub: sub });
  return { userId, sub };
}

describe("route-level security event emission", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("DELETE /v1/users/:sub POSTs a signed user.erased event with the operator actor", async () => {
    const h = await createTestHarness({
      EVENT_WEBHOOK_URL: HOOK_URL,
      EVENT_WEBHOOK_SECRET: SECRET,
    });
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response("{}", { status: 200 }));
    const { sub } = await seedUser(h);

    const res = await h.app.request(`http://test.local/v1/users/${sub}`, {
      method: "DELETE",
      headers: { authorization: operatorAuth(h) },
    });
    expect(res.status).toBe(200);

    await vi.waitFor(() => expect(fetchSpy).toHaveBeenCalledOnce());
    const { url, init } = fetchArgs(fetchSpy);
    expect(url).toBe(HOOK_URL);
    expect(init.method).toBe("POST");

    const signature = new Headers(init.headers).get("x-headless-auth-signature");
    expect(signature).toBeTruthy();
    const rawBody = String(init.body);
    verifySignature(signature!, SECRET, rawBody);

    const payload = JSON.parse(rawBody);
    expect(payload.type).toBe("user.erased");
    expect(payload.sub).toBe(sub);
    expect(payload.actor).toBe("operator");
    await h.db.close();
  });

  it("DELETE /v1/inline/account POSTs a signed user.erased event with the user actor", async () => {
    const h = await createTestHarness({
      EVENT_WEBHOOK_URL: HOOK_URL,
      EVENT_WEBHOOK_SECRET: SECRET,
    });
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response("{}", { status: 200 }));
    const { sub } = await seedUser(h);
    const accountToken = await mintAccountToken(h, { sub });

    const res = await h.app.request("http://test.local/v1/inline/account", {
      method: "DELETE",
      headers: { authorization: `Bearer ${accountToken}` },
    });
    expect(res.status).toBe(200);

    await vi.waitFor(() => expect(fetchSpy).toHaveBeenCalledOnce());
    const { url, init } = fetchArgs(fetchSpy);
    expect(url).toBe(HOOK_URL);
    expect(init.method).toBe("POST");

    const signature = new Headers(init.headers).get("x-headless-auth-signature");
    expect(signature).toBeTruthy();
    const rawBody = String(init.body);
    verifySignature(signature!, SECRET, rawBody);

    const payload = JSON.parse(rawBody);
    expect(payload.type).toBe("user.erased");
    expect(payload.sub).toBe(sub);
    expect(payload.actor).toBe(`user:${sub}`);
    await h.db.close();
  });

  it("reports role and group changes once each, and only when something changed", async () => {
    const h = await createTestHarness({
      EVENT_WEBHOOK_URL: HOOK_URL,
      EVENT_WEBHOOK_SECRET: SECRET,
    });
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => new Response("{}", { status: 200 }));
    const { sub } = await seedUser(h);
    const operator = async (method: string, path: string, body?: unknown) => {
      const res = await h.app.request(`http://test.local${path}`, {
        method,
        headers: { authorization: operatorAuth(h), "content-type": "application/json" },
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
      expect(res.ok, `${method} ${path}`).toBe(true);
    };
    await operator("POST", "/v1/roles", { name: "admin" });
    await operator("POST", "/v1/groups", { name: "staff" });
    for (const path of [
      `/v1/users/${sub}/roles/admin`,
      `/v1/users/${sub}/groups/staff`,
      "/v1/groups/staff/roles/admin",
    ]) {
      await operator("PUT", path);
      await operator("PUT", path);
      await operator("DELETE", path);
    }
    await operator("DELETE", "/v1/roles/admin");
    await operator("DELETE", "/v1/groups/staff");
    await vi.waitFor(() => expect(fetchSpy).toHaveBeenCalledTimes(8));
    const events = fetchSpy.mock.calls
      .map(([, init]) => JSON.parse(String(init!.body)))
      .sort((a, b) => (a.type < b.type ? -1 : 1)) // no guaranteed order
      .map(({ type, sub: subject, actor, data }) => ({ type, sub: subject, actor, data }));
    const role = { role: "admin" };
    const group = { group: "staff" };
    const actor = "operator";
    expect(events).toEqual([
      { type: "group.deleted", sub: null, actor, data: group },
      { type: "group.role.assigned", sub: null, actor, data: { ...group, ...role } },
      { type: "group.role.revoked", sub: null, actor, data: { ...group, ...role } },
      { type: "role.deleted", sub: null, actor, data: role },
      { type: "user.group.assigned", sub, actor, data: group },
      { type: "user.group.revoked", sub, actor, data: group },
      { type: "user.role.assigned", sub, actor, data: role },
      { type: "user.role.revoked", sub, actor, data: role },
    ]);
    await h.db.close();
  });

  it("emits nothing on the same routes when the webhook env is unset", async () => {
    const h = await createTestHarness();
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const { sub } = await seedUser(h);

    const res = await h.app.request(`http://test.local/v1/users/${sub}`, {
      method: "DELETE",
      headers: { authorization: operatorAuth(h) },
    });
    expect(res.status).toBe(200);
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(fetchSpy).not.toHaveBeenCalled();
    await h.db.close();
  });
});
