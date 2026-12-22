import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

type Sdk = typeof import("../src/index.js");
let sdk: Sdk;

const creation = {
  challenge: "AAAA",
  rp: { id: "rp.test", name: "RP" },
  user: { id: "AAAA", name: "x", displayName: "x" },
  pubKeyCredParams: [{ type: "public-key", alg: -7 }],
};
const credential = {
  id: "cred",
  rawId: new Uint8Array([1]).buffer,
  type: "public-key",
  response: { clientDataJSON: new Uint8Array([1]).buffer },
  getClientExtensionResults: () => ({}),
};

let sent: { path: string; body: Record<string, unknown> }[];

/** Answers each path from `replies` and records what was sent. */
function serve(replies: Record<string, unknown[]>) {
  sent = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    const path = new URL(url).pathname.replace("/v1/inline/", "");
    sent.push({ path, body: JSON.parse(String(init.body)) as Record<string, unknown> });
    return new Response(JSON.stringify(replies[path]!.shift()), { status: 200 });
  });
}

beforeAll(async () => {
  vi.stubGlobal("HTMLElement", class {});
  sdk = await import("../src/index.js");
});
beforeEach(() => {
  vi.stubGlobal("navigator", {
    credentials: { create: async () => credential, get: async () => credential },
  });
  vi.stubGlobal("location", { origin: "https://rp.test", href: "https://rp.test/" });
  const store = new Map<string, string>();
  vi.stubGlobal("sessionStorage", {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => void store.set(key, value),
    removeItem: (key: string) => void store.delete(key),
  });
});
afterEach(() => vi.unstubAllGlobals());

const opts = { apiUrl: "http://api.test", clientId: "default", accountName: "Alice" };
const begun = { requestId: "r", bindToken: "b", options: creation };
const done = { ok: true, code: "pkc_1", redirect: "https://rp.test/callback?code=pkc_1" };
const added = { ...done, stage: "complete" };

describe("accountName", () => {
  it("is sent when registering and recovering", async () => {
    serve({ "register/options": [begun], "register/verify": [done] });
    await sdk.registerInline(opts);
    expect(sent[0]).toMatchObject({ path: "register/options", body: { account_name: "Alice" } });

    serve({ "recover/options": [begun], "recover/verify": [done] });
    expect(await sdk.recoverInline({ ...opts, recoveryCode: "pkr-1" })).toMatchObject({
      passwordRemoved: false,
      email: null,
      totpEnabled: false,
    });
    expect(sent[0]).toMatchObject({ path: "recover/options", body: { account_name: "Alice" } });

    serve({ "recover/options": [begun], "recover/verify": [{ ...done, passwordRemoved: true }] });
    expect(await sdk.recoverInline({ ...opts, recoveryCode: "pkr-1" })).toMatchObject({
      passwordRemoved: true,
    });
  });

  it("goes with whichever request returns the creation options when adding a passkey", async () => {
    serve({
      "credentials/add/options": [begun],
      "credentials/add/verify": [{ ok: true, stage: "create", ...begun }, added],
    });
    await sdk.addCredentialInline(opts);
    expect(sent.map(({ body }) => body.account_name)).toEqual([undefined, "Alice", undefined]);

    serve({
      "credentials/add/options": [{ ...begun, stage: "create" }],
      "credentials/add/verify": [added],
    });
    await sdk.addCredentialInline({ ...opts, accountToken: "tok" });
    expect(sent.map(({ body }) => body.account_name)).toEqual(["Alice", undefined]);
  });
});
