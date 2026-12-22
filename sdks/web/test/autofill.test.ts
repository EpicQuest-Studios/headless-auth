import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

type Sdk = typeof import("../src/index.js");
let sdk: Sdk;

const options = { requestId: "r", bindToken: "b", options: { challenge: "AAAA" } };
const done = { ok: true, code: "pkc_1", redirect: "https://rp.test/callback?code=pkc_1" };
const credential = { toJSON: () => ({ id: "cred" }) };
const opts = { apiUrl: "http://api.test", clientId: "default" };

let sent: string[];
let stored: Map<string, string>;
let prompts: { mediation?: string; signal: AbortSignal; pick: (credential: unknown) => void }[];
let page: EventTarget & { visibilityState: string };
let replies: Record<string, [status: number, body: unknown]>;

beforeAll(async () => {
  vi.stubGlobal("HTMLElement", class {});
  sdk = await import("../src/index.js");
});
beforeEach(() => {
  sent = [];
  prompts = [];
  stored = new Map();
  replies = { "auth/options": [200, options], "auth/verify": [200, done] };
  page = Object.assign(new EventTarget(), { visibilityState: "visible" });
  vi.useFakeTimers();
  vi.stubGlobal("document", page);
  vi.stubGlobal("location", { origin: "https://rp.test" });
  vi.stubGlobal("sessionStorage", {
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => void stored.set(key, value),
    removeItem: (key: string) => void stored.delete(key),
  });
  vi.stubGlobal("PublicKeyCredential", { isConditionalMediationAvailable: async () => true });
  // Behaves like a browser: pending until the user picks a passkey or it is aborted.
  vi.stubGlobal("navigator", {
    credentials: {
      get: (request: { mediation?: string; signal: AbortSignal }) =>
        new Promise((resolve, reject) => {
          prompts.push({ ...request, pick: resolve });
          request.signal.addEventListener("abort", () =>
            reject(new DOMException("aborted", "AbortError")),
          );
        }),
    },
  });
  vi.stubGlobal("fetch", async (url: string) => {
    const path = new URL(url).pathname.replace("/v1/inline/", "");
    sent.push(path);
    const [status, body] = replies[path]!;
    return new Response(JSON.stringify(body), { status });
  });
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});
const until = (check: () => void) => vi.waitFor(check, { timeout: 1000 });
const MINUTE = 60_000;

describe("autofillSignInInline", () => {
  it("waits in the background and signs in with the picked passkey", async () => {
    const result = sdk.autofillSignInInline({ ...opts, signal: new AbortController().signal });
    await until(() => expect(prompts).toHaveLength(1));
    expect(prompts[0]!.mediation).toBe("conditional");
    expect([...stored.keys()]).toEqual([]);

    prompts[0]!.pick(credential);
    const signedIn = await result;
    expect(signedIn).toMatchObject({ code: "pkc_1", redirect: done.redirect });
    expect(sdk.consumePending(signedIn!.state)?.codeVerifier).toBe(signedIn!.codeVerifier);
  });

  it("does nothing in browsers without passkey autofill", async () => {
    const { signal } = new AbortController();
    vi.stubGlobal("PublicKeyCredential", { isConditionalMediationAvailable: async () => false });
    expect(await sdk.autofillSignInInline({ ...opts, signal })).toBeNull();
    vi.stubGlobal("PublicKeyCredential", undefined);
    expect(await sdk.autofillSignInInline({ ...opts, signal })).toBeNull();
    expect(sent).toEqual([]);
  });

  it("stops when aborted", async () => {
    const controller = new AbortController();
    const result = sdk.autofillSignInInline({ ...opts, signal: controller.signal });
    await until(() => expect(prompts).toHaveLength(1));
    controller.abort();
    expect(await result).toBeNull();
    expect(prompts[0]!.signal.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(10 * MINUTE);
    expect(sent).toEqual(["auth/options"]);
  });

  it("stays off instead of solving proof-of-work on page load", async () => {
    replies["auth/options"] = [
      403,
      { error: { code: "pow_required", pow: { challengeId: "c", challenge: "x", difficulty: 1 } } },
    ];
    expect(
      await sdk.autofillSignInInline({ ...opts, signal: new AbortController().signal }),
    ).toBeNull();
    expect(sent).toEqual(["auth/options"]);
  });

  it("renews its challenge before the 5 minutes are up", async () => {
    void sdk.autofillSignInInline({ ...opts, signal: new AbortController().signal });
    await until(() => expect(prompts).toHaveLength(1));
    await vi.advanceTimersByTimeAsync(4.9 * MINUTE);
    await until(() => expect(prompts).toHaveLength(2));
    expect(prompts[0]!.signal.aborted).toBe(true);
    expect(prompts[1]!.signal.aborted).toBe(false);
  });

  it("comes back after a dismissed prompt, but not in a loop", async () => {
    const result = sdk.autofillSignInInline({ ...opts, signal: new AbortController().signal });
    const dismiss = () => Promise.reject(new DOMException("closed", "NotAllowedError"));
    await until(() => expect(prompts).toHaveLength(1));
    await vi.advanceTimersByTimeAsync(5_000);
    prompts[0]!.pick(dismiss());
    await until(() => expect(prompts).toHaveLength(2));
    // Refused at once: nobody was there to dismiss it.
    prompts[1]!.pick(dismiss());
    expect(await result).toBeNull();
  });

  it("does not renew while the page is hidden", async () => {
    void sdk.autofillSignInInline({ ...opts, signal: new AbortController().signal });
    await until(() => expect(prompts).toHaveLength(1));
    page.visibilityState = "hidden";
    await vi.advanceTimersByTimeAsync(60 * MINUTE);
    expect(sent).toEqual(["auth/options"]);
    page.visibilityState = "visible";
    page.dispatchEvent(new Event("visibilitychange"));
    await until(() => expect(prompts).toHaveLength(2));
  });

  it("reports a passkey the server rejects", async () => {
    replies["auth/verify"] = [401, { error: { code: "unknown_credential", message: "unknown" } }];
    const result = sdk.autofillSignInInline({ ...opts, signal: new AbortController().signal });
    await until(() => expect(prompts).toHaveLength(1));
    prompts[0]!.pick(credential);
    await expect(result).rejects.toMatchObject({ code: "unknown_credential" });
    expect([...stored.keys()]).toEqual([]);
  });
});
