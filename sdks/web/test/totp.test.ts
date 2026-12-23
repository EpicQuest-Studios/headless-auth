import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

type Sdk = typeof import("../src/index.js");
let sdk: Sdk;

beforeAll(async () => {
  // The module declares a custom element; Node has no HTMLElement.
  vi.stubGlobal("HTMLElement", class {});
  sdk = await import("../src/index.js");
});
afterEach(() => vi.unstubAllGlobals());

const opts = { apiUrl: "http://api.test/", accountToken: "tok" };

function reply(status: number, body: unknown) {
  const fetchMock = vi.fn(async (_url: string, _init?: RequestInit) =>
    new Response(JSON.stringify(body), { status }),
  );
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

describe("TOTP account helpers", () => {
  it("starts set-up with the bearer token", async () => {
    const fetchMock = reply(200, { secret: "ABC", otpauth_uri: "otpauth://totp/x" });
    expect(await sdk.enrollTotp(opts)).toEqual({ secret: "ABC", otpauth_uri: "otpauth://totp/x" });
    expect(fetchMock).toHaveBeenCalledWith("http://api.test/v1/inline/account/totp/enroll", {
      method: "POST",
      headers: { authorization: "Bearer tok" },
    });
  });

  it("confirms with the code as JSON", async () => {
    const fetchMock = reply(200, { ok: true, recoveryCodes: ["pkr-a"] });
    expect(await sdk.confirmTotp({ ...opts, code: "123456" })).toEqual({
      ok: true,
      recoveryCodes: ["pkr-a"],
    });
    expect(fetchMock).toHaveBeenCalledWith("http://api.test/v1/inline/account/totp/confirm", {
      method: "POST",
      headers: { authorization: "Bearer tok", "content-type": "application/json" },
      body: JSON.stringify({ code: "123456" }),
    });
  });

  it("disables TOTP with a current code or recovery code", async () => {
    const fetchMock = reply(200, { ok: true });
    expect(await sdk.disableTotp({ ...opts, code: "123456" })).toEqual({ ok: true });
    expect(fetchMock.mock.calls[0]).toEqual([
      "http://api.test/v1/inline/account/totp",
      {
        method: "DELETE",
        headers: { authorization: "Bearer tok", "content-type": "application/json" },
        body: JSON.stringify({ code: "123456" }),
      },
    ]);

    const fetchRecovery = reply(200, { ok: true });
    expect(await sdk.disableTotp({ ...opts, recoveryCode: "pkr-aaaa-bbbb" })).toEqual({ ok: true });
    expect(fetchRecovery.mock.calls[0]).toEqual([
      "http://api.test/v1/inline/account/totp",
      {
        method: "DELETE",
        headers: { authorization: "Bearer tok", "content-type": "application/json" },
        body: JSON.stringify({ recovery_code: "pkr-aaaa-bbbb" }),
      },
    ]);
  });

  it("says which sign-ins would do when this one was too weak", async () => {
    reply(403, {
      error: { code: "reauth_required", message: "sign in again", methods: ["passkey", "email"] },
    });
    await expect(sdk.enrollTotp(opts)).rejects.toMatchObject({
      code: "reauth_required",
      methods: ["passkey", "email"],
    });
  });

  it("surfaces the API error code", async () => {
    reply(401, { error: { code: "invalid_code", message: "code is invalid" } });
    await expect(sdk.confirmTotp({ ...opts, code: "000000" })).rejects.toMatchObject({
      code: "invalid_code",
    });
  });
});
