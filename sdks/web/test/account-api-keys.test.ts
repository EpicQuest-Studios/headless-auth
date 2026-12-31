import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createAccountApiKey,
  listAccountApiKeys,
  revokeAccountApiKey,
} from "../src/index.js";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("account self-service API key helpers", () => {
  it("lists, creates, and revokes the caller's API keys using the account token", async () => {
    const calls: { url: string; method: string; auth: string | null; body?: string }[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const headers = new Headers(init?.headers);
      calls.push({
        url: String(input),
        method: init?.method ?? "GET",
        auth: headers.get("authorization"),
        body: init?.body ? String(init.body) : undefined,
      });
      if (calls.length === 1) {
        return new Response(JSON.stringify({ apiKeys: [], nextCursor: null }), { status: 200 });
      }
      if (calls.length === 2) {
        return new Response(
          JSON.stringify({
            id: "k1",
            sub: "s1",
            audience: "default:api",
            origin: "self_service",
            signingKid: "kid1",
            label: "cli",
            roles: ["reader"],
            groups: [],
            scopes: [],
            ext: {},
            status: "active",
            createdAt: 1,
            expiresAt: 2,
            revokedAt: null,
            token: "eyJ.a.b",
            token_type: "Bearer",
          }),
          { status: 201 },
        );
      }
      return new Response(JSON.stringify({ ok: true, id: "k1", revokedAt: 3 }), { status: 200 });
    });

    const listed = await listAccountApiKeys({
      apiUrl: "https://auth.example.com/",
      accountToken: "acct-tok",
      limit: 10,
      status: "active",
    });
    expect(listed).toEqual({ apiKeys: [], nextCursor: null });

    const created = await createAccountApiKey({
      apiUrl: "https://auth.example.com",
      accountToken: "acct-tok",
      label: "cli",
      roles: ["reader"],
      scopes: ["read:items"],
      expiresInSeconds: 3600,
    });
    expect(created.token).toBe("eyJ.a.b");
    expect(created.origin).toBe("self_service");

    const revoked = await revokeAccountApiKey({
      apiUrl: "https://auth.example.com",
      accountToken: "acct-tok",
      keyId: "k1",
    });
    expect(revoked.ok).toBe(true);

    expect(calls[0]).toEqual({
      url: "https://auth.example.com/v1/inline/account/api-keys?limit=10&status=active",
      method: "GET",
      auth: "Bearer acct-tok",
    });
    expect(calls[1]?.method).toBe("POST");
    expect(JSON.parse(calls[1]!.body!)).toEqual({
      label: "cli",
      roles: ["reader"],
      scopes: ["read:items"],
      expires_in_seconds: 3600,
    });
    expect(calls[2]?.url).toBe("https://auth.example.com/v1/inline/account/api-keys/k1");
    expect(calls[2]?.method).toBe("DELETE");
  });
});
